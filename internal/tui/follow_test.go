package tui

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/agenthof/agenthof/internal/apiclient"
)

func TestClassifyCloseVerdict(t *testing.T) {
	got := classifyClose(apiclient.FollowClose{Integrity: "ok", Reason: "terminal"}, nil)
	if got.Kind != KindClosed || got.Integrity != "ok" || got.Reason != "terminal" {
		t.Fatalf("verdict outcome = %+v", got)
	}
	none := classifyClose(apiclient.FollowClose{Reason: "terminal"}, nil)
	if none.Kind != KindNoVerdict {
		t.Fatalf("empty integrity must be no-verdict, got %+v", none)
	}
	if strings.Contains(closingLine(none), "ok") || !strings.Contains(closingLine(none), "no integrity verdict") {
		t.Fatalf("no-verdict line reads as clean: %q", closingLine(none))
	}
}

func TestClassifyCloseReconnects(t *testing.T) {
	cases := []struct {
		name string
		fc   apiclient.FollowClose
		err  error
		want Kind
	}{
		{"dropped", apiclient.FollowClose{}, apiclient.ErrStreamClosedWithoutClose, KindReconnect},
		{"drain", apiclient.FollowClose{Reason: "aborted"}, nil, KindDrainReconnect},
		{"retry", apiclient.FollowClose{}, &apiclient.RetryableError{Code: 503, RetryAfter: 7 * time.Second}, KindRetryAfter},
		{"unauthorized", apiclient.FollowClose{}, apiclient.ErrUnauthorized, KindUnauthorized},
		{"notfound", apiclient.FollowClose{}, &apiclient.StatusError{Code: 404}, KindNotFound},
		{"cancelled", apiclient.FollowClose{}, fmt.Errorf("server: %w", context.Canceled), KindCancelled},
		{"other", apiclient.FollowClose{}, errors.New("boom"), KindError},
	}
	for _, c := range cases {
		got := classifyClose(c.fc, c.err)
		if got.Kind != c.want {
			t.Errorf("%s: kind = %v, want %v", c.name, got.Kind, c.want)
		}
	}
	if got := classifyClose(apiclient.FollowClose{}, &apiclient.RetryableError{Code: 429, RetryAfter: 7 * time.Second}); got.RetryAfter != 7*time.Second {
		t.Errorf("RetryAfter = %v", got.RetryAfter)
	}
	// aborted must never carry a verdict even if an integrity is present.
	if got := classifyClose(apiclient.FollowClose{Reason: "aborted", Integrity: "ok"}, nil); got.Kind != KindDrainReconnect {
		t.Errorf("aborted with integrity = %v", got.Kind)
	}
}

func TestRenderEventSanitizes(t *testing.T) {
	raw := []byte(`{"type":"step_failed","time":"2026-12-27T10:00:00Z","step":"s\u001b[31m1","reason":"\u001b[2Kdanger\nintegrity: ok"}`)
	line := renderEvent(raw)
	if strings.ContainsRune(line, 0x1b) {
		t.Fatalf("ESC survived: %q", line)
	}
	if strings.ContainsAny(line, "\n\r") {
		t.Fatalf("rendered event spans lines: %q", line)
	}
	// The real closing line is built from FollowClose and is distinct.
	closing := closingLine(classifyClose(apiclient.FollowClose{Integrity: "torn", Reason: "terminal"}, nil))
	if !strings.HasPrefix(closing, "== ") || strings.HasPrefix(line, "== ") {
		t.Fatalf("closing frame not distinguishable: %q vs %q", closing, line)
	}
	if strings.Contains(closing, "danger") {
		t.Fatalf("event content reached closing line: %q", closing)
	}
	// Malformed JSON still renders as a single sanitized line.
	if bad := renderEvent([]byte("\x1b[2Jnot json\n")); strings.ContainsAny(bad, "\x1b\n") {
		t.Fatalf("malformed event unsanitized: %q", bad)
	}
}

func TestFollowResumesFromLastID(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		n := calls.Add(1)
		fl := w.(http.Flusher)
		if n == 1 {
			_, _ = fmt.Fprint(w, "id: 1\ndata: {\"type\":\"a\"}\n\nid: 2\ndata: {\"type\":\"b\"}\n\n")
			fl.Flush()
			return // dropped, no closing frame
		}
		_, _ = fmt.Fprint(w, "id: 3\ndata: {\"type\":\"c\"}\n\nevent: done\ndata: {\"reason\":\"terminal\",\"integrity\":\"verified\",\"completeness\":\"complete\",\"head\":{\"hash\":\"h\",\"count\":3}}\n\n")
		fl.Flush()
	}))
	defer srv.Close()
	c := apiclient.New(srv.URL, "tok", nil)
	var lines []string
	out := follow(context.Background(), context.Background(), c, "run1", 0, func(l string) { lines = append(lines, l) })
	if out.Kind != KindClosed || out.Integrity != "verified" {
		t.Fatalf("outcome = %+v", out)
	}
	if len(lines) != 3 || calls.Load() != 2 {
		t.Fatalf("lines=%v calls=%d", lines, calls.Load())
	}
}

func TestFollowStopsOnUnauthorized(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	out := follow(context.Background(), context.Background(), apiclient.New(srv.URL, "t", nil), "r", 0, func(string) {})
	if out.Kind != KindUnauthorized || calls.Load() != 1 {
		t.Fatalf("outcome=%+v calls=%d", out, calls.Load())
	}
}
