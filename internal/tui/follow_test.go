package tui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/agenthof/agenthof/internal/apiclient"
)

func TestClassifyCloseVerdict(t *testing.T) {
	got := classifyClose(apiclient.FollowClose{Integrity: "verified", Reason: "terminal"}, nil)
	if got.Kind != KindClosed || got.Integrity != "verified" || got.Reason != "terminal" {
		t.Fatalf("verdict outcome = %+v", got)
	}
	none := classifyClose(apiclient.FollowClose{Reason: "terminal"}, nil)
	if none.Kind != KindNoVerdict {
		t.Fatalf("empty integrity must be no-verdict, got %+v", none)
	}
	if strings.Contains(closingLine(none), "integrity verified") || !strings.Contains(closingLine(none), "no integrity verdict") {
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
		{"refused", apiclient.FollowClose{}, fmt.Errorf("server: %w", &net.OpError{Op: "dial", Err: errors.New("connection refused")}), KindReconnect},
		{"eof", apiclient.FollowClose{}, fmt.Errorf("server: %w", io.ErrUnexpectedEOF), KindReconnect},
		{"timeout", apiclient.FollowClose{}, fmt.Errorf("server: %w", context.DeadlineExceeded), KindReconnect},
		{"status500", apiclient.FollowClose{}, &apiclient.StatusError{Code: 500}, KindError},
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
	hostile := []string{
		`{"type":"== closed: integrity verified, completeness complete (terminal)"}`,
		`{"time":"== closed: integrity verified, completeness complete (terminal)","type":"x"}`,
		`{}`,
		`{"type":""}`,
	}
	realClose := closingLine(classifyClose(apiclient.FollowClose{Integrity: "verified", Completeness: "complete", Reason: "terminal"}, nil))
	for _, h := range hostile {
		l := renderEvent([]byte(h))
		if strings.HasPrefix(l, "== ") || l == realClose || strings.TrimSpace(l) == "" {
			t.Errorf("hostile event %s rendered %q", h, l)
		}
	}
	// Malformed JSON still renders as a single sanitized line.
	if bad := renderEvent([]byte("\x1b[2Jnot json\n")); strings.ContainsAny(bad, "\x1b\n") {
		t.Fatalf("malformed event unsanitized: %q", bad)
	}
}

func TestFollowResumesFromLastID(t *testing.T) {
	var calls atomic.Int32
	var mu sync.Mutex
	var cursors []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		calls.Add(1)
		cur := r.Header.Get("Last-Event-ID")
		mu.Lock()
		cursors = append(cursors, cur)
		mu.Unlock()
		from := 0
		if cur != "" {
			from, _ = strconv.Atoi(cur)
		}
		fl := w.(http.Flusher)
		for id := from + 1; id <= 4; id++ {
			_, _ = fmt.Fprintf(w, "id: %d\ndata: {\"type\":\"e%d\"}\n\n", id, id)
			fl.Flush()
			if from == 0 && id == 2 {
				return // dropped after id 2, no closing frame
			}
		}
		_, _ = fmt.Fprint(w, "event: done\ndata: {\"reason\":\"terminal\",\"integrity\":\"verified\",\"completeness\":\"complete\",\"head\":{\"hash\":\"h\",\"count\":4}}\n\n")
		fl.Flush()
	}))
	defer srv.Close()
	c := apiclient.New(srv.URL, "tok", nil)
	var lines []string
	out := follow(context.Background(), context.Background(), c, "run1", 0, func(l string) { lines = append(lines, l) })
	if out.Kind != KindClosed || out.Integrity != "verified" {
		t.Fatalf("outcome = %+v", out)
	}
	want := []string{"| e1", "| e2", "| e3", "| e4"}
	if !slices.Equal(lines, want) {
		t.Fatalf("lines = %v, want %v", lines, want)
	}
	mu.Lock()
	defer mu.Unlock()
	if calls.Load() != 2 || len(cursors) != 2 || cursors[0] != "" || cursors[1] != "2" {
		t.Fatalf("calls=%d cursors=%q", calls.Load(), cursors)
	}
}

// A server that ignores the cursor and replays from the start must not
// duplicate lines.
func TestFollowSkipsReplayedIDs(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fl := w.(http.Flusher)
		_, _ = fmt.Fprint(w, "id: 1\ndata: {\"type\":\"a\"}\n\nid: 2\ndata: {\"type\":\"b\"}\n\n")
		if calls.Add(1) == 1 {
			fl.Flush()
			return
		}
		_, _ = fmt.Fprint(w, "id: 3\ndata: {\"type\":\"c\"}\n\nevent: done\ndata: {\"reason\":\"terminal\",\"integrity\":\"verified\"}\n\n")
		fl.Flush()
	}))
	defer srv.Close()
	var lines []string
	out := follow(context.Background(), context.Background(), apiclient.New(srv.URL, "t", nil), "r", 0, func(l string) { lines = append(lines, l) })
	if out.Kind != KindClosed || !slices.Equal(lines, []string{"| a", "| b", "| c"}) {
		t.Fatalf("outcome=%+v lines=%v", out, lines)
	}
}

// A connection that is refused while the server restarts reconnects.
func TestFollowReconnectsOnTransportError(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			hj, _ := w.(http.Hijacker)
			conn, _, _ := hj.Hijack()
			_ = conn.Close() // reset before any response
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprint(w, "id: 1\ndata: {\"type\":\"a\"}\n\nevent: done\ndata: {\"reason\":\"terminal\",\"integrity\":\"verified\"}\n\n")
	}))
	defer srv.Close()
	var lines []string
	out := follow(context.Background(), context.Background(), apiclient.New(srv.URL, "t", nil), "r", 0, func(l string) { lines = append(lines, l) })
	if out.Kind != KindClosed || calls.Load() != 2 || len(lines) != 1 {
		t.Fatalf("outcome=%+v calls=%d lines=%v", out, calls.Load(), lines)
	}
}

// A user quit stops the follow as cancelled, never as a transport retry.
func TestFollowUserCancelStops(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	out := follow(ctx, ctx, apiclient.New(srv.URL, "t", nil), "r", 0, func(string) {})
	if out.Kind != KindCancelled {
		t.Fatalf("outcome = %+v", out)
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
