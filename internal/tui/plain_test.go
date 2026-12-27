package tui

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/agenthof/agenthof/internal/apiclient"
)

func plainServe(t *testing.T, closing string) (*apiclient.Client, *atomic.Int32) {
	t.Helper()
	var follows atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/runs/run1", func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `{"run_id":"run1","status":"running"}`)
	})
	mux.HandleFunc("/v1/runs/run1/events", func(w http.ResponseWriter, r *http.Request) {
		follows.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		fl := w.(http.Flusher)
		_, _ = fmt.Fprint(w, "id: 1\ndata: {\"type\":\"run_started\"}\n\n")
		_, _ = fmt.Fprint(w, "id: 2\ndata: {\"type\":\"run_finished\"}\n\n")
		_, _ = fmt.Fprint(w, closing)
		fl.Flush()
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return apiclient.New(srv.URL, "tok", nil), &follows
}

func TestRunPlainPrintsEventsThenVerdict(t *testing.T) {
	c, _ := plainServe(t, "event: done\ndata: {\"reason\":\"terminal\",\"integrity\":\"verified\",\"completeness\":\"complete\",\"head\":{\"hash\":\"h\",\"count\":2}}\n\n")
	var out, errw bytes.Buffer
	if code := RunPlain(context.Background(), c, "run1", &out, &errw); code != 0 {
		t.Fatalf("exit = %d, out=%q err=%q", code, out.String(), errw.String())
	}
	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	if len(lines) != 3 || lines[0] != "| run_started" || lines[1] != "| run_finished" || !strings.HasPrefix(lines[2], "== closed: integrity verified") {
		t.Fatalf("out = %q", lines)
	}
	if got := errw.String(); got != "verdict: verified complete\n" {
		t.Fatalf("errw = %q", got)
	}
}

func TestRunPlainNonVerifiedNonZero(t *testing.T) {
	for _, closing := range []string{
		"event: done\ndata: {\"reason\":\"terminal\",\"integrity\":\"torn\",\"completeness\":\"complete\"}\n\n",
		"event: done\ndata: {\"reason\":\"terminal\",\"integrity\":\"in_flight\",\"completeness\":\"complete\"}\n\n",
		"event: done\ndata: {\"reason\":\"terminal\",\"integrity\":\"broken\",\"completeness\":\"complete\"}\n\n",
		"event: done\ndata: {\"reason\":\"terminal\",\"integrity\":\"verified\",\"completeness\":\"gap\"}\n\n",
		"event: done\ndata: {\"reason\":\"terminal\"}\n\n",
	} {
		c, _ := plainServe(t, closing)
		var out, errw bytes.Buffer
		code := RunPlain(context.Background(), c, "run1", &out, &errw)
		if code != ExitNotVerified {
			t.Fatalf("exit %d for %q: out=%q", code, closing, out.String())
		}
		last := out.String()[strings.LastIndex(strings.TrimSuffix(out.String(), "\n"), "\n")+1:]
		if !strings.HasPrefix(last, "== ") || strings.Contains(last, "integrity verified, completeness complete") {
			t.Fatalf("closing = %q", last)
		}
		if !strings.HasPrefix(errw.String(), "verdict: ") || strings.HasPrefix(errw.String(), "verdict: verified complete") {
			t.Fatalf("errw = %q", errw.String())
		}
	}
}

func TestRunPlainUnauthorizedExitsClean(t *testing.T) {
	var follows atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "events") {
			follows.Add(1)
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	var out, errw bytes.Buffer
	code := RunPlain(context.Background(), apiclient.New(srv.URL, "bad", nil), "run1", &out, &errw)
	if code != ExitFailed || follows.Load() != 0 || out.Len() != 0 {
		t.Fatalf("code=%d follows=%d out=%q", code, follows.Load(), out.String())
	}
	if !strings.Contains(errw.String(), "rejected the token") {
		t.Fatalf("errw = %q", errw.String())
	}
}

func TestRunPlainSnapshotIncompleteLabelled(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/runs/run1", func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `{"run_id":"run1","status":"incomplete"}`)
	})
	mux.HandleFunc("/v1/runs/run1/events", func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `{"events":[{"type":"run_started"}],"head":{"hash":"h","count":1},"integrity":"verified","completeness":"unterminated"}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	var out, errw bytes.Buffer
	code := RunPlain(context.Background(), apiclient.New(srv.URL, "t", nil), "run1", &out, &errw)
	if code != ExitNotVerified || !strings.Contains(out.String(), "== unterminated") || !strings.Contains(out.String(), "| 0001-01-01T00:00:00Z run_started") {
		t.Fatalf("code=%d out=%q", code, out.String())
	}
	if errw.String() != "verdict: verified unterminated\n" {
		t.Fatalf("errw = %q", errw.String())
	}
}

func TestRunPlainBoundsReconnect(t *testing.T) {
	old := plainMaxFollow
	plainMaxFollow = 300 * time.Millisecond
	defer func() { plainMaxFollow = old }()
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/runs/run1", func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `{"run_id":"run1","status":"running"}`)
	})
	mux.HandleFunc("/v1/runs/run1/events", func(w http.ResponseWriter, r *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			_ = conn.Close()
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	var out, errw bytes.Buffer
	start := time.Now()
	code := RunPlain(context.Background(), apiclient.New(srv.URL, "t", nil), "run1", &out, &errw)
	if code != ExitFailed || time.Since(start) > 5*time.Second {
		t.Fatalf("code=%d after %s", code, time.Since(start))
	}
	if !strings.Contains(errw.String(), "gave up following") || !strings.HasPrefix(out.String()[strings.LastIndex(strings.TrimSuffix(out.String(), "\n"), "\n")+1:], "== ") {
		t.Fatalf("out=%q errw=%q", out.String(), errw.String())
	}
}

func TestRunPlainIncompleteNeverClean(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/runs/run1", func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `{"run_id":"run1","status":"incomplete"}`)
	})
	mux.HandleFunc("/v1/runs/run1/events", func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `{"events":[{"type":"run_started"}],"head":{"hash":"h","count":1},"integrity":"verified","completeness":"complete"}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	var out, errw bytes.Buffer
	code := RunPlain(context.Background(), apiclient.New(srv.URL, "t", nil), "run1", &out, &errw)
	if code != ExitNotVerified || !strings.Contains(out.String(), "== unterminated") || strings.Contains(errw.String(), "verified complete") {
		t.Fatalf("code=%d out=%q errw=%q", code, out.String(), errw.String())
	}
}

// A 401 during a live follow, after the status read succeeded, still ends
// with the closing line on stdout, carrying the restart hint, and exits
// ExitFailed.
func TestRunPlainLiveUnauthorizedClosingLine(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/runs/run1", func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `{"run_id":"run1","status":"running"}`)
	})
	mux.HandleFunc("/v1/runs/run1/events", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	var out, errw bytes.Buffer
	code := RunPlain(context.Background(), apiclient.New(srv.URL, "t", nil), "run1", &out, &errw)
	if code != ExitFailed {
		t.Fatalf("code = %d", code)
	}
	want := "== stopped: the server rejected the token - restart with a current token"
	if got := strings.TrimSpace(out.String()); got != want {
		t.Fatalf("stdout = %q, want %q", got, want)
	}
}

func snapshotClient(t *testing.T, anchor string) *apiclient.Client {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/runs/run1", func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `{"run_id":"run1","status":"completed"}`)
	})
	mux.HandleFunc("/v1/runs/run1/events", func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, `{"events":[{"type":"run_started"}],"head":{"hash":"h","count":1},"integrity":"verified","completeness":"complete","anchor":%q}`, anchor)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return apiclient.New(srv.URL, "tok", nil)
}

// A snapshot whose anchor is a mismatch, or cannot be decided, is not clean,
// as audit --server reads it; a verified or absent anchor is.
func TestRunPlainSnapshotAnchor(t *testing.T) {
	for anchor, want := range map[string]int{
		apiclient.AnchorMismatch:     ExitNotVerified,
		apiclient.AnchorUnverifiable: ExitNotVerified,
		apiclient.AnchorVerified:     ExitVerified,
		apiclient.AnchorNotAnchored:  ExitVerified,
		"":                           ExitVerified,
	} {
		var out, errw bytes.Buffer
		if code := RunPlain(context.Background(), snapshotClient(t, anchor), "run1", &out, &errw); code != want {
			t.Errorf("anchor %q: exit %d, want %d; out=%q", anchor, code, want, out.String())
		}
		if !strings.Contains(out.String(), "this run's ledger") {
			t.Errorf("anchor %q: closing line does not name its scope: %q", anchor, out.String())
		}
		line := ""
		for _, l := range strings.Split(errw.String(), "\n") {
			if strings.HasPrefix(l, "verdict:") {
				line = l
			}
		}
		if want == ExitNotVerified {
			if line == "" || strings.Contains(line, "verified complete") && !strings.Contains(line, "unverified") || !strings.Contains(line, "anchor "+anchor) {
				t.Errorf("anchor %q: machine verdict %q contradicts the exit code", anchor, line)
			}
		} else if line != "verdict: verified complete" {
			t.Errorf("anchor %q: machine verdict %q, want clean", anchor, line)
		}
	}
}
