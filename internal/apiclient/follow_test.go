package apiclient

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type gotEvent struct {
	id  uint64
	raw string
}

func sseServer(t *testing.T, h func(w http.ResponseWriter, r *http.Request)) *Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(h))
	t.Cleanup(srv.Close)
	return New(srv.URL, "tok", nil)
}

func collect(t *testing.T, c *Client, from uint64) ([]gotEvent, FollowClose, error) {
	t.Helper()
	var evs []gotEvent
	fc, err := c.FollowEvents(context.Background(), "r-1", from, func(id uint64, raw []byte) error {
		evs = append(evs, gotEvent{id, string(raw)})
		return nil
	})
	return evs, fc, err
}

func TestFollowEvents_StreamsToClose(t *testing.T) {
	c := sseServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/runs/r-1/events" || r.URL.Query().Get("follow") != "1" {
			t.Errorf("url = %s", r.URL)
		}
		if r.Header.Get("Authorization") != "Bearer tok" {
			t.Errorf("auth = %q", r.Header.Get("Authorization"))
		}
		if r.Header.Get("Accept") != "text/event-stream" {
			t.Errorf("accept = %q", r.Header.Get("Accept"))
		}
		if r.Header.Get("Last-Event-ID") != "2" {
			t.Errorf("last-event-id = %q", r.Header.Get("Last-Event-ID"))
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprint(w, "id: 3\ndata: {\"a\":1}\n\n:\n\nid: 4\ndata: {\"b\":2}\n\n")
		_, _ = fmt.Fprint(w, "event: done\ndata: {\"reason\":\"terminal\",\"integrity\":\"verified\",\"completeness\":\"complete\"}\n\n")
	})
	evs, fc, err := collect(t, c, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 2 || evs[0] != (gotEvent{3, `{"a":1}`}) || evs[1] != (gotEvent{4, `{"b":2}`}) {
		t.Fatalf("events = %+v", evs)
	}
	if fc.Reason != "terminal" || fc.Integrity != "verified" || fc.Completeness != "complete" {
		t.Fatalf("close = %+v", fc)
	}
}

func TestFollowEvents_NoCursorHeaderWhenFromZero(t *testing.T) {
	c := sseServer(t, func(w http.ResponseWriter, r *http.Request) {
		if _, ok := r.Header["Last-Event-Id"]; ok {
			t.Errorf("Last-Event-ID sent for from=0")
		}
		_, _ = fmt.Fprint(w, "event: end\ndata: {\"reason\":\"unterminated\"}\n\n")
	})
	if _, fc, err := collect(t, c, 0); err != nil || fc.Reason != "unterminated" {
		t.Fatalf("%+v %v", fc, err)
	}
}

func TestFollowEvents_OutlivesClientTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fl := w.(http.Flusher)
		for i := 1; i <= 5; i++ {
			_, _ = fmt.Fprintf(w, "id: %d\ndata: {}\n\n", i)
			fl.Flush()
			time.Sleep(60 * time.Millisecond)
		}
		_, _ = fmt.Fprint(w, "event: done\ndata: {\"reason\":\"terminal\"}\n\n")
	}))
	defer srv.Close()
	c := New(srv.URL, "tok", &http.Client{Timeout: 50 * time.Millisecond})
	evs, fc, err := collect(t, c, 0)
	if err != nil {
		t.Fatalf("stream killed by the client timeout: %v", err)
	}
	if len(evs) != 5 || fc.Reason != "terminal" {
		t.Fatalf("%d events, close %+v", len(evs), fc)
	}
	if c.http.Timeout != 50*time.Millisecond {
		t.Fatalf("the shared client was mutated: %v", c.http.Timeout)
	}
}

func TestFollowEvents_KeepsInjectedTransport(t *testing.T) {
	var used bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, "event: done\ndata: {\"reason\":\"terminal\"}\n\n")
	}))
	defer srv.Close()
	rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		used = true
		return http.DefaultTransport.RoundTrip(r)
	})
	c := New(srv.URL, "tok", &http.Client{Transport: rt})
	if _, _, err := collect(t, c, 0); err != nil || !used {
		t.Fatalf("err=%v used=%v", err, used)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestFollowEvents_LargeFrame(t *testing.T) {
	big := `{"p":"` + strings.Repeat("x", 300<<10) + `"}`
	c := sseServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "id: 1\ndata: %s\n\nevent: done\ndata: {\"reason\":\"terminal\"}\n\n", big)
	})
	evs, _, err := collect(t, c, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 1 || evs[0].raw != big {
		t.Fatalf("large frame truncated: %d events", len(evs))
	}
}

func TestFollowEvents_Broken(t *testing.T) {
	c := sseServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, "id: 1\ndata: {}\n\nevent: integrity\ndata: {\"broken_line\":7}\n\n"+
			"event: end\ndata: {\"reason\":\"broken\",\"integrity\":\"broken\",\"broken_line\":7}\n\n")
	})
	evs, fc, err := collect(t, c, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 1 || fc.Reason != "broken" || fc.BrokenLine != 7 {
		t.Fatalf("%+v %+v", evs, fc)
	}
}

func TestFollowEvents_BrokenLineFromIntegrityFrame(t *testing.T) {
	c := sseServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, "event: integrity\ndata: {\"broken_line\":9}\n\nevent: end\ndata: {\"reason\":\"broken\"}\n\n")
	})
	_, fc, err := collect(t, c, 0)
	if err != nil || fc.BrokenLine != 9 {
		t.Fatalf("%+v %v", fc, err)
	}
}

func TestFollowEvents_EOFNoClose(t *testing.T) {
	c := sseServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, "id: 1\ndata: {}\n\n")
	})
	evs, _, err := collect(t, c, 0)
	if !errors.Is(err, ErrStreamClosedWithoutClose) {
		t.Fatalf("err = %v", err)
	}
	if len(evs) != 1 {
		t.Fatalf("events = %+v", evs)
	}
}

func TestFollowEvents_Retryable(t *testing.T) {
	for _, code := range []int{http.StatusTooManyRequests, http.StatusServiceUnavailable} {
		c := sseServer(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Retry-After", "7")
			http.Error(w, "busy", code)
		})
		_, _, err := collect(t, c, 0)
		var re *RetryableError
		if !errors.As(err, &re) || re.Code != code || re.RetryAfter != 7*time.Second {
			t.Fatalf("%d: err = %v", code, err)
		}
	}
}

func TestFollowEvents_StatusErrors(t *testing.T) {
	for _, code := range []int{http.StatusBadRequest, http.StatusNotFound, http.StatusInternalServerError} {
		c := sseServer(t, func(w http.ResponseWriter, r *http.Request) { http.Error(w, "nope", code) })
		_, _, err := collect(t, c, 0)
		var se *StatusError
		if !errors.As(err, &se) || se.Code != code {
			t.Fatalf("%d: err = %v", code, err)
		}
	}
	c := sseServer(t, func(w http.ResponseWriter, r *http.Request) { http.Error(w, "no", http.StatusUnauthorized) })
	if _, _, err := collect(t, c, 0); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("401: %v", err)
	}
}

func TestFollowEvents_OnEventErrorStops(t *testing.T) {
	c := sseServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, "id: 1\ndata: {}\n\nid: 2\ndata: {}\n\n")
	})
	boom := errors.New("boom")
	n := 0
	_, err := c.FollowEvents(context.Background(), "r-1", 0, func(uint64, []byte) error { n++; return boom })
	if !errors.Is(err, boom) || n != 1 {
		t.Fatalf("err=%v n=%d", err, n)
	}
}

func TestFollowEvents_CtxCancel(t *testing.T) {
	c := sseServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, ":\n\n")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(50 * time.Millisecond); cancel() }()
	_, err := c.FollowEvents(ctx, "r-1", 0, func(uint64, []byte) error { return nil })
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
}

func TestFollowEvents_MidStreamDrop(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		br := bufio.NewReader(conn)
		for {
			l, err := br.ReadString('\n')
			if err != nil || l == "\r\n" {
				break
			}
		}
		frame := "id: 1\ndata: {}\n\n"
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n", len(frame), frame)
		_ = conn.Close()
	}()
	c := New("http://"+ln.Addr().String(), "tok", nil)
	evs, _, err := collect(t, c, 0)
	if !errors.Is(err, ErrStreamClosedWithoutClose) {
		t.Fatalf("err = %v", err)
	}
	if len(evs) != 1 {
		t.Fatalf("events = %+v", evs)
	}
}

func TestFollowEvents_ParsePins(t *testing.T) {
	cases := []struct {
		name, body string
		wantEvents []string
		wantErr    string
	}{
		{"multi-line data joins with newline", "id: 1\ndata: a\ndata: b\n\nevent: done\ndata: {}\n\n", []string{"a\nb"}, ""},
		{"comment-only frame ignored", ":\n\nevent: done\ndata: {}\n\n", nil, ""},
		{"malformed done", "event: done\ndata: not-json\n\n", nil, "malformed closing frame"},
		{"malformed end", "event: end\ndata: [\n\n", nil, "malformed closing frame"},
		{"data without id", "data: {}\n\n", nil, "malformed event id"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := sseServer(t, func(w http.ResponseWriter, r *http.Request) { _, _ = fmt.Fprint(w, tc.body) })
			evs, _, err := collect(t, c, 0)
			if tc.wantErr == "" && err != nil {
				t.Fatal(err)
			}
			if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
			var got []string
			for _, e := range evs {
				got = append(got, e.raw)
			}
			if fmt.Sprint(got) != fmt.Sprint(tc.wantEvents) {
				t.Fatalf("events = %v, want %v", got, tc.wantEvents)
			}
		})
	}
}

// onOpen fires once when the server accepts the stream, before any event, and
// never for a refused request.
func TestFollowEventsOpen_FiresOnlyOnAccept(t *testing.T) {
	var opens int
	order := []string{}
	c := sseServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprint(w, "id: 1\ndata: {\"type\":\"a\"}\n\nevent: done\ndata: {\"reason\":\"terminal\",\"integrity\":\"verified\"}\n\n")
	})
	_, err := c.FollowEventsOpen(context.Background(), "r-1", 0, func() { opens++; order = append(order, "open") },
		func(uint64, []byte) error { order = append(order, "event"); return nil })
	if err != nil || opens != 1 || len(order) != 2 || order[0] != "open" {
		t.Fatalf("err=%v opens=%d order=%v", err, opens, order)
	}
	for _, code := range []int{http.StatusUnauthorized, http.StatusTooManyRequests, http.StatusServiceUnavailable, http.StatusNotFound} {
		c := sseServer(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(code) })
		opens = 0
		_, err := c.FollowEventsOpen(context.Background(), "r-1", 0, func() { opens++ }, func(uint64, []byte) error { return nil })
		if err == nil || opens != 0 {
			t.Errorf("status %d: err=%v opens=%d", code, err, opens)
		}
	}
}
