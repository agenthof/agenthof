package serve

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agenthof/agenthof/internal/apiclient"
	"github.com/agenthof/agenthof/internal/engine"
	"github.com/agenthof/agenthof/internal/investigate"
)

func followServer(t *testing.T) *testServer {
	t.Helper()
	return newTestServerCfg(t, &fakeHost{}, fakeAuth{}, 1, investigate.Options{}, func(c *Config) {
		c.FollowPoll = 5 * time.Millisecond
		c.FollowMaxIdle = 200 * time.Millisecond
	})
}

// sseFrame is one parsed SSE frame.
type sseFrame struct{ id, event, data string }

func getFollow(t *testing.T, ts *testServer, path string, hdr map[string]string) (*http.Response, []sseFrame) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.http.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+goodToken)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != 200 {
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp, nil
	}
	var frames []sseFrame
	var cur sseFrame
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		switch {
		case line == "":
			if cur != (sseFrame{}) {
				frames = append(frames, cur)
			}
			cur = sseFrame{}
		case strings.HasPrefix(line, "id: "):
			cur.id = line[4:]
		case strings.HasPrefix(line, "event: "):
			cur.event = line[7:]
		case strings.HasPrefix(line, "data: "):
			cur.data = line[6:]
		}
	}
	return resp, frames
}

const followRun = "r-00000000000000aa"

func TestFollow_StreamsAndCloses(t *testing.T) {
	ts := followServer(t)
	writeLinked(t, ts.logDir, followRun, "", simpleRunEvents("succeeded")...)
	resp, frames := getFollow(t, ts, "/v1/runs/"+followRun+"/events?follow=1", nil)
	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("content-type %q", ct)
	}
	if resp.Header.Get("Connection") != "" || resp.Header.Get("Cache-Control") != "no-cache" {
		t.Fatalf("headers %v", resp.Header)
	}
	if len(frames) != 5 {
		t.Fatalf("frames %+v", frames)
	}
	for i := 0; i < 4; i++ {
		if frames[i].id != string(rune('1'+i)) || frames[i].event != "" {
			t.Fatalf("frame %d: %+v", i, frames[i])
		}
	}
	raw, err := os.ReadFile(filepath.Join(ts.logDir, followRun+".jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	for i, ln := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		if frames[i].data != ln {
			t.Fatalf("frame %d data %q != ledger line %q", i, frames[i].data, ln)
		}
	}
	last := frames[4]
	if last.event != "done" {
		t.Fatalf("closing %+v", last)
	}
	var cl apiclient.FollowClose
	if err := json.Unmarshal([]byte(last.data), &cl); err != nil {
		t.Fatal(err)
	}
	if cl.Reason != "terminal" || cl.Head.Count != 4 || cl.Head.Hash == "" || cl.Integrity != apiclient.IntegrityVerified || cl.Completeness == "" || cl.BrokenLine != 0 {
		t.Fatalf("close %+v", cl)
	}
	// The async endpoint is unchanged and agrees on the head.
	_, body := ts.do(t, http.MethodGet, "/v1/runs/"+followRun+"/events", goodToken, nil)
	ev := decode[apiclient.RunEvents](t, body)
	if ev.Head != cl.Head || len(ev.Events) != 4 {
		t.Fatalf("async %+v", ev)
	}
}

func TestFollow_Resume(t *testing.T) {
	ts := followServer(t)
	writeLinked(t, ts.logDir, followRun, "", simpleRunEvents("succeeded")...)
	_, frames := getFollow(t, ts, "/v1/runs/"+followRun+"/events?follow=1", map[string]string{"Last-Event-ID": "2"})
	if len(frames) != 3 || frames[0].id != "3" || frames[1].id != "4" || frames[2].event != "done" {
		t.Fatalf("frames %+v", frames)
	}
	_, frames = getFollow(t, ts, "/v1/runs/"+followRun+"/events?follow=1&from=4", nil)
	if len(frames) != 1 || frames[0].event != "done" {
		t.Fatalf("at terminal: %+v", frames)
	}
	_, frames = getFollow(t, ts, "/v1/runs/"+followRun+"/events?follow=1&from=99", nil)
	if len(frames) != 1 || frames[0].event != "done" {
		t.Fatalf("past terminal: %+v", frames)
	}
}

func TestFollow_BadCursor(t *testing.T) {
	ts := followServer(t)
	writeLinked(t, ts.logDir, followRun, "", simpleRunEvents("succeeded")...)
	for _, c := range []string{"abc", "-1", "1.5"} {
		resp, frames := getFollow(t, ts, "/v1/runs/"+followRun+"/events?follow=1", map[string]string{"Last-Event-ID": c})
		if resp.StatusCode != http.StatusBadRequest || frames != nil {
			t.Fatalf("Last-Event-ID %q: %d", c, resp.StatusCode)
		}
		resp, _ = getFollow(t, ts, "/v1/runs/"+followRun+"/events?follow=1&from="+c, nil)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("from %q: %d", c, resp.StatusCode)
		}
	}
	resp, _ := getFollow(t, ts, "/v1/runs/r-0123456789abcdef/events?follow=1", nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown run: %d", resp.StatusCode)
	}
}

// breakLine edits line n (1-based) of the run's ledger, so the NEXT line's
// link no longer verifies.
func breakLine(t *testing.T, ts *testServer, id string, n int) {
	t.Helper()
	path := filepath.Join(ts.logDir, id+".jsonl")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(b), "\n")
	lines[n-1] = strings.Replace(lines[n-1], `"type":"step_started"`, `"type":"step_stopped"`, 1)
	if lines[n-1] == strings.Split(string(b), "\n")[n-1] {
		t.Fatal("tamper did not change the line")
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestFollow_Break(t *testing.T) {
	ts := followServer(t)
	writeLinked(t, ts.logDir, followRun, "", simpleRunEvents("succeeded")...)
	breakLine(t, ts, followRun, 2)
	_, frames := getFollow(t, ts, "/v1/runs/"+followRun+"/events?follow=1", nil)
	if len(frames) != 4 || frames[0].id != "1" || frames[1].id != "2" || frames[2].event != "integrity" || frames[3].event != "end" {
		t.Fatalf("frames %+v", frames)
	}
	var br struct {
		BrokenLine int `json:"broken_line"`
	}
	if err := json.Unmarshal([]byte(frames[2].data), &br); err != nil {
		t.Fatal(err)
	}
	_, body := ts.do(t, http.MethodGet, "/v1/runs/"+followRun+"/events", goodToken, nil)
	ev := decode[apiclient.RunEvents](t, body)
	if ev.Integrity != apiclient.IntegrityBroken || br.BrokenLine != ev.BrokenLine || br.BrokenLine != 3 {
		t.Fatalf("stream line %d, async %+v", br.BrokenLine, ev)
	}
	var cl apiclient.FollowClose
	if err := json.Unmarshal([]byte(frames[3].data), &cl); err != nil {
		t.Fatal(err)
	}
	if cl.Reason != "broken" || cl.BrokenLine != 3 || cl.Integrity != apiclient.IntegrityBroken {
		t.Fatalf("close %+v", cl)
	}
}

// TestFollow_UndecodableAgreesWithSnapshot: a line that is chain-valid text
// but not a decodable event stops the stream where the snapshot stops.
func TestFollow_UndecodableAgreesWithSnapshot(t *testing.T) {
	ts := followServer(t)
	writeLinked(t, ts.logDir, followRun, "", simpleRunEvents("succeeded")...)
	path := filepath.Join(ts.logDir, followRun+".jsonl")
	b, _ := os.ReadFile(path)
	lines := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	lines[2] = `{"not":"an event"` + "}" // line 3 is garbage
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, body := ts.do(t, http.MethodGet, "/v1/runs/"+followRun+"/events", goodToken, nil)
	ev := decode[apiclient.RunEvents](t, body)
	var ids []string
	_, frames := getFollow(t, ts, "/v1/runs/"+followRun+"/events?follow=1", nil)
	for _, f := range frames {
		if f.id != "" {
			ids = append(ids, f.id)
		}
	}
	if len(ids) != len(ev.Events) {
		t.Fatalf("stream emitted %v, snapshot has %d events (%+v)", ids, len(ev.Events), ev)
	}
	var br struct {
		BrokenLine int `json:"broken_line"`
	}
	for _, f := range frames {
		if f.event == "integrity" {
			_ = json.Unmarshal([]byte(f.data), &br)
		}
	}
	if br.BrokenLine != ev.BrokenLine || ev.BrokenLine == 0 {
		t.Fatalf("stream broken_line %d, snapshot %d", br.BrokenLine, ev.BrokenLine)
	}
}

func TestSSEDataStripsLineBreaks(t *testing.T) {
	if got := sseData([]byte("{\"a\":\r1,\n\"b\":2}")); strings.ContainsAny(got, "\r\n") {
		t.Fatalf("%q", got)
	}
}

// TestFollow_PostTerminalCorruption: the follower stops at the first terminal
// record, but the closing frame carries the whole-file verdict, so it agrees
// with the snapshot.
func TestFollow_PostTerminalCorruption(t *testing.T) {
	ts := followServer(t)
	writeLinked(t, ts.logDir, followRun, "", simpleRunEvents("succeeded")...)
	f, err := os.OpenFile(filepath.Join(ts.logDir, followRun+".jsonl"), os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`{"type":"step_started","prev":"bogus"}` + "\n" + `{"type":"step_started","prev":"bogus2"}` + "\n"); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	_, body := ts.do(t, http.MethodGet, "/v1/runs/"+followRun+"/events", goodToken, nil)
	ev := decode[apiclient.RunEvents](t, body)
	if ev.Integrity != apiclient.IntegrityBroken || ev.BrokenLine == 0 {
		t.Fatalf("async %+v", ev)
	}
	_, frames := getFollow(t, ts, "/v1/runs/"+followRun+"/events?follow=1", nil)
	n := len(frames)
	if n < 2 || frames[n-2].event != "integrity" || frames[n-1].event != "end" {
		t.Fatalf("frames %+v", frames)
	}
	var br struct {
		BrokenLine int `json:"broken_line"`
	}
	if err := json.Unmarshal([]byte(frames[n-2].data), &br); err != nil {
		t.Fatal(err)
	}
	var cl apiclient.FollowClose
	if err := json.Unmarshal([]byte(frames[n-1].data), &cl); err != nil {
		t.Fatal(err)
	}
	if br.BrokenLine != ev.BrokenLine || cl.Reason != "broken" || cl.BrokenLine != ev.BrokenLine || cl.Integrity != apiclient.IntegrityBroken {
		t.Fatalf("stream line %d close %+v, async %+v", br.BrokenLine, cl, ev)
	}
}

// TestFollow_CRInRecordIsOneFrame: a bare CR is legal JSON whitespace and an
// SSE line terminator; through the handler it must not split a frame.
func TestFollow_CRInRecordIsOneFrame(t *testing.T) {
	ts := followServer(t)
	path := filepath.Join(ts.logDir, followRun+".jsonl")
	writeLinked(t, ts.logDir, followRun, "", simpleRunEvents("succeeded")...)
	b, _ := os.ReadFile(path)
	lines := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	// Rewrite line 1 with a CR after the opening brace, then relink the rest
	// by writing a fresh single-record terminal ledger instead.
	lines = lines[:1]
	lines[0] = "{\r" + lines[0][1:]
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.http.URL+"/v1/runs/"+followRun+"/events?follow=1", nil)
	req.Header.Set("Authorization", "Bearer "+goodToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	// Split the way an SSE client does: CRLF, CR and LF are all terminators.
	norm := strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(string(body))
	var dataLines int
	for _, ln := range strings.Split(norm, "\n") {
		if strings.HasPrefix(ln, "data: ") && !strings.Contains(ln, `"reason"`) {
			dataLines++
			if !strings.HasPrefix(ln, `data: { "time"`) && !strings.HasPrefix(ln, `data: { `) {
				t.Fatalf("data line %q", ln)
			}
		} else if ln != "" && !strings.HasPrefix(ln, "id: ") && !strings.HasPrefix(ln, "event: ") && !strings.HasPrefix(ln, "data: ") {
			t.Fatalf("stray line %q injected by a split record in %q", ln, norm)
		}
	}
	if dataLines != 1 {
		t.Fatalf("want exactly one record frame, got %d in %q", dataLines, norm)
	}
}

// followServerCfg is followServer with a hook to tune the follow knobs.
func followServerCfg(t *testing.T, maxRuns int, mutate func(*Config)) *testServer {
	t.Helper()
	return newTestServerCfg(t, &fakeHost{}, fakeAuth{}, maxRuns, investigate.Options{}, func(c *Config) {
		c.FollowPoll = 5 * time.Millisecond
		c.FollowMaxIdle = 200 * time.Millisecond
		if mutate != nil {
			mutate(c)
		}
	})
}

// nonTerminalRunEvents is a run ledger with no terminal record, so a file-only
// follow tails it open until maxIdle (or shutdown) rather than closing.
func nonTerminalRunEvents() []engine.Event {
	return []engine.Event{
		{Type: "workflow_started", DoorAccounting: engine.DoorAccountingAdmission},
		{Type: "step_started", Step: "c"},
	}
}

// bigBackfill is a valid, hash-linkable run ledger of at least total bytes: a
// non-reading client cannot drain it, so the server's frame write blocks and
// the per-frame deadline must trip.
func bigBackfill(total int) []engine.Event {
	const pad = 4096
	big := strings.Repeat("x", pad)
	n := total/pad + 1
	evs := make([]engine.Event, 0, n+3)
	evs = append(evs, engine.Event{Type: "workflow_started", DoorAccounting: engine.DoorAccountingAdmission})
	for i := 0; i < n; i++ {
		evs = append(evs, engine.Event{Type: "step_started", Step: "c", Reason: big})
	}
	n0 := 0
	evs = append(evs, engine.Event{Type: "step_succeeded", Step: "c", DoorCalls: &n0}, engine.Event{Type: "workflow_finished", Status: "succeeded"})
	return evs
}

// startRawFollow opens a followed stream that stays open (draining in the
// background so the server can write) and returns a cancel that ends it. It
// fails the test if the stream does not start 200.
func startRawFollow(t *testing.T, ts *testServer, run string) context.CancelFunc {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.http.URL+"/v1/runs/"+run+"/events?follow=1", nil)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+goodToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		cancel()
		t.Fatalf("follow start = %d", resp.StatusCode)
	}
	go func() {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}()
	return cancel
}

// followLines issues a follow request under ctx and streams its raw SSE lines
// on the returned channel (closed when the stream ends or ctx is cancelled).
// The reader goroutine never touches t, so the caller may cancel from the test
// goroutine.
func followLines(t *testing.T, ctx context.Context, ts *testServer, run string) <-chan string {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.http.URL+"/v1/runs/"+run+"/events?follow=1", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+goodToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		t.Fatalf("follow start = %d", resp.StatusCode)
	}
	ch := make(chan string, 256)
	go func() {
		defer close(ch)
		defer func() { _ = resp.Body.Close() }()
		sc := bufio.NewScanner(resp.Body)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		for sc.Scan() {
			select {
			case ch <- sc.Text():
			case <-ctx.Done():
				return
			}
		}
	}()
	return ch
}

// TestFollow_Cap: the (MaxFollowConns+1)th follow is refused 429 + Retry-After;
// a normal run still gets its run slot (separate pools); releasing a follow
// frees a cap token.
func TestFollow_Cap(t *testing.T) {
	ts := followServerCfg(t, 2, func(c *Config) {
		c.MaxFollowConns = 2
		c.FollowMaxIdle = 10 * time.Second // keep the file-only follows open
	})
	writeLinked(t, ts.logDir, followRun, "", nonTerminalRunEvents()...)

	c1 := startRawFollow(t, ts, followRun)
	c2 := startRawFollow(t, ts, followRun)
	waitFor(t, func() bool { return len(ts.srv.followSlots) == 2 })

	// The third follow is over the cap.
	resp, frames := getFollow(t, ts, "/v1/runs/"+followRun+"/events?follow=1", nil)
	if resp.StatusCode != http.StatusTooManyRequests || frames != nil {
		t.Fatalf("over-cap follow = %d", resp.StatusCode)
	}
	if resp.Header.Get("Retry-After") == "" {
		t.Fatalf("429 must carry Retry-After")
	}

	// A bad cursor is validated before the cap: 400, not a misleading 429, even
	// with the pool full.
	respBad, _ := getFollow(t, ts, "/v1/runs/"+followRun+"/events?follow=1", map[string]string{"Last-Event-ID": "abc"})
	if respBad.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad cursor on a full pool = %d, want 400", respBad.StatusCode)
	}

	// A normal run still gets its slot: follows are a separate pool.
	runResp, _ := ts.do(t, http.MethodPost, "/v1/runs", goodToken, runReq)
	if runResp.StatusCode != http.StatusAccepted {
		t.Fatalf("POST /v1/runs with the follow pool full = %d, want 202", runResp.StatusCode)
	}

	// Releasing one follow frees a token for a new follow.
	c1()
	waitFor(t, func() bool { return len(ts.srv.followSlots) == 1 })
	c3 := startRawFollow(t, ts, followRun)
	waitFor(t, func() bool { return len(ts.srv.followSlots) == 2 })
	c2()
	c3()
}

// TestNegativeFollowBoundsAreRefused: each of the four follow knobs rejects a
// negative value at New (zero means the default; negative is a configuration
// error).
func TestNegativeFollowBoundsAreRefused(t *testing.T) {
	for name, mutate := range map[string]func(*Config){
		"max_follow_conns": func(c *Config) { c.MaxFollowConns = -1 },
		"write_timeout":    func(c *Config) { c.FollowWriteTimeout = -time.Second },
		"heartbeat":        func(c *Config) { c.FollowHeartbeat = -time.Second },
		"file_wait":        func(c *Config) { c.FollowFileWait = -time.Second },
	} {
		cfg := Config{Auth: fakeAuth{}, Host: &fakeHost{}, Config: &fakeConfigHost{}, LogDir: t.TempDir(), MaxConcurrentRuns: 1}
		mutate(&cfg)
		if _, err := New(cfg); err == nil {
			t.Errorf("%s: a negative follow bound must fail New", name)
		}
	}
}

// TestFollow_HeartbeatSurvivesWriteTimeout pins the default field relationship
// (FollowHeartbeat > FollowWriteTimeout — 20s > 10s by default): a silent but
// Active hosted run keeps beating across many write-timeout windows, because
// the write deadline is armed PER FRAME, not once for the stream.
func TestFollow_HeartbeatSurvivesWriteTimeout(t *testing.T) {
	ts := followServerCfg(t, 1, func(c *Config) {
		c.FollowHeartbeat = 300 * time.Millisecond
		c.FollowWriteTimeout = 40 * time.Millisecond // heartbeat >> write timeout
	})
	release := make(chan struct{})
	ts.host.run = engineRun(t, ts.logDir, gateExec{release: release})
	_, body := ts.do(t, http.MethodPost, "/v1/runs", goodToken, runReq)
	acc := decode[apiclient.RunAccepted](t, body)
	path := filepath.Join(ts.logDir, acc.RunID+".jsonl")
	waitFor(t, func() bool { b, _ := os.ReadFile(path); return strings.Count(string(b), "\n") >= 2 })

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	ch := followLines(t, ctx, ts, acc.RunID)
	comments := 0
	deadline := time.After(3 * time.Second)
loop:
	for {
		select {
		case line, ok := <-ch:
			if !ok {
				break loop
			}
			if line == ":" {
				comments++
				if comments >= 3 {
					break loop
				}
			}
		case <-deadline:
			break loop
		}
	}
	cancel()
	close(release)
	ts.waitStatus(t, acc.RunID)
	// 3 beats at 300ms span ~900ms, well past the 40ms write timeout: a
	// once-armed (never reset) deadline would have killed the stream after one.
	if comments < 3 {
		t.Fatalf("silent hosted run beat %d times across the write timeout, want >= 3", comments)
	}
}

// TestFollow_WriteDeadline: a client that never reads, with a multi-MB backfill
// and a tiny per-frame deadline, is closed by the handler — the goroutine
// returns (the follow slot frees) and the stream carries no clean close.
func TestFollow_WriteDeadline(t *testing.T) {
	ts := followServerCfg(t, 1, func(c *Config) {
		c.MaxFollowConns = 4
		c.FollowWriteTimeout = 250 * time.Millisecond
	})
	// The backfill must exceed the server's send buffer so the write blocks.
	// With the client receive buffer clamped to 4 KiB below, the server stalls
	// after roughly its own send-buffer's worth; 12 MiB clears the largest
	// autotuned default (Linux tcp_wmem max ~4 MiB) with margin, on every kernel.
	writeLinked(t, ts.logDir, followRun, "", bigBackfill(12<<20)...)

	conn, err := net.Dial("tcp", ts.http.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	// Shrink the client's receive buffer and never read it, so the server's send
	// buffer fills quickly and the write stalls deterministically — not reliant
	// on the kernel's default buffer size.
	if err := conn.(*net.TCPConn).SetReadBuffer(4096); err != nil {
		t.Fatal(err)
	}
	req := "GET /v1/runs/" + followRun + "/events?follow=1 HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer " + goodToken + "\r\n\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		t.Fatal(err)
	}
	// Never read: the server's write buffer fills, the deadline trips, and the
	// handler returns — freeing the slot. (With a huge timeout this wedges and
	// the wait below fails, which is the non-vacuity check.)
	waitFor(t, func() bool { return len(ts.srv.followSlots) == 1 })
	waitFor(t, func() bool { return len(ts.srv.followSlots) == 0 })

	// Teardown is already proven above (the handler returned and freed the slot).
	// Read only a bounded PREFIX of what the kernel queued — enough to see the
	// response headers — never draining to EOF: a kernel with a large autotuned
	// send buffer (Linux) queues far more than macOS, and racing all of it
	// against a read deadline is what made the old io.ReadAll flaky. Our own
	// read deadline firing says nothing about the server, so it is not an error
	// here.
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 64<<10)
	n, _ := io.ReadFull(conn, buf)
	got := buf[:n]
	if !bytes.Contains(got, []byte("text/event-stream")) {
		t.Fatalf("the stream never started before the deadline tripped: %q", got)
	}
	// The handler tore the stream mid-flight, so it never wrote a closing frame:
	// "event: done" appears nowhere in the response, prefix or not.
	if bytes.Contains(got, []byte("event: done")) {
		t.Fatalf("a non-reading client must not receive a clean close")
	}
}

// TestFollow_Heartbeat: an idle live run emits SSE comment heartbeats at the
// FollowHeartbeat cadence (not on every poll); while events flow faster than
// the cadence none appear, and a terminal run emits none.
func TestFollow_Heartbeat(t *testing.T) {
	// Part A: a hosted, Active, silent run heartbeats ON THE CADENCE. The
	// heartbeat (200ms) is far above the poll (5ms), so consecutive comments a
	// cadence apart prove the throttle — not onIdle firing every poll.
	ts := followServerCfg(t, 1, func(c *Config) { c.FollowHeartbeat = 200 * time.Millisecond })
	release := make(chan struct{})
	ts.host.run = engineRun(t, ts.logDir, gateExec{release: release})

	_, body := ts.do(t, http.MethodPost, "/v1/runs", goodToken, runReq)
	acc := decode[apiclient.RunAccepted](t, body)
	path := filepath.Join(ts.logDir, acc.RunID+".jsonl")
	waitFor(t, func() bool { b, _ := os.ReadFile(path); return strings.Count(string(b), "\n") >= 2 })

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	ch := followLines(t, ctx, ts, acc.RunID)
	var stamps []time.Time
	deadline := time.After(4 * time.Second)
readLoop:
	for {
		select {
		case line, ok := <-ch:
			if !ok {
				break readLoop
			}
			if line == ":" {
				stamps = append(stamps, time.Now())
				if len(stamps) >= 3 {
					break readLoop
				}
			}
		case <-deadline:
			break readLoop
		}
	}
	cancel()
	close(release)
	ts.waitStatus(t, acc.RunID)
	if len(stamps) < 3 {
		t.Fatalf("idle live run heartbeats = %d, want >= 3", len(stamps))
	}
	// Each gap must be about one cadence — a per-poll (5ms) onIdle would be far
	// tighter. Load only widens the gap, so a floor cannot flake.
	for i := 1; i < len(stamps); i++ {
		if gap := stamps[i].Sub(stamps[i-1]); gap < 150*time.Millisecond {
			t.Fatalf("heartbeat gap %v < cadence floor; throttle not applied", gap)
		}
	}

	// Part B: while events flow faster than the cadence, no comment appears; one
	// appears only after the run goes quiet.
	ts3 := followServerCfg(t, 1, func(c *Config) {
		c.FollowHeartbeat = 500 * time.Millisecond
		c.FollowMaxIdle = 10 * time.Second
	})
	const flowID = "r-00000000000000bb"
	log, err := engine.OpenLog(ts3.logDir, flowID)
	if err != nil {
		t.Fatal(err)
	}
	if err := log.Append(engine.Event{Type: "workflow_started", DoorAccounting: engine.DoorAccountingAdmission}); err != nil {
		t.Fatal(err)
	}
	fctx, fcancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer fcancel()
	fch := followLines(t, fctx, ts3, flowID)
	appendErr := make(chan error, 1)
	go func() {
		for i := 0; i < 10; i++ { // 10 * 30ms = 300ms of flow, well under the 500ms cadence
			time.Sleep(30 * time.Millisecond)
			if err := log.Append(engine.Event{Type: "step_started", Step: "c"}); err != nil {
				appendErr <- err
				return
			}
		}
		appendErr <- nil
	}()
	flowing := true
	var duringFlow, afterFlow int
	ftimeout := time.After(4 * time.Second)
flowLoop:
	for {
		select {
		case line, ok := <-fch:
			if !ok {
				break flowLoop
			}
			if line == ":" {
				if flowing {
					duringFlow++
				} else {
					afterFlow++
					break flowLoop
				}
			}
		case err := <-appendErr:
			if err != nil {
				t.Fatal(err)
			}
			flowing = false
		case <-ftimeout:
			break flowLoop
		}
	}
	fcancel()
	_ = log.Close()
	if duringFlow != 0 {
		t.Fatalf("heartbeat while events flowed: %d comments", duringFlow)
	}
	if afterFlow == 0 {
		t.Fatalf("no heartbeat after the run went quiet")
	}

	// Part C: a terminal run streams to done with no heartbeat at all.
	ts2 := followServerCfg(t, 1, func(c *Config) { c.FollowHeartbeat = 5 * time.Millisecond })
	writeLinked(t, ts2.logDir, followRun, "", simpleRunEvents("succeeded")...)
	resp, comments2, status, err := streamFollow(context.Background(), ts2.http.URL+"/v1/runs/"+followRun+"/events?follow=1", goodToken)
	if err != nil || status != 200 {
		t.Fatalf("stream err=%v status=%d", err, status)
	}
	if comments2 != 0 {
		t.Fatalf("a terminal run must not heartbeat, got %d comments", comments2)
	}
	if n := len(resp); n == 0 || resp[n-1].event != "done" {
		t.Fatalf("terminal run close = %+v", resp)
	}
}

// streamFollow reads a followed stream to its close, returning the parsed
// frames and the count of comment (heartbeat) lines. Safe from the test
// goroutine; it never calls t.
func streamFollow(ctx context.Context, url, token string) (frames []sseFrame, comments, status int, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, 0, 0, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, 0, 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil, 0, resp.StatusCode, nil
	}
	var cur sseFrame
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		switch {
		case line == "":
			if cur != (sseFrame{}) {
				frames = append(frames, cur)
			}
			cur = sseFrame{}
		case line == ":":
			comments++
		case strings.HasPrefix(line, "id: "):
			cur.id = line[4:]
		case strings.HasPrefix(line, "event: "):
			cur.event = line[7:]
		case strings.HasPrefix(line, "data: "):
			cur.data = line[6:]
		}
	}
	return frames, comments, http.StatusOK, sc.Err()
}

// TestFollow_ConnectRace: a run registered and Active but whose ledger is not
// yet created waits (bounded) then streams — no spurious 404; an absent id
// 404s; a run that goes inactive before its file exists stops.
func TestFollow_ConnectRace(t *testing.T) {
	ts := followServerCfg(t, 1, func(c *Config) { c.FollowFileWait = 5 * time.Second })

	// Active in the table, no file yet: the follow must wait, not 404.
	id, err := ts.srv.runs.mint(ts.logDir, testInvoker, func() {}, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	type res struct {
		frames []sseFrame
		status int
	}
	done := make(chan res, 1)
	go func() {
		f, _, st, _ := streamFollow(context.Background(), ts.http.URL+"/v1/runs/"+id+"/events?follow=1", goodToken)
		done <- res{f, st}
	}()
	// The handler holds a follow slot while it waits for the file.
	waitFor(t, func() bool { return len(ts.srv.followSlots) == 1 })
	// Now the ledger appears; the follow must proceed and stream.
	writeLinked(t, ts.logDir, id, "", simpleRunEvents("succeeded")...)
	select {
	case r := <-done:
		if r.status != 200 {
			t.Fatalf("connect-race follow = %d, want 200", r.status)
		}
		if n := len(r.frames); n == 0 || r.frames[n-1].event != "done" {
			t.Fatalf("connect-race frames = %+v", r.frames)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("connect-race follow never completed")
	}

	// An absent id 404s at once.
	resp, _ := getFollow(t, ts, "/v1/runs/r-00000000000000ff/events?follow=1", nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("absent id = %d, want 404", resp.StatusCode)
	}

	// A run that goes inactive WHILE a follow is waiting for its file stops: 404.
	id2, err := ts.srv.runs.mint(ts.logDir, testInvoker, func() {}, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	done2 := make(chan int, 1)
	go func() {
		_, _, st, _ := streamFollow(context.Background(), ts.http.URL+"/v1/runs/"+id2+"/events?follow=1", goodToken)
		done2 <- st
	}()
	waitFor(t, func() bool { return len(ts.srv.followSlots) == 1 })
	ts.srv.runs.finish(id2, engine.Result{RunID: id2, Status: "failed"}, "run error", time.Now().UTC())
	select {
	case st := <-done2:
		if st != http.StatusNotFound {
			t.Fatalf("inactive-while-waiting = %d, want 404", st)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("follow never stopped after the run went inactive")
	}

	// The wait is BOUNDED: a tiny FollowFileWait with a file that never appears
	// answers 503 + Retry-After for an Active run that exists.
	tsBound := followServerCfg(t, 1, func(c *Config) { c.FollowFileWait = 20 * time.Millisecond })
	idB, err := tsBound.srv.runs.mint(tsBound.logDir, testInvoker, func() {}, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	respB, _ := getFollow(t, tsBound, "/v1/runs/"+idB+"/events?follow=1", nil)
	if respB.StatusCode != http.StatusServiceUnavailable || respB.Header.Get("Retry-After") == "" {
		t.Fatalf("bounded wait = %d retry-after %q, want 503 + Retry-After", respB.StatusCode, respB.Header.Get("Retry-After"))
	}
}

// TestFollow_ShutdownDrain: a file-only follow on a live-but-silent file ends
// promptly on shutdown (not pinned to FollowMaxIdle), and a hosted run drains
// its cancelled terminal to the follower.
func TestFollow_ShutdownDrain(t *testing.T) {
	// File-only: a non-terminal ledger with a long maxIdle would hang without
	// the s.base watch; shutdown must abort it.
	ts := followServerCfg(t, 1, func(c *Config) { c.FollowMaxIdle = 30 * time.Second })
	writeLinked(t, ts.logDir, followRun, "", nonTerminalRunEvents()...)
	done := make(chan sseFrame, 1)
	go func() {
		f, _, _, _ := streamFollow(context.Background(), ts.http.URL+"/v1/runs/"+followRun+"/events?follow=1", goodToken)
		if len(f) > 0 {
			done <- f[len(f)-1]
		} else {
			done <- sseFrame{}
		}
	}()
	waitFor(t, func() bool { return len(ts.srv.followSlots) == 1 })
	if err := ts.srv.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	select {
	case last := <-done:
		if last.event != "end" {
			t.Fatalf("file-only shutdown close = %+v, want end", last)
		}
		var cl apiclient.FollowClose
		if err := json.Unmarshal([]byte(last.data), &cl); err != nil {
			t.Fatal(err)
		}
		if cl.Reason != "aborted" {
			t.Fatalf("file-only shutdown reason = %q, want aborted", cl.Reason)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("file-only follow did not end on shutdown (pinned to maxIdle?)")
	}

	// A connect-race WAIT also rides s.base: a hosted, Active run with no file
	// yet, caught waiting when shutdown begins, ends promptly with 503 (the
	// client is still connected) rather than hanging to FollowFileWait.
	tsW := followServerCfg(t, 1, func(c *Config) { c.FollowFileWait = 30 * time.Second })
	idW, err := tsW.srv.runs.mint(tsW.logDir, testInvoker, func() {}, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	waitDone := make(chan int, 1)
	go func() {
		_, _, st, _ := streamFollow(context.Background(), tsW.http.URL+"/v1/runs/"+idW+"/events?follow=1", goodToken)
		waitDone <- st
	}()
	waitFor(t, func() bool { return len(tsW.srv.followSlots) == 1 })
	if err := tsW.srv.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	select {
	case st := <-waitDone:
		if st != http.StatusServiceUnavailable {
			t.Fatalf("connect-race wait on shutdown = %d, want 503", st)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("connect-race wait did not end on shutdown (pinned to FollowFileWait?)")
	}

	// Hosted: shutdown cancels the run, which appends its cancelled terminal;
	// the follower reads it and closes done (NOT aborted).
	ts2 := followServerCfg(t, 1, nil)
	ts2.host.run = engineRun(t, ts2.logDir, gateExec{release: make(chan struct{})})
	_, body := ts2.do(t, http.MethodPost, "/v1/runs", goodToken, runReq)
	acc := decode[apiclient.RunAccepted](t, body)
	path := filepath.Join(ts2.logDir, acc.RunID+".jsonl")
	waitFor(t, func() bool { b, _ := os.ReadFile(path); return strings.Count(string(b), "\n") >= 2 })

	framesCh := make(chan []sseFrame, 1)
	go func() {
		f, _, _, _ := streamFollow(context.Background(), ts2.http.URL+"/v1/runs/"+acc.RunID+"/events?follow=1", goodToken)
		framesCh <- f
	}()
	waitFor(t, func() bool { return len(ts2.srv.followSlots) == 1 })
	if err := ts2.srv.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	select {
	case frames := <-framesCh:
		n := len(frames)
		if n == 0 || frames[n-1].event != "done" {
			t.Fatalf("hosted shutdown close = %+v, want done", frames)
		}
		var sawCancelled bool
		for _, f := range frames {
			if strings.Contains(f.data, `"workflow_finished"`) && strings.Contains(f.data, "cancelled") {
				sawCancelled = true
			}
		}
		if !sawCancelled {
			t.Fatalf("hosted follower never saw the cancelled terminal: %+v", frames)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("hosted follow did not drain on shutdown")
	}
}

func TestFollow_CursorPrecedenceAndParam(t *testing.T) {
	ts := followServer(t)
	writeLinked(t, ts.logDir, followRun, "", simpleRunEvents("succeeded")...)
	_, frames := getFollow(t, ts, "/v1/runs/"+followRun+"/events?follow=1&from=0", map[string]string{"Last-Event-ID": "3"})
	if len(frames) != 2 || frames[0].id != "4" {
		t.Fatalf("Last-Event-ID must win over ?from: %+v", frames)
	}
	for _, v := range []string{"0", "false", "no"} {
		resp, body := ts.do(t, http.MethodGet, "/v1/runs/"+followRun+"/events?follow="+v, goodToken, nil)
		if resp.Header.Get("Content-Type") == "text/event-stream" || !strings.Contains(string(body), `"events"`) {
			t.Fatalf("follow=%s must be the async snapshot: %s", v, body)
		}
	}
	for _, v := range []string{"1", "true"} {
		resp, _ := getFollow(t, ts, "/v1/runs/"+followRun+"/events?follow="+v, nil)
		if resp.Header.Get("Content-Type") != "text/event-stream" {
			t.Fatalf("follow=%s did not stream", v)
		}
	}
}
