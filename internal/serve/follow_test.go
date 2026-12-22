package serve

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agenthof/agenthof/internal/apiclient"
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
