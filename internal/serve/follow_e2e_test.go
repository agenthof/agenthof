package serve

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/agenthof/agenthof/internal/apiclient"
	"github.com/agenthof/agenthof/internal/engine"
)

// followed is one event as FollowEvents delivered it.
type followed struct {
	id  uint64
	raw []byte
}

// startGatedRun starts a real engine run behind the real serve server, held
// at its first step until release is closed, and returns its id.
//
// begin, when non-nil, additionally holds the run before it creates its
// ledger, so a follower provably connects to a run with no file yet.
func startGatedRun(t *testing.T, ts *testServer, release, begin chan struct{}) string {
	t.Helper()
	run := engineRun(t, ts.logDir, gateExec{release: release})
	ts.host.run = func(ctx context.Context, runID string, origin *engine.Origin) (engine.Result, error) {
		if begin != nil {
			select {
			case <-begin:
			case <-ctx.Done():
				return engine.Result{}, ctx.Err()
			}
		}
		return run(ctx, runID, origin)
	}
	resp, body := ts.do(t, http.MethodPost, "/v1/runs", goodToken, runReq)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("POST /v1/runs = %d: %s", resp.StatusCode, body)
	}
	return decode[apiclient.RunAccepted](t, body).RunID
}

// assertContiguous checks the events are ids from+1.. in order, each raw the
// exact ledger line at that position.
func assertContiguous(t *testing.T, logDir, runID string, from uint64, got []followed) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(logDir, runID+".jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimRight(data, "\n"), []byte("\n"))
	if uint64(len(lines)) != from+uint64(len(got)) {
		t.Fatalf("ledger has %d records, resume from %d delivered %d", len(lines), from, len(got))
	}
	for i, ev := range got {
		want := from + uint64(i) + 1
		if ev.id != want {
			t.Fatalf("event %d id = %d, want %d (dup or gap)", i, ev.id, want)
		}
		if !bytes.Equal(ev.raw, lines[want-1]) {
			t.Fatalf("event %d raw = %s, want ledger line %s", want, ev.raw, lines[want-1])
		}
		if !json.Valid(ev.raw) {
			t.Fatalf("event %d is not JSON: %s", want, ev.raw)
		}
	}
}

// TestFollowE2E_StreamAndResume drives the path the TUI uses: the real client
// against the real server over a real engine run.
func TestFollowE2E_StreamAndResume(t *testing.T) {
	ts := followServerCfg(t, 1, func(c *Config) { c.FollowFileWait = 5 * time.Second })
	cl := apiclient.New(ts.http.URL, goodToken, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	release := make(chan struct{})
	runID := startGatedRun(t, ts, release, nil)

	// Stream from the start, while the run is held mid-flight.
	first := make(chan struct{})
	var got []followed
	type result struct {
		close apiclient.FollowClose
		err   error
	}
	resCh := make(chan result, 1)
	go func() {
		c, err := cl.FollowEvents(ctx, runID, 0, func(id uint64, raw []byte) error {
			got = append(got, followed{id, append([]byte(nil), raw...)})
			if len(got) == 1 {
				close(first)
			}
			return nil
		})
		resCh <- result{c, err}
	}()

	// A live event arrives before the run can finish: the run is still gated.
	select {
	case <-first:
	case <-ctx.Done():
		t.Fatal("no event streamed while the run was held")
	}
	select {
	case r := <-resCh:
		t.Fatalf("stream closed before the run finished: %+v", r)
	default:
	}

	close(release)
	var res result
	select {
	case res = <-resCh:
	case <-ctx.Done():
		t.Fatal("follow did not close after the run finished")
	}
	if res.err != nil {
		t.Fatalf("FollowEvents: %v", res.err)
	}
	if res.close.Reason != "terminal" {
		t.Fatalf("close reason = %q, want terminal", res.close.Reason)
	}
	if res.close.Head.Count == 0 {
		t.Fatalf("close head not populated: %+v", res.close.Head)
	}
	if len(got) < 3 {
		t.Fatalf("only %d events streamed", len(got))
	}
	assertContiguous(t, ts.logDir, runID, 0, got)
	if uint64(len(got)) != uint64(res.close.Head.Count) {
		t.Fatalf("delivered %d events, close head count %d", len(got), res.close.Head.Count)
	}
	last := got[len(got)-1]
	if !bytes.Contains(last.raw, []byte("workflow_finished")) {
		t.Fatalf("last event is not the terminal record: %s", last.raw)
	}

	// Resume: cut after K, then reconnect with fromID=K.
	const k = 2
	stop := errors.New("cut")
	var head []followed
	_, err := cl.FollowEvents(ctx, runID, 0, func(id uint64, raw []byte) error {
		head = append(head, followed{id, append([]byte(nil), raw...)})
		if id == k {
			return stop
		}
		return nil
	})
	if !errors.Is(err, stop) || len(head) != k {
		t.Fatalf("cut: err=%v events=%d, want stop after %d", err, len(head), k)
	}
	var tail []followed
	rc, err := cl.FollowEvents(ctx, runID, k, func(id uint64, raw []byte) error {
		tail = append(tail, followed{id, append([]byte(nil), raw...)})
		return nil
	})
	if err != nil || rc.Reason != "terminal" {
		t.Fatalf("resume: close=%+v err=%v", rc, err)
	}
	if len(tail) == 0 || tail[0].id != k+1 {
		t.Fatalf("resume did not start at %d: %+v", k+1, tail)
	}
	assertContiguous(t, ts.logDir, runID, k, tail)
	if len(head)+len(tail) != len(got) {
		t.Fatalf("cut+resume = %d events, full stream = %d", len(head)+len(tail), len(got))
	}
}

// TestFollowE2E_EagerFollowNoRace follows the instant POST /v1/runs returns,
// before the run need have created its ledger: no 404, and events arrive.
func TestFollowE2E_EagerFollowNoRace(t *testing.T) {
	ts := followServerCfg(t, 1, func(c *Config) { c.FollowFileWait = 5 * time.Second })
	cl := apiclient.New(ts.http.URL, goodToken, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	release, begin := make(chan struct{}), make(chan struct{})
	runID := startGatedRun(t, ts, release, begin)
	close(release)

	var got []followed
	type result struct {
		close apiclient.FollowClose
		err   error
	}
	resCh := make(chan result, 1)
	go func() {
		c, err := cl.FollowEvents(ctx, runID, 0, func(id uint64, raw []byte) error {
			got = append(got, followed{id, append([]byte(nil), raw...)})
			return nil
		})
		resCh <- result{c, err}
	}()

	// The run is accepted and Active but has not created its ledger: the
	// follower must be parked waiting for it, not rejected.
	waitFor(t, func() bool { return len(ts.srv.followSlots) == 1 })
	if _, err := os.Stat(filepath.Join(ts.logDir, runID+".jsonl")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ledger exists before the run began (err=%v): the race is not exercised", err)
	}
	close(begin)

	var res result
	select {
	case res = <-resCh:
	case <-ctx.Done():
		t.Fatal("eager follow did not close")
	}
	if res.err != nil {
		t.Fatalf("eager follow: %v", res.err)
	}
	if res.close.Reason != "terminal" || len(got) == 0 {
		t.Fatalf("eager follow close=%+v events=%d", res.close, len(got))
	}
	assertContiguous(t, ts.logDir, runID, 0, got)
}
