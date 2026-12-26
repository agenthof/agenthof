package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/agenthof/agenthof/internal/apiclient"
)

func TestFinishLetsAnInFlightRequestComplete(t *testing.T) {
	fastBackoff(t)
	old := reportInterval
	reportInterval = 5 * time.Millisecond
	t.Cleanup(func() { reportInterval = old })
	dir := t.TempDir()
	_, headAt := writeLocalLedger(t, dir, "r-aa", 5)
	d, ts := newDoor(t, headAt, 0)
	d.postDelay = 200 * time.Millisecond
	d.postStarted = make(chan struct{}, 1)

	r := startRunReporter(ts.URL, pointTok("pt"), "r-aa", dir)
	select {
	case <-d.postStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("the reporter never posted")
	}
	var stderr bytes.Buffer
	r.finish(&stderr)

	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cancelledPosts != 0 {
		t.Fatalf("%d request(s) were abandoned mid-commit", d.cancelledPosts)
	}
	if d.held != 5 || stderr.Len() != 0 {
		t.Fatalf("held %d, stderr %q", d.held, stderr.String())
	}
}

func TestFinalPassHasASmallFailureBudgetAndNamesTheCause(t *testing.T) {
	fastBackoff(t)
	old := reportInterval
	reportInterval = time.Hour
	t.Cleanup(func() { reportInterval = old })
	dir := t.TempDir()
	_, headAt := writeLocalLedger(t, dir, "r-aa", 3)
	d, ts := newDoor(t, headAt, 0)
	d.fail = make([]int, 50)
	for i := range d.fail {
		d.fail[i] = 503
	}
	var stderr bytes.Buffer
	startRunReporter(ts.URL, pointTok("pt"), "r-aa", dir).finish(&stderr)
	if d.postCnt != 1+reportFinalRetries {
		t.Fatalf("final pass made %d requests, want %d", d.postCnt, 1+reportFinalRetries)
	}
	got := stderr.String()
	if !strings.Contains(got, "WARN") || !strings.Contains(got, "(control plane unreachable or busy)") || !strings.Contains(got, "agenthof point report r-aa") {
		t.Fatalf("warning: %q", got)
	}
}

func TestFinalPassIsNotSilentWhenSlow(t *testing.T) {
	fastBackoff(t)
	oi, on := reportInterval, reportNoticeAfter
	reportInterval, reportNoticeAfter = time.Hour, 20*time.Millisecond
	t.Cleanup(func() { reportInterval, reportNoticeAfter = oi, on })
	dir := t.TempDir()
	_, headAt := writeLocalLedger(t, dir, "r-aa", 3)
	d, ts := newDoor(t, headAt, 0)
	d.postDelay = 150 * time.Millisecond
	var stderr bytes.Buffer
	startRunReporter(ts.URL, pointTok("pt"), "r-aa", dir).finish(&stderr)
	if !strings.Contains(stderr.String(), "reporting its ledger to the control plane") || strings.Contains(stderr.String(), "WARN") {
		t.Fatalf("stderr %q", stderr.String())
	}
}

func TestFinishWithNoLedgerSaysNothing(t *testing.T) {
	fastBackoff(t)
	old := reportInterval
	reportInterval = time.Hour
	t.Cleanup(func() { reportInterval = old })
	_, headAt := writeLocalLedger(t, t.TempDir(), "r-aa", 1)
	d, ts := newDoor(t, headAt, 0)
	var stderr bytes.Buffer
	startRunReporter(ts.URL, pointTok("pt"), "r-aa", t.TempDir()).finish(&stderr)
	if stderr.Len() != 0 || d.postCnt != 0 {
		t.Fatalf("stderr %q, posts %d", stderr.String(), d.postCnt)
	}
}

func TestNoticeCoversTheWaitForASlowInFlightRequest(t *testing.T) {
	fastBackoff(t)
	oi, on := reportInterval, reportNoticeAfter
	reportInterval, reportNoticeAfter = 5*time.Millisecond, 30*time.Millisecond
	t.Cleanup(func() { reportInterval, reportNoticeAfter = oi, on })
	dir := t.TempDir()
	_, headAt := writeLocalLedger(t, dir, "r-aa", 3)
	d, ts := newDoor(t, headAt, 0)
	d.postDelay = 300 * time.Millisecond
	d.postStarted = make(chan struct{}, 1)
	r := startRunReporter(ts.URL, pointTok("pt"), "r-aa", dir)
	select {
	case <-d.postStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("the reporter never posted")
	}
	var stderr bytes.Buffer
	r.finish(&stderr)
	if !strings.Contains(stderr.String(), "reporting its ledger to the control plane") {
		t.Fatalf("no notice while waiting on the in-flight request: %q", stderr.String())
	}
}

type fakeDrain struct {
	mu     sync.Mutex
	calls  map[string]int
	script func(runID string, call int) (bool, error)
}

func newFakeDrain(script func(runID string, call int) (bool, error)) *fakeDrain {
	return &fakeDrain{calls: map[string]int{}, script: script}
}

func (f *fakeDrain) drain(_, _ context.Context, runID, _ string, _ int) (int, bool, error) {
	f.mu.Lock()
	f.calls[runID]++
	n := f.calls[runID]
	f.mu.Unlock()
	closed, err := f.script(runID, n)
	return 0, closed, err
}

func (f *fakeDrain) count(runID string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[runID]
}

func newTestTree(t *testing.T, f *fakeDrain, ids ...string) *runReporter {
	t.Helper()
	r := newTreeReporter("http://unused", pointTok("pt"), ids[0], t.TempDir())
	r.drain = f.drain
	for _, id := range ids[1:] {
		r.add(id)
	}
	return r
}

func TestTreeReporterKeepsNonexistentLedgerOpen(t *testing.T) {
	f := newFakeDrain(func(id string, call int) (bool, error) {
		if call == 1 {
			return false, fs.ErrNotExist
		}
		return false, nil
	})
	r := newTestTree(t, f, "r-aa")
	ctx := context.Background()
	if r.pass(ctx, ctx, 0) {
		t.Fatal("a not-yet-created ledger must not abort the pass")
	}
	if !r.isOpen("r-aa") {
		t.Fatal("id dropped on a missing ledger")
	}
	r.pass(ctx, ctx, 0)
	if f.count("r-aa") != 2 {
		t.Fatalf("id not retried: %d drains", f.count("r-aa"))
	}
	if r.hadFailure() {
		t.Fatal("a missing ledger is not a failure")
	}
}

func TestTreeReporterUnreachableAbortsPassNotID(t *testing.T) {
	down := true
	f := newFakeDrain(func(id string, call int) (bool, error) {
		if id == "r-bb" && down {
			return false, &apiclient.RetryableError{}
		}
		return false, nil
	})
	r := newTestTree(t, f, "r-aa", "r-bb", "r-cc")
	ctx := context.Background()
	if !r.pass(ctx, ctx, 0) {
		t.Fatal("an unreachable control plane must abort the pass")
	}
	if f.count("r-cc") != 0 {
		t.Fatal("the pass went on after the abort")
	}
	for _, id := range []string{"r-aa", "r-bb", "r-cc"} {
		if !r.isOpen(id) {
			t.Fatalf("%s dropped by a transport failure", id)
		}
	}
	down = false
	if r.pass(ctx, ctx, 0) {
		t.Fatal("recovered pass aborted")
	}
	if f.count("r-cc") != 1 {
		t.Fatal("r-cc not reported on the next pass")
	}
}

func TestTreeReporterTokenFailureAbortsPass(t *testing.T) {
	f := newFakeDrain(func(string, int) (bool, error) { return false, nil })
	r := newTreeReporter("http://unused", func(context.Context) (string, error) { return "", errors.New("no token") }, "r-aa", t.TempDir())
	r.add("r-bb")
	var calls int
	r.drain = func(_, _ context.Context, runID, _ string, _ int) (int, bool, error) {
		calls++
		_, err := r.point(context.Background())
		return 0, false, err
	}
	_ = f
	if !r.pass(context.Background(), context.Background(), 0) {
		t.Fatal("a token failure must abort the pass")
	}
	if calls != 1 || !r.isOpen("r-aa") || !r.isOpen("r-bb") {
		t.Fatalf("calls=%d; ids must stay open", calls)
	}
}

func TestTreeReporterDefiniteAnswerDropsOneID(t *testing.T) {
	f := newFakeDrain(func(id string, call int) (bool, error) {
		if id == "r-bb" {
			return false, apiclient.ErrReportRefused
		}
		return false, nil
	})
	r := newTestTree(t, f, "r-aa", "r-bb", "r-cc")
	ctx := context.Background()
	if r.pass(ctx, ctx, 0) {
		t.Fatal("a definite refusal must not abort the pass")
	}
	if r.isOpen("r-bb") {
		t.Fatal("refused id kept open")
	}
	r.pass(ctx, ctx, 0)
	if f.count("r-bb") != 1 {
		t.Fatalf("dropped id drained again: %d", f.count("r-bb"))
	}
	if f.count("r-aa") != 2 || f.count("r-cc") != 2 {
		t.Fatalf("siblings stopped reporting: aa=%d cc=%d", f.count("r-aa"), f.count("r-cc"))
	}
	if !r.hadFailure() {
		t.Fatal("a dropped id must be remembered as unreported")
	}
}

func TestTreeReporterClosedMemoStopsCursorFetch(t *testing.T) {
	f := newFakeDrain(func(id string, call int) (bool, error) { return id == "r-aa", nil })
	r := newTestTree(t, f, "r-aa", "r-bb")
	ctx := context.Background()
	r.pass(ctx, ctx, 0)
	r.pass(ctx, ctx, 0)
	r.pass(ctx, ctx, 0)
	if f.count("r-aa") != 1 {
		t.Fatalf("closed id drained %d times", f.count("r-aa"))
	}
	if f.count("r-bb") != 3 {
		t.Fatalf("open id drained %d times", f.count("r-bb"))
	}
	r.add("r-aa")
	if r.isOpen("r-aa") {
		t.Fatal("add reopened a closed id")
	}
}

func TestTreeReporterNotClosedOnFailedDrain(t *testing.T) {
	fastBackoff(t)
	dir := t.TempDir()
	_, headAt := writeLocalLedger(t, dir, "r-aa", 2)
	_, ts := newDoor(t, headAt, 0)
	ts.Close()
	_, closed, err := drainReportClosed(context.Background(), ts.URL, pointTok("pt"), "r-aa", filepath.Join(dir, "r-aa.jsonl"))
	if err == nil || closed {
		t.Fatalf("exhausted drain: closed=%v err=%v", closed, err)
	}
}

func TestTreeReporterAddValidatesAndDedups(t *testing.T) {
	f := newFakeDrain(func(string, int) (bool, error) { return false, nil })
	r := newTestTree(t, f, "r-aa")
	r.add("../evil")
	r.add("r-bb")
	r.add("r-bb")
	r.add("r-aa")
	ctx := context.Background()
	r.pass(ctx, ctx, 0)
	if f.count("r-bb") != 1 || f.count("r-aa") != 1 || f.count("../evil") != 0 {
		t.Fatalf("calls: %v", f.calls)
	}
}

func TestTreeReporterAddIsConcurrencySafe(t *testing.T) {
	old := reportInterval
	reportInterval = time.Millisecond
	t.Cleanup(func() { reportInterval = old })
	f := newFakeDrain(func(string, int) (bool, error) { return false, nil })
	r := newTestTree(t, f, "r-aa")
	r.start()
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r.add(fmt.Sprintf("r-%x", 0x100+i))
			r.add("r-aa")
		}()
	}
	wg.Wait()
	time.Sleep(20 * time.Millisecond)
	r.stopWaits()
	r.wg.Wait()
	if f.count("r-100") == 0 {
		t.Fatal("added id never reported")
	}
}
