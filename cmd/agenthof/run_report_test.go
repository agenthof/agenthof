package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/agenthof/agenthof/internal/apiclient"
)

// startRunReporter begins draining a single run's ledger on a cadence.
func startRunReporter(base string, point func(context.Context) (string, error), runID, logDir string) *runReporter {
	r := newTreeReporter(base, point, runID, logDir)
	r.start()
	return r
}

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

func TestReporterSkipsAMissingLedgerWithOneCursorRequest(t *testing.T) {
	fastBackoff(t)
	dir := t.TempDir()
	_, headAt := writeLocalLedger(t, t.TempDir(), "r-aa", 1)
	d, ts := newDoor(t, headAt, 0)
	r := newTreeReporter(ts.URL, pointTok("pt"), "r-aa", dir)
	start := time.Now()
	res := r.pass(context.Background(), context.Background(), reportMaxRetries, false)
	if res.abort != nil || res.drop != nil {
		t.Fatalf("pass abort %v drop %v, want neither", res.abort, res.drop)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("pass took %v", took)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cursorCnt != 1 || d.postCnt != 0 {
		t.Fatalf("cursor requests %d, posts %d; want 1 and 0", d.cursorCnt, d.postCnt)
	}
	if got := r.snapshot(true); !slices.Equal(got, []string{"r-aa"}) {
		t.Fatalf("pending ids %v, want r-aa kept open", got)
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

func (r *runReporter) isOpen(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Contains(r.open, id)
}

func (r *runReporter) isDropped(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Contains(r.dropped, id)
}

// writeLedgerFiles makes a placeholder ledger file per id so finish sees the
// tree as having something to report.
func writeLedgerFiles(t *testing.T, dir string, ids ...string) {
	t.Helper()
	for _, id := range ids {
		if err := os.WriteFile(filepath.Join(dir, id+".jsonl"), []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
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
	if res := r.pass(ctx, ctx, 0, false); res.aborted() || res.drop != nil {
		t.Fatalf("a not-yet-created ledger must not abort or drop: %+v", res)
	}
	if !r.isOpen("r-aa") {
		t.Fatal("id dropped on a missing ledger")
	}
	r.pass(ctx, ctx, 0, false)
	if f.count("r-aa") != 2 {
		t.Fatalf("id not retried: %d drains", f.count("r-aa"))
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
	if !r.pass(ctx, ctx, 0, false).aborted() {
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
	if r.pass(ctx, ctx, 0, false).aborted() {
		t.Fatal("recovered pass aborted")
	}
	if f.count("r-cc") != 1 {
		t.Fatal("r-cc not reported on the next pass")
	}
}

func TestTreeReporterUnauthorizedAbortsPassNotID(t *testing.T) {
	f := newFakeDrain(func(id string, call int) (bool, error) {
		if id == "r-aa" {
			return false, apiclient.ErrUnauthorized
		}
		return false, nil
	})
	r := newTestTree(t, f, "r-aa", "r-bb")
	ctx := context.Background()
	if !r.pass(ctx, ctx, 0, false).aborted() {
		t.Fatal("a rejected point credential must abort the pass")
	}
	if !r.isOpen("r-aa") || !r.isOpen("r-bb") || r.isDropped("r-aa") {
		t.Fatal("ids must stay open for the next tick")
	}
	if f.count("r-bb") != 0 {
		t.Fatal("the pass went on after the 401")
	}
}

// The real drain propagates a failure to resolve the point credential as an
// abort, not a verdict on the run.
func TestTreeReporterTokenFailureAbortsPass(t *testing.T) {
	r := newTreeReporter("http://127.0.0.1:1", func(context.Context) (string, error) { return "", errors.New("no token") }, "r-aa", t.TempDir())
	r.add("r-bb")
	ctx := context.Background()
	res := r.pass(ctx, ctx, 0, false)
	if !res.aborted() || !errors.As(res.abort, new(*pointFailure)) {
		t.Fatalf("token failure: %+v", res)
	}
	if !r.isOpen("r-aa") || !r.isOpen("r-bb") {
		t.Fatal("ids must stay open")
	}
}

// A missing ledger wrapped in a credential failure is not a skippable
// not-yet-created ledger.
func TestTreeReporterTokenFailureWrappingNotExistStillAborts(t *testing.T) {
	f := newFakeDrain(func(string, int) (bool, error) {
		return false, &pointFailure{fs.ErrNotExist}
	})
	r := newTestTree(t, f, "r-aa")
	ctx := context.Background()
	if !r.pass(ctx, ctx, 0, false).aborted() {
		t.Fatal("must abort")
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
	if r.pass(ctx, ctx, 0, false).aborted() {
		t.Fatal("a definite refusal must not abort the pass")
	}
	if r.isOpen("r-bb") || !r.isDropped("r-bb") {
		t.Fatal("refused id must leave the live set")
	}
	r.pass(ctx, ctx, 0, false)
	if f.count("r-bb") != 1 {
		t.Fatalf("dropped id drained again live: %d", f.count("r-bb"))
	}
	if f.count("r-aa") != 2 || f.count("r-cc") != 2 {
		t.Fatalf("siblings stopped reporting: aa=%d cc=%d", f.count("r-aa"), f.count("r-cc"))
	}
}

func TestTreeReporterClosedMemoStopsCursorFetch(t *testing.T) {
	f := newFakeDrain(func(id string, call int) (bool, error) { return id == "r-aa", nil })
	r := newTestTree(t, f, "r-aa", "r-bb")
	ctx := context.Background()
	for range 3 {
		r.pass(ctx, ctx, 0, false)
	}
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
	r.pass(ctx, ctx, 0, true)
	if f.count("r-aa") != 1 {
		t.Fatal("final pass drained a closed id")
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
	r.pass(ctx, ctx, 0, false)
	if f.count("r-bb") != 1 || f.count("r-aa") != 1 || f.count("../evil") != 0 {
		t.Fatalf("calls: %v", f.calls)
	}
}

func TestTreeReporterAddIsConcurrencySafe(t *testing.T) {
	old := reportInterval
	reportInterval = time.Millisecond
	t.Cleanup(func() { reportInterval = old })
	seen := make(chan struct{})
	var once sync.Once
	f := newFakeDrain(func(id string, _ int) (bool, error) {
		if id == "r-100" {
			once.Do(func() { close(seen) })
		}
		return false, nil
	})
	r := newTestTree(t, f, "r-aa")
	r.start()
	var wg sync.WaitGroup
	for i := range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r.add(fmt.Sprintf("r-%x", 0x100+i))
			r.add("r-aa")
		}()
	}
	wg.Wait()
	select {
	case <-seen:
	case <-time.After(5 * time.Second):
		t.Fatal("added id never reported")
	}
	r.stopWaits()
	r.abortReqs()
	r.wg.Wait()
}

func TestTreeFinishWarnsOnceNamingTheRoot(t *testing.T) {
	f := newFakeDrain(func(string, int) (bool, error) { return false, &apiclient.RetryableError{} })
	r := newTestTree(t, f, "r-aa", "r-bb", "r-cc")
	writeLedgerFiles(t, r.logDir, "r-aa", "r-bb", "r-cc")
	var stderr bytes.Buffer
	r.finish(&stderr)
	got := stderr.String()
	if strings.Count(got, "WARN") != 1 || !strings.Contains(got, "agenthof point report r-aa") ||
		strings.Contains(got, "point report r-bb") || !strings.Contains(got, "(control plane unreachable or busy)") {
		t.Fatalf("stderr %q", got)
	}
}

// An id a live pass dropped is tried once more at finish; if it now succeeds
// nothing is left unreported and no warning is printed.
func TestTreeFinishRetriesDroppedIDAndStaysQuiet(t *testing.T) {
	f := newFakeDrain(func(id string, call int) (bool, error) {
		if id == "r-bb" && call == 1 {
			return false, apiclient.ErrReportRefused
		}
		return true, nil
	})
	r := newTestTree(t, f, "r-aa", "r-bb")
	writeLedgerFiles(t, r.logDir, "r-aa", "r-bb")
	ctx := context.Background()
	r.pass(ctx, ctx, 0, false)
	if !r.isDropped("r-bb") {
		t.Fatal("setup: r-bb not dropped")
	}
	var stderr bytes.Buffer
	r.finish(&stderr)
	if f.count("r-bb") != 2 {
		t.Fatalf("dropped id drained %d times, want 2", f.count("r-bb"))
	}
	if strings.Contains(stderr.String(), "WARN") {
		t.Fatalf("stale warning: %q", stderr.String())
	}
}

// An id that is still refused at finish warns, with the refusal's reason, not
// the reason of an earlier transient abort.
func TestTreeFinishWarnReasonIsTheFinalPassCause(t *testing.T) {
	down := true
	f := newFakeDrain(func(id string, call int) (bool, error) {
		if down {
			return false, &apiclient.RetryableError{}
		}
		if id == "r-bb" {
			return false, apiclient.ErrReportRefused
		}
		return false, nil
	})
	r := newTestTree(t, f, "r-aa", "r-bb")
	writeLedgerFiles(t, r.logDir, "r-aa", "r-bb")
	ctx := context.Background()
	if !r.pass(ctx, ctx, 0, false).aborted() {
		t.Fatal("setup")
	}
	down = false
	var stderr bytes.Buffer
	r.finish(&stderr)
	got := stderr.String()
	if !strings.Contains(got, "(refused by the control plane)") || strings.Contains(got, "unreachable") || !strings.Contains(got, "agenthof point report r-aa") {
		t.Fatalf("stderr %q", got)
	}
}

// The final timeout bounds the whole pass; it is not granted again per id.
func TestTreeFinishTimeoutBoundsTheWholePass(t *testing.T) {
	old := reportFinalTimeout
	reportFinalTimeout = 150 * time.Millisecond
	t.Cleanup(func() { reportFinalTimeout = old })
	ids := []string{"r-aa", "r-bb", "r-cc", "r-dd", "r-ee", "r-ff"}
	r := newTreeReporter("http://unused", pointTok("pt"), ids[0], t.TempDir())
	for _, id := range ids[1:] {
		r.add(id)
	}
	writeLedgerFiles(t, r.logDir, ids...)
	r.drain = func(reqCtx, _ context.Context, _, _ string, _ int) (int, bool, error) {
		select {
		case <-time.After(100 * time.Millisecond):
			return 0, false, nil
		case <-reqCtx.Done():
			return 0, false, reqCtx.Err()
		}
	}
	var stderr bytes.Buffer
	start := time.Now()
	r.finish(&stderr)
	if d := time.Since(start); d > 400*time.Millisecond {
		t.Fatalf("final pass took %v: the timeout was granted per id", d)
	}
	got := stderr.String()
	if strings.Count(got, "WARN") != 1 || !strings.Contains(got, "(control plane unreachable or busy)") {
		t.Fatalf("stderr %q", got)
	}
}

// A run refused mid-run and still refused at finish is drained once live and
// once at finish, and warns once.
func TestTreeFinishWarnsWhenDroppedIDIsStillRefused(t *testing.T) {
	f := newFakeDrain(func(id string, call int) (bool, error) {
		if id == "r-bb" {
			return false, apiclient.ErrReportRefused
		}
		return true, nil
	})
	r := newTestTree(t, f, "r-aa", "r-bb")
	writeLedgerFiles(t, r.logDir, "r-aa", "r-bb")
	ctx := context.Background()
	r.pass(ctx, ctx, 0, false)
	if !r.isDropped("r-bb") {
		t.Fatal("setup: r-bb not dropped")
	}
	var stderr bytes.Buffer
	r.finish(&stderr)
	got := stderr.String()
	if f.count("r-bb") != 2 {
		t.Fatalf("dropped id drained %d times, want 2", f.count("r-bb"))
	}
	if strings.Count(got, "WARN") != 1 || !strings.Contains(got, "(refused by the control plane)") || !strings.Contains(got, "agenthof point report r-aa") {
		t.Fatalf("stderr %q", got)
	}
}

// A real 401 from the control plane is about the point's credential, not a
// verdict on one run: the pass aborts with every id still open.
func TestTreeReporterRealUnauthorizedAbortsPassNotID(t *testing.T) {
	dir := t.TempDir()
	_, headAt := writeLocalLedger(t, dir, "r-aa", 2)
	writeLocalLedger(t, dir, "r-bb", 2)
	d, ts := newDoor(t, headAt, 0)
	d.cursorStatus = http.StatusUnauthorized
	r := newTreeReporter(ts.URL, pointTok("pt"), "r-aa", dir)
	r.add("r-bb")
	ctx := context.Background()
	res := r.pass(ctx, ctx, 0, false)
	if !res.aborted() || !errors.Is(res.abort, apiclient.ErrUnauthorized) {
		t.Fatalf("pass: %+v", res)
	}
	if !r.isOpen("r-aa") || !r.isOpen("r-bb") || r.isDropped("r-aa") || r.isDropped("r-bb") {
		t.Fatal("ids must stay open, none parked")
	}
	var stderr bytes.Buffer
	r.finish(&stderr)
	if got := stderr.String(); !strings.Contains(got, "(refused by the control plane)") || strings.Contains(got, "unexpected answer") {
		t.Fatalf("stderr %q", got)
	}
}
