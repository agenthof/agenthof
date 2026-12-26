package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/agenthof/agenthof/internal/apiclient"
)

// reportInterval is how often a running control-plane run carries its new
// ledger lines up to the control plane. Each pass is bounded by drainReport's
// own batch caps, so the door's per-batch hold on the run's ledger stays short.
// A variable so a test can shorten it.
var reportInterval = 2 * time.Second

// reportFinalTimeout bounds the wait for an in-flight pass plus the last pass
// after a run ends, so an unreachable control plane delays the run's exit by at
// most this long.
var reportFinalTimeout = 30 * time.Second

// reportFinalRetries is the failure budget of the last pass: the run is over
// and its ledger stays on disk for `point report`, so the exit is not held up
// for the full retry schedule.
const reportFinalRetries = 2

// reportNoticeAfter is how long the last pass may run before a line on stderr
// says what the pause is. A variable so a test can shorten it.
var reportNoticeAfter = time.Second

// runReporter streams a run tree's local ledgers to the control plane while
// the tree executes, then makes a last attempt when it ends. It owns the set
// of run ids still being reported (seeded with the root; children join through
// add); an id the control plane closed leaves it. Reporting never
// changes a run's own outcome: a failure leaves the lines in the local
// ledgers, which `agenthof point report` drains later.
type runReporter struct {
	base   string
	point  func(context.Context) (string, error)
	root   string
	logDir string

	// drain reports one run id's ledger. A field so a test can replace it.
	drain func(reqCtx, waitCtx context.Context, runID, ledgerPath string, retries int) (int, bool, error)

	mu      sync.Mutex
	open    []string        // ids still being reported
	dropped []string        // ids a live pass gave up on; the final pass tries them once more
	seen    map[string]bool // every id ever accepted

	// stopWaits ends the ticker and the pauses between requests; abortReqs
	// abandons a request in flight and is used only when one overruns the
	// final deadline. A request is never cancelled otherwise: the control
	// plane keeps committing a cancelled request, so abandoning it would race
	// the pass that follows.
	stopWaits context.CancelFunc
	abortReqs context.CancelFunc
	waitCtx   context.Context
	reqCtx    context.Context
	wg        sync.WaitGroup
}

// pointFailure marks an error from resolving the point credential, so a pass
// treats it like an unreachable control plane rather than a verdict on a run.
type pointFailure struct{ err error }

func (e *pointFailure) Error() string { return e.err.Error() }
func (e *pointFailure) Unwrap() error { return e.err }

// newTreeReporter builds a reporter for the tree rooted at rootID without
// starting it. Call start, then finish exactly once when the tree has ended.
func newTreeReporter(base string, point func(context.Context) (string, error), rootID, logDir string) *runReporter {
	waitCtx, stopWaits := context.WithCancel(context.Background())
	reqCtx, abortReqs := context.WithCancel(context.Background())
	r := &runReporter{
		base: base, root: rootID, logDir: logDir,
		open: []string{rootID}, seen: map[string]bool{rootID: true},
		stopWaits: stopWaits, abortReqs: abortReqs, waitCtx: waitCtx, reqCtx: reqCtx,
	}
	r.point = func(ctx context.Context) (string, error) {
		tok, err := point(ctx)
		if err != nil {
			return "", &pointFailure{err}
		}
		return tok, nil
	}
	r.drain = func(reqCtx, waitCtx context.Context, runID, ledgerPath string, retries int) (int, bool, error) {
		return drainReportWith(reqCtx, waitCtx, r.base, r.point, runID, ledgerPath, retries)
	}
	return r
}

// startRunReporter begins draining a single run's ledger on a cadence; more
// run ids join through add. Call finish exactly once when the run has ended.
func startRunReporter(base string, point func(context.Context) (string, error), runID, logDir string) *runReporter {
	r := newTreeReporter(base, point, runID, logDir)
	r.start()
	return r
}

func (r *runReporter) start() {
	r.wg.Add(1)
	go r.loop(r.reqCtx, r.waitCtx)
}

// add joins a run id to the tree being reported. It is safe to call from any
// goroutine, never blocks on a drain, and ignores an id that is malformed or
// already known.
func (r *runReporter) add(runID string) {
	if !localRunID.MatchString(runID) {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.seen[runID] {
		return
	}
	r.seen[runID] = true
	r.open = append(r.open, runID)
}

func (r *runReporter) ledgerOf(id string) string { return filepath.Join(r.logDir, id+".jsonl") }

func (r *runReporter) snapshot(withDropped bool) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	ids := append([]string(nil), r.open...)
	if withDropped {
		ids = append(ids, r.dropped...)
	}
	return ids
}

// settle takes id out of the open and dropped sets. A live pass that gave up
// on the id parks it in dropped; an id the control plane closed is gone for
// good and is never drained again.
func (r *runReporter) settle(id string, park bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.open = slices.DeleteFunc(r.open, func(o string) bool { return o == id })
	r.dropped = slices.DeleteFunc(r.dropped, func(o string) bool { return o == id })
	if park {
		r.dropped = append(r.dropped, id)
	}
}

// passResult is what a pass could not finish: abort is the error that cut it
// short (every id still pending), drop the first definite answer that left an
// id unreported.
type passResult struct{ abort, drop error }

func (p passResult) aborted() bool { return p.abort != nil }

// pass drains the pending ids once and reports what it could not finish. A
// ledger not created yet is skipped and stays pending. A transport failure, a
// rejected or unresolvable point credential, or an ended context abandons the
// pass with every id still pending, to be retried next tick. A definite answer
// about one run leaves its siblings reporting: a live pass parks the id, and
// the final pass (final=true), which also retries the parked ids once, records
// it. An id the control plane closed is never drained again.
func (r *runReporter) pass(reqCtx, waitCtx context.Context, retries int, final bool) (res passResult) {
	for _, id := range r.snapshot(final) {
		if err := waitCtx.Err(); err != nil {
			res.abort = err
			return res
		}
		_, closed, err := r.drain(reqCtx, waitCtx, id, r.ledgerOf(id), retries)
		switch {
		case err == nil:
			if closed || final {
				r.settle(id, false)
			}
		case errors.As(err, new(*pointFailure)):
			res.abort = err
			return res
		case errors.Is(err, fs.ErrNotExist):
		case waitCtx.Err() != nil || retryableReport(waitCtx, err) || errors.Is(err, apiclient.ErrUnauthorized):
			res.abort = err
			return res
		default:
			if res.drop == nil {
				res.drop = err
			}
			if !final {
				r.settle(id, true)
			}
		}
	}
	return res
}

func (r *runReporter) loop(reqCtx, waitCtx context.Context) {
	defer r.wg.Done()
	t := time.NewTicker(reportInterval)
	defer t.Stop()
	for {
		select {
		case <-waitCtx.Done():
			return
		case <-t.C:
		}
		// A tick that was already buffered when the stop arrived must not
		// start another pass.
		if waitCtx.Err() != nil {
			return
		}
		r.pass(reqCtx, waitCtx, reportMaxRetries, false)
	}
}

// anyLedger reports whether any pending id has a ledger on disk.
func (r *runReporter) anyLedger() bool {
	for _, id := range r.snapshot(true) {
		if _, err := os.Stat(r.ledgerOf(id)); err == nil {
			return true
		}
	}
	return false
}

// finish stops the background drain's ticker and pauses, lets any request it
// has in flight complete, then makes one bounded final pass over every id not yet closed
// (those a live pass gave up on included); the bound covers the whole pass, not each id. If the tree could not be
// fully reported it prints one warning naming the recovery command to stderr.
func (r *runReporter) finish(stderr io.Writer) {
	// A tree that wrote no ledger has nothing to report.
	if !r.anyLedger() {
		r.stopWaits()
		r.wg.Wait()
		r.abortReqs()
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), reportFinalTimeout)
	defer cancel()
	// The notice covers the whole exit delay, the wait for a request already
	// in flight included.
	noticed := make(chan struct{})
	stopNotice := make(chan struct{})
	go func() {
		defer close(noticed)
		select {
		case <-time.After(reportNoticeAfter):
			_, _ = fmt.Fprintf(stderr, "run %s: reporting its ledger to the control plane...\n", r.root)
		case <-stopNotice:
		}
	}()
	r.stopWaits()
	done := make(chan struct{})
	go func() { r.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
		r.abortReqs()
		<-done
	}
	defer r.abortReqs()

	res := r.pass(ctx, ctx, reportFinalRetries, true)
	close(stopNotice)
	<-noticed
	if cause := cmpOr(res.abort, res.drop); cause != nil {
		_, _ = fmt.Fprintf(stderr, "run %s: WARN: its ledger could not be fully reported to the control plane (%s); run `agenthof point report %s` to send the rest\n", r.root, reportReason(cause), r.root)
	}
}

// cmpOr returns the first non-nil error.
func cmpOr(errs ...error) error {
	for _, e := range errs {
		if e != nil {
			return e
		}
	}
	return nil
}
