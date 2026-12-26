package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"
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

// runReporter streams one run's local ledger to the control plane while the
// run executes, then makes a last attempt when it ends. Reporting never
// changes the run's own outcome: a failure leaves the lines in the local
// ledger, which `agenthof point report` drains later.
type runReporter struct {
	base   string
	point  func(context.Context) (string, error)
	runID  string
	ledger string

	// stopWaits ends the ticker and the pauses between requests; abortReqs
	// abandons a request in flight and is used only when one overruns the
	// final deadline. A request is never cancelled otherwise: the control
	// plane keeps committing a cancelled request, so abandoning it would race
	// the pass that follows.
	stopWaits context.CancelFunc
	abortReqs context.CancelFunc
	wg        sync.WaitGroup
}

// startRunReporter begins draining the run's ledger on a cadence. Call finish
// exactly once when the run has ended.
func startRunReporter(base string, point func(context.Context) (string, error), runID, logDir string) *runReporter {
	waitCtx, stopWaits := context.WithCancel(context.Background())
	reqCtx, abortReqs := context.WithCancel(context.Background())
	r := &runReporter{base: base, point: point, runID: runID, ledger: filepath.Join(logDir, runID+".jsonl"), stopWaits: stopWaits, abortReqs: abortReqs}
	r.wg.Add(1)
	go r.loop(reqCtx, waitCtx)
	return r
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
		_, _, err := drainReportWith(reqCtx, waitCtx, r.base, r.point, r.runID, r.ledger, reportMaxRetries)
		// A definite refusal will not clear by retrying; the ledger may not
		// exist yet in the first moments of a run.
		if err != nil && waitCtx.Err() == nil && !retryableReport(waitCtx, err) && !errors.Is(err, fs.ErrNotExist) {
			return
		}
	}
}

// finish stops the background drain's ticker and pauses, lets any request it
// has in flight complete, then makes one bounded final pass. If that pass
// cannot complete it prints one warning naming the recovery command to stderr.
func (r *runReporter) finish(stderr io.Writer) {
	// A run that failed before it wrote a ledger has nothing to report.
	if _, err := os.Stat(r.ledger); err != nil {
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
			_, _ = fmt.Fprintf(stderr, "run %s: reporting its ledger to the control plane...\n", r.runID)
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

	_, _, err := drainReportWith(ctx, ctx, r.base, r.point, r.runID, r.ledger, reportFinalRetries)
	close(stopNotice)
	<-noticed
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "run %s: WARN: its ledger could not be fully reported to the control plane (%s); run `agenthof point report %s` to send the rest\n", r.runID, reportReason(err), r.runID)
	}
}
