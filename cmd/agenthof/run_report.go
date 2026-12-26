package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
	"sync"
	"time"
)

// reportInterval is how often a running control-plane run carries its new
// ledger lines up to the control plane. Each pass is bounded by drainReport's
// own batch caps, so the door's per-batch hold on the run's ledger stays short.
// A variable so a test can shorten it.
var reportInterval = 2 * time.Second

// reportFinalTimeout bounds the last pass after a run ends, so an unreachable
// control plane delays the run's exit by at most this long.
var reportFinalTimeout = 30 * time.Second

// runReporter streams one run's local ledger to the control plane while the
// run executes, then makes a last attempt when it ends. Reporting never
// changes the run's own outcome: a failure leaves the lines in the local
// ledger, which `agenthof point report` drains later.
type runReporter struct {
	base   string
	point  func(context.Context) (string, error)
	runID  string
	ledger string

	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// startRunReporter begins draining the run's ledger on a cadence. Call finish
// exactly once when the run has ended.
func startRunReporter(base string, point func(context.Context) (string, error), runID, logDir string) *runReporter {
	ctx, cancel := context.WithCancel(context.Background())
	r := &runReporter{base: base, point: point, runID: runID, ledger: filepath.Join(logDir, runID+".jsonl"), cancel: cancel}
	r.wg.Add(1)
	go r.loop(ctx)
	return r
}

func (r *runReporter) loop(ctx context.Context) {
	defer r.wg.Done()
	t := time.NewTicker(reportInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		_, err := drainReport(ctx, r.base, r.point, r.runID, r.ledger)
		// A definite refusal will not clear by retrying; the ledger may not
		// exist yet in the first moments of a run.
		if err != nil && ctx.Err() == nil && !retryableReport(ctx, err) && !errors.Is(err, fs.ErrNotExist) {
			return
		}
	}
}

// finish stops and awaits the background drain, then makes one bounded final
// pass. If that pass cannot complete it prints one warning naming the
// recovery command to stderr.
func (r *runReporter) finish(stderr io.Writer) {
	r.cancel()
	r.wg.Wait()
	ctx, cancel := context.WithTimeout(context.Background(), reportFinalTimeout)
	defer cancel()
	if _, err := drainReport(ctx, r.base, r.point, r.runID, r.ledger); err != nil {
		_, _ = fmt.Fprintf(stderr, "run %s: WARN: its ledger could not be fully reported to the control plane; run `agenthof point report %s` to send the rest\n", r.runID, r.runID)
	}
}
