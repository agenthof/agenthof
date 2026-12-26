package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"time"

	"github.com/agenthof/agenthof/internal/apiclient"
	"github.com/agenthof/agenthof/internal/engine"
	"github.com/agenthof/agenthof/internal/ledger"
)

// reportBackoff is the first wait before retrying a report request; it doubles
// on each further attempt up to reportBackoffMax. A variable so a test can
// shorten it.
var reportBackoff = 500 * time.Millisecond

const (
	reportBackoffMax = 10 * time.Second
	// reportMaxRetries bounds the consecutive retryable failures one drain
	// tolerates before it gives up and returns the last error.
	reportMaxRetries = 5
	// reportBatchLines caps the lines in one posted batch, well under the wire
	// cap: the control plane holds the run's lock for the whole request, so a
	// shorter batch keeps a concurrent admission of a child of the same run
	// from waiting out its lock timeout.
	reportBatchLines = 250
	// reportNoAdvanceMax bounds the answers within one pass that receipt
	// nothing new (the count is not reset by progress in between) before the
	// drain concludes the cursor and the door disagree.
	reportNoAdvanceMax = 3
)

// reportBatchYield is the pause between two back-to-back batches of one pass,
// so a request waiting on the run's lock can take it. A variable so a test can
// shorten it.
var reportBatchYield = 100 * time.Millisecond

// errLedgerDisagrees marks a drain stopped because the local ledger and the
// control plane's held ledger do not agree; retrying cannot clear it.
var errLedgerDisagrees = errors.New("local ledger and control plane disagree")

// reportPointResolver builds the point-credential resolver the command uses;
// a variable so a test can supply a fixed token.
var reportPointResolver = func() func(context.Context) (string, error) {
	return pointBearer(boundedHTTPClient())
}

// localRunID is the shape of every run id the host mints; the id names a
// ledger file, so nothing else is accepted.
var localRunID = regexp.MustCompile(`^r-[0-9a-f]+$`)

// drainReport carries a run's local ledger up to the control plane's report
// door: one pass from the position the control plane holds to the end of the
// local ledger as read now. It returns how many lines were accepted.
//
// It resumes from the control plane's own cursor (held index and chain head),
// never from a local guess, and refuses to post when the local chain does not
// reproduce the head the control plane holds at that index. A retryable
// answer or a network failure is retried with bounded backoff, re-reading the
// cursor first; a refusal, a missing run or any other status stops the drain
// at once, because repeating them cannot succeed. The point authenticates with
// its own token, resolved afresh for every request.
//
// When the local ledger ends in its terminal record and the control plane has
// not closed the run, the drain posts an empty request, which the door answers
// by receipting what it holds and closing the run: a pass interrupted after
// the last line was held but before its receipt still completes.
func drainReport(ctx context.Context, base string, point func(context.Context) (string, error), runID, ledgerPath string) (int, error) {
	sent, _, err := drainReportWith(ctx, ctx, base, point, runID, ledgerPath, reportMaxRetries)
	return sent, err
}

// drainReportClosed is drainReport that also reports whether the run ended
// closed at the control plane: it was already closed when the drain looked,
// a receipt closed it, or the drain's empty closing request did. A drain that
// stops on an error before then reports false.
func drainReportClosed(ctx context.Context, base string, point func(context.Context) (string, error), runID, ledgerPath string) (sent int, closed bool, err error) {
	return drainReportWith(ctx, ctx, base, point, runID, ledgerPath, reportMaxRetries)
}

// drainReportWith is drainReport with the requests' context (reqCtx) apart
// from the context that ends the waits between them (waitCtx), and a bound on
// consecutive retryable failures. Cancelling waitCtx stops the drain at its
// next wait without abandoning a request in flight.
func drainReportWith(reqCtx, waitCtx context.Context, base string, point func(context.Context) (string, error), runID, ledgerPath string, retries int) (int, bool, error) {
	client := apiclient.New(base, "", nil)
	sent := 0
	var lastErr error
	for attempt := 0; attempt <= retries; attempt++ {
		if attempt > 0 {
			if err := sleepCtx(waitCtx, retryDelay(attempt, lastErr)); err != nil {
				return sent, false, err
			}
		}
		n, closed, err := drainOnce(reqCtx, waitCtx, client, point, runID, ledgerPath)
		sent += n
		if n > 0 {
			// Progress was made: the budget counts consecutive failures.
			attempt = 0
		}
		if err == nil {
			return sent, closed, nil
		}
		if !retryableReport(waitCtx, err) {
			return sent, false, err
		}
		lastErr = err
	}
	return sent, false, lastErr
}

// drainOnce is one pass: cursor, verify the local chain against it, post.
func drainOnce(ctx, waitCtx context.Context, client *apiclient.Client, point func(context.Context) (string, error), runID, ledgerPath string) (int, bool, error) {
	sent := 0
	for noAdvance := 0; ; {
		// The token is resolved for the cursor and again before each post, so a
		// long pass never presents one that has aged out.
		tok, err := point(ctx)
		if err != nil {
			return sent, false, err
		}
		cur, err := client.Cursor(ctx, runID, tok)
		if err != nil {
			return sent, false, err
		}
		recs, lhead, err := ledger.ReadVerify(ledgerPath, ledger.Unlocked)
		var torn *ledger.TornError
		if err != nil && !errors.As(err, &torn) {
			return sent, false, fmt.Errorf("local ledger: %w", err)
		}
		// A torn final line is a write in progress or a crash: the verified
		// prefix is sent and the rest follows once the line is complete.
		index := cur.Index
		if index > len(recs) {
			return sent, false, fmt.Errorf("%w: the control plane holds %d lines but the verified local ledger has only %d; it may hold something this point did not write", errLedgerDisagrees, index, len(recs))
		}
		if index > 0 {
			var local string
			if index == len(recs) {
				local = lhead.Hash
			} else {
				var link struct {
					Prev string `json:"prev"`
				}
				if err := json.Unmarshal(recs[index].Raw, &link); err != nil {
					return sent, false, fmt.Errorf("local ledger: line %d: %w", index+1, err)
				}
				local = link.Prev
			}
			if local != cur.Head {
				return sent, false, fmt.Errorf("%w: the local ledger does not reproduce the head the control plane holds at line %d; it holds something this point did not write", errLedgerDisagrees, index)
			}
		}
		closed := cur.Closed
		stalled := false
		first := true
		for index < len(recs) {
			if !first {
				if err := sleepCtx(waitCtx, reportBatchYield); err != nil {
					return sent, false, err
				}
			}
			first = false
			batch, lines := nextBatch(recs[index:])
			if tok, err = point(ctx); err != nil {
				return sent, false, err
			}
			rc, err := client.Ingest(ctx, runID, index+1, lines, tok)
			if err != nil {
				return sent, false, err
			}
			if rc.ThroughIndex == 0 {
				// Every posted line was already held and receipted (a request of
				// this run already in flight committed them): nothing new, not a
				// failure. Read the cursor again and carry on from there.
				stalled = true
				break
			}
			if rc.ThroughIndex < index+1 || rc.ThroughIndex > index+batch {
				return sent, false, fmt.Errorf("the control plane receipted through line %d for a request of lines %d-%d", rc.ThroughIndex, index+1, index+batch)
			}
			sent += rc.ThroughIndex - index
			index = rc.ThroughIndex
			closed = closed || rc.Closed
		}
		if stalled {
			if noAdvance++; noAdvance >= reportNoAdvanceMax {
				return sent, false, fmt.Errorf("%w: the control plane reports the posted lines already held but its cursor does not advance", errLedgerDisagrees)
			}
			continue
		}
		if index == len(recs) && !closed && endsTerminal(recs) {
			if err := closeRun(ctx, client, point, runID, len(recs)); err != nil {
				return sent, false, err
			}
			closed = true
		}
		return sent, closed, nil
	}
}

// closeRun drives the door's receipt and close for a ledger whose lines are
// all held: one request with no lines, at the index after the last, then a
// look at the cursor to confirm the run is closed.
func closeRun(ctx context.Context, client *apiclient.Client, point func(context.Context) (string, error), runID string, held int) error {
	tok, err := point(ctx)
	if err != nil {
		return err
	}
	rc, err := client.Ingest(ctx, runID, held+1, nil, tok)
	if err != nil {
		return err
	}
	if rc.Closed {
		return nil
	}
	if tok, err = point(ctx); err != nil {
		return err
	}
	cur, err := client.Cursor(ctx, runID, tok)
	if err != nil {
		return err
	}
	if !cur.Closed {
		return fmt.Errorf("%w: the control plane holds the whole ledger but has not closed the run", errLedgerDisagrees)
	}
	return nil
}

// endsTerminal reports whether the last verified local record is one the door
// treats as the end of a run: workflow_finished, or a run_refused that is the
// whole ledger.
func endsTerminal(recs []ledger.Record) bool {
	if len(recs) == 0 {
		return false
	}
	var e engine.Event
	if json.Unmarshal(recs[len(recs)-1].Raw, &e) != nil {
		return false
	}
	return e.Type == "workflow_finished" || (len(recs) == 1 && e.Type == "run_refused")
}

// nextBatch takes the leading records that fit one request under both caps
// (always at least one, so an oversize line reaches the door to be refused
// there rather than stalling the drain).
func nextBatch(recs []ledger.Record) (int, [][]byte) {
	var lines [][]byte
	size := 0
	for _, r := range recs {
		if len(lines) >= min(reportBatchLines, apiclient.MaxReportLinesPerRequest) {
			break
		}
		if len(lines) > 0 && size+len(r.Raw)+1 > apiclient.MaxReportBytesPerRequest {
			break
		}
		lines = append(lines, r.Raw)
		size += len(r.Raw) + 1
	}
	return len(lines), lines
}

// retryableReport reports whether err is worth another pass: a 503 or a
// transport failure, never a cancelled context or a definite answer.
func retryableReport(ctx context.Context, err error) bool {
	if ctx.Err() != nil {
		return false
	}
	// A ledger not created yet is no transport failure, though its errno
	// satisfies net.Error: the caller skips it and tries again on its own cadence.
	if errors.Is(err, fs.ErrNotExist) {
		return false
	}
	var re *apiclient.RetryableError
	if errors.As(err, &re) {
		return true
	}
	var se *apiclient.StatusError
	if errors.Is(err, apiclient.ErrNotFound) || errors.Is(err, apiclient.ErrReportRefused) ||
		errors.Is(err, apiclient.ErrUnauthorized) || errors.As(err, &se) {
		return false
	}
	var ne net.Error
	return errors.As(err, &ne) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF)
}

// reportReason is the short fixed class of a failed drain, for the operator's
// warning: never the error's own text, which may name a host or a path.
func reportReason(err error) string {
	var re *apiclient.RetryableError
	switch {
	case errors.Is(err, errLedgerDisagrees):
		return "local ledger and control plane disagree"
	case errors.Is(err, apiclient.ErrReportRefused), errors.Is(err, apiclient.ErrUnauthorized), errors.Is(err, apiclient.ErrNotFound):
		return "refused by the control plane"
	case errors.As(err, &re), errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return "control plane unreachable or busy"
	}
	var ne net.Error
	if errors.As(err, &ne) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
		return "control plane unreachable or busy"
	}
	return "unexpected answer"
}

func retryDelay(attempt int, last error) time.Duration {
	d := reportBackoff << (attempt - 1)
	var re *apiclient.RetryableError
	if errors.As(last, &re) && re.RetryAfter > d {
		d = re.RetryAfter
	}
	return min(d, reportBackoffMax)
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

const pointReportUsage = "point report: usage: agenthof point report <run-id> [--control-plane <url>] [--log-dir <dir>]"

// cmdPointReport is `point report <run-id>`: drain the run's local ledger to
// the control plane once, up to the end of the ledger as it is now. It is the
// same drain a run performs inline, so a run whose process already exited can
// be reported later.
func cmdPointReport(argv []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("point report", flag.ContinueOnError)
	cpFlag := fs.String("control-plane", "", "control plane base URL (env AGENTHOF_CONTROL_PLANE); needs the point credential (AGENTHOF_POINT_ISSUER, AGENTHOF_POINT_TOKEN_URL, AGENTHOF_POINT_CLIENT_ID, AGENTHOF_POINT_CLIENT_SECRET, AGENTHOF_POINT_SCOPE)")
	logDir := fs.String("log-dir", ".agenthof/runs", "run log directory")
	fs.SetOutput(stderr)
	// The run id comes first; flags may follow it.
	var runID string
	if len(argv) > 0 && len(argv[0]) > 0 && argv[0][0] != '-' {
		runID, argv = argv[0], argv[1:]
	}
	if err := fs.Parse(argv); err != nil {
		return 2
	}
	if runID == "" && fs.NArg() == 1 {
		runID = fs.Arg(0)
	} else if fs.NArg() > 0 {
		_, _ = fmt.Fprintln(stderr, pointReportUsage)
		return 2
	}
	if !localRunID.MatchString(runID) {
		_, _ = fmt.Fprintln(stderr, pointReportUsage)
		return 2
	}
	base := controlPlaneBase(*cpFlag)
	if base == "" {
		_, _ = fmt.Fprintln(stderr, "point report: needs --control-plane or AGENTHOF_CONTROL_PLANE")
		return 2
	}
	ledgerPath := filepath.Join(*logDir, runID+".jsonl")
	if _, err := os.Stat(ledgerPath); err != nil {
		_, _ = fmt.Fprintf(stderr, "point report: no local ledger for %s in %s\n", runID, *logDir)
		return 1
	}
	perRun, err := drainTree(context.Background(), base, reportPointResolver(), runID, *logDir)
	var te *treeDrainError
	if err != nil && !errors.As(err, &te) {
		_, _ = fmt.Fprintf(stderr, "point report: %v\n", err)
		return 1
	}
	if te == nil && len(perRun) == 1 {
		// A tree of one: the single-run wording, unchanged.
		_, _ = fmt.Fprintf(stdout, "reported %d line(s) of run %s to the control plane\n", perRun[runID], runID)
		return 0
	}
	if te != nil && len(te.Failures) == 1 && len(perRun) == 0 && te.Failures[0].ID == runID {
		f := te.Failures[0]
		var sb bytes.Buffer
		_, _ = fmt.Fprintf(&sb, "point report: %v (sent %d line(s) before stopping)\n", f.Err, f.Sent)
		_, _ = fmt.Fprintf(&sb, "hint: re-run `agenthof point report %s` to resume from where the control plane stopped; a refusal or a mismatch will not clear by retrying\n", runID)
		_, _ = stderr.Write(sb.Bytes())
		return 1
	}
	if te == nil && len(perRun) == 0 {
		return 0
	}
	ids := make([]string, 0, len(perRun))
	total := 0
	for id, n := range perRun {
		ids = append(ids, id)
		total += n
	}
	sort.Slice(ids, func(i, j int) bool {
		if ids[i] == runID || ids[j] == runID {
			return ids[i] == runID
		}
		return ids[i] < ids[j]
	})
	for _, id := range ids {
		_, _ = fmt.Fprintf(stdout, "reported %d line(s) of run %s to the control plane\n", perRun[id], id)
	}
	_, _ = fmt.Fprintf(stdout, "reported %d line(s) across %d run(s) of the tree under %s\n", total, len(perRun), runID)
	if te == nil {
		return 0
	}
	var sb bytes.Buffer
	for _, f := range te.Failures {
		_, _ = fmt.Fprintf(&sb, "point report: run %s: %v (sent %d line(s) before stopping)\n", f.ID, f.Err, f.Sent)
	}
	if te.Aborted {
		_, _ = fmt.Fprintf(&sb, "point report: stopped early; the runs after the failure were not attempted\n")
	}
	_, _ = fmt.Fprintf(&sb, "hint: re-run `agenthof point report %s` to resume from where the control plane stopped; a refusal or a mismatch will not clear by retrying\n", runID)
	_, _ = stderr.Write(sb.Bytes())
	return 1
}

// treeFailure is one run of a tree whose drain stopped on an error.
type treeFailure struct {
	ID   string
	Sent int
	Err  error
}

// treeDrainError is drainTree's error for a tree some of whose runs did not
// drain. Aborted is set when the drain stopped at an unreachable control
// plane (or a failed credential) and the remaining runs were not attempted.
type treeDrainError struct {
	Failures []treeFailure
	Aborted  bool
}

func (e *treeDrainError) Error() string {
	return fmt.Sprintf("%d run(s) of the tree did not drain", len(e.Failures))
}

// drainTree reports every run under rootID (the root first, then its
// descendants, as treeRunIDs resolves them) from logDir to the control plane,
// and returns the lines accepted per reported run id. A run named by the tree
// whose ledger is not on disk, or vanishes before it is drained, is skipped.
// An unreachable control plane or a
// failed credential aborts the whole drain (re-running recovers, resuming from
// the control plane's cursor); a definite answer for one run is recorded and
// the next run is drained. Either is returned as a *treeDrainError.
func drainTree(ctx context.Context, base string, point func(context.Context) (string, error), rootID, logDir string) (map[string]int, error) {
	ids, err := treeRunIDs(logDir, rootID)
	if err != nil {
		return nil, err
	}
	credErr := false
	wrapped := func(c context.Context) (string, error) {
		tok, err := point(c)
		if err != nil {
			credErr = true
		}
		return tok, err
	}
	perRun := map[string]int{}
	var te treeDrainError
	for _, id := range ids {
		path := filepath.Join(logDir, id+".jsonl")
		if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		credErr = false
		n, err := drainReport(ctx, base, wrapped, id, path)
		if err == nil {
			perRun[id] = n
			continue
		}
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		te.Failures = append(te.Failures, treeFailure{ID: id, Sent: n, Err: err})
		if credErr || retryableReport(ctx, err) || errors.Is(err, apiclient.ErrUnauthorized) || ctx.Err() != nil {
			te.Aborted = true
			break
		}
	}
	if len(te.Failures) > 0 {
		return perRun, &te
	}
	return perRun, nil
}
