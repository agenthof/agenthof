package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/agenthof/agenthof/internal/anchor"
	"github.com/agenthof/agenthof/internal/control"
	"github.com/agenthof/agenthof/internal/ledger"
	"github.com/agenthof/agenthof/internal/points"
	"github.com/agenthof/agenthof/internal/sidecar"
)

// runAnchorOpts is the run-anchoring forms' flags: --log-dir for both, then
// either --run (runID) or --pending (with its --limit).
type runAnchorOpts struct {
	logDir  string
	runID   string // --run
	pending bool   // --pending
	limit   int    // --limit, default 50
}

// runAnchorOutcome is what anchoring one run came to. The first and the last
// four say what reached disk; the four marked PASS-FATAL say a sweep must stop.
type runAnchorOutcome int

const (
	runAnchored        runAnchorOutcome = iota // sidecar written, control record landed
	runNotAnchorable                           // unterminated / torn / broken / pruned mid-pass: nothing written, nothing recorded
	runSubmitFailed                            // per-entry rejection: the log ANSWERED and refused THIS head; anchor error recorded; the sweep goes on, unless the same refusal repeats (see anchorPending)
	runTransportFailed                         // PASS-FATAL: the log did not answer; anchor error recorded; the sweep stops here
	runBackendFailed                           // PASS-FATAL: the backend could not be built or its credential not resolved — it recurs identically for every run; anchor error recorded; the sweep stops here
	runProofNotWritten                         // PASS-FATAL: anchored at the log, sidecar write failed — a directory-level fault that recurs for every run, each attempt after the log's permanent Submit; error recorded; the sweep stops here
	runNotRecorded                             // PASS-FATAL: anchored, sidecar written, control Append failed — the run is never a candidate again, and a ledger that cannot take one record cannot take the next; the sweep stops here
)

// classifySubmitFault says whether a Submit failure is the log refusing this
// head (runSubmitFailed — the next run may well succeed) or a fault that every
// later run would meet identically (a log that does not answer, a credential
// the broker could not resolve), which a sweep must stop on rather than record
// once per run.
func classifySubmitFault(err error) runAnchorOutcome {
	var tr *anchor.Transport
	var ce *anchorCredentialError
	switch {
	case errors.As(err, &tr):
		return runTransportFailed
	case errors.As(err, &ce):
		return runBackendFailed
	}
	return runSubmitFailed
}

// recordFault appends one anchor error record naming what was tried and
// returns the head it produced; an append failure is printed and yields the
// zero head (no record landed, so no head line may claim one). The recorded
// reason names files relative to the control root and reasonPaths' directory
// (the proof write's path), never the host layout.
func (s *anchorSession) recordFault(code string, err error, tried *control.Anchor, reason reasonPaths) ledger.Head {
	roots := rootsFor(s.controlLog, "", reason.dir, "")
	head, appendErr := s.record("error", &control.Reason{Code: code, Message: roots.recordedReason(err)}, tried)
	if appendErr != nil {
		_, _ = fmt.Fprintln(s.out, appendErr)
		return ledger.Head{}
	}
	return head
}

// reasonPaths names the directory that a run's failure lines and recorded
// fault reasons are written relative to: the one place a reader of the
// control ledger is told a run lives, never the host layout around it.
type reasonPaths struct {
	dir string
}

// anchorRun anchors a run held flat in logDir: its ledger is <id>.jsonl and
// its proof sits beside it. See anchorLedger for the body.
func (s *anchorSession) anchorRun(logDir, id string) (outcome runAnchorOutcome, shipped []string, head ledger.Head, submitFault string) {
	return s.anchorLedger(filepath.Join(logDir, id+".jsonl"), sidecar.Path(logDir, id), id, reasonPaths{dir: logDir})
}

// anchorLedger is the per-run body, steps 7–10: read the finished run's ledger,
// submit its final head, write the proof beside it, record the run-scoped
// success. It prints the per-run failure lines itself and returns the lines to
// ship on success; head is the control head of the record it appended (the
// success or the error), zero when none landed. The caller holds the
// run-anchoring lock.
//
// submitFault is the Submit error's message when outcome is runSubmitFailed,
// empty otherwise; the sweep compares it across runs to recognize a systemic
// refusal the log answers identically for every head.
func (s *anchorSession) anchorLedger(ledgerPath, proofPath, id string, reason reasonPaths) (outcome runAnchorOutcome, shipped []string, head ledger.Head, submitFault string) {
	out, in := s.out, s.in

	// 7. The run's head. A run ledger has one writer and no repair: only a
	// whole chain that ends at its final event is anchorable.
	chain, runHead, err := ledger.ReadVerify(ledgerPath, ledger.Unlocked)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		_, _ = fmt.Fprintf(out, "audit anchor: no run %s under %s\n", id, reason.dir)
		return runNotAnchorable, nil, ledger.Head{}, ""
	case err != nil:
		_, _ = fmt.Fprintf(out, "audit anchor: run %s: %v; a run ledger has no repair — not anchorable\n", id, err)
		return runNotAnchorable, nil, ledger.Head{}, ""
	case !sidecar.FinalEvent(chain):
		_, _ = fmt.Fprintf(out, "audit anchor: run %s has no final event; still running or tail lost — not anchorable\n", id)
		return runNotAnchorable, nil, ledger.Head{}, ""
	}
	covered := anchor.Head{Seq: runHead.Count, Hash: runHead.Hash}
	tried := &control.Anchor{RunID: id, Seq: covered.Seq, Hash: covered.Hash, Kind: "tlog", BackendKind: in.AnchorBackend.Kind, Backend: strings.TrimSuffix(in.AnchorBackend.URL, "/")}

	// 8. Network happens only from here.
	be, err := newAnchorBackend(backendSpec{Kind: in.AnchorBackend.Kind, URL: in.AnchorBackend.URL, Key: s.pub, Credential: in.AnchorBackend.Credential})
	if err != nil {
		_, _ = fmt.Fprintf(out, "audit anchor: run %s: %v\n", id, err)
		return runBackendFailed, nil, s.recordFault(control.CodeAnchorFailed, err, tried, reason), ""
	}
	tried.BackendKind = be.Kind()
	ctx, cancel := context.WithTimeout(context.Background(), s.timeout)
	rcpt, err := be.Submit(ctx, covered)
	cancel()
	if err != nil {
		_, _ = fmt.Fprintf(out, "audit anchor: run %s: %v\n", id, err)
		outcome := classifySubmitFault(err)
		fault := ""
		if outcome == runSubmitFailed {
			fault = err.Error() // the sweep compares this only for runSubmitFailed
		}
		return outcome, nil, s.recordFault(control.CodeAnchorFailed, err, tried, reason), fault
	}

	// 9. The proof beside the run, written atomically.
	rec := sidecar.Record{
		Time: time.Now().UTC(), RunID: id, Seq: covered.Seq, Hash: covered.Hash, Kind: "tlog",
		BackendKind: be.Kind(), Backend: rcpt.Backend, Ref: rcpt.Ref, Proof: rcpt.Proof, BackendKeyID: rcpt.BackendKeyID,
		AnchoredBy: sidecar.Actor{Subject: s.inv.Subject, Issuer: s.inv.Issuer, Method: s.inv.Method},
	}
	if err := sidecar.Append(proofPath, id, rec); err != nil {
		_, _ = fmt.Fprintf(out, "audit anchor: run %s: anchored at %s but the run's proof could NOT be written beside it: %v\n", id, rcpt.Ref, err)
		tried.Ref = rcpt.Ref // the log's entry exists whatever became of the local copy
		return runProofNotWritten, nil, s.recordFault(control.CodeIOError, err, tried, reason), ""
	}

	// 10. The governance record: run-scoped, and without the proof — that
	// lives beside the run.
	payload := &control.Anchor{RunID: id, Seq: covered.Seq, Hash: covered.Hash, Kind: "tlog", BackendKind: be.Kind(), Backend: rcpt.Backend, Ref: rcpt.Ref, BackendKeyID: rcpt.BackendKeyID}
	recorded, err := s.record("success", nil, payload)
	if err != nil {
		_, _ = fmt.Fprintf(out, "audit anchor: anchored run %s and its proof is beside the receipt, but the control ledger did NOT record it: %v\n", id, err)
		return runNotRecorded, nil, ledger.Head{}, ""
	}
	logLine, indexLine := receiptLines(rcpt, s.keyMode)
	return runAnchored, []string{
		fmt.Sprintf("anchored run %s: events=%d sha256=%s", id, covered.Seq, covered.Hash),
		logLine,
		indexLine,
	}, recorded, ""
}

// anchorPointRun anchors one point run's reported ledger, once the control
// plane has closed it with a head the reported ledger still has. The witness
// ledger's lock — the one Ingest holds — is taken for the pass over the run, so
// no report can land between the check and the proof; a run whose witness is
// busy or no longer anchorable is skipped and left for the next pass.
func (s *anchorSession) anchorPointRun(ref points.RunRef) (outcome runAnchorOutcome, shipped []string, submitFault string) {
	root := filepath.Dir(s.controlLog)
	w, err := points.OpenWitnessExisting(root, ref.Point, ref.RunID)
	if err != nil {
		_, _ = fmt.Fprintf(s.out, "audit anchor: run %s at point %s: %v; not anchorable now\n", ref.RunID, ref.Point, err)
		return runNotAnchorable, nil, ""
	}
	defer func() { _ = w.Close() }()
	ledgerPath, proofPath, ok, why := points.Anchorable(root, ref.Point, ref.RunID)
	if !ok {
		_, _ = fmt.Fprintf(s.out, "audit anchor: run %s at point %s: %s; not anchorable\n", ref.RunID, ref.Point, why)
		return runNotAnchorable, nil, ""
	}
	// Another sweep may have filed this run's head since the candidate list was
	// read; its lock is on a different log directory, but the witness lock held
	// here is common to both. A proof already there is not filed again.
	if _, err := os.Lstat(proofPath); err == nil {
		return runNotAnchorable, nil, ""
	}
	outcome, shipped, _, submitFault = s.anchorLedger(ledgerPath, proofPath, ref.RunID, reasonPaths{dir: points.PointDir(root, ref.Point)})
	if outcome == runAnchored && len(shipped) > 0 {
		// A point run has two ledgers; the anchor covers the reported one.
		shipped[0] = strings.Replace(shipped[0], "anchored run "+ref.RunID, "anchored reported ledger of run "+ref.RunID+" at point "+ref.Point, 1)
	}
	return outcome, shipped, submitFault
}

// anchorRuns is the run-anchoring forms after the shared preamble: the
// run-anchoring lock (step 6), then the body, then the shipped lines.
func (s *anchorSession) anchorRuns(o runAnchorOpts) int {
	// Both forms serialize on one host-level lock, taken after the
	// authorization read (installed.lock is released by now) and held through
	// the last control Append, so overlapping passes cannot file one head twice.
	unlock, err := ledger.LockFile(sidecar.LockPath(o.logDir))
	if err != nil {
		if errors.Is(err, ledger.ErrLockHeld) {
			_, _ = fmt.Fprintf(s.out, "audit anchor: another agenthof process is anchoring runs under %s; retry\n", o.logDir)
			return 1
		}
		_, _ = fmt.Fprintf(s.out, "audit anchor: %v\n", err)
		return 1
	}
	defer unlock()

	if o.pending {
		return s.anchorPending(o.logDir, o.limit)
	}
	outcome, shipped, head, _ := s.anchorRun(o.logDir, o.runID)
	if outcome == runAnchored {
		return s.finish(shipped, head, 0)
	}
	if head.Count > 0 { // an error record landed: the head line is still true
		return s.finish(nil, head, 1)
	}
	return 1
}

// anchorPending is the sweep, run under the run-anchoring lock: every run
// under logDir that has no sidecar yet is a candidate, taken in name order
// and filed through anchorRun, and then every closed point run beside the
// control ledger that has no proof yet, filed through anchorPointRun, so each
// run is filed once — a run with a sidecar or proof is never a candidate
// again, whatever the cron's interval.
//
//   - runAnchored is counted and its lines are printed as they land;
//   - runNotAnchorable (unterminated, torn, gone) is reported by the body,
//     counted as skipped and does NOT count against limit: a run that is still
//     running must not eat the pass's budget;
//   - runSubmitFailed is a failure that counts against limit; the pass goes on
//     to the next run (it lands no sidecar, so the run is retried next pass) —
//     unless the log answers the same refusal twice running, which means it is
//     refusing every head, not this one, so the pass stops as a systemic fault
//     does, costing two error records rather than one per candidate;
//   - runTransportFailed, runBackendFailed, runProofNotWritten and
//     runNotRecorded are failures every later run would meet identically — a
//     log that does not answer, a backend that cannot be built, a log
//     directory that cannot take a sidecar, a control ledger that cannot take
//     a record — so the pass stops there and leaves the rest for the next one:
//     an outage costs one error record, not one per run, and a full disk does
//     not cost one permanent public log entry per run. A run that was anchored
//     but not recorded already has its sidecar and is not retried; the
//     unattempted ones have none, and are picked up once the fault heals;
//
// remaining is the candidates not attempted. Exit 0 iff nothing failed, which
// includes an empty pass and a pass cut short by limit (the next tick
// continues); a pass stopped by a pass-fatal fault exits 1.
func (s *anchorSession) anchorPending(logDir string, limit int) int {
	out := s.out
	ctlInfo, err := statControlLog(s.controlLog)
	if err != nil {
		_, _ = fmt.Fprintf(out, "audit anchor: control log %s: %v\n", s.controlLog, err)
		return 1
	}
	candidates, err := sidecar.Candidates(logDir, ctlInfo)
	if err != nil {
		_, _ = fmt.Fprintf(out, "audit anchor: %v\n", err)
		return 1
	}

	// The points namespace beside the control ledger follows the flat log
	// directory under the same limit, so a flat directory that yields as many
	// candidates as the limit allows delays the point runs to a later pass.
	refs, perr := points.AnchorCandidates(filepath.Dir(s.controlLog))
	if perr != nil {
		_, _ = fmt.Fprintf(out, "audit anchor: points: %v\n", perr)
		return 1
	}
	var pointRuns []points.RunRef
	for _, r := range refs {
		if sidecar.RunIDRE.MatchString(r.RunID) { // the shape every anchor record and reader requires
			pointRuns = append(pointRuns, r)
		}
	}
	total := len(candidates) + len(pointRuns)

	anchored, skipped, failed, attempts, handled := 0, 0, 0, 0, 0
	prevSubmitFault := ""
	for i := 0; i < total; i++ {
		if attempts >= limit {
			break
		}
		handled++
		var (
			outcome     runAnchorOutcome
			shipped     []string
			submitFault string
		)
		if i < len(candidates) {
			outcome, shipped, _, submitFault = s.anchorRun(logDir, candidates[i])
		} else {
			outcome, shipped, submitFault = s.anchorPointRun(pointRuns[i-len(candidates)])
		}
		switch outcome {
		case runAnchored:
			anchored++
			attempts++
			for _, l := range shipped {
				_, _ = fmt.Fprintln(out, l)
			}
			prevSubmitFault = "" // a success breaks any run of identical refusals
		case runNotAnchorable:
			skipped++
		default:
			failed++
			attempts++
		}
		if outcome == runTransportFailed || outcome == runBackendFailed || outcome == runProofNotWritten || outcome == runNotRecorded {
			break
		}
		// A log that answers the same refusal twice running is refusing every
		// head, not this one; stop so the systemic fault costs two error
		// records, not one per run. A skip between does not reset the run — no
		// head was offered — so the comparison still holds across it.
		if outcome == runSubmitFailed {
			if submitFault != "" && submitFault == prevSubmitFault {
				_, _ = fmt.Fprintf(out, "audit anchor: same refusal twice running (%s); stopping the sweep\n", submitFault)
				break
			}
			prevSubmitFault = submitFault
		}
	}
	remaining := total - handled
	_, _ = fmt.Fprintf(out, "pending: %d anchored, %d skipped (not anchorable), %d remaining\n", anchored, skipped, remaining)

	// The head is read once, after the last append, even when this pass
	// appended nothing: the line every control writer ends on.
	v, err := control.Read(s.controlLog, ledger.Locked)
	if err != nil {
		_, _ = fmt.Fprintf(out, "audit anchor: %v\n", err)
		return 1
	}
	code := 0
	if failed > 0 {
		code = 1
	}
	return s.finish(nil, v.Head, code)
}
