package serve

import (
	"context"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/agenthof/agenthof/internal/apiclient"
	"github.com/agenthof/agenthof/internal/engine"
	"github.com/agenthof/agenthof/internal/identity"
	"github.com/agenthof/agenthof/internal/ledger"
)

// runState is one hosted run as the table knows it. status is
// apiclient.StatusRunning until the goroutine finishes, then the engine's
// Result.Status; while a consent request is outstanding it is
// apiclient.StatusApprovalRequired and pending holds the request.
type runState struct {
	id       string
	status   string
	reason   string
	started  time.Time
	finished time.Time
	result   engine.Result
	cancel   context.CancelFunc
	// invoker is who started the run (the verified identity at POST); the
	// per-invoker cap on paused runs is counted against it.
	invoker identity.Invoker
	pending *pendingApproval
	// answerSHA is the served leaf's answer artifact digest, set by the ask
	// orchestration only when a leaf actually answered. It is deliberately
	// not on wire(): the body travels only on the invoker-scoped /answer.
	answerSHA string
}

// pendingApproval is the one outstanding consent request of a paused run.
// resolve is buffered(1): the arbiter sends the decision under the table
// lock and must never block on a receiver that has already left.
type pendingApproval struct {
	requestID, subject, reason string
	resolve                    chan decision
}

// decision is how a consent request was resolved. approver is set only when
// an identity actually decided: a resume, or the run's own invoker cancelling
// it while paused. A timeout, a shutdown and a no-consent denial name none.
type decision struct {
	granted  bool
	mode     string
	approver *identity.Invoker
}

// Decision modes the serve side records on approval_resolved.
const (
	ModeResume    = "resume"
	ModeTimeout   = "timeout"
	ModeCancelled = "cancelled"
	// ModeNoConsent is a recorded denial no identity decided and no timer
	// fired: nobody was there to ask (the per-invoker cap).
	ModeNoConsent = "no_consent"
)

func (st runState) wire() apiclient.RunStatus {
	out := apiclient.RunStatus{RunID: st.id, Status: st.status, Reason: st.reason, Started: st.started}
	if !st.finished.IsZero() {
		f := st.finished
		out.Finished = &f
	}
	if st.status == "succeeded" {
		out.OutputSHA, out.OutputPreview = st.result.OutputSHA, st.result.OutputPreview
	}
	if st.status == apiclient.StatusApprovalRequired && st.pending != nil {
		out.Pending = &apiclient.PendingApproval{Subject: st.pending.subject, Reason: st.pending.reason, RequestID: st.pending.requestID}
	}
	return out
}

// runTable is the status source for runs this process hosts. It never
// evicts (a reserved limit for a long-lived server).
type runTable struct {
	mu sync.Mutex
	m  map[string]*runState
}

func newRunTable() *runTable { return &runTable{m: map[string]*runState{}} }

// mint picks a fresh run id and inserts it as running, all under the lock,
// so two concurrent POSTs can never share one. An id already in the table
// or already on disk under logDir is skipped; the on-disk check is a cheap
// pre-check — the exclusive create inside the engine is what closes the
// cross-process race, and a loss there surfaces as the run's outcome.
func (t *runTable) mint(logDir string, inv identity.Invoker, cancel context.CancelFunc, now time.Time) (string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for range 3 {
		id := engine.NewRunID()
		if !t.fresh(logDir, id) {
			continue
		}
		t.m[id] = &runState{id: id, status: apiclient.StatusRunning, started: now, cancel: cancel, invoker: inv}
		return id, nil
	}
	return "", errors.New("could not mint a fresh run id")
}

// fresh reports whether id is unknown to the table AND has no log under
// logDir. Called with the lock held.
func (t *runTable) fresh(logDir, id string) bool {
	if _, dup := t.m[id]; dup {
		return false
	}
	_, err := os.Stat(filepath.Join(logDir, id+".jsonl"))
	return err != nil
}

func (t *runTable) get(id string) (runState, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	st, ok := t.m[id]
	if !ok {
		return runState{}, false
	}
	return *st, true
}

// setAnswer records the digest of the answer a served leaf produced for run id.
func (t *runTable) setAnswer(id, sha string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if st, ok := t.m[id]; ok {
		st.answerSHA = sha
	}
}

func (t *runTable) finish(id string, res engine.Result, reason string, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if st, ok := t.m[id]; ok {
		st.status, st.reason, st.result, st.finished = res.Status, reason, res, now
		if st.pending != nil {
			// Defensive: a waiter still parked on this request must get an
			// answer, never block. The channel is buffered(1) and, with the
			// request still pending, empty, so this send cannot block.
			st.pending.resolve <- decision{mode: ModeCancelled}
			st.pending = nil
		}
	}
}

// pause is the arbiter's entry: it parks run id on p (status
// approval_required) unless the run's invoker already has maxPending paused runs,
// in which case it reports false and the caller records a denial without
// pausing. A run that is not running (finished, unknown, or already paused)
// is never paused.
func (t *runTable) pause(id string, p *pendingApproval, maxPending int) (ok bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	st, found := t.m[id]
	if !found || st.status != apiclient.StatusRunning {
		return false
	}
	paused := 0
	for _, o := range t.m {
		if o.status == apiclient.StatusApprovalRequired && o.invoker.Subject == st.invoker.Subject && o.invoker.Issuer == st.invoker.Issuer {
			paused++
		}
	}
	if paused >= maxPending {
		return false
	}
	st.status, st.pending = apiclient.StatusApprovalRequired, p
	return true
}

// resolveLocked is the one place a paused run is resolved back to running: it
// sends d on the buffered channel (never blocks: sent at most once, since
// pending is cleared with it), clears the request and sets status running.
// The caller holds the table lock and has checked st is paused on a pending.
// finish drains a still-parked waiter separately on teardown (it must keep
// the terminal status, which this would overwrite).
func resolveLocked(st *runState, d decision) {
	st.pending.resolve <- d
	st.pending = nil
	st.status = apiclient.StatusRunning
}

// resolvePending is the arbiter's consumer for resume, the timer and a
// context cancel (an invoker's paused-cancel consumes through cancelRun, via
// the same resolveLocked, under the same lock), so exactly one wins. It
// succeeds exactly once for a matching run id and request id — sending d on the buffered channel,
// clearing the request and returning the run to running — and reports false
// for every later or non-matching call, so two resolvers can never both win.
func (t *runTable) resolvePending(id, requestID string, d decision) (accepted bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	st, found := t.m[id]
	if !found || st.status != apiclient.StatusApprovalRequired || st.pending == nil || st.pending.requestID != requestID {
		return false
	}
	resolveLocked(st, d)
	return true
}

// cancelOutcome is how a cancel request resolved.
type cancelOutcome int

const (
	cancelNotFound     cancelOutcome = iota // not hosted here
	cancelNotActive                         // already over
	cancelDone                              // cancelled (running), or denied-and-cancelled (paused, by its invoker)
	cancelForbidden                         // paused, and the caller is not the run's invoker: nothing happened
	cancelInconsistent                      // paused with no pending request (a defect): refused, nothing happened
)

// cancelRun cancels an active run. A running run is cancelled for any
// authenticated caller. A run paused on an approval is the run's invoker's
// to cancel alone (same Subject and Issuer): their cancel is resolved through
// the same arbiter as resume and timeout, as a denial attributed to them, so
// it wins or loses exactly once against those; anyone else gets
// cancelForbidden and NOTHING is consumed or cancelled. The paused check, the
// identity compare and the resolve share one critical section, so a run that
// pauses mid-request can never be cancelled unattributed.
func (t *runTable) cancelRun(id string, inv identity.Invoker) (st runState, out cancelOutcome) {
	t.mu.Lock()
	defer t.mu.Unlock()
	p, ok := t.m[id]
	if !ok {
		return runState{}, cancelNotFound
	}
	if !apiclient.Active(p.status) {
		return *p, cancelNotActive
	}
	if p.status == apiclient.StatusApprovalRequired {
		if p.invoker.Subject != inv.Subject || p.invoker.Issuer != inv.Issuer {
			return *p, cancelForbidden
		}
		if p.pending == nil {
			// Paused without a request is a defect; fail closed rather than
			// fall through to an any-invoker cancel.
			return *p, cancelInconsistent
		}
		resolveLocked(p, decision{mode: ModeCancelled, approver: &inv})
	}
	// Cancelling a run that is not paused. If a resume or the timer already
	// won the arbiter, the cancel is still accepted (202) through this path:
	// there is one resolve and nothing unauthorized. A non-invoker cancel
	// that lands just before the run pauses is likewise a legitimate 202; it
	// pre-empts the pause with a cancelled denial that has no approver. The
	// run was not paused when asked, so this is not a gate bypass.
	p.cancel()
	return *p, cancelDone
}

func (t *runTable) snapshot() []runState {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]runState, 0, len(t.m))
	for _, id := range slices.Sorted(maps.Keys(t.m)) {
		out = append(out, *t.m[id])
	}
	return out
}

// readLedger is engine.ReadLog with the verdict classified: torn/broken
// still return the prefix (ok=true); a missing file is (ok=false, nil);
// any other open/IO failure is the error.
func readLedger(logDir, id string) (events []engine.Event, head ledger.Head, verr error, ok bool, err error) {
	events, head, verr = engine.ReadLog(logDir, id)
	if verr == nil {
		return events, head, nil, true, nil
	}
	var te *ledger.TornError
	var be *ledger.ChainBrokenError
	if errors.As(verr, &te) || errors.As(verr, &be) {
		return events, head, verr, true, nil
	}
	if errors.Is(verr, fs.ErrNotExist) {
		return nil, ledger.Head{}, nil, false, nil
	}
	return nil, ledger.Head{}, nil, false, verr
}

// summarizeOnDisk derives a run's status from its ledger alone — the only
// view of a run this process did not host, or hosted before a restart. No
// terminal event means StatusIncomplete. ok is false when there is no
// ledger for id at all.
func summarizeOnDisk(logDir, id string) (st apiclient.RunStatus, ok bool, err error) {
	events, _, _, ok, err := readLedger(logDir, id)
	if err != nil || !ok {
		return apiclient.RunStatus{}, ok, err
	}
	st = apiclient.RunStatus{RunID: id, Status: apiclient.StatusIncomplete}
	if len(events) == 0 {
		return st, true, nil
	}
	st.Started = events[0].Time
	var sha, preview string
	for _, e := range events {
		switch e.Type {
		case "step_succeeded":
			sha, preview = e.ArtifactSHA, e.Artifact
		case "workflow_finished":
			t := e.Time
			st.Status, st.Reason, st.Finished = e.Status, e.Reason, &t
		case "run_refused":
			t := e.Time
			st.Status, st.Reason, st.Finished = apiclient.StatusRefused, e.Reason, &t
		}
	}
	if st.Status == "succeeded" {
		st.OutputSHA, st.OutputPreview = sha, preview
	}
	return st, true, nil
}

// terminalReason reads back the reason a hosted run's ledger recorded on
// its last word — workflow_finished or run_refused — so the status view
// says why, not only what. Empty when the ledger cannot say.
func terminalReason(logDir, id string) string {
	st, ok, err := summarizeOnDisk(logDir, id)
	if err != nil || !ok {
		return ""
	}
	return st.Reason
}

func sortedKeys(m map[string]string) []string { return slices.Sorted(maps.Keys(m)) }
