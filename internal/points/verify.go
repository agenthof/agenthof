package points

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"reflect"

	"github.com/agenthof/agenthof/internal/engine"
	"github.com/agenthof/agenthof/internal/ledger"
	"github.com/agenthof/agenthof/internal/origin"
)

// ErrNotVerifiable means there is no witnessed admission for the run, so there is
// nothing to verify a report against.
var ErrNotVerifiable = errors.New("points: run has no witnessed admission")

// Integrity words for a ledger read.
const (
	IntegrityIntact = "intact"
	IntegrityTorn   = "torn"
	IntegrityBroken = "broken"
)

// States of the reported ledger, judged against the witnessed admission.
const (
	// StateSilent: the control plane admitted the run and has heard nothing.
	StateSilent = "silent"
	// StateMissing: the control plane recorded receiving (or closing) a
	// ledger but holds no reported ledger for the run: evidence was lost.
	StateMissing = "missing"
	// StateIncomplete: what was reported is well-formed so far and has not
	// ended. A short or cut-off ledger reads this way, never as tampering.
	StateIncomplete = "incomplete"
	// StateFinished: well-formed through a reported workflow_finished.
	StateFinished = "finished"
	// StateRefusedRun: the point reported exactly one run_refused.
	StateRefusedRun = "run-refused"
	// StateRefused: a line broke a rule; Reported.Reason and Line say which.
	StateRefused = "refused"
	// StateFork: the held ledger disagrees with what the control plane
	// recorded receiving.
	StateFork = "fork"
	// StateBroken: the held ledger's own hash chain does not verify.
	StateBroken = "broken"
)

// Fixed-text reasons for a refused reported line.
const (
	WhyMalformed     = "line failed the strict parse"
	WhyBinding       = "binding differs from the admission"
	WhyFirstEvent    = "first event is neither workflow_started nor a lone run_refused"
	WhyConfigHash    = "workflow_started names a config hash other than the admitted one"
	WhyAfterTerminal = "line after the terminal event"
	WhyRunRefused    = "run_refused is not the first event"
	WhyNotEvent      = "line is not a run event"
)

// Receipt is one report_received record: the control plane accepted the
// point's ledger through ThroughIndex lines, whose chain head was HeadAfter.
type Receipt struct {
	ThroughIndex    int    `json:"through_index"`
	HeadAfter       string `json:"head_after"`
	Late            bool   `json:"late"`
	AfterRevocation bool   `json:"after_revocation"`
}

// Witnessed is the control plane's own account: what it admitted, received
// and refused. It is first-hand; the reported class below is not.
type Witnessed struct {
	Integrity string       `json:"integrity"`
	Admission WitnessEvent `json:"admission"`
	Receipts  []Receipt    `json:"receipts"`
	// Refusals counts the report_refused records actually present, excluding
	// the one marker record that says further refusals were withheld. It is
	// recounted from the records; the marker's own Suppressed field is a
	// best-effort figure and is not used.
	Refusals int `json:"refusals"`
	// SuppressionRecorded: the witness ledger says refusals past its bound
	// were withheld (how many is not recoverable from the records).
	SuppressionRecorded bool   `json:"suppression_recorded"`
	ChildRefusals       int    `json:"child_refusals"`
	Closed              bool   `json:"closed"`
	FinalIndex          int    `json:"final_index"`
	FinalHead           string `json:"final_head"`
	TerminalStatus      string `json:"terminal_status"`
	// Verdict and VerdictDetail are the completeness verdict over the witness
	// ledger, filled by SetWitnessVerdict (points cannot import completeness).
	Verdict       string `json:"verdict,omitempty"`
	VerdictDetail string `json:"verdict_detail,omitempty"`
}

// Reported is the point's own ledger for the run: what it said, never what
// is true. State is the verdict on its shape against the admission.
type Reported struct {
	Present   bool   `json:"present"`
	Integrity string `json:"integrity"`
	State     string `json:"state"`
	// Line (1-based) and Reason locate the first rule violation, when State
	// is StateRefused (or the strict-parse/chain failure for StateBroken).
	Line   int    `json:"line"`
	Reason string `json:"reason"`
	// Events is the verified, accepted prefix (up to the first refused line).
	Events []engine.Event `json:"events"`
	// Head is the held ledger's chain head; HeadHash and HeldLines are its
	// serialized form.
	Head      ledger.Head `json:"-"`
	HeadHash  string      `json:"head"`
	HeldLines int         `json:"held_lines"`
	// ReceivedThrough is the highest line the witness records receiving or
	// closing through (0 when none).
	ReceivedThrough int `json:"received_through"`
	// Notes carries reconciliation remarks that do not change the state.
	Notes []string `json:"notes"`
	// Completeness is the run-ledger completeness verdict over Events; the
	// caller that may import the completeness package fills it with
	// SetCompleteness (points cannot import completeness: it imports points).
	Completeness       string `json:"completeness"`
	CompletenessDetail string `json:"completeness_detail"`
}

// Result carries the two evidence classes separately. Neither is ever
// collapsed into an unqualified "ok".
type Result struct {
	Point     string    `json:"point"`
	RunID     string    `json:"run_id"`
	Witnessed Witnessed `json:"witnessed"`
	Reported  Reported  `json:"reported"`
}

// SetCompleteness records the completeness verdict of the accepted reported
// events, computed by the caller. The detail derives from the point's own
// words (step and event names), so it is cleaned to printable, bounded text
// here: it can never carry a line break or escape into a render.
func (r *Result) SetCompleteness(verdict, detail string) {
	r.Reported.Completeness, r.Reported.CompletenessDetail = origin.Clean(verdict), origin.Clean(detail)
}

// SetWitnessVerdict records the completeness verdict of the witness ledger,
// computed by the caller.
func (r *Result) SetWitnessVerdict(verdict, detail string) {
	r.Witnessed.Verdict, r.Witnessed.VerdictDetail = origin.Clean(verdict), origin.Clean(detail)
}

// VerifyReport judges the point's reported ledger for runID against the
// control plane's witnessed admission, re-derived from the two ledgers under
// root alone. The witness ledger is the trusted reference; the reported
// ledger is strict-parsed line by line and chain-verified from genesis before
// any of it is trusted. An error means there is nothing to verify against
// (no witnessed admission); every other outcome is a Result.
func VerifyReport(root, point, runID string) (Result, error) {
	res, _, err := VerifyReportEvents(root, point, runID)
	return res, err
}

// VerifyReportEvents is VerifyReport that also returns the witness events the
// result was derived from, so a caller can judge them (for example their
// completeness) from the same single read as the counts.
func VerifyReportEvents(root, point, runID string) (Result, []WitnessEvent, error) {
	res := Result{Point: point, RunID: runID}
	wevs, _, werr := ReadWitness(root, point, runID)
	res, err := verifyReportFrom(root, point, runID, res, wevs, werr)
	return res, wevs, err
}

func verifyReportFrom(root, point, runID string, res Result, wevs []WitnessEvent, werr error) (Result, error) {
	if werr != nil && !isChainErr(werr) {
		if errors.Is(werr, fs.ErrNotExist) {
			return res, fmt.Errorf("run %s at point %s: %w", runID, point, ErrNotVerifiable)
		}
		return res, werr
	}
	res.Witnessed.Integrity = integrityWord(werr)
	if len(wevs) == 0 || wevs[0].Kind != KindRunAdmitted {
		if res.Witnessed.Integrity == IntegrityBroken {
			return res, nil // witness untrusted; the reported side is not judged
		}
		return res, fmt.Errorf("run %s at point %s: witness ledger does not open with %s: %w", runID, point, KindRunAdmitted, ErrNotVerifiable)
	}
	adm := wevs[0]
	if adm.Point != point || adm.Binding.RunID != runID {
		return res, fmt.Errorf("run %s at point %s: admission names point %q run %q: %w", runID, point, adm.Point, adm.Binding.RunID, ErrNotVerifiable)
	}
	res.Witnessed.Admission = adm
	for _, e := range wevs[1:] {
		switch e.Kind {
		case KindReportReceived:
			res.Witnessed.Receipts = append(res.Witnessed.Receipts, Receipt{e.ThroughIndex, e.HeadAfter, e.Late, e.AfterRevocation})
		case KindReportRefused:
			if e.Reason == ReasonReportSuppressed {
				res.Witnessed.SuppressionRecorded = true
			} else {
				res.Witnessed.Refusals++
			}
		case KindChildRefused:
			res.Witnessed.ChildRefusals++
		case KindRunClosed:
			res.Witnessed.Closed = true
			res.Witnessed.FinalIndex, res.Witnessed.FinalHead, res.Witnessed.TerminalStatus = e.FinalIndex, e.FinalHead, e.TerminalStatus
		}
	}
	if res.Witnessed.Integrity == IntegrityBroken {
		return res, nil
	}
	if err := verifyReported(&res, adm, ReportedPath(root, point, runID)); err != nil {
		return res, err
	}
	return res, nil
}

func isChainErr(err error) bool {
	var te *ledger.TornError
	var be *ledger.ChainBrokenError
	return errors.As(err, &te) || errors.As(err, &be)
}

func integrityWord(err error) string {
	var te *ledger.TornError
	switch {
	case err == nil:
		return IntegrityIntact
	case errors.As(err, &te):
		return IntegrityTorn
	}
	return IntegrityBroken
}

// receivedThrough is the highest line the witness records receiving or
// closing through.
func receivedThrough(w Witnessed) int {
	k := 0
	for _, rc := range w.Receipts {
		k = max(k, rc.ThroughIndex)
	}
	if w.Closed {
		k = max(k, w.FinalIndex)
	}
	return k
}

func verifyReported(res *Result, adm WitnessEvent, path string) error {
	rep := &res.Reported
	rep.ReceivedThrough = receivedThrough(res.Witnessed)
	recs, head, verr := ledger.ReadVerify(path, ledger.Unlocked)
	if recs == nil && verr != nil && !isChainErr(verr) {
		if errors.Is(verr, fs.ErrNotExist) {
			// Only a witness with no receipt and no close reads silent; if the
			// control plane recorded receiving or closing, the ledger is lost.
			if len(res.Witnessed.Receipts) == 0 && !res.Witnessed.Closed {
				rep.State = StateSilent
			} else {
				rep.State = StateMissing
				rep.Reason = fmt.Sprintf("the control plane recorded receiving through line %d but holds no reported ledger", rep.ReceivedThrough)
			}
			return nil
		}
		return fmt.Errorf("reading the reported ledger: %w", verr)
	}
	rep.Present = true
	rep.Integrity = integrityWord(verr)
	rep.Head = head
	rep.HeadHash, rep.HeldLines = head.Hash, len(recs)

	// Judge the verified prefix line by line, strict parse first. The first
	// violation ends the accepted prefix.
	var events []engine.Event
	for i, r := range recs {
		line := i + 1
		if err := StrictParseReportedLine(r.Raw); err != nil {
			refuse(rep, line, WhyMalformed)
			break
		}
		var e engine.Event
		if err := json.Unmarshal(r.Raw, &e); err != nil {
			refuse(rep, line, WhyNotEvent)
			break
		}
		if why := judgeLine(adm, events, e); why != "" {
			refuse(rep, line, why)
			break
		}
		events = append(events, e)
	}
	rep.Events = events
	if rep.State == StateRefused {
		return nil
	}
	if rep.Integrity == IntegrityBroken {
		var be *ledger.ChainBrokenError
		if errors.As(verr, &be) {
			rep.Line = be.Line
		}
		rep.State, rep.Reason = StateBroken, "hash chain does not verify"
		return nil
	}
	if fork := reconcile(res, recs, head); fork != "" {
		rep.State, rep.Reason = StateFork, fork
		return nil
	}
	noteCoverage(rep)
	switch {
	case len(events) == 1 && events[0].Type == "run_refused":
		rep.State = StateRefusedRun
	case len(events) > 0 && events[len(events)-1].Type == "workflow_finished":
		rep.State = StateFinished
	default:
		rep.State = StateIncomplete
	}
	return nil
}

func refuse(rep *Reported, line int, why string) {
	rep.State, rep.Line, rep.Reason = StateRefused, line, why
}

// judgeLine applies the admission rules to e, given the accepted events
// before it. "" means accepted.
func judgeLine(adm WitnessEvent, prior []engine.Event, e engine.Event) string {
	// DeepEqual fails closed: any difference is a refusal. It relies on the
	// omitempty groups (invoker groups, parent fields) being consistent on both
	// sides, which holds because both are the same engine.Binding encoding.
	if !reflect.DeepEqual(e.Binding, adm.Binding) {
		return WhyBinding
	}
	if len(prior) == 0 {
		switch e.Type {
		case "workflow_started":
			if e.ConfigHash != adm.ConfigHash {
				return WhyConfigHash
			}
			return ""
		case "run_refused":
			return ""
		}
		return WhyFirstEvent
	}
	if last := prior[len(prior)-1]; last.Type == "workflow_finished" || last.Type == "run_refused" {
		return WhyAfterTerminal
	}
	if e.Type == "run_refused" {
		return WhyRunRefused
	}
	return ""
}

// reconcile checks the held ledger against each receipt: the ledger must
// reproduce the head the control plane recorded at every through-index it
// holds. A held ledger shorter than a receipt is not a fork (see noteCoverage). Returns
// a fork description, "" when consistent.
func reconcile(res *Result, recs []ledger.Record, head ledger.Head) string {
	heads := map[int]string{}
	for _, rc := range res.Witnessed.Receipts {
		if prev, ok := heads[rc.ThroughIndex]; ok && prev != rc.HeadAfter {
			return fmt.Sprintf("two receipts for line %d record different heads", rc.ThroughIndex)
		}
		heads[rc.ThroughIndex] = rc.HeadAfter
		k := rc.ThroughIndex
		if k > len(recs) {
			continue
		}
		var got string
		switch {
		case k == len(recs):
			got = head.Hash
		case k >= 0:
			var next struct {
				Prev string `json:"prev"`
			}
			if err := json.Unmarshal(recs[k].Raw, &next); err != nil {
				return "held ledger line unreadable"
			}
			got = next.Prev
		}
		if got != rc.HeadAfter {
			return fmt.Sprintf("held ledger differs from what was received at line %d", k)
		}
	}
	return ""
}

// noteCoverage adds the notes that keep the render honest when the held
// ledger and the receipts do not line up. Neither is tampering: a crash
// between an append and its receipt is legitimate.
func noteCoverage(rep *Reported) {
	n, k := rep.HeldLines, rep.ReceivedThrough
	switch {
	case n < k:
		rep.Notes = append(rep.Notes, fmt.Sprintf("the control plane recorded receiving through line %d but the held ledger has only %d", k, n))
	case n > k:
		rep.Notes = append(rep.Notes, fmt.Sprintf("lines %d..%d are held but no receipt covers them", k+1, n))
	}
}
