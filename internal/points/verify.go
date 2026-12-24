package points

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"reflect"

	"github.com/agenthof/agenthof/internal/engine"
	"github.com/agenthof/agenthof/internal/ledger"
)

// ErrNotVerifiable: there is no witnessed admission for the run, so there is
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
	ThroughIndex    int
	HeadAfter       string
	Late            bool
	AfterRevocation bool
}

// Witnessed is the control plane's own account: what it admitted, received
// and refused. It is first-hand; the reported class below is not.
type Witnessed struct {
	Integrity string
	Admission WitnessEvent
	Receipts  []Receipt
	// Refusals counts the report_refused records actually present, excluding
	// the one marker record that says further refusals were withheld. It is
	// recounted from the records; the marker's own Suppressed field is a
	// best-effort figure and is not used.
	Refusals int
	// SuppressionRecorded: the witness ledger says refusals past its bound
	// were withheld (how many is not recoverable from the records).
	SuppressionRecorded bool
	ChildRefusals       int
	Closed              bool
	FinalIndex          int
	FinalHead           string
	TerminalStatus      string
}

// Reported is the point's own ledger for the run: what it said, never what
// is true. State is the verdict on its shape against the admission.
type Reported struct {
	Present   bool
	Integrity string
	State     string
	// Line (1-based) and Reason locate the first rule violation, when State
	// is StateRefused (or the strict-parse/chain failure for StateBroken).
	Line   int
	Reason string
	// Events is the verified, accepted prefix (up to the first refused line).
	Events []engine.Event
	Head   ledger.Head
	// Notes carries reconciliation remarks that do not change the state.
	Notes []string
	// Completeness is the run-ledger completeness verdict over Events; the
	// caller that may import the completeness package fills it with
	// SetCompleteness (points cannot import completeness: it imports points).
	Completeness       string
	CompletenessDetail string
}

// Result carries the two evidence classes separately. Neither is ever
// collapsed into an unqualified "ok".
type Result struct {
	Point     string
	RunID     string
	Witnessed Witnessed
	Reported  Reported
}

// SetCompleteness records the completeness verdict of the accepted reported
// events, computed by the caller.
func (r *Result) SetCompleteness(verdict, detail string) {
	r.Reported.Completeness, r.Reported.CompletenessDetail = verdict, detail
}

// VerifyReport judges the point's reported ledger for runID against the
// control plane's witnessed admission, re-derived from the two ledgers under
// root alone. The witness ledger is the trusted reference; the reported
// ledger is strict-parsed line by line and chain-verified from genesis before
// any of it is trusted. An error means there is nothing to verify against
// (no witnessed admission); every other outcome is a Result.
func VerifyReport(root, point, runID string) (Result, error) {
	res := Result{Point: point, RunID: runID}
	wevs, whead, werr := ReadWitness(root, point, runID)
	if werr != nil && !isChainErr(werr) {
		if errors.Is(werr, fs.ErrNotExist) {
			return res, fmt.Errorf("run %s at point %s: %w", runID, point, ErrNotVerifiable)
		}
		return res, werr
	}
	_ = whead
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
	verifyReported(&res, adm, ReportedPath(root, point, runID))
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

func verifyReported(res *Result, adm WitnessEvent, path string) {
	rep := &res.Reported
	recs, head, verr := ledger.ReadVerify(path, ledger.Unlocked)
	if recs == nil && verr != nil && !isChainErr(verr) {
		if errors.Is(verr, fs.ErrNotExist) {
			rep.State = StateSilent
			return
		}
		rep.Present, rep.State, rep.Reason = true, StateBroken, "reported ledger unreadable"
		rep.Integrity = IntegrityBroken
		return
	}
	rep.Present = true
	rep.Integrity = integrityWord(verr)
	rep.Head = head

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
		return
	}
	if rep.Integrity == IntegrityBroken {
		var be *ledger.ChainBrokenError
		if errors.As(verr, &be) {
			rep.Line = be.Line
		}
		rep.State, rep.Reason = StateBroken, "hash chain does not verify"
		return
	}
	if fork := reconcile(res, recs, head); fork != "" {
		rep.State, rep.Reason = StateFork, fork
		return
	}
	switch {
	case len(events) == 1 && events[0].Type == "run_refused":
		rep.State = StateRefusedRun
	case len(events) > 0 && events[len(events)-1].Type == "workflow_finished":
		rep.State = StateFinished
	default:
		rep.State = StateIncomplete
	}
}

func refuse(rep *Reported, line int, why string) {
	rep.State, rep.Line, rep.Reason = StateRefused, line, why
}

// judgeLine applies the admission rules to e, given the accepted events
// before it. "" means accepted.
func judgeLine(adm WitnessEvent, prior []engine.Event, e engine.Event) string {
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
// holds. A held ledger shorter than a receipt is a note, not a fork. Returns
// a fork description, "" when consistent.
func reconcile(res *Result, recs []ledger.Record, head ledger.Head) string {
	rep := &res.Reported
	heads := map[int]string{}
	for _, rc := range res.Witnessed.Receipts {
		if prev, ok := heads[rc.ThroughIndex]; ok && prev != rc.HeadAfter {
			return fmt.Sprintf("two receipts for line %d record different heads", rc.ThroughIndex)
		}
		heads[rc.ThroughIndex] = rc.HeadAfter
		k := rc.ThroughIndex
		if k > len(recs) {
			rep.Notes = append(rep.Notes, fmt.Sprintf("receipt through line %d but %d held", k, len(recs)))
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
