package completeness

import (
	"fmt"

	"github.com/agenthof/agenthof/internal/points"
)

// CheckWitness judges one verified witness ledger. A witness ledger is the
// control plane's own account of a reported run: it opens with run_admitted
// and records run_closed when the run ends; run_closed is not a final event,
// so a late or refused report recorded after it is still valid. It makes no door-accounting claim — the door
// events live in the run's own ledger, not here — so DoorCalls stays 0 and a
// Complete verdict means only "admitted and closed", never "every door call
// is accounted". Run_admitted first is the valid shape (Check, which judges
// run ledgers, would call it a gap). A ledger with no run_closed is
// Unterminated: admitted and not closed is a run in flight (or a lost tail),
// not tampering. Kinds this build does not know are ignored, so a newer
// writer's additive events do not false-gap an older reader.
func CheckWitness(events []points.WitnessEvent) Report {
	if len(events) == 0 {
		return Report{Verdict: Unterminated}
	}
	if events[0].Kind != points.KindRunAdmitted {
		return gap(fmt.Sprintf("first event is %s, want %s", events[0].Kind, points.KindRunAdmitted))
	}
	closed := false
	for _, e := range events[1:] {
		switch e.Kind {
		case points.KindRunAdmitted:
			return gap("run_admitted appears more than once")
		case points.KindRunClosed:
			closed = true
		}
	}
	if !closed {
		return Report{Verdict: Unterminated, Detail: "run admitted, not yet closed"}
	}
	return Report{Verdict: Complete, Detail: "witness ledger admitted and closed; no door accounting is claimed"}
}

// CheckPointLedger judges one verified per-point ledger. It is a list of
// refusals with no run lifecycle, so there is nothing to be complete against:
// the verdict is always NoClaim, with a detail saying so. It never claims
// door accounting.
func CheckPointLedger(events []points.PointEvent) Report {
	return Report{Verdict: NoClaim, Detail: fmt.Sprintf("per-point refusal ledger (%d records); no run lifecycle and no door accounting is claimed", len(events))}
}
