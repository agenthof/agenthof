package completeness

import (
	"strings"
	"testing"

	"github.com/agenthof/agenthof/internal/engine"
	"github.com/agenthof/agenthof/internal/points"
)

func wev(kinds ...string) []points.WitnessEvent {
	out := make([]points.WitnessEvent, len(kinds))
	for i, k := range kinds {
		out[i] = points.WitnessEvent{Kind: k}
	}
	return out
}

func TestCheckWitnessAdmittedOnlyIsNotAGap(t *testing.T) {
	// The run checker would gap the same first kind: that is the contrast.
	if r := Check([]engine.Event{{Type: points.KindRunAdmitted}}); r.Verdict != Gap {
		t.Fatalf("run Check verdict = %q, want gap", r.Verdict)
	}
	r := CheckWitness(wev(points.KindRunAdmitted))
	if r.Verdict != Unterminated {
		t.Fatalf("verdict = %q, want unterminated", r.Verdict)
	}
	if strings.Contains(strings.ToLower(r.Detail), "gap") || strings.Contains(strings.ToLower(r.Detail), "tamper") {
		t.Fatalf("detail implies gap/tamper: %q", r.Detail)
	}
}

func TestCheckWitnessClosedIsCompleteNoDoorClaim(t *testing.T) {
	r := CheckWitness(wev(points.KindRunAdmitted, points.KindRunClosed))
	if r.Verdict != Complete || r.DoorCalls != 0 {
		t.Fatalf("got %+v", r)
	}
}

func TestCheckWitnessInterspersedKindsNoDoorClaim(t *testing.T) {
	r := CheckWitness(wev(points.KindRunAdmitted, points.KindReportReceived, points.KindChildRefused,
		points.KindReportRefused, points.KindRunClosed))
	if r.Verdict != Complete || r.DoorCalls != 0 {
		t.Fatalf("got %+v", r)
	}
}

// A closed parent can still receive a child_refused (a child asked for after
// the run closed): the record after run_closed is not a gap.
func TestCheckWitnessChildRefusedAfterCloseIsNotAGap(t *testing.T) {
	r := CheckWitness(wev(points.KindRunAdmitted, points.KindRunClosed, points.KindChildRefused))
	if r.Verdict != Complete || r.DoorCalls != 0 {
		t.Fatalf("got %+v", r)
	}
}

// A child's own witness opens with run_admitted carrying its parent binding;
// that binding is not a gap, and the child is complete once closed.
func TestCheckWitnessChildAdmissionIsNotAGap(t *testing.T) {
	evs := []points.WitnessEvent{
		{Kind: points.KindRunAdmitted, Binding: engine.Binding{RunID: "r-c", ParentRunID: "r-p", Depth: 1}},
		{Kind: points.KindRunClosed},
	}
	if r := CheckWitness(evs); r.Verdict != Complete || r.DoorCalls != 0 {
		t.Fatalf("closed child: %+v", r)
	}
	if r := CheckWitness(evs[:1]); r.Verdict != Unterminated {
		t.Fatalf("open child: %+v", r)
	}
}

func TestCheckWitnessStructuralGaps(t *testing.T) {
	for name, evs := range map[string][]points.WitnessEvent{
		"wrong first":  wev(points.KindReportReceived, points.KindRunClosed),
		"double admit": wev(points.KindRunAdmitted, points.KindRunAdmitted),
	} {
		if r := CheckWitness(evs); r.Verdict != Gap {
			t.Errorf("%s: verdict %q, want gap", name, r.Verdict)
		}
	}
	if r := CheckWitness(nil); r.Verdict != Unterminated {
		t.Errorf("empty: %q", r.Verdict)
	}
}

func TestCheckWitnessRecordsAfterCloseAndUnknownKindsAreNotGaps(t *testing.T) {
	for name, evs := range map[string][]points.WitnessEvent{
		"refusal after close": wev(points.KindRunAdmitted, points.KindRunClosed, points.KindReportRefused),
		"receipt after close": wev(points.KindRunAdmitted, points.KindRunClosed, points.KindReportReceived),
		"unknown after close": wev(points.KindRunAdmitted, points.KindRunClosed, "future_kind"),
		"unknown mid ledger":  wev(points.KindRunAdmitted, "future_kind", points.KindRunClosed),
		"second close":        wev(points.KindRunAdmitted, points.KindRunClosed, points.KindRunClosed),
	} {
		if r := CheckWitness(evs); r.Verdict != Complete {
			t.Errorf("%s: verdict %q (%s), want complete", name, r.Verdict, r.Detail)
		}
	}
	if r := CheckWitness(wev(points.KindRunAdmitted, "future_kind")); r.Verdict != Unterminated {
		t.Errorf("unknown, unclosed: %q", r.Verdict)
	}
}

func TestCheckPointLedgerNoDoorClaim(t *testing.T) {
	evs := []points.PointEvent{{Kind: points.KindPointRefused}, {Kind: points.KindPointRefused}}
	for _, in := range [][]points.PointEvent{evs, nil} {
		r := CheckPointLedger(in)
		if r.Verdict != NoClaim || r.DoorCalls != 0 || r.Detail == "" {
			t.Fatalf("got %+v", r)
		}
	}
}
