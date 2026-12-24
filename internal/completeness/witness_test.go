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

func TestCheckWitnessStructuralGaps(t *testing.T) {
	for name, evs := range map[string][]points.WitnessEvent{
		"wrong first":  wev(points.KindReportReceived, points.KindRunClosed),
		"double admit": wev(points.KindRunAdmitted, points.KindRunAdmitted),
		"after closed": wev(points.KindRunAdmitted, points.KindRunClosed, points.KindReportReceived),
	} {
		if r := CheckWitness(evs); r.Verdict != Gap {
			t.Errorf("%s: verdict %q, want gap", name, r.Verdict)
		}
	}
	if r := CheckWitness(nil); r.Verdict != Unterminated {
		t.Errorf("empty: %q", r.Verdict)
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
