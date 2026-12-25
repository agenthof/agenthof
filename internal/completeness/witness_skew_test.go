package completeness_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/agenthof/agenthof/internal/completeness"
	"github.com/agenthof/agenthof/internal/engine"
	"github.com/agenthof/agenthof/internal/identity"
	"github.com/agenthof/agenthof/internal/points"
	"github.com/agenthof/agenthof/internal/sidecar"
)

// writeSkewedWitness writes a real witness ledger on disk whose records a
// newer writer extended with an event kind this build does not know, then
// returns the root.
func writeSkewedWitness(t *testing.T, closed bool) string {
	t.Helper()
	root := t.TempDir()
	b := engine.Binding{Invoker: identity.Invoker{Subject: "dana@example.com"}, Role: "analyst", Workflow: "report", RunID: "run-0001"}
	w, err := points.OpenWitness(root, "p1", b)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.AppendAdmitted("cfg", "org-operated", "cfg", time.Now().Add(time.Hour), time.Time{}, false); err != nil {
		t.Fatal(err)
	}
	if err := w.Append(points.WitnessEvent{Kind: "future_kind"}); err != nil {
		t.Fatal(err)
	}
	if closed {
		if err := w.AppendClosed(1, "h", "ok"); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return root
}

// TestWitnessWithAFutureEventKindIsNotFalseGapped: a witness ledger carrying
// an event kind this build does not know is still read whole and still
// judged. The unknown record is kept in the ledger and its kind is ignored by
// the verdict: it is neither a gap nor a door-accounting claim, because a
// witness ledger never claims door accounting (DoorCalls stays 0). An
// admitted-and-closed ledger stays complete with the unknown record in it,
// and an unclosed one stays unterminated.
func TestWitnessWithAFutureEventKindIsNotFalseGapped(t *testing.T) {
	for name, closed := range map[string]bool{"closed": true, "unclosed": false} {
		t.Run(name, func(t *testing.T) {
			root := writeSkewedWitness(t, closed)
			evs, _, err := points.ReadWitness(root, "p1", "run-0001")
			if err != nil {
				t.Fatalf("a ledger with an unknown kind must still verify: %v", err)
			}
			kept := false
			for _, e := range evs {
				kept = kept || e.Kind == "future_kind"
			}
			if !kept {
				t.Fatalf("the unknown record was not kept: %+v", evs)
			}
			got := completeness.CheckWitness(evs)
			want := completeness.Unterminated
			if closed {
				want = completeness.Complete
			}
			if got.Verdict != want || got.DoorCalls != 0 {
				t.Fatalf("verdict %q door calls %d (%s), want %q and 0", got.Verdict, got.DoorCalls, got.Detail, want)
			}
		})
	}
}

// TestWitnessNamespaceIsInvisibleToTheLogDirectoryWalkers: the walkers that
// enumerate a log directory for run ledgers never open anything under the
// points namespace, so an older binary pointed at a directory a newer one
// wrote witness and reported ledgers into sees no run there and cannot judge
// them as run ledgers.
func TestWitnessNamespaceIsInvisibleToTheLogDirectoryWalkers(t *testing.T) {
	root := writeSkewedWitness(t, true)
	rep := points.ReportedPath(root, "p1", "run-0001")
	if err := os.MkdirAll(filepath.Dir(rep), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rep, []byte(`{"kind":"future_kind"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ids, err := sidecar.Candidates(root, nil)
	if err != nil || len(ids) != 0 {
		t.Fatalf("Candidates saw %v (%v)", ids, err)
	}
	par, err := completeness.Parents(root)
	if err != nil || len(par) != 0 {
		t.Fatalf("Parents saw %v (%v)", par, err)
	}
}
