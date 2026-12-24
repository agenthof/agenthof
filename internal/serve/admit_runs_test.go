package serve

import (
	"strings"
	"testing"

	"github.com/agenthof/agenthof/internal/engine"
	"github.com/agenthof/agenthof/internal/points"
)

func TestAdmitRunsReserveCap(t *testing.T) {
	a := newAdmitRuns(2)
	if !a.reserve() || !a.reserve() {
		t.Fatal("reserve under the cap must succeed")
	}
	if a.reserve() {
		t.Fatal("reserve at the cap must fail")
	}
	a.release()
	if !a.reserve() {
		t.Fatal("a released slot must be reusable")
	}
}

func TestAdmitRunsStoreKeepsSlotAndCountsTowardCap(t *testing.T) {
	a := newAdmitRuns(1)
	if !a.reserve() {
		t.Fatal("reserve")
	}
	a.store("r1", nil)
	if a.size() != 1 {
		t.Fatalf("size = %d, want 1", a.size())
	}
	if a.reserve() {
		t.Fatal("a stored run must keep occupying its slot")
	}
}

func TestAdmitRunsStoreNeverOverwritesALiveWitness(t *testing.T) {
	dir := t.TempDir()
	b := engine.Binding{Role: "r", Workflow: "w", RunID: "run-1"}
	live, err := points.OpenWitness(dir, "pt-a", b)
	if err != nil {
		t.Fatal(err)
	}
	dup, err := points.OpenWitness(dir, "pt-b", b)
	if err != nil {
		t.Fatal(err)
	}
	a := newAdmitRuns(4)
	a.reserve()
	a.store("run-1", live)
	a.reserve()
	a.store("run-1", dup)
	if a.size() != 1 || a.reserved() != 0 {
		t.Fatalf("size=%d reserved=%d, want 1/0", a.size(), a.reserved())
	}
	if err := dup.AppendClosed(0, strings.Repeat("a", 64), "ok"); err == nil {
		t.Fatal("the duplicate incoming handle must be closed")
	}
	if err := live.AppendClosed(0, strings.Repeat("a", 64), "ok"); err != nil {
		t.Fatalf("the existing live handle must stay open: %v", err)
	}
}
