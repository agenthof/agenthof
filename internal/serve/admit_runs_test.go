package serve

import "testing"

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
