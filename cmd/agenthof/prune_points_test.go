package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/agenthof/agenthof/internal/engine"
	"github.com/agenthof/agenthof/internal/identity"
	"github.com/agenthof/agenthof/internal/ledger"
	"github.com/agenthof/agenthof/internal/points"
)

var pruneNow = time.Date(2027, 6, 1, 12, 0, 0, 0, time.UTC)

func pruneCutoff() time.Time { return pruneNow.Add(-30 * 24 * time.Hour) }

// pointRun lays down a run's whole set: a witness whose run_admitted carries
// the given admission time and child deadline, a reported ledger and a proof.
// Every file's modification time is set to mtime.
func pointRun(t *testing.T, root, point, id, parent string, depth int, admitted, deadline, mtime time.Time) {
	t.Helper()
	w, err := points.OpenWitness(root, point, engine.Binding{
		Invoker: identity.Invoker{Subject: "dana@example.com"},
		Role:    "analyst", Workflow: "report", RunID: id, ParentRunID: parent, Depth: depth,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Append(points.WitnessEvent{
		Kind: points.KindRunAdmitted, Time: admitted, Point: point, Class: "standard",
		ConfigHash: "cfg", InstallHash: "inst", ChildDeadline: deadline,
	}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{points.ReportedPath(root, point, id), points.AnchorPath(root, point, id)} {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	touchSet(t, root, point, id, mtime)
}

func touchSet(t *testing.T, root, point, id string, mtime time.Time) {
	t.Helper()
	for _, p := range []string{
		points.WitnessPath(root, point, id), points.ReportedPath(root, point, id), points.AnchorPath(root, point, id),
	} {
		if err := os.Chtimes(p, mtime, mtime); err != nil {
			t.Fatal(err)
		}
	}
}

func exists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

func setPresent(root, point, id string) (witness, reported, anchor bool) {
	return exists(points.WitnessPath(root, point, id)), exists(points.ReportedPath(root, point, id)), exists(points.AnchorPath(root, point, id))
}

func wantSet(t *testing.T, root, point, id string, present bool) {
	t.Helper()
	w, r, a := setPresent(root, point, id)
	if w != present || r != present || a != present {
		t.Fatalf("run %s: witness=%v reported=%v anchor=%v, want all %v", id, w, r, a, present)
	}
}

func TestPrunePointRunRemovesTheWholeSet(t *testing.T) {
	root := t.TempDir()
	old := pruneNow.Add(-90 * 24 * time.Hour)
	pointRun(t, root, "p1", "r-old", "", 0, old, old.Add(time.Hour), old)
	n, err := prunePointRunsAt(root, pruneCutoff(), pruneNow)
	if err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	wantSet(t, root, "p1", "r-old", false)
	// The point's own files survive.
	if !exists(points.PointDir(root, "p1")) {
		t.Fatal("the point directory must survive")
	}
}

func TestPruneKeysOnAdmissionTimeNotMtime(t *testing.T) {
	root := t.TempDir()
	old := pruneNow.Add(-90 * 24 * time.Hour)
	recent := pruneNow.Add(-24 * time.Hour)
	// A: admitted long ago, files touched just now.
	pointRun(t, root, "p1", "r-a", "", 0, old, old.Add(time.Hour), pruneNow)
	// B: admitted recently, files carry an old mtime.
	pointRun(t, root, "p1", "r-b", "", 0, recent, recent.Add(time.Hour), old)
	n, err := prunePointRunsAt(root, pruneCutoff(), pruneNow)
	if err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	wantSet(t, root, "p1", "r-a", false)
	wantSet(t, root, "p1", "r-b", true)
}

func TestPruneWaitsForChildDeadline(t *testing.T) {
	root := t.TempDir()
	old := pruneNow.Add(-90 * 24 * time.Hour)
	// Admitted long ago, but a child can still be admitted under it.
	pointRun(t, root, "p1", "r-open", "", 0, old, pruneNow.Add(time.Hour), old)
	n, err := prunePointRunsAt(root, pruneCutoff(), pruneNow)
	if err != nil || n != 0 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	wantSet(t, root, "p1", "r-open", true)
	// Once the deadline has passed it goes.
	n, err = prunePointRunsAt(root, pruneCutoff(), pruneNow.Add(2*time.Hour))
	if err != nil || n != 1 {
		t.Fatalf("after the deadline: n=%d err=%v", n, err)
	}
	wantSet(t, root, "p1", "r-open", false)
}

func TestPrunePointTreePrunesChildrenWithRoot(t *testing.T) {
	root := t.TempDir()
	old := pruneNow.Add(-90 * 24 * time.Hour)
	recent := pruneNow.Add(-time.Hour)
	pointRun(t, root, "p1", "r-root", "", 0, old, old.Add(time.Hour), old)
	// Children are admitted later than the root, even after the cutoff, and
	// go with it.
	pointRun(t, root, "p1", "r-kid", "r-root", 1, recent, old.Add(time.Hour), recent)
	pointRun(t, root, "p1", "r-grandkid", "r-kid", 2, recent, old.Add(time.Hour), recent)
	// An unrelated recent tree stays.
	pointRun(t, root, "p1", "r-other", "", 0, recent, recent.Add(time.Hour), recent)
	n, err := prunePointRunsAt(root, pruneCutoff(), pruneNow)
	if err != nil || n != 3 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	for _, id := range []string{"r-root", "r-kid", "r-grandkid"} {
		wantSet(t, root, "p1", id, false)
	}
	wantSet(t, root, "p1", "r-other", true)
}

func TestPruneTreeKeepsRootWhileADescendantIsBusy(t *testing.T) {
	root := t.TempDir()
	old := pruneNow.Add(-90 * 24 * time.Hour)
	pointRun(t, root, "p1", "r-root", "", 0, old, old.Add(time.Hour), old)
	pointRun(t, root, "p1", "r-kid", "r-root", 1, old, old.Add(time.Hour), old)
	// An open handle on the child's witness is what ingest holds.
	w, err := points.OpenWitnessExisting(root, "p1", "r-kid")
	if err != nil {
		t.Fatal(err)
	}
	n, err := prunePointRunsAt(root, pruneCutoff(), pruneNow)
	if err != nil || n != 0 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	wantSet(t, root, "p1", "r-root", true)
	wantSet(t, root, "p1", "r-kid", true)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	n, err = prunePointRunsAt(root, pruneCutoff(), pruneNow)
	if err != nil || n != 2 {
		t.Fatalf("after release: n=%d err=%v", n, err)
	}
	wantSet(t, root, "p1", "r-root", false)
	wantSet(t, root, "p1", "r-kid", false)
}

func TestPruneBusyAdmissionLockSkipsThePoint(t *testing.T) {
	root := t.TempDir()
	old := pruneNow.Add(-90 * 24 * time.Hour)
	pointRun(t, root, "p1", "r-old", "", 0, old, old.Add(time.Hour), old)
	unlock, err := ledger.LockFile(filepath.Join(points.PointDir(root, "p1"), "admission.lock"))
	if err != nil {
		t.Fatal(err)
	}
	n, perr := prunePointRunsAt(root, pruneCutoff(), pruneNow)
	unlock()
	if perr != nil || n != 0 {
		t.Fatalf("n=%d err=%v", n, perr)
	}
	wantSet(t, root, "p1", "r-old", true)
}

func TestPruneTornWitnessKeyedOnMtime(t *testing.T) {
	root := t.TempDir()
	old := pruneNow.Add(-90 * 24 * time.Hour)
	mk := func(id string, content string, mtime time.Time) {
		t.Helper()
		p := points.WitnessPath(root, "p1", id)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		rp := points.ReportedPath(root, "p1", id)
		if err := os.MkdirAll(filepath.Dir(rp), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(rp, []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, f := range []string{p, rp} {
			if err := os.Chtimes(f, mtime, mtime); err != nil {
				t.Fatal(err)
			}
		}
	}
	mk("r-empty-old", "", old)
	mk("r-torn-old", `{"prev":"","kind":"run_adm`, old)
	mk("r-empty-fresh", "", pruneNow)
	mk("r-torn-fresh", `{"prev":"","kind":"run_adm`, pruneNow)
	n, err := prunePointRunsAt(root, pruneCutoff(), pruneNow)
	if err != nil || n != 2 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	for id, want := range map[string]bool{"r-empty-old": false, "r-torn-old": false, "r-empty-fresh": true, "r-torn-fresh": true} {
		if got := exists(points.WitnessPath(root, "p1", id)); got != want {
			t.Errorf("%s witness present=%v want %v", id, got, want)
		}
		if got := exists(points.ReportedPath(root, "p1", id)); got != want {
			t.Errorf("%s reported present=%v want %v", id, got, want)
		}
	}
}

func TestPruneOrphanReportedAndProofCleaned(t *testing.T) {
	root := t.TempDir()
	old := pruneNow.Add(-90 * 24 * time.Hour)
	recent := pruneNow.Add(-time.Hour)
	pointRun(t, root, "p1", "r-live", "", 0, recent, recent.Add(time.Hour), recent)
	// A run whose witness is already gone but whose reported ledger, proof and
	// a proof temp remain, as after a crash between removals.
	pointRun(t, root, "p1", "r-gone", "", 0, old, old.Add(time.Hour), old)
	tmp := filepath.Join(points.PointDir(root, "p1"), "r-gone.anchor.tmp-123")
	liveTmp := filepath.Join(points.PointDir(root, "p1"), "r-live.anchor.tmp-456")
	for _, p := range []string{tmp, liveTmp} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Remove(points.WitnessPath(root, "p1", "r-gone")); err != nil {
		t.Fatal(err)
	}
	n, err := prunePointRunsAt(root, pruneCutoff(), pruneNow)
	if err != nil || n != 0 {
		t.Fatalf("n=%d err=%v (stragglers are not runs)", n, err)
	}
	for _, p := range []string{points.ReportedPath(root, "p1", "r-gone"), points.AnchorPath(root, "p1", "r-gone"), tmp} {
		if exists(p) {
			t.Errorf("%s must be cleaned", p)
		}
	}
	wantSet(t, root, "p1", "r-live", true)
	if !exists(liveTmp) {
		t.Error("a live run's proof temp must stay")
	}
	if !exists(filepath.Join(points.PointDir(root, "p1"), "admission.lock")) {
		t.Error("the admission lock file is not an orphan")
	}
}

func TestPruneNoPointsDirUnchanged(t *testing.T) {
	root := t.TempDir()
	n, err := prunePointRuns(filepath.Join(root, "control.jsonl"), time.Hour)
	if err != nil || n != 0 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if _, serr := os.Stat(filepath.Join(root, "points")); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("pruning must not create points/: %v", serr)
	}
}
