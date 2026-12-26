package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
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
	pointRun(t, root, "p1", "r-00000000000000a1", "", 0, old, old.Add(time.Hour), old)
	n, err := prunePointRunsAt(root, pruneCutoff(), pruneNow)
	if err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	wantSet(t, root, "p1", "r-00000000000000a1", false)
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
	pointRun(t, root, "p1", "r-00000000000000a2", "", 0, old, old.Add(time.Hour), pruneNow)
	// B: admitted recently, files carry an old mtime.
	pointRun(t, root, "p1", "r-00000000000000a3", "", 0, recent, recent.Add(time.Hour), old)
	n, err := prunePointRunsAt(root, pruneCutoff(), pruneNow)
	if err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	wantSet(t, root, "p1", "r-00000000000000a2", false)
	wantSet(t, root, "p1", "r-00000000000000a3", true)
}

func TestPruneWaitsForChildDeadline(t *testing.T) {
	root := t.TempDir()
	old := pruneNow.Add(-90 * 24 * time.Hour)
	// Admitted long ago, but a child can still be admitted under it.
	pointRun(t, root, "p1", "r-00000000000000a4", "", 0, old, pruneNow.Add(time.Hour), old)
	n, err := prunePointRunsAt(root, pruneCutoff(), pruneNow)
	if err != nil || n != 0 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	wantSet(t, root, "p1", "r-00000000000000a4", true)
	// Once the deadline has passed it goes.
	n, err = prunePointRunsAt(root, pruneCutoff(), pruneNow.Add(2*time.Hour))
	if err != nil || n != 1 {
		t.Fatalf("after the deadline: n=%d err=%v", n, err)
	}
	wantSet(t, root, "p1", "r-00000000000000a4", false)
}

func TestPrunePointTreePrunesChildrenWithRoot(t *testing.T) {
	root := t.TempDir()
	old := pruneNow.Add(-90 * 24 * time.Hour)
	recent := pruneNow.Add(-time.Hour)
	pointRun(t, root, "p1", "r-00000000000000a5", "", 0, old, old.Add(time.Hour), old)
	// Children are admitted later than the root, even after the cutoff, and
	// go with it.
	pointRun(t, root, "p1", "r-00000000000000a6", "r-00000000000000a5", 1, recent, old.Add(time.Hour), recent)
	pointRun(t, root, "p1", "r-00000000000000a7", "r-00000000000000a6", 2, recent, old.Add(time.Hour), recent)
	// An unrelated recent tree stays.
	pointRun(t, root, "p1", "r-00000000000000a8", "", 0, recent, recent.Add(time.Hour), recent)
	n, err := prunePointRunsAt(root, pruneCutoff(), pruneNow)
	if err != nil || n != 3 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	for _, id := range []string{"r-00000000000000a5", "r-00000000000000a6", "r-00000000000000a7"} {
		wantSet(t, root, "p1", id, false)
	}
	wantSet(t, root, "p1", "r-00000000000000a8", true)
}

func TestPruneTreeKeepsRootWhileADescendantIsBusy(t *testing.T) {
	root := t.TempDir()
	old := pruneNow.Add(-90 * 24 * time.Hour)
	pointRun(t, root, "p1", "r-00000000000000a5", "", 0, old, old.Add(time.Hour), old)
	pointRun(t, root, "p1", "r-00000000000000a6", "r-00000000000000a5", 1, old, old.Add(time.Hour), old)
	// An open handle on the child's witness is what ingest holds.
	w, err := points.OpenWitnessExisting(root, "p1", "r-00000000000000a6")
	if err != nil {
		t.Fatal(err)
	}
	n, err := prunePointRunsAt(root, pruneCutoff(), pruneNow)
	if err != nil || n != 0 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	wantSet(t, root, "p1", "r-00000000000000a5", true)
	wantSet(t, root, "p1", "r-00000000000000a6", true)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	n, err = prunePointRunsAt(root, pruneCutoff(), pruneNow)
	if err != nil || n != 2 {
		t.Fatalf("after release: n=%d err=%v", n, err)
	}
	wantSet(t, root, "p1", "r-00000000000000a5", false)
	wantSet(t, root, "p1", "r-00000000000000a6", false)
}

func TestPruneBusyAdmissionLockSkipsThePoint(t *testing.T) {
	root := t.TempDir()
	old := pruneNow.Add(-90 * 24 * time.Hour)
	pointRun(t, root, "p1", "r-00000000000000a1", "", 0, old, old.Add(time.Hour), old)
	unlock, err := ledger.LockFile(filepath.Join(points.PointDir(root, "p1"), "admission.lock"))
	if err != nil {
		t.Fatal(err)
	}
	n, perr := prunePointRunsAt(root, pruneCutoff(), pruneNow)
	unlock()
	if perr != nil || n != 0 {
		t.Fatalf("n=%d err=%v", n, perr)
	}
	wantSet(t, root, "p1", "r-00000000000000a1", true)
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
	mk("r-00000000000000b1", "", old)
	mk("r-00000000000000b2", `{"prev":"","kind":"run_adm`, old)
	mk("r-00000000000000b3", "", pruneNow)
	mk("r-00000000000000b4", `{"prev":"","kind":"run_adm`, pruneNow)
	n, err := prunePointRunsAt(root, pruneCutoff(), pruneNow)
	if err != nil || n != 2 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	for id, want := range map[string]bool{"r-00000000000000b1": false, "r-00000000000000b2": false, "r-00000000000000b3": true, "r-00000000000000b4": true} {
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
	pointRun(t, root, "p1", "r-00000000000000c1", "", 0, recent, recent.Add(time.Hour), recent)
	// A run whose witness is already gone but whose reported ledger, proof and
	// a proof temp remain, as after a crash between removals.
	pointRun(t, root, "p1", "r-00000000000000c2", "", 0, old, old.Add(time.Hour), old)
	tmp := filepath.Join(points.PointDir(root, "p1"), "r-00000000000000c2.anchor.tmp-123")
	liveTmp := filepath.Join(points.PointDir(root, "p1"), "r-00000000000000c1.anchor.tmp-456")
	for _, p := range []string{tmp, liveTmp} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Remove(points.WitnessPath(root, "p1", "r-00000000000000c2")); err != nil {
		t.Fatal(err)
	}
	n, err := prunePointRunsAt(root, pruneCutoff(), pruneNow)
	if err != nil || n != 0 {
		t.Fatalf("n=%d err=%v (stragglers are not runs)", n, err)
	}
	for _, p := range []string{points.ReportedPath(root, "p1", "r-00000000000000c2"), points.AnchorPath(root, "p1", "r-00000000000000c2"), tmp} {
		if exists(p) {
			t.Errorf("%s must be cleaned", p)
		}
	}
	wantSet(t, root, "p1", "r-00000000000000c1", true)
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

const (
	idTornParent = "r-00000000000000d1"
	idTornChild  = "r-00000000000000d2"
	idUnterm     = "r-00000000000000d3"
	idOdd        = "-odd name"
)

// plantWitness writes a witness file of the given bytes with a set mtime.
func plantWitness(t *testing.T, root, point, id, content string, mtime time.Time) {
	t.Helper()
	p := points.WitnessPath(root, point, id)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(p, mtime, mtime); err != nil {
		t.Fatal(err)
	}
}

// unterminated is a complete run_admitted record with no trailing newline: it
// decodes, but the chain cannot be verified.
func unterminated(id string, at time.Time) string {
	return `{"prev":"","kind":"run_admitted","time":"` + at.Format(time.RFC3339) + `","binding":{"invoker":{"subject":"dana@example.com"},"role":"analyst","workflow":"report","run_id":"` + id + `"}}`
}

func TestPruneUnverifiableFirstRecordIsKeyedOnMtimeNotAnError(t *testing.T) {
	root := t.TempDir()
	old := pruneNow.Add(-90 * 24 * time.Hour)
	plantWitness(t, root, "p1", idUnterm, unterminated(idUnterm, old), old)
	n, err := prunePointRunsAt(root, pruneCutoff(), pruneNow)
	if err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if exists(points.WitnessPath(root, "p1", idUnterm)) {
		t.Fatal("the witness must be pruned by mtime")
	}
	// A fresh one is kept.
	plantWitness(t, root, "p1", idUnterm, unterminated(idUnterm, old), pruneNow)
	n, err = prunePointRunsAt(root, pruneCutoff(), pruneNow)
	if err != nil || n != 0 || !exists(points.WitnessPath(root, "p1", idUnterm)) {
		t.Fatalf("fresh: n=%d err=%v", n, err)
	}
}

func TestPruneKeepsATornChildWhileAParentCanStillAdmit(t *testing.T) {
	root := t.TempDir()
	cutoff := pruneNow.Add(-4 * time.Minute)
	parentAt := pruneNow.Add(-6 * time.Minute)
	// The parent's deadline is still open; its torn child is older than the cutoff.
	pointRun(t, root, "p1", idTornParent, "", 0, pruneNow.Add(-time.Minute), pruneNow.Add(5*time.Minute), pruneNow)
	plantWitness(t, root, "p1", idTornChild, `{"prev":"","kind":"run_adm`, parentAt.Add(time.Minute))
	// A zero-length witness is not cap-counted and goes on mtime alone.
	plantWitness(t, root, "p1", "r-00000000000000d4", "", parentAt)
	n, err := prunePointRunsAt(root, cutoff, pruneNow)
	if err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if !exists(points.WitnessPath(root, "p1", idTornChild)) {
		t.Fatal("a torn child must stay while the parent can still admit")
	}
	if exists(points.WitnessPath(root, "p1", "r-00000000000000d4")) {
		t.Fatal("a zero-length witness is keyed on mtime alone")
	}
	// Once no deadline is open the torn child goes.
	n, err = prunePointRunsAt(root, cutoff, pruneNow.Add(time.Hour))
	if err != nil || n < 1 || exists(points.WitnessPath(root, "p1", idTornChild)) {
		t.Fatalf("after the deadline: n=%d err=%v", n, err)
	}
}

func TestPruneTouchesOnlyRunShapedFiles(t *testing.T) {
	root := t.TempDir()
	old := pruneNow.Add(-90 * 24 * time.Hour)
	plantWitness(t, root, "p1", idOdd, "keep me\n", old)
	pd := points.PointDir(root, "p1")
	var kept []string
	for _, n := range []string{"backup.anchor", "point.ledger.anchor", "point.ledger"} {
		p := filepath.Join(pd, n)
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		kept = append(kept, p)
	}
	rp := filepath.Join(pd, "reported", "notes.jsonl")
	if err := os.MkdirAll(filepath.Dir(rp), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rp, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	kept = append(kept, rp, points.WitnessPath(root, "p1", idOdd))
	if n, err := prunePointRunsAt(root, pruneCutoff(), pruneNow); err != nil || n != 0 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	for _, p := range kept {
		if !exists(p) {
			t.Errorf("%s must be left alone", p)
		}
	}
}

// pointsWiring seeds an old finished tree and a recent run under the control
// root and returns the control log path and ids.
func pointsWiring(t *testing.T) (ctl, root string) {
	t.Helper()
	ctl = applied(t, writeSample(t))
	root = filepath.Dir(ctl)
	old := time.Now().Add(-400 * 24 * time.Hour)
	recent := time.Now().Add(-time.Hour)
	pointRun(t, root, "p1", "r-00000000000000e1", "", 0, old, old.Add(time.Hour), old)
	pointRun(t, root, "p1", "r-00000000000000e2", "r-00000000000000e1", 1, old, old.Add(time.Hour), old)
	pointRun(t, root, "p1", "r-00000000000000e3", "", 0, recent, recent.Add(time.Hour), recent)
	return ctl, root
}

func TestRunsPruneDrivesThePointsPrune(t *testing.T) {
	t.Setenv("AGENTHOF_TOKEN", "")
	ctl, root := pointsWiring(t)
	var out bytes.Buffer
	code := cmdRuns(pruneArgs(ctl, "--older-than", "180d", "--log-dir", t.TempDir(), "--artifact-dir", filepath.Join(t.TempDir(), "none")), &out)
	if code != 0 || !strings.Contains(out.String(), "pruned 2 run(s) and 0 artifact(s) older than 180d") {
		t.Fatalf("exit %d\n%s", code, out.String())
	}
	wantSet(t, root, "p1", "r-00000000000000e1", false)
	wantSet(t, root, "p1", "r-00000000000000e2", false)
	wantSet(t, root, "p1", "r-00000000000000e3", true)
	if e := lastControlEvent(t, ctl); e.Outcome != "success" || e.Detail != "pruned 2 run(s) and 0 artifact(s) older than 180d" {
		t.Fatalf("recorded: %+v", e)
	}
}

func TestRunsPrunePointFailureStillPrunesArtifactsAndRecordsNoHostPath(t *testing.T) {
	t.Setenv("AGENTHOF_TOKEN", "")
	ctl, root := pointsWiring(t)
	// Make one run unprunable: its reported ledger is a non-empty directory.
	old := time.Now().Add(-400 * 24 * time.Hour)
	pointRun(t, root, "p1", "r-00000000000000e4", "", 0, old, old.Add(time.Hour), old)
	rp := points.ReportedPath(root, "p1", "r-00000000000000e4")
	if err := os.Remove(rp); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(rp, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	artifactDir := t.TempDir()
	art := filepath.Join(artifactDir, strings.Repeat("a", 64))
	if err := os.WriteFile(art, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(art, old, old); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	code := cmdRuns(pruneArgs(ctl, "--older-than", "180d", "--log-dir", t.TempDir(), "--artifact-dir", artifactDir), &out)
	if code != 1 {
		t.Fatalf("exit %d\n%s", code, out.String())
	}
	if exists(art) {
		t.Fatal("artifact retention must still run")
	}
	wantSet(t, root, "p1", "r-00000000000000e1", false)
	e := lastControlEvent(t, ctl)
	if e.Outcome != "error" || e.Reason == nil {
		t.Fatalf("recorded: %+v", e)
	}
	if strings.Contains(e.Reason.Message, root) || strings.Contains(e.Detail, root) {
		t.Fatalf("recorded reason leaks a host path: %q / %q", e.Reason.Message, e.Detail)
	}
	if !strings.Contains(e.Detail, "pruned 2 run(s) and 1 artifact(s)") {
		t.Fatalf("detail: %q", e.Detail)
	}
}

// A witness whose admission was readable when listed but whose ledger then
// fails to read for any reason other than a torn tail or a broken chain (a
// transient I/O fault) is neither pruned nor treated as having no admission
// time: it is kept, the failure is recorded, and it still protects the spawn
// cap, so a non-empty timeless witness is kept beside it.
func TestPruneKeepsAWitnessThatFailsToReadAndRecordsIt(t *testing.T) {
	root := t.TempDir()
	old := pruneNow.Add(-90 * 24 * time.Hour)
	pointRun(t, root, "p1", idTornParent, "", 0, old, old, old)
	plantWitness(t, root, "p1", idTornChild, `{"prev":"","kind":"run_adm`, old)
	real := readWitness
	readWitness = func(r, p, id string) ([]points.WitnessEvent, ledger.Head, error) {
		if id == idTornParent {
			return nil, ledger.Head{}, errors.New("read ledger: transient fault")
		}
		return real(r, p, id)
	}
	t.Cleanup(func() { readWitness = real })
	n, err := prunePointRunsAt(root, pruneCutoff(), pruneNow)
	if n != 0 || err == nil || !strings.Contains(err.Error(), idTornParent) {
		t.Fatalf("n=%d err=%v, want nothing pruned and the failure recorded", n, err)
	}
	wantSet(t, root, "p1", idTornParent, true)
	if !exists(points.WitnessPath(root, "p1", idTornChild)) {
		t.Fatal("an unreadable witness must still protect the spawn cap")
	}
	// Once it reads again the whole tree goes on its admission time.
	readWitness = real
	if n, err = prunePointRunsAt(root, pruneCutoff(), pruneNow); err != nil || n < 1 || exists(points.WitnessPath(root, "p1", idTornParent)) {
		t.Fatalf("after recovery: n=%d err=%v", n, err)
	}
}

// An artifact failure and a point failure in one pass are both surfaced and
// recorded: the artifact exit does not drop the point error.
func TestRunsPruneArtifactFailureStillReportsThePointFailure(t *testing.T) {
	t.Setenv("AGENTHOF_TOKEN", "")
	ctl, root := pointsWiring(t)
	old := time.Now().Add(-400 * 24 * time.Hour)
	bad := "r-00000000000000e4"
	pointRun(t, root, "p1", bad, "", 0, old, old.Add(time.Hour), old)
	rp := points.ReportedPath(root, "p1", bad)
	if err := os.Remove(rp); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(rp, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	notADir := filepath.Join(t.TempDir(), "artifacts")
	if err := os.WriteFile(notADir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	code := cmdRuns(pruneArgs(ctl, "--older-than", "180d", "--log-dir", t.TempDir(), "--artifact-dir", notADir), &out)
	if code != 1 || !strings.Contains(out.String(), bad) {
		t.Fatalf("exit %d, the point failure is not printed\n%s", code, out.String())
	}
	e := lastControlEvent(t, ctl)
	if e.Outcome != "error" || e.Reason == nil || !strings.Contains(e.Reason.Message, bad) || strings.Contains(e.Reason.Message, root) {
		t.Fatalf("recorded: %+v", e)
	}
}
