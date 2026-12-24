package config

import (
	"path/filepath"
	"strings"
	"testing"
)

func plannerInstruction(t *testing.T, cfg Config) string {
	t.Helper()
	for _, a := range cfg.Agents {
		if a.Name == "planner" {
			return a.Instruction
		}
	}
	t.Fatal("planner agent not loaded")
	return ""
}

// An old snapshot, no longer the pointer's target, is still retrievable by its
// hash; loading it neither consults nor moves the pointer.
func TestLoadSnapshotByHashLoadsAnOldNonPointerSnapshot(t *testing.T) {
	store := filepath.Join(t.TempDir(), "installed")
	src := sampleConfig(t)
	a := stageAndCommit(t, store, src)
	writeCfg(t, src, "agents/planner.yaml", "name: planner\nmodel: fast\ninstruction: plan harder\noutput: plan\nendpoint: http://127.0.0.1:1\n")
	b := stageAndCommit(t, store, src)
	if a == b {
		t.Fatal("fixture: the edit must change the hash")
	}

	cfgA, err := LoadSnapshotByHash(store, a)
	if err != nil {
		t.Fatalf("load A: %v", err)
	}
	if got := plannerInstruction(t, cfgA); got != "plan" {
		t.Fatalf("A instruction = %q, want %q", got, "plan")
	}
	cfgB, err := LoadSnapshotByHash(store, b)
	if err != nil {
		t.Fatalf("load B: %v", err)
	}
	if got := plannerInstruction(t, cfgB); got != "plan harder" {
		t.Fatalf("B instruction = %q, want %q", got, "plan harder")
	}
	if cur, installed, err := InstalledHash(store); err != nil || !installed || cur != b {
		t.Fatalf("pointer = %q installed=%v err=%v, want it untouched at %q", cur, installed, err, b)
	}
}

func TestLoadSnapshotByHashAbsentSnapshotFailsClosed(t *testing.T) {
	store := filepath.Join(t.TempDir(), "installed")
	stageAndCommit(t, store, sampleConfig(t))
	missing := "sha256:" + strings.Repeat("ab", 32)
	_, err := LoadSnapshotByHash(store, missing)
	if err == nil {
		t.Fatal("an absent snapshot must be an error")
	}
	if !strings.Contains(err.Error(), missing) {
		t.Fatalf("error %q must name the hash", err)
	}
}

func TestLoadSnapshotByHashRefusesAnEditedSnapshot(t *testing.T) {
	store := filepath.Join(t.TempDir(), "installed")
	src := sampleConfig(t)
	a := stageAndCommit(t, store, src)
	writeCfg(t, src, "agents/planner.yaml", "name: planner\nmodel: fast\ninstruction: plan harder\noutput: plan\nendpoint: http://127.0.0.1:1\n")
	stageAndCommit(t, store, src) // A is now an old, non-pointer snapshot
	got := tamperSnapshot(t, store, a, "agents/planner.yaml")

	_, err := LoadSnapshotByHash(store, a)
	if err == nil {
		t.Fatal("a snapshot edited in place must not load")
	}
	if want := mismatchText(a, got); !strings.Contains(err.Error(), want) {
		t.Fatalf("error %q, want it to contain %q", err, want)
	}
}
