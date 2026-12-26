package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// writeParentLedger writes a one-line ledger whose first event names parent.
func writeParentLedger(t *testing.T, dir, id, parent string) {
	t.Helper()
	line := `{"binding":{"parent_run_id":"` + parent + `"}}` + "\n"
	if parent == "" {
		line = `{"binding":{}}` + "\n"
	}
	if err := os.WriteFile(filepath.Join(dir, id+".jsonl"), []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestTreeRunIDsClosureFromRoot(t *testing.T) {
	dir := t.TempDir()
	writeParentLedger(t, dir, "r-a1", "")
	writeParentLedger(t, dir, "r-b2", "r-a1")
	writeParentLedger(t, dir, "r-c3", "r-b2")
	writeParentLedger(t, dir, "r-d4", "")
	writeParentLedger(t, dir, "r-e5", "r-d4")
	got, err := treeRunIDs(dir, "r-a1")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"r-a1", "r-b2", "r-c3"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestTreeRunIDsSkipsNonLocalIDs(t *testing.T) {
	dir := t.TempDir()
	writeParentLedger(t, dir, "r-a1", "")
	writeParentLedger(t, dir, "r-b2", "r-a1")
	writeParentLedger(t, dir, "r-c3", "../../etc/x")
	writeParentLedger(t, dir, "NOTLOCAL", "r-a1")
	got, err := treeRunIDs(dir, "r-a1")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"r-a1", "r-b2"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestTreeRunIDsCycleSafe(t *testing.T) {
	dir := t.TempDir()
	writeParentLedger(t, dir, "r-a1", "r-c3")
	writeParentLedger(t, dir, "r-b2", "r-a1")
	writeParentLedger(t, dir, "r-c3", "r-b2")
	got, err := treeRunIDs(dir, "r-a1")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"r-a1", "r-b2", "r-c3"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestTreeRunIDsNonLocalRootIsEmpty(t *testing.T) {
	dir := t.TempDir()
	writeParentLedger(t, dir, "r-a1", "")
	got, err := treeRunIDs(dir, "../x")
	if err != nil || got != nil {
		t.Fatalf("got %v, %v", got, err)
	}
}

func TestTreeRunIDsRootWithoutLedgerIsAlone(t *testing.T) {
	dir := t.TempDir()
	writeParentLedger(t, dir, "r-b2", "")
	got, err := treeRunIDs(dir, "r-a1")
	if err != nil || !reflect.DeepEqual(got, []string{"r-a1"}) {
		t.Fatalf("got %v, %v", got, err)
	}
}

func TestTreeRunIDsMissingLogDirErrors(t *testing.T) {
	if _, err := treeRunIDs(filepath.Join(t.TempDir(), "nope"), "r-a1"); err == nil {
		t.Fatal("want an error for a missing log directory")
	}
}
