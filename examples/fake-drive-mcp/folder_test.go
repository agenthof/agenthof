package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestFolderID(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"Weekly Sync.txt", "weekly_sync"},
		{"a b.md", "a_b"},
		{"harbor-lane_huddle.txt", "harbor-lane_huddle"},
		{"ALLCAPS.TXT", "allcaps"},
		{"weird!@#name.txt", "weird___name"},
	} {
		if got := folderID(c.in); got != c.want {
			t.Errorf("folderID(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func writeNote(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestLoadFolderFiltersAndReads(t *testing.T) {
	dir := t.TempDir()
	writeNote(t, dir, "Weekly Sync.txt", "Weekly Sync\n\nOct 1, 2026\nbody")
	writeNote(t, dir, "plain.txt", "plain body")
	writeNote(t, dir, ".DS_Store", "junk")
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	notes, err := loadFolder(dir)
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]note{}
	for _, n := range notes {
		byID[n.id] = n
	}
	if len(byID) != 2 {
		t.Fatalf("got %d notes, want 2 (dir and dotfile skipped)", len(byID))
	}
	ws, ok := byID["weekly_sync"]
	if !ok {
		t.Fatal("the spaced filename did not map to the space-free id weekly_sync")
	}
	if ws.body != "Weekly Sync\n\nOct 1, 2026\nbody" {
		t.Errorf("body not read verbatim: %q", ws.body)
	}
	if _, ok := byID["plain"]; !ok {
		t.Error("missing the plain note")
	}
}

func TestLoadFolderCollisionFatal(t *testing.T) {
	dir := t.TempDir()
	writeNote(t, dir, "a b.txt", "x")
	writeNote(t, dir, "a_b.txt", "y")
	if _, err := loadFolder(dir); err == nil {
		t.Fatal("want an error on a post-sanitise id collision, got nil")
	}
}

func connectNotes(t *testing.T, ns []note) *mcp.ClientSession {
	t.Helper()
	ctx := context.Background()
	ct, st := mcp.NewInMemoryTransports()
	ss, err := newServer(ns).Connect(ctx, st, nil)
	if err != nil {
		t.Fatalf("server connect: %v", err)
	}
	t.Cleanup(func() { _ = ss.Close() })
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "v0"}, nil).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatalf("client connect: %v", err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

func TestFolderServerSearchAndRead(t *testing.T) {
	dir := t.TempDir()
	writeNote(t, dir, "Weekly Sync.txt", "Weekly Sync\n\nOct 1, 2026\nhello world")
	writeNote(t, dir, "plain.txt", "plain body")
	ns, err := loadFolder(dir)
	if err != nil {
		t.Fatal(err)
	}
	cs := connectNotes(t, ns)

	// Empty query returns every note, one line per note.
	out, isErr := call(t, cs, "search", map[string]any{"query": ""})
	if isErr {
		t.Fatalf("search error: %s", out)
	}
	if n := len(strings.Split(strings.TrimSpace(out), "\n")); n != 2 {
		t.Fatalf("search \"\" returned %d lines, want 2: %q", n, out)
	}

	// Read by the space-free slug returns the body.
	body, isErr := call(t, cs, "readGoogleDoc", map[string]any{"documentId": "weekly_sync"})
	if isErr {
		t.Fatalf("read weekly_sync error: %s", body)
	}
	if !strings.Contains(body, "hello world") {
		t.Errorf("read body = %q", body)
	}

	// A traversal id selects nothing (enumerated ids only; no path join).
	out, isErr = call(t, cs, "readGoogleDoc", map[string]any{"documentId": "../../etc/passwd"})
	if !isErr {
		t.Errorf("a traversal documentId should be not-found (isError), got %q", out)
	}
}
