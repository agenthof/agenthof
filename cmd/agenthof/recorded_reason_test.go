package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestRootsForDerivesStoreAndResolvedControlDir(t *testing.T) {
	real := t.TempDir()
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(real, link); err != nil {
		t.Skip(err)
	}
	cl := filepath.Join(link, "control.jsonl")
	c := rootsFor(cl, "/c/cfg", "", "/c/art/")
	resolved, _ := filepath.EvalSymlinks(link)
	for _, want := range []string{link, resolved, installedStore(cl), "/c/cfg", "/c/art/"} {
		if !containsString(c.roots, want) {
			t.Fatalf("roots %v missing %q", c.roots, want)
		}
	}
	for _, r := range c.roots {
		if r == "" {
			t.Fatalf("empty root kept: %v", c.roots)
		}
	}
	got := c.recordedReason(fmt.Errorf("x: %w", &fs.PathError{Op: "open", Path: filepath.Join(resolved, "control.jsonl"), Err: syscall.EACCES}))
	if got != "x: open control.jsonl: permission denied" {
		t.Fatalf("got %q", got)
	}
}

func TestCmdRootsWithExtendsWithoutMutating(t *testing.T) {
	c := rootsFor("/c/ctl/control.jsonl", "", "", "")
	n := len(c.roots)
	d := c.with("/k/keys")
	if len(c.roots) != n {
		t.Fatalf("with mutated the receiver")
	}
	if got := d.recordedReason(errors.New("read /k/keys/pub: no such file")); got != "read pub: no such file" {
		t.Fatalf("got %q", got)
	}
}

func TestRecordedReasonScrubsThenCaps(t *testing.T) {
	root := "/" + strings.Repeat("r", maxRecordedErrLen+50)
	c := cmdRoots{roots: []string{root}}
	got := c.recordedReason(fmt.Errorf("open %s/f: denied", root))
	if got != "open f: denied" {
		t.Fatalf("got %q", got)
	}
	if strings.Contains(got, "rrrr") {
		t.Fatalf("partial root reappeared: %q", got)
	}
}

func TestRecordedReasonCapsBytesAndNil(t *testing.T) {
	c := cmdRoots{}
	if got := c.recordedReason(errors.New(strings.Repeat("e", 500))); len(got) != maxRecordedErrLen {
		t.Fatalf("len %d", len(got))
	}
	if c.recordedReason(nil) != "" {
		t.Fatal("nil must render empty")
	}
}

func containsString(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}
