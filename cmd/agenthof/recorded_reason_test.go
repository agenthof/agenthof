package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRootsForBindsResolvedSpellingsOfEveryDir(t *testing.T) {
	base := t.TempDir()
	realCtl := filepath.Join(base, "realctl")
	realCfg := filepath.Join(base, "realcfg")
	for _, d := range []string{realCtl, realCfg} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	linkCtl := filepath.Join(base, "linkctl")
	linkCfg := filepath.Join(base, "linkcfg")
	if err := os.Symlink(realCtl, linkCtl); err != nil {
		t.Skip(err)
	}
	if err := os.Symlink(realCfg, linkCfg); err != nil {
		t.Skip(err)
	}
	resCtl, _ := filepath.EvalSymlinks(linkCtl)
	resCfg, _ := filepath.EvalSymlinks(linkCfg)
	c := rootsFor(filepath.Join(linkCtl, "control.jsonl"), linkCfg, "", "")

	// Formatted-in text with a NESTED path, so relative differs from base.
	got := c.recordedReason(errors.New("open " + resCtl + "/installed/ab/x: denied"))
	if got != "open ab/x: denied" {
		t.Fatalf("control resolved spelling not bound: %q", got)
	}
	got = c.recordedReason(errors.New("open " + resCfg + "/agents/a.yaml: denied"))
	if got != "open agents/a.yaml: denied" {
		t.Fatalf("cfg resolved spelling not bound: %q", got)
	}
}

func TestRootsForBindsTheDirOfASymlinkedControlLogFile(t *testing.T) {
	base := t.TempDir()
	other := filepath.Join(base, "elsewhere", "deep")
	if err := os.MkdirAll(other, 0o755); err != nil {
		t.Fatal(err)
	}
	ctlDir := filepath.Join(base, "ctl")
	if err := os.MkdirAll(ctlDir, 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(other, "control.jsonl")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(ctlDir, "control.jsonl")
	if err := os.Symlink(target, link); err != nil {
		t.Skip(err)
	}
	c := rootsFor(link, "", "", "")
	resolved, _ := filepath.EvalSymlinks(other)
	got := c.recordedReason(errors.New("segments: " + resolved + "/control.jsonl.seg-000001 missing"))
	if got != "segments: control.jsonl.seg-000001 missing" {
		t.Fatalf("got %q", got)
	}
}

func TestRootsForDanglingControlLogLink(t *testing.T) {
	base := t.TempDir()
	missing := filepath.Join(base, "gone")
	link := filepath.Join(base, "control.jsonl")
	if err := os.Symlink(filepath.Join(missing, "control.jsonl"), link); err != nil {
		t.Skip(err)
	}
	c := rootsFor(link, "", "", "")
	// The dangling target's directory is where the ledger will live, so it
	// must be bound: a message naming it is scrubbed.
	if !containsString(c.roots, missing) {
		t.Fatalf("dangling target dir %q not bound: %v", missing, c.roots)
	}
	got := c.recordedReason(errors.New("segments: " + missing + "/nested/control.jsonl.seg-000001 missing"))
	if got != "segments: nested/control.jsonl.seg-000001 missing" {
		t.Fatalf("got %q", got)
	}
	for _, r := range c.roots {
		if r == "" || r == "." {
			t.Fatalf("bogus root %q in %v", r, c.roots)
		}
	}
}

func TestCmdRootsWithBindsResolvedSpellingAndDoesNotMutate(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "realkeys")
	if err := os.MkdirAll(real, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "linkkeys")
	if err := os.Symlink(real, link); err != nil {
		t.Skip(err)
	}
	resolved, _ := filepath.EvalSymlinks(link)
	b := cmdRoots{roots: []string{"/c/ctl/base"}}
	d1 := b.with(link)
	d2 := b.with("/k/other")
	if len(b.roots) != 1 {
		t.Fatalf("base mutated: %v", b.roots)
	}
	if got := d1.recordedReason(errors.New("read " + resolved + "/sub/pub: no")); got != "read sub/pub: no" {
		t.Fatalf("got %q", got)
	}
	if containsString(d2.roots, link) || containsString(d1.roots, "/k/other") {
		t.Fatalf("with calls share state: %v %v", d1.roots, d2.roots)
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
