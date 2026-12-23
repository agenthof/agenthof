package origin

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"syscall"
	"testing"
)

func TestScrubErrorWrappedPathErrorBecomesRootRelative(t *testing.T) {
	pe := &fs.PathError{Op: "open", Path: "/root/store/ab/x", Err: syscall.EACCES}
	err := fmt.Errorf("read snapshot: %w", pe)
	got := ScrubError(err, "/root/store")
	want := "read snapshot: open ab/x: permission denied"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestScrubErrorPathOutsideEveryRootBecomesBaseName(t *testing.T) {
	pe := &fs.PathError{Op: "mkdir", Path: "/elsewhere/deep/anc", Err: syscall.EACCES}
	got := ScrubError(fmt.Errorf("w: %w", pe), "/root/store")
	if want := "w: mkdir anc: permission denied"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestScrubErrorLinkErrorAndJoin(t *testing.T) {
	le := &os.LinkError{Op: "rename", Old: "/root/store/a/old", New: "/root/store/a/new", Err: syscall.ENOENT}
	pe := &fs.PathError{Op: "open", Path: "/root/store/z", Err: syscall.EACCES}
	got := ScrubError(errors.Join(le, pe), "/root/store")
	if strings.Contains(got, "/root") {
		t.Fatalf("host path leaked: %q", got)
	}
	if !strings.Contains(got, "rename a/old a/new: no such file") || !strings.Contains(got, "open z: permission denied") {
		t.Fatalf("got %q", got)
	}
}

func TestScrubErrorNil(t *testing.T) {
	if got := ScrubError(nil, "/root"); got != "" {
		t.Fatalf("got %q", got)
	}
}

func TestScrubRootsBareRootBecomesBaseName(t *testing.T) {
	got := ScrubRoots("config root /root/cfg: stat /root/cfg: no such file or directory", "/root/cfg")
	if want := "config root cfg: stat cfg: no such file or directory"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestScrubRootsTrailingSlashRoot(t *testing.T) {
	got := ScrubRoots("open /root/art/sha: denied", "/root/art/")
	if want := "open sha: denied"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestScrubRootsSymlinkedSpellingsExact(t *testing.T) {
	roots := []string{"/var/f/T", "/private/var/f/T"}
	got := ScrubRoots("/private/var/f/T/control.jsonl", roots...)
	if got != "control.jsonl" {
		t.Fatalf("got %q, want exactly control.jsonl", got)
	}
	got = ScrubRoots("open /var/f/T/control.jsonl: x", roots...)
	if got != "open control.jsonl: x" {
		t.Fatalf("got %q", got)
	}
}

func TestScrubRootsTokenBoundary(t *testing.T) {
	for _, in := range []string{
		"GET https://x/catalogs/y failed",
		"see mycatalogs/z",
		"logsfoo/bar",
		"logs.bak/bar",
	} {
		if got := ScrubRoots(in, "logs"); got != in {
			t.Fatalf("over-scrubbed %q -> %q", in, got)
		}
	}
	if got := ScrubRoots("open logs/a.jsonl: x", "logs"); got != "open a.jsonl: x" {
		t.Fatalf("got %q", got)
	}
}

func TestScrubRootsBoundaryPrefixes(t *testing.T) {
	for _, in := range []string{`"/r/cfg/a"`, "k=/r/cfg/a", "(/r/cfg/a)", "x:/r/cfg/a"} {
		if got := ScrubRoots(in, "/r/cfg"); strings.Contains(got, "/r/cfg") {
			t.Fatalf("not stripped: %q -> %q", in, got)
		}
	}
	if got := ScrubRoots("in /r/cfg.", "/r/cfg"); got != "in cfg." {
		t.Fatalf("got %q", got)
	}
}

func TestScrubRootsNoOps(t *testing.T) {
	in := "open /x/y: stat . / ab/c"
	for _, root := range []string{"", ".", "/", "ab", "./"} {
		if got := ScrubRoots(in, root); got != in {
			t.Fatalf("root %q changed %q -> %q", root, in, got)
		}
	}
}

func TestScrubRootsLongestRootFirst(t *testing.T) {
	got := ScrubRoots("open /r/store/ab/x", "/r", "/r/store")
	if want := "open ab/x"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestScrubRootsAncestorFormattedInIsAResidual(t *testing.T) {
	// A path above every root, formatted into text rather than carried by a
	// path error, is not recognised: documented current behaviour.
	in := "mkdir /above/all: denied"
	if got := ScrubRoots(in, "/above/all/under"); got != in {
		t.Fatalf("got %q", got)
	}
}

func TestScrubErrorDoesNotWorsenWhenPathIsAnAncestorOfARoot(t *testing.T) {
	root := "/home/u/proj/.agenthof/installed"
	err := fmt.Errorf("create %s/ab: %w", root, &fs.PathError{Op: "mkdir", Path: "/home", Err: syscall.EACCES})
	got := ScrubError(err, root)
	if want := "create ab: mkdir home: permission denied"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	joined := ScrubError(errors.Join(err, errors.New("x")), root)
	if strings.Contains(joined, "u/proj") {
		t.Fatalf("layout leaked through Join: %q", joined)
	}
}

func TestScrubErrorPathIsAWholeTokenOnly(t *testing.T) {
	err := fmt.Errorf("agents/x.yaml: see https://h/x/y: %w", &fs.PathError{Op: "open", Path: "/x", Err: syscall.ENOENT})
	got := ScrubError(err)
	if want := "agents/x.yaml: see https://h/x/y: open x: no such file or directory"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestScrubRootsAfterNonSpaceSeparators(t *testing.T) {
	for _, sep := range []string{"\n", "\t", "'", "[", ",", "<", "`", ";", "@", "{"} {
		in := "a.yaml: bad" + sep + "/r/cfg/agents/b.yaml"
		got := ScrubRoots(in, "/r/cfg")
		if strings.Contains(got, "/r/cfg") {
			t.Fatalf("sep %q leaked: %q", sep, got)
		}
	}
	joined := ScrubError(errors.Join(errors.New("a.yaml: bad"), errors.New("/r/cfg/agents/b.yaml: bad")), "/r/cfg")
	if joined != "a.yaml: bad\nagents/b.yaml: bad" {
		t.Fatalf("got %q", joined)
	}
}

func TestScrubRootsShortSingleElementRelativeRootLeavesQuotedEvidence(t *testing.T) {
	for _, in := range []string{`agent "config/reader" failed`, "role=config/x"} {
		if got := ScrubRoots(in, "config"); got != in {
			t.Fatalf("over-scrubbed %q -> %q", in, got)
		}
	}
	// Even the narrow rule treats line breaks and tabs as boundaries.
	for _, in := range []string{"a.yaml: bad\ncfg/agents/b.yaml", "x\tcfg/agents/b.yaml"} {
		if got := ScrubRoots(in, "cfg"); strings.Contains(got, "cfg/") {
			t.Fatalf("leaked %q -> %q", in, got)
		}
	}
}

func TestScrubRootsMultiElementRelativeRootUsesInvertedBoundary(t *testing.T) {
	root := "../../home/u/cfg"
	for _, in := range []string{`read "` + root + `/agents/a.yaml"`, "path=" + root + "/agents/a.yaml", "load (" + root + "/agents/a.yaml)", "a\n" + root + "/agents/a.yaml"} {
		if got := ScrubRoots(in, root); strings.Contains(got, "home/u") {
			t.Fatalf("leaked %q -> %q", in, got)
		}
	}
}

func TestScrubErrorRelativeRootJoinedErrors(t *testing.T) {
	got := ScrubError(errors.Join(errors.New("a.yaml: bad"), errors.New("cfg/agents/b.yaml: bad")), "cfg")
	if want := "a.yaml: bad\nagents/b.yaml: bad"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestScrubRootsStagingNameRemoved(t *testing.T) {
	root := ".agenthof/installed/.stage-123"
	got := ScrubRoots("open "+root+"/agents/a.yaml: denied", root)
	if want := "open agents/a.yaml: denied"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	if got := ScrubRoots(`bad "`+root+`/agents/a.yaml"`, root); got != `bad "agents/a.yaml"` {
		t.Fatalf("got %q", got)
	}
}

func TestScrubRootsDoesNotFuseBaseNameOntoRemainder(t *testing.T) {
	for in, want := range map[string]string{
		"/r/cfg/é.yaml":      "é.yaml",
		"/r/cfg/@scope/pkg":  "@scope/pkg",
		"/r/cfg/*.yaml":      "*.yaml",
		"open /r/cfg/: x":    "open cfg: x",
		"open \"/r/cfg/\" x": "open \"cfg\" x",
	} {
		if got := ScrubRoots(in, "/r/cfg"); got != want {
			t.Fatalf("%q -> %q, want %q", in, got, want)
		}
	}
}

func TestScrubRootsRootWithTrailingSepAndNothingAfter(t *testing.T) {
	if got := ScrubRoots("open /r/cfg/: x", "/r/cfg"); got != "open cfg: x" {
		t.Fatalf("got %q", got)
	}
}
