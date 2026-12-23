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
