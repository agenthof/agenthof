package ledger

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// noSeqLines returns n valid no-seq lines chained from genesis, plus the head
// (hash, count) after each prefix: heads[k] is the head after k lines.
func noSeqLines(n int) (lines [][]byte, heads []Head) {
	heads = []Head{{}}
	prev := ""
	for i := 1; i <= n; i++ {
		l := []byte(fmt.Sprintf(`{"prev":%q,"n":%d}`, prev, i))
		sum := sha256.Sum256(l)
		prev = hex.EncodeToString(sum[:])
		lines = append(lines, l)
		heads = append(heads, Head{Hash: prev, Count: i})
	}
	return lines, heads
}

func writeLines(t testing.TB, path string, lines [][]byte) {
	t.Helper()
	var b []byte
	for _, l := range lines {
		b = append(b, l...)
		b = append(b, '\n')
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestOpenResumeMatchesGenesisHead(t *testing.T) {
	const n = 7
	lines, heads := noSeqLines(n)
	dir := t.TempDir()
	for k := 0; k <= n; k++ {
		gp := filepath.Join(dir, fmt.Sprintf("g%d.jsonl", k))
		rp := filepath.Join(dir, fmt.Sprintf("r%d.jsonl", k))
		writeLines(t, gp, lines[:k])
		writeLines(t, rp, lines[:k])
		g, err := Open(gp, Unlocked)
		if err != nil {
			t.Fatal(err)
		}
		r, err := OpenResume(rp, Unlocked, heads[k])
		if err != nil {
			t.Fatalf("k=%d: %v", k, err)
		}
		for _, l := range lines[k:] {
			if err := g.Append(l); err != nil {
				t.Fatal(err)
			}
			if err := r.Append(l); err != nil {
				t.Fatalf("k=%d resumed append: %v", k, err)
			}
		}
		if r.Prev() != g.Prev() || r.Count() != g.Count() || r.Count() != n {
			t.Fatalf("k=%d: resumed (%s,%d) != genesis (%s,%d)", k, r.Prev(), r.Count(), g.Prev(), g.Count())
		}
		_ = g.Close()
		_ = r.Close()
		a, _ := os.ReadFile(gp)
		b, _ := os.ReadFile(rp)
		if string(a) != string(b) {
			t.Fatalf("k=%d: files differ", k)
		}
	}
}

func TestOpenResumeRejectsSeqLineLikeGenesis(t *testing.T) {
	lines, heads := noSeqLines(3)
	dir := t.TempDir()
	gp, rp := filepath.Join(dir, "g.jsonl"), filepath.Join(dir, "r.jsonl")
	writeLines(t, gp, lines)
	writeLines(t, rp, lines)
	g, err := Open(gp, Unlocked)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = g.Close() }()
	r, err := OpenResume(rp, Unlocked, heads[3])
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	bad := []byte(fmt.Sprintf(`{"prev":%q,"seq":4}`, heads[3].Hash))
	ge, re := g.Append(bad), r.Append(bad)
	if ge == nil || re == nil {
		t.Fatalf("seq line accepted: genesis=%v resumed=%v", ge, re)
	}
	if ge.Error() != re.Error() {
		t.Fatalf("errors differ: genesis=%q resumed=%q", ge, re)
	}
	// The verifier-level kind is LinkSeqMode.
	v := r.link
	if _, serr := v.Step(bad); serr == nil {
		t.Fatal("expected link error")
	} else if le := new(LinkError); !errors.As(serr, &le) || le.Kind != LinkSeqMode {
		t.Fatalf("kind = %v, want LinkSeqMode", serr)
	}
	if r.Count() != 3 || r.Prev() != heads[3].Hash {
		t.Fatal("rejected append moved the head")
	}
}

func TestOpenResumeMismatchFailsClosed(t *testing.T) {
	lines, heads := noSeqLines(4)
	dir := t.TempDir()
	p := filepath.Join(dir, "l.jsonl")
	writeLines(t, p, lines)
	wrongHash := Head{Hash: heads[3].Hash, Count: 4}
	// "zero" below: a zero head on a non-empty file means "resume empty", which must not append onto existing records.
	zeroHashCount := Head{Count: 4}
	for name, h := range map[string]Head{"hash": wrongHash, "emptyhash": zeroHashCount, "zero": {}} {
		c, err := OpenResume(p, Unlocked, h)
		if !errors.Is(err, ErrResumeMismatch) || c != nil {
			t.Fatalf("%s: got (%v, %v), want ErrResumeMismatch", name, c, err)
		}
	}
	// Torn tail (no final newline) is a mismatch.
	tp := filepath.Join(dir, "torn.jsonl")
	b, _ := os.ReadFile(p)
	if err := os.WriteFile(tp, b[:len(b)-1], 0o600); err != nil {
		t.Fatal(err)
	}
	if c, err := OpenResume(tp, Unlocked, heads[4]); !errors.Is(err, ErrResumeMismatch) || c != nil {
		t.Fatalf("torn: got (%v, %v)", c, err)
	}
	// Short file with a non-empty head.
	sp := filepath.Join(dir, "short.jsonl")
	writeLines(t, sp, lines[:2])
	if c, err := OpenResume(sp, Unlocked, heads[4]); !errors.Is(err, ErrResumeMismatch) || c != nil {
		t.Fatalf("short: got (%v, %v)", c, err)
	}
	// Missing path with a non-empty head is not created.
	mp := filepath.Join(dir, "missing.jsonl")
	if c, err := OpenResume(mp, Unlocked, heads[4]); !errors.Is(err, os.ErrNotExist) || c != nil {
		t.Fatalf("missing: got (%v, %v)", c, err)
	}
	if _, err := os.Stat(mp); err == nil {
		t.Fatal("missing path was created")
	}
}

func TestOpenResumeEmptyHead(t *testing.T) {
	lines, _ := noSeqLines(4)
	dir := t.TempDir()
	cp, rp := filepath.Join(dir, "c.jsonl"), filepath.Join(dir, "sub", "r.jsonl")
	c, err := Create(cp, Unlocked)
	if err != nil {
		t.Fatal(err)
	}
	r, err := OpenResume(rp, Unlocked, Head{})
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range lines {
		if err := c.Append(l); err != nil {
			t.Fatal(err)
		}
		if err := r.Append(l); err != nil {
			t.Fatal(err)
		}
	}
	if r.Prev() != c.Prev() || r.Count() != c.Count() {
		t.Fatal("head differs from Create+Append")
	}
	_ = c.Close()
	_ = r.Close()
}

func TestOpenResumeLockedContends(t *testing.T) {
	lines, heads := noSeqLines(2)
	p := filepath.Join(t.TempDir(), "l.jsonl")
	writeLines(t, p, lines)
	a, err := OpenResume(p, Locked, heads[2])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenResume(p, Locked, heads[2]); !errors.Is(err, ErrLockHeld) {
		t.Fatalf("second locked open: %v", err)
	}
	_ = a.Close()
	b, err := OpenResume(p, Locked, heads[2])
	if err != nil {
		t.Fatal(err)
	}
	_ = b.Close()
}

// A file whose true tail is past the trusted head (more records than head.Count)
// is declined, not trusted by count.
func TestOpenResumeDeclinesTailPastHead(t *testing.T) {
	lines, heads := noSeqLines(5)
	p := filepath.Join(t.TempDir(), "l.jsonl")
	writeLines(t, p, lines)
	c, err := OpenResume(p, Unlocked, heads[3])
	if !errors.Is(err, ErrResumeMismatch) || c != nil {
		t.Fatalf("got (%v, %v), want ErrResumeMismatch", c, err)
	}
}

// A last record larger than the initial read chunk is still found.
func TestOpenResumeLargeLastRecord(t *testing.T) {
	lines, heads := noSeqLines(2)
	pad := make([]byte, 20000)
	for i := range pad {
		pad[i] = 'x'
	}
	big := []byte(fmt.Sprintf(`{"prev":%q,"pad":%q}`, heads[2].Hash, pad))
	sum := sha256.Sum256(big)
	h := Head{Hash: hex.EncodeToString(sum[:]), Count: 3}
	p := filepath.Join(t.TempDir(), "l.jsonl")
	writeLines(t, p, append(lines, big))
	c, err := OpenResume(p, Unlocked, h)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if c.Prev() != h.Hash || c.Count() != 3 {
		t.Fatal("head not resumed")
	}
}
