package ledger

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// FuzzOpenResumeEquivalence: for arbitrary payloads and a split point, a chain
// resumed at the split reaches the same head and count as one opened from
// genesis over the same file, after appending the same suffix.
func FuzzOpenResumeEquivalence(f *testing.F) {
	f.Add([]byte("a"), []byte("b"), []byte("c"), uint8(1))
	f.Add([]byte(""), []byte("\x00\xff"), []byte(`"`), uint8(0))
	f.Add([]byte("x"), []byte("y"), []byte("z"), uint8(3))
	f.Fuzz(func(t *testing.T, p1, p2, p3 []byte, split uint8) {
		payloads := [][]byte{p1, p2, p3}
		var lines [][]byte
		heads := []Head{{}}
		prev := ""
		for i, p := range payloads {
			pj, err := json.Marshal(string(p))
			if err != nil {
				t.Skip()
			}
			l := []byte(`{"prev":"` + prev + `","n":` + string(rune('0'+i)) + `,"p":` + string(pj) + `}`)
			sum := sha256.Sum256(l)
			prev = hex.EncodeToString(sum[:])
			lines = append(lines, l)
			heads = append(heads, Head{Hash: prev, Count: i + 1})
		}
		k := int(split) % (len(lines) + 1)
		dir := t.TempDir()
		gp, rp := filepath.Join(dir, "g"), filepath.Join(dir, "r")
		writeLines(t, gp, lines[:k])
		writeLines(t, rp, lines[:k])
		g, err := Open(gp, Unlocked)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = g.Close() }()
		r, err := OpenResume(rp, Unlocked, heads[k])
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = r.Close() }()
		for _, l := range lines[k:] {
			if err := g.Append(l); err != nil {
				t.Fatal(err)
			}
			if err := r.Append(l); err != nil {
				t.Fatal(err)
			}
		}
		if r.Prev() != g.Prev() || r.Count() != g.Count() {
			t.Fatalf("resumed (%s,%d) != genesis (%s,%d)", r.Prev(), r.Count(), g.Prev(), g.Count())
		}
		a, _ := os.ReadFile(gp)
		b, _ := os.ReadFile(rp)
		if string(a) != string(b) {
			t.Fatal("files differ")
		}
	})
}
