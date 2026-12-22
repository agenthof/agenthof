package ledger

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"testing"
)

func linkHash(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func TestLinkVerifier_Step(t *testing.T) {
	l1 := `{"prev":"","seq":1}`
	l2 := fmt.Sprintf(`{"prev":%q,"seq":2}`, linkHash(l1))

	v := NewLinkVerifier(0)
	h, err := v.Step([]byte(l1))
	if err != nil || h != linkHash(l1) || v.Prev() != h || v.Count() != 1 {
		t.Fatalf("l1: head=%q err=%v prev=%q count=%d", h, err, v.Prev(), v.Count())
	}
	if h, err = v.Step([]byte(l2)); err != nil || h != linkHash(l2) || v.Count() != 2 {
		t.Fatalf("l2: head=%q err=%v count=%d", h, err, v.Count())
	}

	cases := []struct {
		name string
		line string
		kind LinkErrorKind
	}{
		{"tampered prev", `{"prev":"deadbeef","seq":3}`, LinkPrev},
		{"bad seq", fmt.Sprintf(`{"prev":%q,"seq":9}`, linkHash(l2)), LinkSeq},
		{"seq dropped", fmt.Sprintf(`{"prev":%q}`, linkHash(l2)), LinkSeqMode},
		{"not a record", `not json`, LinkParse},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := *v
			_, err := w.Step([]byte(c.line))
			var le *LinkError
			if !errors.As(err, &le) || le.Kind != c.kind {
				t.Fatalf("err = %v, want kind %v", err, c.kind)
			}
			if w.Prev() != v.Prev() || w.Count() != v.Count() {
				t.Fatalf("a rejected line moved the head: %q/%d", w.Prev(), w.Count())
			}
		})
	}

	// A non-zero base resumes mid-chain and fixes seq mode.
	r := NewLinkVerifier(5)
	if _, err := r.Step([]byte(`{"prev":"","seq":6}`)); err != nil {
		t.Fatalf("base 5 first line: %v", err)
	}
	if _, err := NewLinkVerifier(5).Step([]byte(`{"prev":"","seq":1}`)); err == nil {
		t.Fatal("base 5 accepted seq 1")
	}
}
