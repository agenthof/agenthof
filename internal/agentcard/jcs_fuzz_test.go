package agentcard

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

// FuzzJCS drives the production canonicalization entry (signedBody) and
// asserts what a successful canonicalization must guarantee.
func FuzzJCS(f *testing.F) {
	for _, s := range []string{
		fuzzSigCard,
		`{"n":9007199254740993}`,
		`{"n":9007199254740992,"m":-0,"k":1E3}`,
		`{"n":1.2345678901234567e20}`,
		`{"a":{"b":{"c":{"d":{"e":{"f":[[[[1]]]]}}}}}}`,
		`{"s":"😀 é \u0000 \/"}`,
		`{"s":"\ud800"}`,
		`[1,2,3]`,
		`"text"`,
		`{"b":1,"a":2,"signatures":[]}`,
		`null`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		y, err := signedBody(b)
		if err != nil {
			// Non-objects, invalid UTF-8, folded signatures keys and
			// unrepresentable numbers are reject paths.
			return
		}
		if !utf8.Valid(y) {
			t.Fatalf("canonical form is not valid UTF-8: %q (from %q)", y, b)
		}

		// (a) The canonical form means the same as the input minus its
		// top-level signatures member, numbers compared as float64.
		var want map[string]any
		if err := json.Unmarshal(b, &want); err != nil {
			// A number outside float64 range decodes under UseNumber but
			// not here; there is nothing to compare against.
			return
		}
		if want == nil {
			// An accepted non-object (a bare null) has no members to
			// compare; only the UTF-8 guarantee above applies.
			return
		}
		delete(want, "signatures")
		var got map[string]any
		if err := json.Unmarshal(y, &got); err != nil {
			t.Fatalf("canonical form does not decode: %v (%q from %q)", err, y, b)
		}
		if !reflect.DeepEqual(want, got) {
			t.Fatalf("canonical form changes meaning:\n in:  %q\n out: %q", b, y)
		}

		// (b) Re-canonicalizing the output yields the same bytes, or is
		// refused for the exact-integer rule; never different bytes.
		z, err := signedBody(y)
		if err != nil {
			if !strings.Contains(err.Error(), "not exactly representable") {
				t.Fatalf("re-canonicalizing %q failed unexpectedly: %v", y, err)
			}
			return
		}
		if !bytes.Equal(y, z) {
			t.Fatalf("canonical form is not stable:\n first:  %q\n second: %q", y, z)
		}
	})
}

// TestJCSFuzzValidSeedsAccepted pins that the accepting seeds canonicalize.
func TestJCSFuzzValidSeedsAccepted(t *testing.T) {
	for _, s := range []string{
		fuzzSigCard, `{"n":9007199254740992,"m":-0,"k":1E3}`, `{"s":"😀 é \u0000 \/"}`,
		`{"a":{"b":{"c":{"d":{"e":{"f":[[[[1]]]]}}}}}}`, `{"b":1,"a":2,"signatures":[]}`, `null`,
	} {
		if _, err := signedBody([]byte(s)); err != nil {
			t.Errorf("signedBody(%q): %v", s, err)
		}
	}
}
