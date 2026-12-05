package agentcard

import (
	"crypto/ed25519"
	"strings"
	"testing"
)

// Canonicalization is not idempotent on a large exact integer: jcs emits the
// ECMAScript shortest form, and checkExactInteger would reject that output if
// it were fed back in (see checkExactInteger's doc comment). These tests pin
// the reason that does not reach the production signing path: Sign preserves
// the card's original number literals verbatim, so Sign and Verify
// canonicalize the same source literal and always agree, and Sign's output is
// always a valid Sign input.

// numbers whose canonical form differs from their literal, exercising both
// branches of checkExactInteger.
var canonicalNumberLiterals = []string{
	`1152921504606846976`,   // 2^60, exact integer: checkExactInteger passes, ES6 form differs
	`1.2345678901234567e20`, // has '.'/'e': checkExactInteger is skipped
}

func TestSignPreservesNumberLiteralAndRoundTrips(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	anchors := []Anchor{{KID: "k1", Key: pub}}

	for _, lit := range canonicalNumberLiterals {
		t.Run(lit, func(t *testing.T) {
			card := `{"name":"a","version":"1","n":` + lit + `}`

			signed, err := Sign([]byte(card), "k1", priv)
			if err != nil {
				t.Fatalf("Sign errored on a card holding %s: %v", lit, err)
			}
			if !strings.Contains(string(signed), lit) {
				t.Fatalf("Sign re-serialized the number; output %s dropped literal %s", signed, lit)
			}

			c, err := Parse(signed)
			if err != nil {
				t.Fatalf("Parse(signed) errored: %v", err)
			}
			if _, err := Verify(c, anchors); err != nil {
				t.Fatalf("Verify of a freshly signed card errored: %v", err)
			}

			// Sign's output is itself a valid Sign input: the canonical body is
			// never fed back as JSON, so re-signing round-trips.
			reSigned, err := Sign(signed, "k1", priv)
			if err != nil {
				t.Fatalf("re-Sign of Sign output errored: %v", err)
			}
			c2, err := Parse(reSigned)
			if err != nil {
				t.Fatalf("Parse(re-signed) errored: %v", err)
			}
			if _, err := Verify(c2, anchors); err != nil {
				t.Fatalf("Verify of a re-signed card errored: %v", err)
			}
		})
	}
}

// A card whose number is the ECMAScript shortest form of a large exact integer
// (jcs's own output) is refused at Sign, fail-closed — it never becomes a
// signed-but-unverifiable card.
func TestSignRefusesInexactIntegerLiteral(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	// 1152921504606847000 is the ES6 form of 2^60 but is not itself an exactly
	// representable integer.
	_, err = Sign([]byte(`{"name":"a","version":"1","n":1152921504606847000}`), "k1", priv)
	if err == nil {
		t.Fatal("Sign accepted an integer literal float64 cannot hold exactly; want a fail-closed error")
	}
	if !strings.Contains(err.Error(), "not exactly representable") {
		t.Fatalf("Sign error = %v, want an exact-integer refusal", err)
	}
}
