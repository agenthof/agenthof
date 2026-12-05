package config

import (
	"bytes"
	"errors"
	"io"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// integrityDocCount counts the YAML documents in data independently of
// ParseIntegrity (a bare-node decode loop, no Unmarshaler involved). Syntax
// faults stop the count: ParseIntegrity cannot have accepted such input.
func integrityDocCount(data []byte) int {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	n := 0
	for {
		var doc yaml.Node
		if err := dec.Decode(&doc); err != nil {
			if errors.Is(err, io.EOF) {
				return n
			}
			return n + 1
		}
		n++
	}
}

// FuzzParseIntegrity checks the success invariants of ParseIntegrity: an
// accepted file holds at most one YAML document, the value it returns is
// valid, and it survives a marshal/parse round-trip unchanged (the one
// default, anchor_backend.kind, is explicit after the first parse, so the
// second parse must be a fixed point).
func FuzzParseIntegrity(f *testing.F) {
	f.Add([]byte("sink: local\nanchor: none\n"))
	f.Add([]byte("sink: worm\nsink_backend:\n  kind: s3-object-lock\n  url: https://store.example.com/bucket\n  mode: compliance\n  retention: 7y\n  credential:\n    credential_source: static_env\n    client_auth: sigv4\n    client_id_env: AK\n    client_secret_env: SK\n"))
	f.Add([]byte("anchor: tlog\nanchor_backend:\n  url: https://log.example.com\n"))
	f.Add([]byte(""))
	f.Add([]byte("# only a comment\n"))
	f.Add([]byte("sink: local\n---\nanchor: tlog\n"))
	f.Add([]byte("sink: local\n---\n"))
	f.Add([]byte("ancher: x\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		got, err := ParseIntegrity(data)
		if err != nil {
			return
		}
		if verr := got.Validate(); verr != nil {
			t.Fatalf("ParseIntegrity accepted %q but Validate = %v", data, verr)
		}
		if n := integrityDocCount(data); n > 1 {
			t.Fatalf("ParseIntegrity accepted %q holding %d YAML documents", data, n)
		}
		out, merr := yaml.Marshal(got)
		if merr != nil {
			t.Fatalf("Marshal(%+v) = %v", got, merr)
		}
		again, perr := ParseIntegrity(out)
		if perr != nil {
			t.Fatalf("round-trip: accepted %q, re-parse of its marshal %q = %v", data, out, perr)
		}
		out2, merr := yaml.Marshal(again)
		if merr != nil {
			t.Fatalf("Marshal(%+v) = %v", again, merr)
		}
		// Compared as marshaled bytes: a nil and an empty duplicate list are
		// the same posture and marshal identically.
		if !bytes.Equal(out, out2) {
			t.Fatalf("round-trip not a fixed point for %q:\nfirst  %q\nsecond %q", data, out, out2)
		}
	})
}

// FuzzParseRetention checks the success invariants of ParseRetention: an
// accepted retention lies within [RetentionMin, RetentionMax] and is a whole
// number of days (no wrapped or fractional duration).
func FuzzParseRetention(f *testing.F) {
	for _, s := range []string{"30d", "7y", "1d", "100y", "36500d", "", "99999999999999999999d", "9223372036854775807y", "-5d", "0d", "36h", "1.5y", "30"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		d, err := ParseRetention(s)
		if err != nil {
			return
		}
		if d < RetentionMin || d > RetentionMax {
			t.Fatalf("ParseRetention(%q) = %v, outside [%v, %v]", s, d, RetentionMin, RetentionMax)
		}
		if d%RetentionDay != 0 {
			t.Fatalf("ParseRetention(%q) = %v, not a whole number of days", s, d)
		}
		if d < time.Duration(0) {
			t.Fatalf("ParseRetention(%q) = %v, overflowed", s, d)
		}
	})
}

// TestIntegrityFuzzValidSeedsAccepted pins that the accepting seeds are
// accepted, so the success-path oracles above are not vacuous.
func TestIntegrityFuzzValidSeedsAccepted(t *testing.T) {
	for _, s := range []string{
		"sink: local\nanchor: none\n",
		"sink: worm\nsink_backend:\n  kind: s3-object-lock\n  url: https://store.example.com/bucket\n  mode: compliance\n  retention: 7y\n  credential:\n    credential_source: static_env\n    client_auth: sigv4\n    client_id_env: AK\n    client_secret_env: SK\n",
		"anchor: tlog\nanchor_backend:\n  url: https://log.example.com\n",
	} {
		if _, err := ParseIntegrity([]byte(s)); err != nil {
			t.Errorf("ParseIntegrity(%q): %v", s, err)
		}
	}
	for _, s := range []string{"30d", "7y", "1d", "100y", "36500d"} {
		if _, err := ParseRetention(s); err != nil {
			t.Errorf("ParseRetention(%q): %v", s, err)
		}
	}
}
