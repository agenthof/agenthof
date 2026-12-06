package agentcard

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

const (
	fuzzHostCard = `{"name":"h","capabilities":{"extensions":[{"uri":"https://agenthof.dev/ext/agent/v1","params":{"host-program":{"program":"triage-bot","builds":[{"os":"darwin","arch":"arm64","sha256":"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}]}}}]}}`
	fuzzSigCard  = `{"name":"billing","description":"d","version":"1","capabilities":{"extensions":[{"uri":"https://agenthof.dev/ext/agent/v1","params":{"artifact":"img@sha256:aaa"}}]},"signatures":[{"protected":"e30","signature":"c2ln"}]}`
)

// fuzzTopKeys lists the top-level keys of a JSON object with a json.Decoder
// walk of its own, never through the code under test.
// ok is false when raw is not a JSON object (a degenerate accepted card such
// as a bare null), in which case there are no keys to walk.
func fuzzTopKeys(t *testing.T, raw []byte) (keys []string, ok bool) {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, false
	}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			t.Fatalf("key walk of %q: %v", raw, err)
		}
		key, ok := tok.(string)
		if !ok {
			t.Fatalf("non-string key token %v in %q", tok, raw)
		}
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			t.Fatalf("value of key %q in %q: %v", key, raw, err)
		}
		keys = append(keys, key)
	}
	return keys, true
}

func FuzzAgentcardParse(f *testing.F) {
	for _, s := range []string{
		"",
		fuzzSigCard,
		`{"Name":"billing"}`,
		fuzzHostCard,
		`{"name":"no-extension"}`,
		`{"name":"a","tools":1,"TOOLS":2}`,
		`null`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		c, err := Parse(b)
		if err != nil {
			return
		}
		if len(b) > MaxCardBytes {
			t.Fatalf("accepted %d bytes, over the %d cap", len(b), MaxCardBytes)
		}
		c2, err := Parse(b)
		if err != nil {
			t.Fatalf("second Parse of an accepted input failed: %v", err)
		}
		if !reflect.DeepEqual(c, c2) {
			t.Fatalf("Parse is not deterministic for %q", b)
		}
		if keys, ok := fuzzTopKeys(t, b); ok {
			for i, k := range keys {
				for _, k2 := range keys[i+1:] {
					if strings.EqualFold(k, k2) {
						t.Fatalf("accepted card has fold-equal top-level keys %q and %q: %q", k, k2, b)
					}
				}
				for _, r := range k {
					if r > 127 {
						t.Fatalf("accepted card has non-ASCII top-level key %q: %q", k, b)
					}
				}
			}
		}
		if ext, err := c.Extension(); err == nil && ext.Artifact == "" && ext.HostProgram == nil {
			t.Fatalf("accepted extension carries no artifact form for %q", b)
		}
	})
}

func FuzzAgentcardSignedBody(f *testing.F) {
	for _, s := range []string{
		fuzzSigCard,
		`{"name":"a","Signatures":[]}`,
		`{"name":"a","SIGNATURES":[{"protected":"e30"}]}`,
		testBody,
		fuzzHostCard,
		`null`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		card, err := Parse(b)
		if err != nil {
			return
		}
		inKeys, isObj := fuzzTopKeys(t, b)
		if !isObj {
			// A degenerate accepted card (bare null): no key walk applies.
			return
		}
		var exact, variant bool
		for _, k := range inKeys {
			switch {
			case k == "signatures":
				exact = true
			case strings.EqualFold(k, "signatures"):
				variant = true
			}
		}
		body, err := signedBody(b)
		if variant {
			if err == nil {
				t.Fatalf("signedBody accepted a fold-variant signatures key in %q", b)
			}
			return
		}
		if err != nil {
			// jcs is stricter than Parse (for example, exact-integer range);
			// refusing is fail-closed, so there is nothing to compare.
			return
		}
		keys, bodyObj := fuzzTopKeys(t, body)
		if !bodyObj {
			t.Fatalf("signed body is not a JSON object: %q", body)
		}
		for _, k := range keys {
			if strings.EqualFold(k, "signatures") {
				t.Fatalf("signed body still carries %q: %q", k, body)
			}
		}
		if !exact {
			whole, err := jcsRaw(b)
			if err != nil || !bytes.Equal(whole, body) {
				t.Fatalf("no signatures member, yet body %q != canonical card %q (%v)", body, whole, err)
			}
		}
		// What is signed is what is acted on.
		stripped, err := Parse(body)
		if err != nil {
			t.Fatalf("signed body does not parse: %v (%q)", err, body)
		}
		if stripped.Name != card.Name || stripped.Description != card.Description || stripped.Version != card.Version {
			t.Fatalf("signed body changes the card identity: %q vs %q", body, b)
		}
		if len(stripped.Signatures) != 0 {
			t.Fatalf("signed body still has signatures: %q", body)
		}
		e1, err1 := card.Extension()
		e2, err2 := stripped.Extension()
		if (err1 == nil) != (err2 == nil) || (err1 == nil && !reflect.DeepEqual(e1, e2)) {
			t.Fatalf("signed body changes the extension: %q vs %q", body, b)
		}
	})
}

func FuzzAgentcardCheckHeaders(f *testing.F) {
	good := `{"alg":"EdDSA","kid":"k1"}`
	for _, s := range [][2]string{
		{good, ``},
		{good, `{"note":"x"}`},
		{good, `null`},
		{good, `{"JWK":{"kty":"OKP"}}`},
		{good, `[1]`},
		{`{"alg":"EdDSA","kid":"k1","crit":["b64"]}`, ``},
		{`{"alg":"EdDSA","kid":"k1","jwk":{"kty":"OKP"}}`, ``},
		{`{"alg":"EdDSA","kid":"k1","X5C":["fake"]}`, ``},
		{`{"alg":"EdDSA","kid":"k1","b64":false}`, ``},
		{`{"alg":"none","kid":"k1"}`, ``},
		{`{"alg":"EdDSA","kid":""}`, ``},
		{`{"alg":"EdDSA","kid":"k1","kid":"k2"}`, ``},
		{`not base64 !!`, ``},
	} {
		f.Add([]byte(s[0]), []byte(s[1]))
	}
	f.Fuzz(func(t *testing.T, ph, hdr []byte) {
		if !json.Valid(hdr) {
			hdr = nil
		}
		for _, protected := range []string{b64.EncodeToString(ph), string(ph)} {
			kid, err := checkHeaders(Signature{Protected: protected, Header: hdr})
			if err != nil {
				continue
			}
			// Accepted: re-derive every property with a test-side decode.
			raw, err := b64.Strict().DecodeString(protected)
			if err != nil {
				t.Fatalf("accepted a protected header that is not strict base64url: %q", protected)
			}
			var h map[string]json.RawMessage
			if err := json.Unmarshal(raw, &h); err != nil {
				t.Fatalf("accepted a protected header that is not an object: %q", raw)
			}
			var alg string
			if json.Unmarshal(h["alg"], &alg) != nil || alg != "EdDSA" {
				t.Fatalf("accepted alg %s in %q", h["alg"], raw)
			}
			if kid == "" {
				t.Fatalf("accepted an empty kid in %q", raw)
			}
			if _, ok := h["crit"]; ok {
				t.Fatalf("accepted crit in %q", raw)
			}
			if v, ok := h["b64"]; ok && string(v) != "true" {
				t.Fatalf("accepted b64 %s in %q", v, raw)
			}
			noKeyMaterial := func(m map[string]json.RawMessage, where string) {
				for k := range m {
					for _, bad := range []string{"jwk", "jku", "x5c", "x5u"} {
						if strings.EqualFold(k, bad) {
							t.Fatalf("accepted %s key material %q", where, k)
						}
					}
				}
			}
			noKeyMaterial(h, "protected")
			if len(hdr) > 0 && string(hdr) != "null" {
				var u map[string]json.RawMessage
				if err := json.Unmarshal(hdr, &u); err != nil {
					t.Fatalf("accepted an unprotected header that is not an object: %q", hdr)
				}
				noKeyMaterial(u, "unprotected")
			}
		}
	})
}

// TestAgentcardFuzzValidSeedsAccepted pins that the accepting seeds are
// accepted by Parse, signedBody and checkHeaders, so the oracles above never
// run on reject paths alone.
func TestAgentcardFuzzValidSeedsAccepted(t *testing.T) {
	for _, s := range []string{fuzzSigCard, fuzzHostCard, `{"name":"no-extension"}`, testBody} {
		if _, err := Parse([]byte(s)); err != nil {
			t.Errorf("Parse(%q): %v", s, err)
		}
		if _, err := signedBody([]byte(s)); err != nil {
			t.Errorf("signedBody(%q): %v", s, err)
		}
	}
	good := `{"alg":"EdDSA","kid":"k1"}`
	for _, hdr := range []string{"", `{"note":"x"}`, "null"} {
		sig := Signature{Protected: b64.EncodeToString([]byte(good))}
		if hdr != "" {
			sig.Header = []byte(hdr)
		}
		if kid, err := checkHeaders(sig); err != nil || kid != "k1" {
			t.Errorf("checkHeaders(hdr %q) = %q, %v", hdr, kid, err)
		}
	}
}
