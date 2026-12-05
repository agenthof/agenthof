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
func fuzzTopKeys(t *testing.T, raw []byte) []string {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		t.Fatalf("accepted card is not a JSON object: %q (%v)", raw, err)
	}
	var keys []string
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
	return keys
}

func FuzzAgentcardParse(f *testing.F) {
	for _, s := range []string{
		"",
		fuzzSigCard,
		`{"Name":"billing"}`,
		fuzzHostCard,
		`{"name":"no-extension"}`,
		`{"name":"a","tools":1,"TOOLS":2}`,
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
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		card, err := Parse(b)
		if err != nil {
			return
		}
		var exact, variant bool
		for _, k := range fuzzTopKeys(t, b) {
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
		keys := fuzzTopKeys(t, body)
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
