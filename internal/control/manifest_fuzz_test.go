package control

import (
	"bytes"
	"encoding/json"
	"testing"
)

// FuzzParseManifest: an accepted manifest is exactly one JSON value (no
// non-whitespace after it) and satisfies its own field checks.
func FuzzParseManifest(f *testing.F) {
	const valid = `{"v":"segments/1","log_id":"abababababababababababababababab","segments":[{"n":1,"file":"control.jsonl.seg-000001","first_seq":1,"head_seq":5,"head_hash":"1111111111111111111111111111111111111111111111111111111111111111","sha256":"2222222222222222222222222222222222222222222222222222222222222222","bytes":10,"sealed_at":"2026-10-15T09:00:00Z"}]}`
	f.Add([]byte(valid))
	f.Add([]byte(valid + "\n"))
	f.Add([]byte(""))
	f.Add([]byte(`{"v":"1"}]`))
	f.Add([]byte(valid + "]"))
	f.Add([]byte(`{"v":"segments/1","extra":1}`))
	const resolved = "/root/control.jsonl"
	f.Fuzz(func(t *testing.T, data []byte) {
		m, err := ParseManifest(data, resolved)
		if err != nil {
			return
		}
		// Independent of the decoder's position tracking: the input must
		// be a single JSON value, so re-compacting it with only trailing
		// whitespace trimmed must succeed and match one value.
		var buf bytes.Buffer
		trimmed := bytes.TrimRight(data, " \t\r\n")
		if err := json.Compact(&buf, trimmed); err != nil {
			t.Fatalf("accepted input is not one JSON value: %v: %q", err, data)
		}
		var v any
		if err := json.Unmarshal(trimmed, &v); err != nil {
			t.Fatalf("accepted input has trailing data: %v: %q", err, data)
		}
		if m.V != ManifestVersion || !genesisLogIDRE.MatchString(m.LogID) || len(m.Segments) == 0 {
			t.Fatalf("accepted manifest fails its own checks: %+v", m)
		}
		prev := 0
		for i, e := range m.Segments {
			if e.N != i+1 || e.FirstSeq != prev+1 || e.HeadSeq < e.FirstSeq || e.Bytes <= 0 ||
				!anchorHashRE.MatchString(e.HeadHash) || !anchorHashRE.MatchString(e.SHA256) {
				t.Fatalf("accepted segment %d fails its own checks: %+v", i, e)
			}
			prev = e.HeadSeq
		}
	})
}

// TestParseManifestValidSeedAccepted pins that the accepting seed is accepted.
func TestParseManifestValidSeedAccepted(t *testing.T) {
	const valid = `{"v":"segments/1","log_id":"abababababababababababababababab","segments":[{"n":1,"file":"control.jsonl.seg-000001","first_seq":1,"head_seq":5,"head_hash":"1111111111111111111111111111111111111111111111111111111111111111","sha256":"2222222222222222222222222222222222222222222222222222222222222222","bytes":10,"sealed_at":"2026-10-15T09:00:00Z"}]}`
	for _, in := range []string{valid, valid + "\n"} {
		if _, err := ParseManifest([]byte(in), "/root/control.jsonl"); err != nil {
			t.Fatalf("valid seed rejected: %v", err)
		}
	}
}
