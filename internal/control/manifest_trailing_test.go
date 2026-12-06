package control

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// TestParseManifestRejectsTrailingData: a manifest object followed by any
// non-whitespace byte is refused, including a stray closing bracket or brace
// (which json.Decoder.More reports as "no more data"). Trailing whitespace is
// tolerated.
func TestParseManifestRejectsTrailingData(t *testing.T) {
	good, err := json.Marshal(Manifest{V: ManifestVersion, LogID: strings.Repeat("ab", 16), Segments: []ManifestEntry{
		{N: 1, File: "control.jsonl.seg-000001", FirstSeq: 1, HeadSeq: 5, HeadHash: strings.Repeat("1", 64), SHA256: strings.Repeat("2", 64), Bytes: 10, SealedAt: time.Date(2026, 10, 15, 9, 0, 0, 0, time.UTC)},
	}})
	if err != nil {
		t.Fatal(err)
	}
	const resolved = "/root/control.jsonl"
	for _, ok := range []string{"", "\n", " \t\r\n"} {
		if _, err := ParseManifest(append(append([]byte{}, good...), ok...), resolved); err != nil {
			t.Fatalf("trailing whitespace %q refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"]", "}", "\n]", " }\n", "{}", "x"} {
		_, err := ParseManifest(append(append([]byte{}, good...), bad...), resolved)
		if err == nil || !strings.Contains(err.Error(), "trailing data") {
			t.Fatalf("trailing %q: err = %v, want trailing data refusal", bad, err)
		}
	}
}
