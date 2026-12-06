package ledger

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"testing"
)

// testRecordKeys reads the top-level keys of one accepted record, in order,
// with a json.Decoder walk of its own, never through the parser under test.
// seq is the raw value of the "seq" key, or nil when the record has none;
// prev is the decoded value of the "prev" key.
func testRecordKeys(t *testing.T, raw []byte) (keys []string, seq json.RawMessage, prev string) {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		t.Fatalf("accepted record is not a JSON object: %q (%v)", raw, err)
	}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			t.Fatalf("key walk of accepted record %q: %v", raw, err)
		}
		key, ok := tok.(string)
		if !ok {
			t.Fatalf("non-string key token %v in accepted record %q", tok, raw)
		}
		var val json.RawMessage
		if err := dec.Decode(&val); err != nil {
			t.Fatalf("value of key %q in accepted record %q: %v", key, raw, err)
		}
		keys = append(keys, key)
		if key == "prev" {
			if err := json.Unmarshal(val, &prev); err != nil {
				t.Fatalf("accepted record has non-string prev %s: %q", val, raw)
			}
		}
		// A literal null decodes to an absent seq in the parser, so it is
		// absent here too.
		if key == "seq" && !bytes.Equal(val, []byte("null")) {
			seq = val
		}
	}
	return keys, seq, prev
}

// testCanonicalKey is the key rule restated test-side: [a-z0-9_]+.
func testCanonicalKey(k string) bool {
	if k == "" {
		return false
	}
	for _, r := range k {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '_' {
			return false
		}
	}
	return true
}

func sum(raw string) string {
	h := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(h[:])
}

// FuzzLedgerVerifyReader checks VerifyReader against an oracle that does not
// reuse its parser: an accepted stream is exactly its records joined by
// newlines, the head follows from the last record, every accepted record's
// top-level keys are canonical and unique, and a torn tail is a clean prefix.
func FuzzLedgerVerifyReader(f *testing.F) {
	r1 := `{"prev":"","seq":1,"note":"a"}`
	h1 := sum(r1)
	r2 := `{"prev":"` + h1 + `","seq":2,"note":"b"}`
	f.Add([]byte(r1+"\n"+r2+"\n"), "", uint64(0))
	f.Add([]byte{}, "", uint64(0))
	f.Add([]byte(r1+"\n"+`{"prev":"`+h1+`","se`), "", uint64(0))
	f.Add([]byte(r1+"\n"+`{"prev":"`+h1+`","PREV":"x","seq":2}`+"\n"), "", uint64(0))
	f.Add([]byte(r1+"\n"+`{"prev":"`+h1+`","seq":2,"Note":"b"}`+"\n"), "", uint64(0))
	f.Add([]byte(r2+"\n"), h1, uint64(1))
	f.Add([]byte(`{"prev":"","seq":null}`+"\n"), "", uint64(0))

	f.Fuzz(func(t *testing.T, data []byte, prev string, base uint64) {
		s := Start{Prev: prev, Base: base}
		records, head, err := VerifyReader(bytes.NewReader(data), s)
		if errors.Is(err, ErrBadStart) {
			t.Skip()
		}

		if err != nil {
			var torn *TornError
			var broken *ChainBrokenError
			if !errors.As(err, &torn) && !errors.As(err, &broken) {
				t.Fatalf("error is neither TornError nor ChainBrokenError: %T %v", err, err)
			}
			if errors.As(err, &torn) {
				var off int64
				for _, rec := range records {
					off += int64(len(rec.Raw)) + 1
				}
				if torn.Offset != off {
					t.Fatalf("torn offset %d, want %d (sum of returned records)", torn.Offset, off)
				}
				if torn.Offset > int64(len(data)) {
					t.Fatalf("torn offset %d beyond input length %d", torn.Offset, len(data))
				}
				again, head2, err2 := VerifyReader(bytes.NewReader(data[:torn.Offset]), s)
				if err2 != nil {
					t.Fatalf("re-verify of the torn prefix failed: %v", err2)
				}
				if len(again) != len(records) || head2 != head {
					t.Fatalf("torn prefix re-verifies to %d records head %+v, want %d records head %+v",
						len(again), head2, len(records), head)
				}
				for i := range records {
					if !bytes.Equal(again[i].Raw, records[i].Raw) {
						t.Fatalf("record %d differs on re-verify of the torn prefix", i)
					}
				}
			}
		}

		// The returned records, on success or as a valid prefix, obey the
		// stream, head and key rules.
		var joined []byte
		for _, rec := range records {
			joined = append(joined, rec.Raw...)
			joined = append(joined, '\n')
		}
		if err == nil && !bytes.Equal(joined, data) {
			t.Fatalf("accepted stream is not records joined by newlines:\n data   %q\n joined %q", data, joined)
		}
		if err != nil && !bytes.HasPrefix(data, joined) {
			t.Fatalf("returned records are not a prefix of the input:\n data   %q\n joined %q", data, joined)
		}
		if head.Count != len(records) {
			t.Fatalf("head count %d, want %d", head.Count, len(records))
		}
		wantHash := s.Prev
		if len(records) > 0 {
			wantHash = sum(string(records[len(records)-1].Raw))
		}
		if head.Hash != wantHash {
			t.Fatalf("head hash %q, want %q", head.Hash, wantHash)
		}

		seqMode := false
		for i, rec := range records {
			keys, seq, prevHash := testRecordKeys(t, rec.Raw)
			wantPrev := s.Prev
			if i > 0 {
				wantPrev = sum(string(records[i-1].Raw))
			}
			if prevHash != wantPrev {
				t.Fatalf("accepted record %d prev %q, want %q: %q", i+1, prevHash, wantPrev, rec.Raw)
			}
			seen := make(map[string]struct{}, len(keys))
			for _, k := range keys {
				if !testCanonicalKey(k) {
					t.Fatalf("accepted record %d has non-canonical key %q: %q", i+1, k, rec.Raw)
				}
				if _, dup := seen[k]; dup {
					t.Fatalf("accepted record %d has duplicate key %q: %q", i+1, k, rec.Raw)
				}
				seen[k] = struct{}{}
			}
			if i == 0 {
				seqMode = seq != nil
			} else if seqMode != (seq != nil) {
				t.Fatalf("accepted record %d mixes seq and seq-less records", i+1)
			}
			if base > 0 && seq == nil {
				t.Fatalf("accepted record %d lacks seq on a continuation chain", i+1)
			}
			if seq != nil {
				got, perr := strconv.ParseUint(string(seq), 10, 64)
				if perr != nil || got != base+uint64(i+1) {
					t.Fatalf("accepted record %d seq %s, want %d (%v)", i+1, seq, base+uint64(i+1), perr)
				}
			}
		}
	})
}

// TestLedgerFuzzValidSeedsAccepted pins that the accepting seeds are accepted.
func TestLedgerFuzzValidSeedsAccepted(t *testing.T) {
	r1 := `{"prev":"","seq":1,"note":"a"}`
	h1 := sum(r1)
	r2 := `{"prev":"` + h1 + `","seq":2,"note":"b"}`
	if recs, _, err := VerifyReader(bytes.NewReader([]byte(r1+"\n"+r2+"\n")), Start{}); err != nil || len(recs) != 2 {
		t.Fatalf("two-record seed: %d records, %v", len(recs), err)
	}
	if recs, _, err := VerifyReader(bytes.NewReader([]byte(r2+"\n")), Start{Prev: h1, Base: 1}); err != nil || len(recs) != 1 {
		t.Fatalf("continuation seed: %d records, %v", len(recs), err)
	}
}
