package ledger

import (
	"bytes"
	"errors"
	"fmt"
	"testing"
)

// badKeyRecords returns top-level-key violations as the second record of a
// chain whose first record hashes to h1. Each reads one way to Go's
// case-folding decoder and another to a case-sensitive auditor.
func badKeyRecords(h1 string) map[string]string {
	return map[string]string{
		"duplicate prev":         fmt.Sprintf(`{"prev":"x","prev":%q,"seq":2,"note":"b"}`, h1),
		"duplicate note":         fmt.Sprintf(`{"prev":%q,"seq":2,"note":"a","note":"b"}`, h1),
		"fold collision":         fmt.Sprintf(`{"prev":%q,"seq":2,"note":"a","NOTE":"b"}`, h1),
		"unicode fold seq":       fmt.Sprintf(`{"prev":%q,"ſeq":2,"note":"b"}`, h1),
		"lone upper PREV":        `{"PREV":"` + h1 + `","seq":2,"note":"b"}`,
		"non-chain unicode fold": fmt.Sprintf(`{"prev":%q,"seq":2,"ſ":1,"s":2}`, h1),
		"kelvin sign":            fmt.Sprintf(`{"prev":%q,"seq":2,"note":"b","K":1,"k":2}`, h1),
		"seq not byte-exact":     fmt.Sprintf(`{"prev":%q,"Seq":2,"note":"b"}`, h1),
	}
}

func firstRecord() ([]byte, string) {
	r := []byte(`{"prev":"","seq":1,"note":"a"}`)
	return r, hashOf(r)
}

func TestVerifyReaderRejectsNonCanonicalKeys(t *testing.T) {
	r1, h1 := firstRecord()
	for name, bad := range badKeyRecords(h1) {
		t.Run(name, func(t *testing.T) {
			// Non-final: another record follows the bad one (its prev is not
			// chained; the bad record must be rejected first, at line 2).
			tail := []byte(`{"prev":"zz","seq":3}`)
			in := bytes.Join([][]byte{r1, []byte(bad), tail}, []byte("\n"))
			in = append(in, '\n')
			_, _, err := VerifyReader(bytes.NewReader(in), Start{})
			var cb *ChainBrokenError
			if !errors.As(err, &cb) || cb.Line != 2 {
				t.Fatalf("err = %v, want *ChainBrokenError at line 2", err)
			}
		})
	}
}

func TestFinalBadKeyRecordIsBrokenNotTorn(t *testing.T) {
	r1, h1 := firstRecord()
	for name, bad := range badKeyRecords(h1) {
		t.Run(name, func(t *testing.T) {
			in := append(bytes.Join([][]byte{r1, []byte(bad)}, []byte("\n")), '\n')
			_, _, err := VerifyReader(bytes.NewReader(in), Start{})
			var torn *TornError
			if errors.As(err, &torn) {
				t.Fatalf("final bad-key record classified as torn: %v", err)
			}
			var cb *ChainBrokenError
			if !errors.As(err, &cb) || cb.Line != 2 {
				t.Fatalf("err = %v, want *ChainBrokenError at line 2", err)
			}
		})
	}
}

func TestNestedSeqKeyStillVerifies(t *testing.T) {
	r1 := []byte(`{"prev":"","seq":1,"body":{"seq":9,"prev":"q"}}`)
	r2 := []byte(fmt.Sprintf(`{"prev":%q,"seq":2,"body":{"Seq":9,"seq":8}}`, hashOf(r1)))
	in := append(bytes.Join([][]byte{r1, r2}, []byte("\n")), '\n')
	recs, head, err := VerifyReader(bytes.NewReader(in), Start{})
	if err != nil || len(recs) != 2 || head.Count != 2 {
		t.Fatalf("VerifyReader = %d recs, %+v, %v; want 2 verified", len(recs), head, err)
	}
}

// A type-mismatched chain-key variant on the final line fails json.Unmarshal
// with a non-syntax error; it must still be classed broken, never torn.
func TestFinalTypeMismatchedKeyVariantIsBrokenNotTorn(t *testing.T) {
	r1, h1 := firstRecord()
	for _, extra := range []string{`"PREV":5`, `"SEQ":"x"`, `"ſeq":-1`} {
		t.Run(extra, func(t *testing.T) {
			bad := fmt.Sprintf(`{"prev":%q,"seq":2,%s}`, h1, extra)
			in := append(bytes.Join([][]byte{r1, []byte(bad)}, []byte("\n")), '\n')
			_, _, err := VerifyReader(bytes.NewReader(in), Start{})
			var torn *TornError
			if errors.As(err, &torn) {
				t.Fatalf("classified as torn: %v", err)
			}
			var cb *ChainBrokenError
			if !errors.As(err, &cb) || cb.Line != 2 {
				t.Fatalf("err = %v, want *ChainBrokenError at line 2", err)
			}
		})
	}
}
