package points

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
)

// refHasDup is a deliberately slow, independent duplicate-key check: it
// re-decodes every object into an ordered key list and compares pairwise.
func refHasDup(raw json.RawMessage) bool {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 {
		return false
	}
	switch t[0] {
	case '[':
		var els []json.RawMessage
		if json.Unmarshal(t, &els) != nil {
			return false
		}
		for _, e := range els {
			if refHasDup(e) {
				return true
			}
		}
	case '{':
		dec := json.NewDecoder(bytes.NewReader(t))
		if _, err := dec.Token(); err != nil {
			return false
		}
		var keys []string
		var vals []json.RawMessage
		for dec.More() {
			k, err := dec.Token()
			if err != nil {
				return false
			}
			var v json.RawMessage
			if dec.Decode(&v) != nil {
				return false
			}
			keys = append(keys, k.(string))
			vals = append(vals, v)
		}
		for i := range keys {
			for j := i + 1; j < len(keys); j++ {
				if keys[i] == keys[j] {
					return true
				}
			}
		}
		for _, v := range vals {
			if refHasDup(v) {
				return true
			}
		}
	}
	return false
}

func FuzzStrictParseReportedLine(f *testing.F) {
	for _, s := range []string{goodLine, `{"a":1,"a":2}`, `{"binding":{"run_id":"A","Run_Id":"B"}}`,
		`{"child_artifact":{"x-y":{"a":1,"a":2}}}`, `{"x":[{"k":1,"k":2}]}`, `{`, `[]`, ``} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, line []byte) {
		err := StrictParseReportedLine(line) // must not panic
		if !json.Valid(line) || !bytes.HasPrefix(bytes.TrimSpace(line), []byte("{")) {
			if err == nil {
				t.Fatalf("accepted invalid or non-object input %q", line)
			}
			return
		}
		dup := refHasDup(line)
		if dup && err == nil {
			t.Fatalf("missed duplicate key in %q", line)
		}
		if !dup && errors.Is(err, ErrDuplicateKey) {
			t.Fatalf("false duplicate on %q", line)
		}
	})
}
