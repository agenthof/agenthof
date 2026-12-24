package points

import (
	"errors"
	"testing"
)

const goodLine = `{"seq":1,"kind":"workflow_started","binding":{"invoker":{"issuer":"https://idp.example","subject":"dana@example.com"},"role":"operator","workflow":"w","run_id":"r1","parent_run_id":"","depth":0},"approver":{"subject":"dana@example.com"},"runtime_attestation":{"Digest":"x"},"child_artifact":{"router-chat":{"sha256":"ab"}}}`

func TestStrictParseReportedLine(t *testing.T) {
	cases := []struct {
		name string
		line string
		want error
	}{
		{"well formed", goodLine, nil},
		{"case-variant dup in binding", `{"binding":{"run_id":"A","Run_Id":"B"}}`, ErrNonCanonicalKey},
		{"exact dup in binding", `{"binding":{"run_id":"A","run_id":"B"}}`, ErrDuplicateKey},
		{"dup top level", `{"kind":"a","kind":"b"}`, ErrDuplicateKey},
		{"dup in binding.invoker", `{"binding":{"invoker":{"subject":"a","subject":"b"}}}`, ErrDuplicateKey},
		{"non-canonical in invoker", `{"binding":{"invoker":{"Subject":"a"}}}`, ErrNonCanonicalKey},
		{"dup in child_artifact", `{"child_artifact":{"router-chat":{},"router-chat":{}}}`, ErrDuplicateKey},
		{"hyphenated key in child_artifact", `{"child_artifact":{"router-chat":{"sha256":"x"}}}`, nil},
		{"only non-canonical keys in child_artifact", `{"child_artifact":{"Router-Chat":{},"a.b":{}}}`, nil},
		{"non-canonical in approver", `{"approver":{"Subject":"a"}}`, ErrNonCanonicalKey},
		{"hyphen in approver", `{"approver":{"sub-ject":"a"}}`, ErrNonCanonicalKey},
		{"dup deep in other object", `{"origin":{"a":{"b":1,"b":2}}}`, ErrDuplicateKey},
		{"non-canonical allowed in other object", `{"origin":{"Some-Key":1}}`, nil},
		{"dup inside array element", `{"x":[{"a":1,"a":2}]}`, ErrDuplicateKey},
		{"same key in sibling objects is fine", `{"a":{"k":1},"b":{"k":2}}`, nil},
		{"malformed", `{"a":`, ErrMalformed},
		{"trailing data", `{"a":1} {"a":2}`, ErrMalformed},
		{"not an object", `[1]`, ErrMalformed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := StrictParseReportedLine([]byte(c.line))
			if c.want == nil {
				if err != nil {
					t.Fatalf("want accept, got %v", err)
				}
				return
			}
			if !errors.Is(err, c.want) {
				t.Fatalf("want %v, got %v", c.want, err)
			}
		})
	}
}
