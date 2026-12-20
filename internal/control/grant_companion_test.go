package control

import (
	"strings"
	"testing"
)

func TestValidateCompanion(t *testing.T) {
	ok := &Event{Action: "grant", Outcome: "success", Grant: &GrantChange{Kind: "model", To: "fast", Widened: true, AcceptSHA256: strings.Repeat("a", 64)}}
	if err := ValidateCompanion(ok); err != nil {
		t.Fatal(err)
	}
	for name, e := range map[string]*Event{
		"nil":          nil,
		"apply":        {Action: "apply", Outcome: "success", ConfigHash: "sha256:x"},
		"not widening": {Action: "grant", Outcome: "success", Grant: &GrantChange{Kind: "model", To: "fast", AcceptSHA256: strings.Repeat("a", 64)}},
		"no reason":    {Action: "revoke", Outcome: "refused"},
		"refused":      {Action: "grant", Outcome: "refused", Reason: &Reason{Code: CodeNotAuthorized, Message: "x"}},
	} {
		if ValidateCompanion(e) == nil {
			t.Errorf("%s: want error", name)
		}
	}
}
