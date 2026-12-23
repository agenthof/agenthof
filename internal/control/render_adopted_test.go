package control_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/agenthof/agenthof/internal/control"
	"github.com/agenthof/agenthof/internal/ledger"
)

func adoptedRec(seq int, outcome, payload string) ledger.Record {
	raw := fmt.Sprintf(
		`{"v":"control/1","seq":%d,"time":"2026-09-21T10:%02d:00Z","action":"adopted","outcome":%q,`+
			`"invoker":{"subject":"dana@example.com","issuer":"local","method":"static"},`+
			`"witness":{"os_user":"dana","hostname":"host"},"config_hash":"sha256:abc"%s,"prev":""}`,
		seq, seq, outcome, payload)
	return ledger.Record{Raw: []byte(raw)}
}

func TestControlRenderAdopted(t *testing.T) {
	id := strings.Repeat("ab", 16)
	for _, c := range []struct{ name, outcome, payload, want string }{
		{"success", "success", `,"adopted":{"control_log_id":"` + id + `","version":4,"installed_at":"2026-09-21T09:00:00Z"}`,
			"adopted config sha256:abc from control ledger " + id + " version 4"},
		{"success without payload", "success", "", "adopted record without payload"},
		{"refused", "refused", "", "adopt refused"},
		{"error", "error", "", "adopt error"},
	} {
		t.Run(c.name, func(t *testing.T) {
			out := control.Render([]ledger.Record{adoptedRec(1, c.outcome, c.payload)}, ledger.Head{Hash: "abc", Count: 1}, nil)
			if !strings.Contains(out, c.want) {
				t.Fatalf("missing %q:\n%s", c.want, out)
			}
		})
	}
}
