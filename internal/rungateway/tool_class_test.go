package rungateway

import (
	"testing"

	"github.com/agenthof/agenthof/internal/config"
)

// TestToolClass pins the operator-declared read/write classification: a tool
// listed in the resource's read_only_tools is "read_only"; any other tool on
// the resource is "write". This is the one place the classification is turned
// into the ledger token, reusing readOnlySet so it cannot disagree with the
// allow-build.
func TestToolClass(t *testing.T) {
	res := config.ToolResource{ReadOnlyTools: []string{"echo", "search"}}
	if got := toolClass(res, "echo"); got != "read_only" {
		t.Fatalf("toolClass(echo) = %q, want read_only", got)
	}
	if got := toolClass(res, "upsert"); got != "write" {
		t.Fatalf("toolClass(upsert) = %q, want write", got)
	}
	// A resource with no read_only_tools classifies every tool as a write.
	if got := toolClass(config.ToolResource{}, "echo"); got != "write" {
		t.Fatalf("toolClass(echo) on no-read-only resource = %q, want write", got)
	}
}
