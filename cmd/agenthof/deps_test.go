package main

import (
	"os/exec"
	"strings"
	"testing"
)

// TestEngineBinaryHasNoTerminalUIDependency pins that the engine binary does
// not link the terminal UI stack, which lives only in cmd/agenthof-tui.
func TestEngineBinaryHasNoTerminalUIDependency(t *testing.T) {
	cmd := exec.Command("go", "list", "-deps", ".")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list -deps: %v\n%s", err, out)
	}
	pkgs := strings.Fields(string(out))
	if len(pkgs) < 50 {
		t.Fatalf("go list returned only %d packages; the check would be vacuous", len(pkgs))
	}
	for _, p := range pkgs {
		if strings.Contains(p, "charmbracelet") || strings.Contains(p, "charm.land") {
			t.Fatalf("the engine binary depends on %s", p)
		}
	}
}
