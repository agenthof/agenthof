package engine

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/agenthof/agenthof/internal/config"
	"github.com/agenthof/agenthof/internal/identity"
	"github.com/agenthof/agenthof/internal/registry"
)

// groundingCfg builds a two-step workflow where one agent declares grounding
// and the other declares none, to prove the step_started carrier.
func groundingCfg(t *testing.T) *registry.Registry {
	t.Helper()
	cfg := config.Config{
		Agents: []config.AgentDef{
			{Name: "planner", Model: "fast", Output: "plan", Endpoint: "https://example.test/run", SourceFile: "a", Grounding: "grounded"},
			{Name: "coder", Model: "fast", Output: "patch", Endpoint: "https://example.test/run", SourceFile: "b"}, // empty grounding -> "none"
		},
		Workflows: []config.WorkflowDef{{
			Name: "two-step", SourceFile: "w",
			Steps: []config.Step{
				{Name: "plan", Agent: "planner"},
				{Name: "code", Agent: "coder"},
			},
		}},
		Roles:   []config.RoleDef{{Name: "se", Workflows: []string{"two-step"}, AllowedGroups: []string{"*"}, SourceFile: "r"}},
		Gateway: config.GatewayConfig{Models: map[string]config.ModelRoute{"fast": {Endpoint: "https://x/v1", Model: "m", APIKeyEnv: "K"}}},
	}
	reg, errs := registry.Build(cfg)
	if reg == nil {
		t.Fatal(errs)
	}
	return reg
}

// TestStepStartedCarriesDeclaredGrounding: the per-agent step_started event
// records the operator-declared grounding as a positive token — the declared
// value when set, and "none" (never an absent field) when the operator
// declared nothing — so an absent field unambiguously means a pre-feature run.
func TestStepStartedCarriesDeclaredGrounding(t *testing.T) {
	dir := t.TempDir()
	ex := &fakeExec{fail: map[string]int{}}
	res, err := Run(context.Background(), groundingCfg(t), "se", "two-step", "x",
		identity.Static("dev@x"), ex, Options{LogDir: dir, ArtifactDir: filepath.Join(dir, "arts")})
	if err != nil || res.Status != "succeeded" {
		t.Fatalf("status=%q err=%v", res.Status, err)
	}
	events, _, err := ReadLog(dir, res.RunID)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, e := range events {
		if e.Type == "step_started" {
			got[e.Agent] = e.DeclaredGrounding
		}
	}
	if got["planner"] != "grounded" {
		t.Fatalf("planner declared_grounding = %q, want %q", got["planner"], "grounded")
	}
	if got["coder"] != "none" {
		t.Fatalf("coder declared_grounding = %q, want %q (empty config grounding)", got["coder"], "none")
	}
}

// TestDeclaredGroundingToken pins the config->token mapping directly.
func TestDeclaredGroundingToken(t *testing.T) {
	for in, want := range map[string]string{"": "none", "generated": "generated", "grounded": "grounded", "mixed": "mixed"} {
		if got := declaredGroundingToken(in); got != want {
			t.Fatalf("declaredGroundingToken(%q) = %q, want %q", in, got, want)
		}
	}
}
