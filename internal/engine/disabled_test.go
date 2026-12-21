package engine

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/agenthof/agenthof/internal/config"
	"github.com/agenthof/agenthof/internal/identity"
	"github.com/agenthof/agenthof/internal/registry"
)

// disabledReg builds a registry whose "fix-bug" workflow references a disabled
// agent ("coder"), gated so an invoker's groups decide authorization. The
// config is valid — a disabled referenced agent no longer fails the build.
func disabledReg(t *testing.T) *registry.Registry {
	t.Helper()
	f := false
	cfg := config.Config{
		Agents: []config.AgentDef{
			{Name: "planner", Model: "fast", Output: "plan", Endpoint: "https://example.test/run", SourceFile: "a"},
			{Name: "coder", Model: "fast", Output: "patch", Endpoint: "https://example.test/run", SourceFile: "b", Enabled: &f},
		},
		Workflows: []config.WorkflowDef{{
			Name: "fix-bug", SourceFile: "w",
			Steps: []config.Step{
				{Name: "plan", Agent: "planner"},
				{Name: "code", Agent: "coder", OnFailure: "plan"},
			},
		}},
		Roles: []config.RoleDef{{Name: "se", Workflows: []string{"fix-bug"}, AllowedGroups: []string{"finance"}, SourceFile: "r"}},
		Gateway: config.GatewayConfig{Models: map[string]config.ModelRoute{
			"fast": {Endpoint: "https://x/v1", Model: "m", APIKeyEnv: "K"},
		}},
	}
	reg, errs := registry.Build(cfg)
	if reg == nil {
		t.Fatal(errs)
	}
	return reg
}

func TestRefuseDisabled(t *testing.T) {
	reg := disabledReg(t)
	reason, refused := RefuseDisabled(reg, "fix-bug")
	if !refused || reason != DisabledAgentReason("fix-bug", "coder") {
		t.Fatalf("RefuseDisabled = (%q, %v), want the disabled-agent reason and true", reason, refused)
	}
	// A workflow with no disabled step agent is not refused. gatedCfg's
	// "fix-bug" names only an enabled agent.
	if reason, refused := RefuseDisabled(gatedCfg(t), "fix-bug"); refused || reason != "" {
		t.Fatalf("an all-enabled workflow must not be refused: (%q, %v)", reason, refused)
	}
	if reason, refused := RefuseDisabled(reg, "nope"); refused || reason != "" {
		t.Fatalf("an unknown workflow must not be refused: (%q, %v)", reason, refused)
	}
}

// Admit refuses a workflow whose step agent is disabled — but only after the
// authorization checks, so an unauthorized invoker still gets the groups
// reason, never a disclosure that the workflow is paused.
func TestAdmit_DisabledStep_RefusedLast(t *testing.T) {
	reg := disabledReg(t)
	authorized := identity.Invoker{Subject: "x", Issuer: "i", Method: "oidc", Groups: []string{"finance"}}
	unauthorized := identity.Invoker{Subject: "y", Issuer: "i", Method: "oidc", Groups: []string{"marketing"}}

	reason, ok := Admit(reg, "se", "fix-bug", authorized)
	if ok || reason != DisabledAgentReason("fix-bug", "coder") {
		t.Fatalf("an authorized invoker on a paused workflow must get the disabled reason: (%q, %v)", reason, ok)
	}
	reason, ok = Admit(reg, "se", "fix-bug", unauthorized)
	want := `role "se" requires membership in one of its allowed groups (finance); the invoker's groups don't qualify`
	if ok || reason != want {
		t.Fatalf("an unauthorized invoker must get the groups reason, not the disabled one: (%q, %v)", reason, ok)
	}
}

// A run of a paused workflow records exactly one run_refused with the disabled
// reason, never starts the workflow, and never calls the executor.
func TestRun_DisabledStep_RecordsRunRefused(t *testing.T) {
	dir := t.TempDir()
	ex := &fakeExec{fail: map[string]int{}}
	inv := identity.Invoker{Subject: "x", Issuer: "i", Method: "oidc", Groups: []string{"finance"}}
	res, err := Run(context.Background(), disabledReg(t), "se", "fix-bug", "x", inv, ex,
		Options{LogDir: dir, ArtifactDir: filepath.Join(dir, "arts")})
	if res.Status != "refused" || err == nil {
		t.Fatalf("status=%q err=%v, want refused with a refusal error", res.Status, err)
	}
	if len(ex.calls) != 0 {
		t.Fatalf("a paused workflow must never reach the executor: %v", ex.calls)
	}
	events, _, rerr := ReadLog(dir, res.RunID)
	if rerr != nil || len(events) != 1 {
		t.Fatalf("events=%+v err=%v, want exactly one event", events, rerr)
	}
	if events[0].Type != "run_refused" || events[0].Reason != DisabledAgentReason("fix-bug", "coder") {
		t.Fatalf("the sole event must be run_refused with the disabled reason: %+v", events[0])
	}
}

// Disabling an agent pauses only the workflow(s) that reference it: a
// workflow whose every step agent is enabled still runs and still reaches the
// executor, even while a sibling workflow is paused.
func TestRun_IndependentWorkflowStillRuns(t *testing.T) {
	f := false
	cfg := config.Config{
		Agents: []config.AgentDef{
			{Name: "planner", Model: "fast", Output: "plan", Endpoint: "https://example.test/run", SourceFile: "a"},
			{Name: "coder", Model: "fast", Output: "patch", Endpoint: "https://example.test/run", SourceFile: "b", Enabled: &f},
		},
		Workflows: []config.WorkflowDef{
			{Name: "paused-wf", SourceFile: "w", Steps: []config.Step{{Name: "plan", Agent: "planner"}, {Name: "code", Agent: "coder", OnFailure: "plan"}}},
			{Name: "clean-wf", SourceFile: "w", Steps: []config.Step{{Name: "plan", Agent: "planner"}}},
		},
		Roles: []config.RoleDef{{Name: "se", Workflows: []string{"paused-wf", "clean-wf"}, AllowedGroups: []string{"*"}, SourceFile: "r"}},
		Gateway: config.GatewayConfig{Models: map[string]config.ModelRoute{
			"fast": {Endpoint: "https://x/v1", Model: "m", APIKeyEnv: "K"},
		}},
	}
	reg, errs := registry.Build(cfg)
	if reg == nil {
		t.Fatal(errs)
	}
	dir := t.TempDir()

	// The paused workflow is refused.
	paused := &fakeExec{fail: map[string]int{}}
	if res, _ := Run(context.Background(), reg, "se", "paused-wf", "x", identity.Static("dev@x"), paused,
		Options{LogDir: dir, ArtifactDir: filepath.Join(dir, "arts")}); res.Status != "refused" || len(paused.calls) != 0 {
		t.Fatalf("the dependent workflow must be refused and never execute: status=%q calls=%v", res.Status, paused.calls)
	}
	// The independent workflow runs to success and reaches the executor.
	clean := &fakeExec{fail: map[string]int{}}
	res, err := Run(context.Background(), reg, "se", "clean-wf", "x", identity.Static("dev@x"), clean,
		Options{LogDir: dir, ArtifactDir: filepath.Join(dir, "arts")})
	if err != nil || res.Status != "succeeded" {
		t.Fatalf("an all-enabled workflow must still run: status=%q err=%v", res.Status, err)
	}
	if len(clean.calls) != 1 || clean.calls[0] != "planner" {
		t.Fatalf("the independent workflow must reach the executor: %v", clean.calls)
	}
}

// disabledStepReason is the per-step guard at the top of the engine's step
// loop. Admit refuses a paused workflow before the loop runs, so the guard is
// a defensive invariant; this pins its decision and reason directly.
func TestStepDisabledGuard(t *testing.T) {
	f := false
	disabled := config.AgentDef{Name: "coder", Enabled: &f}
	enabled := config.AgentDef{Name: "planner"}
	missing := config.AgentDef{} // the zero AgentDef of an agent the registry does not name

	if reason, d := disabledStepReason("fix-bug", disabled); !d || reason != DisabledAgentReason("fix-bug", "coder") {
		t.Fatalf("a disabled step agent must be caught with its reason: (%q, %v)", reason, d)
	}
	if _, d := disabledStepReason("fix-bug", enabled); d {
		t.Fatal("an enabled step agent must not be caught")
	}
	if _, d := disabledStepReason("fix-bug", missing); d {
		t.Fatal("the zero AgentDef (an unnamed agent) must not be caught")
	}
}
