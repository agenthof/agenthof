package engine

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agenthof/agenthof/internal/config"
	"github.com/agenthof/agenthof/internal/identity"
	"github.com/agenthof/agenthof/internal/registry"
)

type fakeExec struct {
	calls []string
	fail  map[string]int // agent name -> number of times to fail before succeeding
	seen  []map[string]string
}

func (f *fakeExec) Execute(ctx context.Context, _ Binding, agent config.AgentDef, input string, artifacts map[string]string) (StepResult, error) {
	f.calls = append(f.calls, agent.Name)
	cp := map[string]string{}
	maps.Copy(cp, artifacts)
	f.seen = append(f.seen, cp)
	if n := f.fail[agent.Name]; n > 0 {
		f.fail[agent.Name] = n - 1
		return StepResult{Success: false, Reason: "synthetic failure"}, nil
	}
	return StepResult{Success: true, Artifact: "artifact-from-" + agent.Name}, nil
}

func engCfg() *registry.Registry {
	cfg := config.Config{
		Agents: []config.AgentDef{
			{Name: "planner", Model: "fast", Output: "plan", Endpoint: "https://example.test/run", SourceFile: "a"},
			{Name: "coder", Model: "fast", Output: "patch", Endpoint: "https://example.test/run", SourceFile: "b"},
			{Name: "reviewer", Model: "fast", Output: "review", Endpoint: "https://example.test/run", SourceFile: "c"},
		},
		Workflows: []config.WorkflowDef{{
			Name: "fix-bug", SourceFile: "w",
			Steps: []config.Step{
				{Name: "plan", Agent: "planner"},
				{Name: "code", Agent: "coder", OnFailure: "plan"},
				{Name: "review", Agent: "reviewer", OnFailure: "code", MaxBounces: 1},
			},
		}},
		Roles: []config.RoleDef{{Name: "se", Workflows: []string{"fix-bug"}, AllowedGroups: []string{"*"}, SourceFile: "r"}},
		Gateway: config.GatewayConfig{Models: map[string]config.ModelRoute{
			"fast": {Endpoint: "https://x/v1", Model: "m", APIKeyEnv: "K"},
		}},
	}
	reg, errs := registry.Build(cfg)
	if reg == nil {
		panic(errs)
	}
	return reg
}

func TestRunHappyPath(t *testing.T) {
	dir := t.TempDir()
	ex := &fakeExec{fail: map[string]int{}}
	res, err := Run(context.Background(), engCfg(), "se", "fix-bug", "fix the login bug",
		identity.Static("dev@x"), ex, Options{LogDir: dir, ArtifactDir: filepath.Join(dir, "arts")})
	if err != nil || res.Status != "succeeded" {
		t.Fatalf("status=%q err=%v", res.Status, err)
	}
	if len(ex.calls) != 3 || ex.calls[0] != "planner" || ex.calls[2] != "reviewer" {
		t.Fatalf("calls: %v", ex.calls)
	}
	if ex.seen[1]["plan"] != "artifact-from-planner" {
		t.Fatalf("coder must receive the planner's artifact: %v", ex.seen[1])
	}
	events, _, err := ReadLog(dir, res.RunID)
	if err != nil {
		t.Fatal(err)
	}
	var types []string
	for _, e := range events {
		types = append(types, e.Type)
		if e.Binding.Invoker.Subject != "dev@x" {
			t.Fatal("every event must carry the invoker")
		}
	}
	want := []string{"workflow_started", "step_started", "step_succeeded", "step_started", "step_succeeded", "step_started", "step_succeeded", "workflow_finished"}
	if len(types) != len(want) {
		t.Fatalf("types: %v", types)
	}
	for i := range want {
		if types[i] != want[i] {
			t.Fatalf("event %d = %s, want %s (%v)", i, types[i], want[i], types)
		}
	}
}

func TestRunRefusals(t *testing.T) {
	dir := t.TempDir()
	ex := &fakeExec{fail: map[string]int{}}
	cases := []struct{ role, wf string }{
		{"ghost", "fix-bug"},
		{"se", "ghost"},
	}
	for _, c := range cases {
		res, err := Run(context.Background(), engCfg(), c.role, c.wf, "x",
			identity.Static("dev@x"), ex, Options{LogDir: dir, ArtifactDir: filepath.Join(dir, "arts")})
		if err == nil || res.Status != "refused" {
			t.Fatalf("%v: status=%q err=%v", c, res.Status, err)
		}
		events, _, rerr := ReadLog(dir, res.RunID)
		if rerr != nil || len(events) != 1 || events[0].Type != "run_refused" {
			t.Fatalf("%v: refusals must be ledgered as exactly one run_refused event: %v %v", c, events, rerr)
		}
	}
	if len(ex.calls) != 0 {
		t.Fatal("refusal must happen before any execution")
	}
}

func TestRunFailBackThenSucceed(t *testing.T) {
	dir := t.TempDir()
	ex := &fakeExec{fail: map[string]int{"coder": 1}} // coder fails once, then succeeds
	res, err := Run(context.Background(), engCfg(), "se", "fix-bug", "x",
		identity.Static("dev@x"), ex, Options{LogDir: dir, ArtifactDir: filepath.Join(dir, "arts")})
	if err != nil || res.Status != "succeeded" {
		t.Fatalf("status=%q err=%v", res.Status, err)
	}
	// planner, coder(fail), planner(again), coder, reviewer
	want := []string{"planner", "coder", "planner", "coder", "reviewer"}
	if len(ex.calls) != len(want) {
		t.Fatalf("calls: %v", ex.calls)
	}
	events, _, _ := ReadLog(dir, res.RunID)
	var bounced *Event
	for i := range events {
		if events[i].Type == "bounced_back" {
			bounced = &events[i]
		}
	}
	if bounced == nil || bounced.Step != "code" || bounced.Status != "plan" {
		t.Fatalf("bounced_back must record failing step and target: %+v", bounced)
	}
}

func TestRunBounceExhaustion(t *testing.T) {
	dir := t.TempDir()
	ex := &fakeExec{fail: map[string]int{"reviewer": 99}} // reviewer max_bounces: 1
	res, err := Run(context.Background(), engCfg(), "se", "fix-bug", "x",
		identity.Static("dev@x"), ex, Options{LogDir: dir, ArtifactDir: filepath.Join(dir, "arts")})
	if err != nil || res.Status != "failed" {
		t.Fatalf("status=%q err=%v", res.Status, err)
	}
	events, _, _ := ReadLog(dir, res.RunID)
	last := events[len(events)-1]
	if last.Type != "workflow_finished" || last.Status != "failed" || !strings.Contains(last.Reason, "review") {
		t.Fatalf("exhaustion must fail honestly naming the step: %+v", last)
	}
}

func TestRunFirstStepFailureFails(t *testing.T) {
	dir := t.TempDir()
	ex := &fakeExec{fail: map[string]int{"planner": 99}}
	res, _ := Run(context.Background(), engCfg(), "se", "fix-bug", "x",
		identity.Static("dev@x"), ex, Options{LogDir: dir, ArtifactDir: filepath.Join(dir, "arts")})
	if res.Status != "failed" {
		t.Fatalf("first-step failure with no fail-back target must fail, got %q", res.Status)
	}
}

type hangExec struct{}

func (hangExec) Execute(ctx context.Context, _ Binding, agent config.AgentDef, input string, artifacts map[string]string) (StepResult, error) {
	<-ctx.Done()
	return StepResult{}, ctx.Err()
}

func TestRunStepTimeout(t *testing.T) {
	dir := t.TempDir()
	res, _ := Run(context.Background(), engCfg(), "se", "fix-bug", "x",
		identity.Static("dev@x"), hangExec{}, Options{LogDir: dir, ArtifactDir: filepath.Join(dir, "arts"), StepTimeout: 50 * time.Millisecond})
	if res.Status != "failed" {
		t.Fatalf("timeout must fail the run, got %q", res.Status)
	}
}

func TestRunStoresArtifactsOutOfLedger(t *testing.T) {
	dir := t.TempDir()
	arts := filepath.Join(dir, "arts")
	ex := &fakeExec{fail: map[string]int{}}
	res, err := Run(context.Background(), engCfg(), "se", "fix-bug", "x",
		identity.Static("dev@x"), ex, Options{LogDir: dir, ArtifactDir: arts})
	if err != nil || res.Status != "succeeded" {
		t.Fatalf("%q %v", res.Status, err)
	}
	events, _, _ := ReadLog(dir, res.RunID)
	var succ []Event
	for _, e := range events {
		if e.Type == "step_succeeded" {
			succ = append(succ, e)
		}
	}
	if len(succ) != 3 {
		t.Fatalf("succ: %d", len(succ))
	}
	for _, e := range succ {
		if len(e.ArtifactSHA) != 64 {
			t.Fatalf("sha missing: %+v", e)
		}
		if strings.Contains(e.Artifact, "\n") {
			t.Fatal("ledger artifact must be a preview")
		}
		body, err := os.ReadFile(filepath.Join(arts, e.ArtifactSHA))
		if err != nil {
			t.Fatalf("body not stored: %v", err)
		}
		if !strings.HasPrefix(string(body), "artifact-from-") {
			t.Fatalf("body: %s", body)
		}
	}
	if _, _, err := ReadLog(dir, res.RunID); err != nil {
		t.Fatalf("chain: %v", err)
	}
	// full bodies still flow to later steps in memory
	if ex.seen[1]["plan"] != "artifact-from-planner" {
		t.Fatalf("in-memory chain broke: %v", ex.seen[1])
	}
}

// bindingSpy records the binding passed to Execute for the first step.
type bindingSpy struct {
	got Binding
}

func (b *bindingSpy) Execute(_ context.Context, binding Binding, agent config.AgentDef, _ string, _ map[string]string) (StepResult, error) {
	b.got = binding
	return StepResult{Success: true, Artifact: "ok-" + agent.Name}, nil
}

func TestRunThreadsBindingToExecutor(t *testing.T) {
	dir := t.TempDir()
	spy := &bindingSpy{}
	res, err := Run(context.Background(), engCfg(), "se", "fix-bug", "x",
		identity.Static("dev@x"), spy, Options{LogDir: dir, ArtifactDir: filepath.Join(dir, "arts")})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Status != "succeeded" {
		t.Fatalf("status = %q, want succeeded", res.Status)
	}
	if spy.got.RunID != res.RunID {
		t.Errorf("binding.RunID = %q, want %q", spy.got.RunID, res.RunID)
	}
	if spy.got.Role != "se" || spy.got.Workflow != "fix-bug" {
		t.Errorf("binding role/workflow = %q/%q, want se/fix-bug", spy.got.Role, spy.got.Workflow)
	}
	if spy.got.Invoker.Subject != "dev@x" {
		t.Errorf("binding.Invoker.Subject = %q, want dev@x", spy.got.Invoker.Subject)
	}
}

func rbacCfg() *registry.Registry {
	cfg := config.Config{
		Agents: []config.AgentDef{
			{Name: "planner", Model: "fast", Output: "plan", Endpoint: "https://example.test/run", SourceFile: "a"},
		},
		Workflows: []config.WorkflowDef{{
			Name: "simple", SourceFile: "w",
			Steps: []config.Step{{Name: "plan", Agent: "planner"}},
		}},
		Roles: []config.RoleDef{{Name: "fin", Workflows: []string{"simple"}, AllowedGroups: []string{"finance"}, SourceFile: "r"}},
		Gateway: config.GatewayConfig{Models: map[string]config.ModelRoute{
			"fast": {Endpoint: "https://x/v1", Model: "m", APIKeyEnv: "K"},
		}},
	}
	reg, errs := registry.Build(cfg)
	if reg == nil {
		panic(errs)
	}
	return reg
}

func TestRunRBACRefusesWrongGroup(t *testing.T) {
	dir := t.TempDir()
	ex := &fakeExec{fail: map[string]int{}}
	inv := identity.Invoker{Subject: "dev@x", Groups: []string{"engineering"}}
	res, err := Run(context.Background(), rbacCfg(), "fin", "simple", "x", inv, ex,
		Options{LogDir: dir, ArtifactDir: filepath.Join(dir, "arts")})
	if err == nil || res.Status != "refused" {
		t.Fatalf("status=%q err=%v", res.Status, err)
	}
	events, _, rerr := ReadLog(dir, res.RunID)
	if rerr != nil || len(events) != 1 || events[0].Type != "run_refused" {
		t.Fatalf("RBAC refusal must be ledgered as exactly one run_refused event: %v %v", events, rerr)
	}
	reason := events[0].Reason
	if !strings.Contains(reason, "fin") {
		t.Fatalf("reason must name the role: %q", reason)
	}
	if !strings.Contains(reason, "allowed groups") {
		t.Fatalf("reason must mention allowed groups: %q", reason)
	}
	if strings.Contains(reason, "engineering") {
		t.Fatalf("reason must never leak the invoker's groups: %q", reason)
	}
	if len(ex.calls) != 0 {
		t.Fatal("RBAC refusal must happen before any execution")
	}
}

func TestRunRBACAllowsMatchingGroup(t *testing.T) {
	dir := t.TempDir()
	ex := &fakeExec{fail: map[string]int{}}
	inv := identity.Invoker{Subject: "dev@x", Groups: []string{"finance"}}
	res, err := Run(context.Background(), rbacCfg(), "fin", "simple", "x", inv, ex,
		Options{LogDir: dir, ArtifactDir: filepath.Join(dir, "arts")})
	if err != nil || res.Status != "succeeded" {
		t.Fatalf("status=%q err=%v", res.Status, err)
	}
}

// Note: an earlier version of this file had
// TestRunRBACEmptyAllowedGroupsDeniesAnyInvoker, which built a role with nil
// AllowedGroups and asserted registry.Build succeeded so it could reach Run
// and be refused there. Apply-time validation (internal/registry's
// "no-access-floor" check) now rejects that config at registry.Build itself,
// making the case unreachable through any real code path, so the test was
// removed rather than repurposed: the run-time default-deny behavior it
// exercised is still covered by TestRoleAllows's "empty allowed denies"
// cases (unit level), and the end-to-end non-matching-group refusal it also
// implicitly covered is equivalent to TestRunRBACRefusesWrongGroup below.

// configErrExec fails the "coder" step with an error wrapping ErrStepConfig,
// and records every call so the test can assert the fail-back step ("plan")
// was never re-attempted.
type configErrExec struct {
	calls []string
}

func (f *configErrExec) Execute(_ context.Context, _ Binding, agent config.AgentDef, _ string, _ map[string]string) (StepResult, error) {
	f.calls = append(f.calls, agent.Name)
	if agent.Name == "coder" {
		return StepResult{}, fmt.Errorf("no route: %w", ErrStepConfig)
	}
	return StepResult{Success: true, Artifact: "artifact-from-" + agent.Name}, nil
}

func TestRunStepConfigErrorFailsWithoutBouncing(t *testing.T) {
	dir := t.TempDir()
	ex := &configErrExec{}
	res, err := Run(context.Background(), engCfg(), "se", "fix-bug", "x",
		identity.Static("dev@x"), ex, Options{LogDir: dir, ArtifactDir: filepath.Join(dir, "arts")})
	if err != nil || res.Status != "failed" {
		t.Fatalf("status=%q err=%v", res.Status, err)
	}
	if len(ex.calls) != 2 || ex.calls[0] != "planner" || ex.calls[1] != "coder" {
		t.Fatalf("fail-back step must not be re-attempted after a config error: %v", ex.calls)
	}
	events, _, _ := ReadLog(dir, res.RunID)
	var types []string
	for _, e := range events {
		types = append(types, e.Type)
		if e.Type == "bounced_back" {
			t.Fatal("config errors must not burn bounces")
		}
	}
	want := []string{"workflow_started", "step_started", "step_succeeded", "step_started", "step_failed", "workflow_finished"}
	if len(types) != len(want) {
		t.Fatalf("types: %v", types)
	}
	for i := range want {
		if types[i] != want[i] {
			t.Fatalf("event %d = %s, want %s (%v)", i, types[i], want[i], types)
		}
	}
	last := events[len(events)-1]
	if last.Status != "failed" || !strings.Contains(last.Reason, "no route") {
		t.Fatalf("workflow_finished must fail honestly naming the config error: %+v", last)
	}
}

func TestWorkflowStartedCarriesConfigHash(t *testing.T) {
	dir := t.TempDir()
	ex := &fakeExec{fail: map[string]int{}}
	res, err := Run(context.Background(), engCfg(), "se", "fix-bug", "fix the login bug",
		identity.Static("dev@x"), ex, Options{LogDir: dir, ArtifactDir: filepath.Join(dir, "arts"), ConfigHash: "sha256:deadbeef"})
	if err != nil || res.Status != "succeeded" {
		t.Fatalf("status=%q err=%v", res.Status, err)
	}
	events, _, _ := ReadLog(dir, res.RunID)
	found := false
	for _, e := range events {
		if e.Type == "workflow_started" {
			found = true
			if e.ConfigHash != "sha256:deadbeef" {
				t.Fatalf("workflow_started config_hash = %q", e.ConfigHash)
			}
		} else if e.ConfigHash != "" {
			t.Fatalf("%s must not carry config_hash", e.Type)
		}
	}
	if !found {
		t.Fatal("workflow_started event not found in log")
	}
}

func TestRunEventsCarryExecutionTier(t *testing.T) {
	dir := t.TempDir()
	ex := &fakeExec{fail: map[string]int{}}
	res, err := Run(context.Background(), engCfg(), "se", "fix-bug", "fix the login bug",
		identity.Static("dev@x"), ex, Options{LogDir: dir, ArtifactDir: filepath.Join(dir, "arts")})
	if err != nil || res.Status != "succeeded" {
		t.Fatalf("status=%q err=%v", res.Status, err)
	}
	events, _, _ := ReadLog(dir, res.RunID)
	seen := 0
	for _, e := range events {
		if e.Type == "step_started" || e.Type == "step_succeeded" {
			seen++
			// engCfg's agents have no execution field set, so
			// EffectiveExecution() must normalize to "fronted".
			if e.Execution != "fronted" {
				t.Fatalf("event %+v must carry execution tier %q", e, "fronted")
			}
		}
	}
	if seen != 6 { // 3 steps x (started, succeeded)
		t.Fatalf("expected 6 step events, saw %d", seen)
	}
}

// readOnlyStoreExec succeeds with an artifact after making the artifact
// store unwritable, so the engine's store.Put fails for a step whose agent
// reported success.
type readOnlyStoreExec struct{ dir string }

func (r readOnlyStoreExec) Execute(_ context.Context, _ Binding, agent config.AgentDef, _ string, _ map[string]string) (StepResult, error) {
	if err := os.Chmod(r.dir, 0o500); err != nil {
		return StepResult{}, err
	}
	return StepResult{Success: true, Artifact: "artifact-from-" + agent.Name}, nil
}

func TestArtifactStoreWriteFailureEmitsStepFailed(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root ignores directory modes")
	}
	dir := t.TempDir()
	arts := filepath.Join(dir, "arts")
	t.Cleanup(func() { _ = os.Chmod(arts, 0o700) })
	var logBuf bytes.Buffer
	res, err := Run(context.Background(), engCfg(), "se", "fix-bug", "x",
		identity.Static("dev@x"), readOnlyStoreExec{dir: arts}, Options{LogDir: dir, ArtifactDir: arts, Logger: slog.New(slog.NewTextHandler(&logBuf, nil))})
	if res.Status != "failed" || err == nil || !strings.Contains(err.Error(), "artifact store") {
		t.Fatalf("status=%q err=%v", res.Status, err)
	}
	events, _, rerr := ReadLog(dir, res.RunID)
	if rerr != nil {
		t.Fatal(rerr)
	}
	var types []string
	for _, e := range events {
		types = append(types, e.Type)
	}
	want := []string{"workflow_started", "step_started", "step_failed", "workflow_finished"}
	if strings.Join(types, ",") != strings.Join(want, ",") {
		t.Fatalf("types = %v, want %v", types, want)
	}
	sf := events[2]
	if sf.Step != "plan" || sf.Reason != reasonArtifactStoreWriteFailed || sf.DoorCalls == nil || *sf.DoorCalls != 0 {
		t.Fatalf("step_failed must name the step, carry the fixed reason and door_calls: %+v", sf)
	}
	if events[3].Status != "failed" || events[3].Reason != reasonArtifactStoreWriteFailed {
		t.Fatalf("workflow_finished must carry the same fixed reason, not the path-bearing error: %+v", events[3])
	}
	if !strings.Contains(logBuf.String(), "artifact store write failed") || !strings.Contains(logBuf.String(), arts) {
		t.Fatalf("the full store error must reach the operator log, got %q", logBuf.String())
	}
}

func spawnOnlyReg(t *testing.T) *registry.Registry {
	t.Helper()
	cfg := config.Config{
		Agents: []config.AgentDef{{Name: "vendor", Model: "fast", SourceFile: "a",
			Provenance: &config.Provenance{Image: "r.example/a@sha256:" + strings.Repeat("a", 64), CardSHA256: strings.Repeat("b", 64), CardVersion: "1"}}},
		Workflows: []config.WorkflowDef{{Name: "wf", SourceFile: "w", Steps: []config.Step{{Name: "s", Agent: "vendor"}}}},
		Roles:     []config.RoleDef{{Name: "se", Workflows: []string{"wf"}, AllowedGroups: []string{"*"}, SourceFile: "r"}},
		Gateway:   config.GatewayConfig{Models: map[string]config.ModelRoute{"fast": {Endpoint: "https://x/v1", Model: "m", APIKeyEnv: "K"}}},
	}
	reg, errs := registry.Build(cfg)
	if reg == nil {
		t.Fatal(errs)
	}
	return reg
}

func TestRunSpawnOnlyRefusedAsRoot(t *testing.T) {
	dir := t.TempDir()
	ex := &fakeExec{fail: map[string]int{}}
	res, err := Run(context.Background(), spawnOnlyReg(t), "se", "wf", "x",
		identity.Static("dev@x"), ex, Options{LogDir: dir, ArtifactDir: filepath.Join(dir, "arts")})
	want := fmt.Sprintf(reasonSpawnOnlyRoot, "vendor")
	if err == nil || res.Status != "refused" || err.Error() != want {
		t.Fatalf("status=%q err=%v, want refused with %q", res.Status, err, want)
	}
	events, _, rerr := ReadLog(dir, res.RunID)
	if rerr != nil || len(events) != 1 || events[0].Type != "run_refused" || events[0].Reason != want {
		t.Fatalf("refusal must be exactly one run_refused event with the reason: %v %v", events, rerr)
	}
	if len(ex.calls) != 0 {
		t.Fatal("refusal must precede any execution")
	}
}

func TestRunSpawnOnlyAllowedAsChild(t *testing.T) {
	dir := t.TempDir()
	ex := &fakeExec{fail: map[string]int{}}
	parent := &Binding{Invoker: identity.Static("dev@x"), Role: "se", Workflow: "wf", RunID: "parent-run"}
	res, err := Run(context.Background(), spawnOnlyReg(t), "se", "wf", "x",
		identity.Static("dev@x"), ex, Options{LogDir: dir, ArtifactDir: filepath.Join(dir, "arts"), Parent: parent})
	if err != nil || res.Status != "succeeded" {
		t.Fatalf("a spawned spawn-only child must run: status=%q err=%v", res.Status, err)
	}
	if len(ex.calls) != 1 {
		t.Fatalf("the child must execute its step once: %v", ex.calls)
	}
}

func TestRunSpawnOnlyLaterStepRefusedAsRoot(t *testing.T) {
	dir := t.TempDir()
	ex := &fakeExec{fail: map[string]int{}}
	cfg := config.Config{
		Agents: []config.AgentDef{
			{Name: "planner", Model: "fast", Endpoint: "https://example.test/run", SourceFile: "a"},
			{Name: "vendor", Model: "fast", SourceFile: "b",
				Provenance: &config.Provenance{Image: "r.example/a@sha256:" + strings.Repeat("a", 64), CardSHA256: strings.Repeat("b", 64), CardVersion: "1"}},
		},
		Workflows: []config.WorkflowDef{{Name: "wf", SourceFile: "w", Steps: []config.Step{
			{Name: "plan", Agent: "planner"}, {Name: "vend", Agent: "vendor"}}}},
		Roles:   []config.RoleDef{{Name: "se", Workflows: []string{"wf"}, AllowedGroups: []string{"*"}, SourceFile: "r"}},
		Gateway: config.GatewayConfig{Models: map[string]config.ModelRoute{"fast": {Endpoint: "https://x/v1", Model: "m", APIKeyEnv: "K"}}},
	}
	reg, errs := registry.Build(cfg)
	if reg == nil {
		t.Fatal(errs)
	}
	res, err := Run(context.Background(), reg, "se", "wf", "x",
		identity.Static("dev@x"), ex, Options{LogDir: dir, ArtifactDir: filepath.Join(dir, "arts")})
	if err == nil || res.Status != "refused" || len(ex.calls) != 0 {
		t.Fatalf("a spawn-only agent at a later step must refuse the root run before any step: status=%q err=%v calls=%v", res.Status, err, ex.calls)
	}
}
