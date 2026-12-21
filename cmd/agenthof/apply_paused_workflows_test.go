package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agenthof/agenthof/internal/apiclient"
	"github.com/agenthof/agenthof/internal/config"
)

// disableAgentInSource rewrites an agent file in root to add `enabled: false`,
// preserving the rest of the file so the config still loads.
func disableAgentInSource(t *testing.T, root, name string) {
	t.Helper()
	p := filepath.Join(root, "agents", name+".yaml")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, append(b, []byte("enabled: false\n")...), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestApply_DisabledRef_AcceptsAndAdvises: a source whose workflow references a
// disabled agent installs (exit 0) and the paused-workflows advisory names the
// workflow and the disabled agent — on a bootstrap and on an install alike.
func TestApply_DisabledRef_AcceptsAndAdvises(t *testing.T) {
	t.Run("install over a baseline", func(t *testing.T) {
		root := writeSample(t)
		ctl, _ := bootstrapped(t, root)
		// writeSample's fix-bug workflow references coder; disable it in the source.
		disableAgentInSource(t, root, "coder")
		var out bytes.Buffer
		res := applyConfig(applyRequest{ControlLog: ctl, Invoker: admin, Source: dirSource(root)}, &out)
		if res.Kind != applyInstalled {
			t.Fatalf("a disabled-but-referenced source must install: %+v\n%s", res, out.String())
		}
		if len(res.PausedWorkflows) != 1 || res.PausedWorkflows[0].Workflow != "fix-bug" {
			t.Fatalf("advisory must name fix-bug: %+v", res.PausedWorkflows)
		}
		// Assert the paused advisory line itself, not just "coder" (which the
		// kill-switch warning also prints here, since coder went enabled→disabled).
		for _, want := range []string{"apply NOTE", "fix-bug: references disabled agent(s) coder"} {
			if !strings.Contains(out.String(), want) {
				t.Fatalf("paused advisory missing %q:\n%s", want, out.String())
			}
		}
	})

	t.Run("bootstrap with a disabled reference", func(t *testing.T) {
		root := writeSample(t)
		disableAgentInSource(t, root, "coder")
		ctl := filepath.Join(t.TempDir(), "control.jsonl")
		var out bytes.Buffer
		res := applyConfig(applyRequest{ControlLog: ctl, Invoker: admin, Source: dirSource(root), AllowBootstrap: true}, &out)
		if res.Kind != applyInstalled || len(res.PausedWorkflows) != 1 {
			t.Fatalf("a bootstrap must advise too: %+v\n%s", res, out.String())
		}
	})
}

// TestApply_BothAdvisoriesCompose: an apply that both overwrites an enabled
// bit (a kill-switch revert) and leaves a workflow paused prints BOTH, neither
// overwriting the other.
func TestApply_BothAdvisoriesCompose(t *testing.T) {
	root := writeSample(t)
	ctl, _ := bootstrapped(t, root) // coder enabled
	disableAgentInSource(t, root, "coder")
	var out bytes.Buffer
	res := applyConfig(applyRequest{ControlLog: ctl, Invoker: admin, Source: dirSource(root)}, &out)
	if res.Kind != applyInstalled {
		t.Fatalf("%+v\n%s", res, out.String())
	}
	if len(res.KillSwitchReverts) != 1 || len(res.PausedWorkflows) != 1 {
		t.Fatalf("both advisories must be present: reverts=%+v paused=%+v", res.KillSwitchReverts, res.PausedWorkflows)
	}
	s := out.String()
	if !strings.Contains(s, "apply WARNING") || !strings.Contains(s, "apply NOTE") || !strings.Contains(s, "fix-bug: references disabled agent(s) coder") {
		t.Fatalf("both the kill-switch warning and the paused NOTE must print:\n%s", s)
	}
}

// TestRenderPausedWorkflows pins the advisory wording directly: singular vs
// plural agreement on the first line, and the multi-agent join on a row.
func TestRenderPausedWorkflows(t *testing.T) {
	var one bytes.Buffer
	renderPausedWorkflows(&one, []pausedWorkflow{{Workflow: "fix-bug", DisabledAgents: []string{"coder"}}})
	if !strings.Contains(one.String(), "apply NOTE: installed, but 1 workflow is paused because it references a disabled agent:\n") {
		t.Fatalf("singular first line wrong:\n%s", one.String())
	}

	var two bytes.Buffer
	renderPausedWorkflows(&two, []pausedWorkflow{
		{Workflow: "fix-bug", DisabledAgents: []string{"coder", "planner"}},
		{Workflow: "ship", DisabledAgents: []string{"coder"}},
	})
	s := two.String()
	if !strings.Contains(s, "apply NOTE: installed, but 2 workflows are paused because they reference a disabled agent:\n") {
		t.Fatalf("plural first line wrong:\n%s", s)
	}
	if !strings.Contains(s, "  - fix-bug: references disabled agent(s) coder, planner\n") {
		t.Fatalf("multi-agent join wrong:\n%s", s)
	}
}

// TestApplyResult_CarriesPausedWorkflows pins the wire mapping both ways and
// omitempty when there are none.
func TestApplyResult_CarriesPausedWorkflows(t *testing.T) {
	o := applyOutcome{
		Kind:      applyInstalled,
		Installed: true,
		PausedWorkflows: []pausedWorkflow{
			{Workflow: "fix-bug", DisabledAgents: []string{"coder"}},
		},
	}
	res := applyResult(o)
	if len(res.PausedWorkflows) != 1 {
		t.Fatalf("mapping dropped the advisory: %+v", res)
	}
	if p := res.PausedWorkflows[0]; p.Workflow != "fix-bug" || len(p.DisabledAgents) != 1 || p.DisabledAgents[0] != "coder" {
		t.Fatalf("mapped wrong: %+v", p)
	}

	b, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"paused_workflows"`) || !strings.Contains(string(b), `"disabled_agents"`) {
		t.Fatalf("field missing from the wire: %s", b)
	}
	var back apiclient.ApplyResult
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if len(back.PausedWorkflows) != 1 || back.PausedWorkflows[0].Workflow != "fix-bug" || back.PausedWorkflows[0].DisabledAgents[0] != "coder" {
		t.Fatalf("round-trip lost the advisory: %+v", back)
	}

	empty, err := json.Marshal(applyResult(applyOutcome{Kind: applyInstalled, Installed: true}))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(empty), "paused_workflows") {
		t.Fatalf("empty advisory must be omitted: %s", empty)
	}
}

// TestPrintApplyResultRendersPausedWorkflows proves an apply over --server
// advises in the same words a local apply uses — the shared renderer.
func TestPrintApplyResultRendersPausedWorkflows(t *testing.T) {
	res := apiclient.ApplyResult{
		Status:     apiclient.ApplyInstalled,
		ConfigHash: "sha256:" + strings.Repeat("a", 64),
		Agents:     2, Workflows: 1, Roles: 2,
		PausedWorkflows: []apiclient.ApplyPausedWorkflow{
			{Workflow: "fix-bug", DisabledAgents: []string{"coder"}},
		},
	}
	var out bytes.Buffer
	if code := printApplyResult(res, apiclient.Precondition{}, "", &out); code != 0 {
		t.Fatalf("installed must exit 0: %d\n%s", code, out.String())
	}
	for _, want := range []string{"apply NOTE", "fix-bug: references disabled agent(s) coder"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("server apply must advise; missing %q:\n%s", want, out.String())
		}
	}

	// Parity: the advisory also renders on the two other installed-class
	// statuses the client prints (installed_not_recorded, installed_not_signed),
	// the same way the local apply prints it there.
	for _, status := range []string{apiclient.ApplyInstalledNotRecorded, apiclient.ApplyInstalledNotSigned} {
		out.Reset()
		r := res
		r.Status = status
		_ = printApplyResult(r, apiclient.Precondition{}, "", &out)
		if !strings.Contains(out.String(), "apply NOTE") || !strings.Contains(out.String(), "fix-bug") {
			t.Fatalf("%s must also advise:\n%s", status, out.String())
		}
	}

	out.Reset()
	res.PausedWorkflows = nil
	_ = printApplyResult(res, apiclient.Precondition{}, "", &out)
	if strings.Contains(out.String(), "paused") {
		t.Fatalf("no advisory must print no paused line:\n%s", out.String())
	}
}

// TestGrantDisclose_StillCatchesApplyFloor: the serve disclose validates with
// configFindings (Build + the apply floor), so a floor-lacking candidate is
// refused at disclose; the native validator (buildFindings, Build alone) does
// not see the floor. This pins the validator choice — a Build-alone disclose
// validator would create a disclose-OK / commit-rejected split.
func TestGrantDisclose_StillCatchesApplyFloor(t *testing.T) {
	const orch = "name: orch\nendpoint: http://localhost:9\nmodel: fast\ntools:\n  - {resource: docs, tools: [search], mode: read-only}\n"
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{
		"agents/orch.yaml": orch,
		// A run-only role: no role grants apply to a named group, so the apply
		// floor fails while registry.Build still passes.
		"workflows/main.yaml": "name: main\nsteps:\n  - {name: s, agent: orch}\n",
		"roles/admin.yaml":    "name: admin\nworkflows: [main]\nallowed_groups: [ops]\n",
		"gateway.yaml":        grantGateway,
	})
	cfg, errs := config.LoadDir(dir)
	if len(errs) > 0 {
		t.Fatalf("load: %v", errs)
	}
	floor := false
	for _, e := range configFindings(cfg) {
		if e.Code == "no-apply-floor" {
			floor = true
		}
	}
	if !floor {
		t.Fatal("fixture must lack the apply floor")
	}
	read := func(sf string) ([]byte, error) {
		if sf != "agents/orch.yaml" {
			t.Fatalf("unexpected file %q", sf)
		}
		return []byte(orch), nil
	}
	req := grantRequest{verb: "grant", agent: "orch", kind: "tool", resource: "wiki", tools: []string{"*"}, mode: "read-only"}

	if o := proposeEditValidating(req, cfg, cfg, read, configFindings); o.kind != outcomeRefusal || o.reason.code != reasonCandidateInvalid {
		t.Fatalf("configFindings must refuse a floor-lacking candidate at disclose: kind=%v reason=%+v", o.kind, o.reason)
	}
	if n := proposeEditValidating(req, cfg, cfg, read, buildFindings); n.kind != outcomeDisclosure {
		t.Fatalf("the native validator (Build alone) must not see the floor: kind=%v reason=%+v", n.kind, n.reason)
	}
}

// TestNativeGrant_DisabledRef_NowAccepts: a workflow that references a disabled
// agent does not block a native grant. The native grant command validates the
// candidate with registry.Build alone, which does not flag the disabled
// reference, so the grant discloses (exit 0) instead of refusing.
func TestNativeGrant_DisabledRef_NowAccepts(t *testing.T) {
	const orch = "name: orch\nendpoint: http://localhost:9\nmodel: fast\nenabled: false\ntools:\n  - {resource: docs, tools: [search], mode: read-only}\n"
	cfg, ctl := grantEnv(t, "", orch)
	loaded, _ := config.LoadDir(cfg)
	if got := config.WorkflowDisabledAgents(loaded, "main"); len(got) == 0 {
		t.Fatalf("fixture must reference a disabled agent: %v", got)
	}
	code, out := runRegistry(t, cfg, ctl, "grant", "orch", "--tool", "wiki")
	if code != 0 {
		t.Fatalf("a disabled-but-referenced config must no longer block a native grant: %d\n%s", code, out)
	}
}

// TestEnroll_DisabledRef_NowAccepts: enroll validates the candidate with
// registry.Build; a disabled-but-referenced installed config does not make it
// refuse.
func TestEnroll_DisabledRef_NowAccepts(t *testing.T) {
	e := newEnrollEnv(t, true)
	// Disable orch, which workflow main references, and re-apply so enroll
	// authorizes and validates against the disabled-but-referenced config.
	writeFileIn(t, e.cfg, "agents/orch.yaml", "name: orch\nendpoint: http://localhost:9\nenabled: false\n")
	var out bytes.Buffer
	if code := cmdApply([]string{"--config", e.cfg, "--control-log", e.log, "--as", "ops-user", "--groups", "ops"}, &out); code != 0 {
		t.Fatalf("re-apply with a disabled agent: %d\n%s", code, out.String())
	}
	loaded, _ := config.LoadDir(e.cfg)
	if got := config.WorkflowDisabledAgents(loaded, "main"); len(got) == 0 {
		t.Fatalf("fixture must reference a disabled agent: %v", got)
	}
	code, stdout, stderr := e.run(opsFlags...)
	if code != 0 {
		t.Fatalf("enroll disclosure must accept a disabled-but-referenced config: %d\n%s\n%s", code, stdout, stderr)
	}
}

// TestEnrollMCP_DisabledRef_NowAccepts: enroll mcp validates the candidate with
// registry.Build; a disabled-but-referenced installed config does not make it
// refuse.
func TestEnrollMCP_DisabledRef_NowAccepts(t *testing.T) {
	t.Setenv("AGENTHOF_TOKEN", "")
	cfg := t.TempDir()
	writeTree(t, cfg, map[string]string{
		"agents/orch.yaml":    "name: orch\nendpoint: http://localhost:9\nenabled: false\n",
		"workflows/main.yaml": "name: main\nsteps:\n  - {name: s, agent: orch}\n",
		"roles/admin.yaml":    "name: admin\nworkflows: [main]\nallowed_groups: [ops]\ncontrol: [apply, enroll]\n",
		"gateway.yaml":        mcpGateway,
	})
	ctl := filepath.Join(t.TempDir(), "control.jsonl")
	var out bytes.Buffer
	if code := cmdApply([]string{"--config", cfg, "--control-log", ctl, "--as", "ops-user", "--groups", "ops"}, &out); code != 0 {
		t.Fatalf("apply with a disabled agent: %d\n%s", code, out.String())
	}
	loaded, _ := config.LoadDir(cfg)
	if got := config.WorkflowDisabledAgents(loaded, "main"); len(got) == 0 {
		t.Fatalf("fixture must reference a disabled agent: %v", got)
	}
	code, stdout, stderr := runMCP(t, cfg, ctl, "drive", "--command", "/opt/mcp/bin/drive", "--tools", "search")
	if code != 0 {
		t.Fatalf("enroll mcp disclosure must accept a disabled-but-referenced config: %d\n%s\n%s", code, stdout, stderr)
	}
}
