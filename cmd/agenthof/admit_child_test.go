package main

import (
	"bytes"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/agenthof/agenthof/internal/config"
	"github.com/agenthof/agenthof/internal/identity"
	"github.com/agenthof/agenthof/internal/points"
	"github.com/agenthof/agenthof/internal/serve"
)

// childExtra turns the admit fixture into one with a spawn policy, a lead
// agent (root-able) that may start kid and gated children, a kid that may
// start more kids (so depth alone can refuse), a solo agent nobody may spawn,
// and an ask orchestrator that may start kid.
func childExtra() map[string]string {
	ep := "endpoint: http://localhost:9\n"
	return map[string]string{
		"gateway.yaml":             mcpGateway + "spawn:\n  max_depth: 1\n  max_parallel: 2\n  max_total_spawns: 4\nspawn_supervisor: unix:///run/agenthof-spawn/spawn.sock\n",
		"agents/lead.yaml":         "name: lead\n" + ep + "may_spawn:\n  - role: kid\n    workflow: kid-wf\n  - role: gated\n    workflow: gated-wf\n",
		"agents/kid.yaml":          "name: kid\n" + ep + "may_spawn:\n  - role: kid\n    workflow: kid-wf\n",
		"agents/solo.yaml":         "name: solo\n" + ep,
		"agents/gatedagent.yaml":   "name: gatedagent\n" + ep,
		"agents/orchestrator.yaml": "name: orchestrator\n" + ep + "may_spawn:\n  - role: kid\n    workflow: kid-wf\n",
		"agents/front.yaml":        "name: front\n" + ep,
		"workflows/lead-wf.yaml":   "name: lead-wf\nsteps:\n  - {name: s, agent: lead}\n",
		"workflows/kid-wf.yaml":    "name: kid-wf\nsteps:\n  - {name: s, agent: kid}\n",
		"workflows/solo-wf.yaml":   "name: solo-wf\nsteps:\n  - {name: s, agent: solo}\n",
		"workflows/gated-wf.yaml":  "name: gated-wf\nsteps:\n  - {name: s, agent: gatedagent}\n",
		"workflows/ask.yaml":       "name: ask\nsteps:\n  - {name: s, agent: front}\n",
		"roles/lead-role.yaml":     "name: lead-role\nworkflows: [lead-wf]\nallowed_groups: [eng]\n",
		"roles/kid.yaml":           "name: kid\nworkflows: [kid-wf]\nallowed_groups: [eng]\n",
		"roles/solo-role.yaml":     "name: solo-role\nworkflows: [solo-wf]\nallowed_groups: [eng]\n",
		"roles/gated.yaml":         "name: gated\nworkflows: [gated-wf]\nallowed_groups: [ops]\n",
		"roles/orchestrator.yaml":  "name: orchestrator\nworkflows: [ask]\nallowed_groups: [eng]\n",
	}
}

func childEnv(t *testing.T) *admitEnv { return admitSetupWith(t, childExtra()) }

var orgPoint = identity.Workload{Issuer: admitIssuer, Subject: "client-org"}

// root admits a lead-wf root run for p-org.
func (e *admitEnv) root(t *testing.T) serve.AdmitRootResult {
	t.Helper()
	req := e.req(t)
	req.Role, req.Workflow = "lead-role", "lead-wf"
	got := e.h.AdmitRoot(req)
	if !got.OK {
		t.Fatalf("root admission: %+v", got)
	}
	return got
}

func (e *admitEnv) askRoot(t *testing.T) serve.AdmitRootResult {
	t.Helper()
	req := e.req(t)
	req.IsAsk = true
	got := e.h.AdmitRoot(req)
	if !got.OK {
		t.Fatalf("ask root admission: %+v", got)
	}
	return got
}

func childOf(parent, role, wf string) serve.AdmitChildRequest {
	return serve.AdmitChildRequest{Point: orgPoint, ParentRunID: parent, ChildRole: role, ChildWorkflow: wf}
}

func (e *admitEnv) witness(t *testing.T, point, run string) []points.WitnessEvent {
	t.Helper()
	evs, _, err := points.ReadWitness(filepath.Dir(e.ctl), point, run)
	if err != nil {
		t.Fatalf("witness %s: %v", run, err)
	}
	return evs
}

func (e *admitEnv) witnessCount(t *testing.T) int {
	t.Helper()
	m, _ := filepath.Glob(filepath.Join(filepath.Dir(e.ctl), "points", "*", "witness", "*"))
	return len(m)
}

func wantChildAuthRefused(t *testing.T, got serve.AdmitChildResult, status int) {
	t.Helper()
	if got.OK || got.Refused || !got.AuthRefused || got.Status != status || got.LogReason == "" {
		t.Fatalf("want auth-level %d, got %+v", status, got)
	}
}

// wantChildRefused asserts a policy refusal recorded as the parent witness's
// last record, with the given fixed reason, and returns that record.
func (e *admitEnv) wantChildRefused(t *testing.T, got serve.AdmitChildResult, parent, point, reason string, status int) points.WitnessEvent {
	t.Helper()
	if got.OK || got.AuthRefused || !got.Refused || !got.RecordedOnParent || got.Reason != reason || got.Status != status {
		t.Fatalf("want recorded refusal %q (%d), got %+v", reason, status, got)
	}
	evs := e.witness(t, point, parent)
	last := evs[len(evs)-1]
	if last.Kind != points.KindChildRefused || last.Reason != reason || last.Point != point {
		t.Fatalf("parent witness tail %+v, want child_refused %q from point %q", last, reason, point)
	}
	return last
}

func TestAdmitChildHappyAdmitsUnderTheParentAndLeavesItUntouched(t *testing.T) {
	e := childEnv(t)
	root := e.root(t)
	got := e.h.AdmitChild(childOf(root.RunID, "kid", "kid-wf"))
	if !got.OK {
		t.Fatalf("want admitted, got %+v", got)
	}
	if got.Depth != 1 || got.ConfigHash != root.ConfigHash || got.InstallHash != e.hash(t) || !got.ExpiresAt.Equal(e.now.Add(admissionWindow)) {
		t.Fatalf("result %+v", got)
	}
	b := got.Binding
	if b.RunID != got.ChildRunID || b.ParentRunID != root.RunID || b.Depth != 1 || b.Role != "kid" || b.Workflow != "kid-wf" ||
		b.Invoker.Subject != userInvoker || b.Invoker.Issuer != admitIssuer {
		t.Fatalf("binding %+v", b)
	}
	if got.ChildRunID == root.RunID {
		t.Fatal("the child reused the parent's run id")
	}
	evs := e.witness(t, "p-org", got.ChildRunID)
	if len(evs) != 1 || evs[0].Kind != points.KindRunAdmitted {
		t.Fatalf("child witness %+v", evs)
	}
	a := evs[0]
	parent := e.witness(t, "p-org", root.RunID)
	if !reflect.DeepEqual(a.Binding, b) || a.ConfigHash != root.ConfigHash || a.InstallHash != e.hash(t) || a.Point != "p-org" || a.Class != "org-operated" ||
		a.IsAsk || !a.ChildDeadline.Equal(parent[0].ChildDeadline) || !a.ExpiresAt.Equal(got.ExpiresAt) {
		t.Fatalf("run_admitted %+v", a)
	}
	if len(parent) != 1 {
		t.Fatalf("the parent witness was touched: %+v", parent)
	}
	// No run ledger: admission only witnesses.
	if _, err := os.Stat(filepath.Join(e.logDir, got.ChildRunID+".jsonl")); err == nil {
		t.Fatal("a run ledger was written")
	}
}

func TestAdmitChildOfAnAskRootUsesTheOrchestratorsMaySpawn(t *testing.T) {
	e := childEnv(t)
	root := e.askRoot(t)
	got := e.h.AdmitChild(childOf(root.RunID, "kid", "kid-wf"))
	if !got.OK || got.Binding.Depth != 1 {
		t.Fatalf("want the orchestrator's pick admitted, got %+v", got)
	}
	if !e.witness(t, "p-org", root.RunID)[0].IsAsk || e.witness(t, "p-org", got.ChildRunID)[0].IsAsk {
		t.Fatal("ask flag: the root is an ask, the spawned child never is")
	}
	// lead's may_spawn does not apply to an ask root: gated is on lead's list,
	// not the orchestrator's, and solo is on neither.
	for _, c := range [][2]string{{"gated", "gated-wf"}, {"solo-role", "solo-wf"}} {
		r := e.h.AdmitChild(childOf(root.RunID, c[0], c[1]))
		e.wantChildRefused(t, r, root.RunID, "p-org", points.ReasonChildNotAllowed, http.StatusForbidden)
	}
}

func TestAdmitChildRevokedPointIsAuthRefusedAndNothingIsWritten(t *testing.T) {
	e := childEnv(t)
	root := e.root(t)
	before := e.witnessCount(t)
	if code, _, stderr := runPoint(e.ctl, "ops", "revoke", "--name", "p-org"); code != 0 {
		t.Fatalf("revoke: %s", stderr)
	}
	wantChildAuthRefused(t, e.h.AdmitChild(childOf(root.RunID, "kid", "kid-wf")), http.StatusUnauthorized)
	if e.witnessCount(t) != before || len(e.witness(t, "p-org", root.RunID)) != 1 {
		t.Fatal("a revoked point's request wrote a record")
	}
}

func TestAdmitChildUnknownPointIsAuthRefused(t *testing.T) {
	e := childEnv(t)
	root := e.root(t)
	req := childOf(root.RunID, "kid", "kid-wf")
	req.Point = identity.Workload{Issuer: admitIssuer, Subject: "nobody"}
	wantChildAuthRefused(t, e.h.AdmitChild(req), http.StatusUnauthorized)
}

func TestAdmitChildAdoptedLineageIsAuthRefused(t *testing.T) {
	h := adoptedRoot(t)
	host := newAdmitHost(h.Ctl, filepath.Join(t.TempDir(), "runs"), time.Now())
	got := host.AdmitChild(childOf("r-abc", "kid", "kid-wf"))
	wantChildAuthRefused(t, got, http.StatusForbidden)
	if !strings.Contains(got.LogReason, "adopted") {
		t.Fatalf("reason %q", got.LogReason)
	}
}

func TestAdmitChildParentThatIsNotThisPointsAdmittedRunIsAuthRefused(t *testing.T) {
	e := childEnv(t)
	// A root admitted for the OTHER point.
	req := e.req(t)
	req.Point = identity.Workload{Issuer: admitIssuer, Subject: "client-user"}
	req.Role, req.Workflow = "lead-role", "lead-wf"
	other := e.h.AdmitRoot(req)
	if !other.OK {
		t.Fatalf("other root: %+v", other)
	}
	_ = e.root(t)
	before := e.witnessCount(t)
	for name, parent := range map[string]string{
		"another point's run": other.RunID,
		"unknown run":         "r-deadbeef00",
		"unsafe run id":       "a/b",
		"dotdot":              "..",
	} {
		t.Run(name, func(t *testing.T) {
			wantChildAuthRefused(t, e.h.AdmitChild(childOf(parent, "kid", "kid-wf")), http.StatusForbidden)
		})
	}
	if e.witnessCount(t) != before || len(e.witness(t, "p-user", other.RunID)) != 1 {
		t.Fatal("a refusal was written to a witness the caller does not own")
	}
}

func TestAdmitChildRefusesAParentWhoseWitnessDoesNotOpenWithItsAdmission(t *testing.T) {
	e := childEnv(t)
	root := e.root(t)
	// Truncate the parent to a torn tail: the chain no longer verifies, so
	// nothing may be decided from the prefix.
	p := points.WitnessPath(filepath.Dir(e.ctl), "p-org", root.RunID)
	f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("{\"prev\":\"x\""); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	got := e.h.AdmitChild(childOf(root.RunID, "kid", "kid-wf"))
	if got.OK || got.Refused || !got.AuthRefused {
		t.Fatalf("want fail-closed auth-level refusal, got %+v", got)
	}
}

func TestAdmitChildClosedParentIsRecordedAsAChildRefusal(t *testing.T) {
	e := childEnv(t)
	root := e.root(t)
	w, err := points.OpenWitnessExisting(filepath.Dir(e.ctl), "p-org", root.RunID)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.AppendClosed(3, "abc", "succeeded"); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	got := e.h.AdmitChild(childOf(root.RunID, "kid", "kid-wf"))
	e.wantChildRefused(t, got, root.RunID, "p-org", points.ReasonChildParentClosed, http.StatusConflict)
	if e.witnessCount(t) != 1 {
		t.Fatal("a child witness was created for a closed parent")
	}
}

func TestAdmitChildAfterTheDeadlineIsRecorded(t *testing.T) {
	e := childEnv(t)
	root := e.root(t)
	e.h.now = func() time.Time { return e.now.Add(childWindow + time.Second) }
	got := e.h.AdmitChild(childOf(root.RunID, "kid", "kid-wf"))
	e.wantChildRefused(t, got, root.RunID, "p-org", points.ReasonChildDeadline, http.StatusConflict)
	// Non-vacuous: the same request inside the window is admitted.
	e.h.now = func() time.Time { return e.now.Add(childWindow - time.Second) }
	if got := e.h.AdmitChild(childOf(root.RunID, "kid", "kid-wf")); !got.OK {
		t.Fatalf("inside the window: %+v", got)
	}
}

func TestAdmitChildStructureRefusalsAreRecordedWithAFixedReason(t *testing.T) {
	e := childEnv(t)
	root := e.root(t)
	for name, c := range map[string][2]string{
		"not on may_spawn":          {"solo-role", "solo-wf"},
		"unknown role":              {"no-such-role-\x01zz", "kid-wf"},
		"role does not own wf":      {"kid", "solo-wf"},
		"invoker lacks role groups": {"gated", "gated-wf"},
	} {
		t.Run(name, func(t *testing.T) {
			before := e.witnessCount(t)
			got := e.h.AdmitChild(childOf(root.RunID, c[0], c[1]))
			last := e.wantChildRefused(t, got, root.RunID, "p-org", points.ReasonChildNotAllowed, http.StatusForbidden)
			if strings.Contains(last.Reason, "solo") || strings.Contains(last.Reason, "no-such-role") {
				t.Fatalf("the reason echoes the request: %q", last.Reason)
			}
			if last.InstallHash != e.hash(t) {
				t.Fatalf("the refusal does not carry the current install hash: %q", last.InstallHash)
			}
			if e.witnessCount(t) != before {
				t.Fatal("a refused child created a witness")
			}
		})
	}
}

func TestAdmitChildAgainstTheRootSnapshotNotTheCurrentStructure(t *testing.T) {
	e := childEnv(t)
	root := e.root(t)
	// A later install drops lead's may_spawn: the spawn graph in force for
	// this tree is the root's snapshot, so the child is still reachable.
	writeTree(t, e.cfgDir, map[string]string{"agents/lead.yaml": "name: lead\nendpoint: http://localhost:9\n"})
	var out bytes.Buffer
	if code := cmdApply([]string{"--config", e.cfgDir, "--control-log", e.ctl, "--as", pointInvoker, "--groups", "ops"}, &out); code != 0 {
		t.Fatalf("apply: %d\n%s", code, out.String())
	}
	if e.hash(t) == root.ConfigHash {
		t.Fatal("the later install did not change the hash")
	}
	got := e.h.AdmitChild(childOf(root.RunID, "kid", "kid-wf"))
	if !got.OK {
		t.Fatalf("a structural edit in a later install must not refuse: %+v", got)
	}
	if got.ConfigHash != root.ConfigHash || got.InstallHash != e.hash(t) || got.InstallHash == got.ConfigHash {
		t.Fatalf("hashes: config=%s install=%s root=%s", got.ConfigHash, got.InstallHash, root.ConfigHash)
	}
	// Non-vacuity: a root admitted under the NEW install cannot spawn kid.
	root2 := e.root(t)
	r := e.h.AdmitChild(childOf(root2.RunID, "kid", "kid-wf"))
	e.wantChildRefused(t, r, root2.RunID, "p-org", points.ReasonChildNotAllowed, http.StatusForbidden)
}

func disableKid(t *testing.T, e *admitEnv, verb string) { disableAgent(t, e, verb, "kid") }

func disableAgent(t *testing.T, e *admitEnv, verb, agent string) {
	t.Helper()
	var out bytes.Buffer
	if code := cmdRegistry([]string{verb, agent, "--config", e.cfgDir, "--control-log", e.ctl, "--as", pointInvoker, "--groups", "ops"}, &out); code != 0 {
		t.Fatalf("%s: %d\n%s", verb, code, out.String())
	}
}

func TestAdmitChildAgentDisabledInTheCurrentInstallIsRecordedWithThatInstall(t *testing.T) {
	e := childEnv(t)
	root := e.root(t)
	disableKid(t, e, "disable")
	if e.hash(t) == root.ConfigHash {
		t.Fatal("disable did not install")
	}
	got := e.h.AdmitChild(childOf(root.RunID, "kid", "kid-wf"))
	last := e.wantChildRefused(t, got, root.RunID, "p-org", points.ReasonChildAgentDisabled, http.StatusUnprocessableEntity)
	if last.Agent != "kid" || last.InstallHash != e.hash(t) || last.InstallHash == root.ConfigHash || last.AskedRole != "kid" || last.AskedWorkflow != "kid-wf" {
		t.Fatalf("child_refused %+v", last)
	}
	if e.witnessCount(t) != 1 {
		t.Fatal("a child witness was created for a disabled agent")
	}
	// Re-enabling admits again: the state read is live.
	disableKid(t, e, "enable")
	if got := e.h.AdmitChild(childOf(root.RunID, "kid", "kid-wf")); !got.OK {
		t.Fatalf("after enable: %+v", got)
	}
}

// A tree runs under the snapshot its root was admitted under: an agent that
// snapshot disabled stays refused for the whole tree, even once re-enabled in
// the current install.
func TestAdmitChildDisabledAtRootTimeIsRefusedEvenIfReEnabledNow(t *testing.T) {
	e := childEnv(t)
	disableKid(t, e, "disable")
	root := e.root(t)
	disableKid(t, e, "enable")
	got := e.h.AdmitChild(childOf(root.RunID, "kid", "kid-wf"))
	last := e.wantChildRefused(t, got, root.RunID, "p-org", points.ReasonChildAgentDisabled, http.StatusUnprocessableEntity)
	if last.Agent != "kid" || last.InstallHash != root.ConfigHash {
		t.Fatalf("child_refused %+v, want agent kid under the root snapshot %s", last, root.ConfigHash)
	}
	if e.witnessCount(t) != 1 {
		t.Fatal("a child witness was written for an agent the root snapshot disabled")
	}
}

// A child that is both unreachable and disabled in the root snapshot is told
// the primary reason, that the spawn is not allowed, not that an agent is
// disabled: the two disabled checks sit after reachability and depth.
func TestAdmitChildUnreachableAndRootDisabledIsRefusedAsNotAllowed(t *testing.T) {
	e := childEnv(t)
	disableAgent(t, e, "disable", "solo")
	root := e.root(t)
	got := e.h.AdmitChild(childOf(root.RunID, "solo-role", "solo-wf"))
	last := e.wantChildRefused(t, got, root.RunID, "p-org", points.ReasonChildNotAllowed, http.StatusForbidden)
	if last.Agent != "" {
		t.Fatalf("child_refused names an agent for a reachability refusal: %+v", last)
	}
}

func TestAdmitChildEnabledAtRootAndNowIsAdmitted(t *testing.T) {
	e := childEnv(t)
	root := e.root(t)
	if got := e.h.AdmitChild(childOf(root.RunID, "kid", "kid-wf")); !got.OK {
		t.Fatalf("%+v", got)
	}
}

func TestAdmitChildAgentAbsentFromTheCurrentInstallIsRefusedAsDisabled(t *testing.T) {
	e := childEnv(t)
	root := e.root(t)
	// A later install without kid at all.
	for _, rel := range []string{"agents/kid.yaml", "workflows/kid-wf.yaml", "roles/kid.yaml"} {
		if err := os.Remove(filepath.Join(e.cfgDir, rel)); err != nil {
			t.Fatal(err)
		}
	}
	writeTree(t, e.cfgDir, map[string]string{
		"agents/lead.yaml":         "name: lead\nendpoint: http://localhost:9\nmay_spawn:\n  - role: gated\n    workflow: gated-wf\n",
		"agents/orchestrator.yaml": "name: orchestrator\nendpoint: http://localhost:9\n",
	})
	var out bytes.Buffer
	if code := cmdApply([]string{"--config", e.cfgDir, "--control-log", e.ctl, "--as", pointInvoker, "--groups", "ops"}, &out); code != 0 {
		t.Fatalf("apply: %d\n%s", code, out.String())
	}
	got := e.h.AdmitChild(childOf(root.RunID, "kid", "kid-wf"))
	last := e.wantChildRefused(t, got, root.RunID, "p-org", points.ReasonChildAgentDisabled, http.StatusUnprocessableEntity)
	if last.Agent != "kid" || last.InstallHash != e.hash(t) {
		t.Fatalf("child_refused %+v", last)
	}
}

func TestAdmitChildRootSnapshotGoneIsRecordedWithoutAHostPath(t *testing.T) {
	e := childEnv(t)
	root := e.root(t)
	var out bytes.Buffer
	writeTree(t, e.cfgDir, map[string]string{"agents/solo.yaml": "name: solo\nendpoint: http://localhost:9/changed\n"})
	if code := cmdApply([]string{"--config", e.cfgDir, "--control-log", e.ctl, "--as", pointInvoker, "--groups", "ops"}, &out); code != 0 {
		t.Fatalf("apply: %d\n%s", code, out.String())
	}
	snap := config.SnapshotDir(installedStore(e.ctl), root.ConfigHash)
	if err := os.RemoveAll(snap); err != nil {
		t.Fatal(err)
	}
	got := e.h.AdmitChild(childOf(root.RunID, "kid", "kid-wf"))
	last := e.wantChildRefused(t, got, root.RunID, "p-org", points.ReasonChildSnapshotGone, http.StatusUnprocessableEntity)
	raw, err := os.ReadFile(points.WitnessPath(filepath.Dir(e.ctl), "p-org", root.RunID))
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{filepath.Dir(e.ctl), os.TempDir(), "/var/", "/private/"} {
		if strings.Contains(string(raw), leak) || strings.Contains(got.Reason, leak) || strings.Contains(last.Reason, leak) {
			t.Fatalf("a host path %q reached the recorded refusal:\n%s", leak, raw)
		}
	}
}

func TestAdmitChildTamperedRootSnapshotIsRecordedAsUnavailable(t *testing.T) {
	e := childEnv(t)
	root := e.root(t)
	// A second install, so the tampered snapshot is the ROOT's and not the
	// current install (whose own verification would fail first).
	writeTree(t, e.cfgDir, map[string]string{"agents/solo.yaml": "name: solo\nendpoint: http://localhost:9/changed\n"})
	var out bytes.Buffer
	if code := cmdApply([]string{"--config", e.cfgDir, "--control-log", e.ctl, "--as", pointInvoker, "--groups", "ops"}, &out); code != 0 {
		t.Fatalf("apply: %d\n%s", code, out.String())
	}
	if err := os.WriteFile(filepath.Join(config.SnapshotDir(installedStore(e.ctl), root.ConfigHash), "agents", "lead.yaml"),
		[]byte("name: lead\nendpoint: http://localhost:9\nmay_spawn:\n  - role: solo-role\n    workflow: solo-wf\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got := e.h.AdmitChild(childOf(root.RunID, "solo-role", "solo-wf"))
	e.wantChildRefused(t, got, root.RunID, "p-org", points.ReasonChildSnapshotGone, http.StatusUnprocessableEntity)
}

func TestAdmitChildOnBehalfOfWorkflowNeedsAVerifiedInvoker(t *testing.T) {
	extra := childExtra()
	extra["gateway.yaml"] = mcpGateway + "  crm:\n    kind: mcp\n    url: https://mcp.example.com/\n    credential_source: static_env\n    grant_type: token_exchange\n" +
		"    client_auth: client_secret_basic\n    token_endpoint: https://idp.example.com/token\n    audience: https://mcp.example.com\n" +
		"    client_id_env: TE_ID\n    client_secret_env: TE_SECRET\n" +
		"spawn:\n  max_depth: 1\n  max_parallel: 2\n  max_total_spawns: 4\nspawn_supervisor: unix:///run/agenthof-spawn/spawn.sock\n"
	extra["agents/lead.yaml"] = "name: lead\nendpoint: http://localhost:9\nmay_spawn:\n  - role: obo\n    workflow: crm\n"
	extra["agents/planner.yaml"] = "name: planner\nendpoint: http://localhost:9\ntools:\n  - resource: crm\n    tools: [\"*\"]\n    mode: read-write\n"
	extra["workflows/crm.yaml"] = "name: crm\nsteps:\n  - name: plan\n    agent: planner\n"
	extra["roles/obo.yaml"] = "name: obo\nworkflows: [crm]\nallowed_groups: [eng]\n"
	e := admitSetupWith(t, extra)
	// A verified (oidc) invoker's tree may start it.
	good := e.root(t)
	if got := e.h.AdmitChild(childOf(good.RunID, "obo", "crm")); !got.OK {
		t.Fatalf("oidc invoker: %+v", got)
	}
	// An asserted invoker's tree may not: the same gate a spawned child passes in process.
	req := e.req(t)
	req.Role, req.Workflow = "lead-role", "lead-wf"
	req.Invoker = identity.Static(userInvoker)
	req.Invoker.Groups = []string{"eng"}
	weak := e.h.AdmitRoot(req)
	if !weak.OK {
		t.Fatalf("asserted root: %+v", weak)
	}
	got := e.h.AdmitChild(childOf(weak.RunID, "obo", "crm"))
	e.wantChildRefused(t, got, weak.RunID, "p-org", points.ReasonChildNotAllowed, http.StatusForbidden)
}

func TestAdmitChildDepthCapRefusesTheGrandchild(t *testing.T) {
	e := childEnv(t) // max_depth: 1
	root := e.root(t)
	child := e.h.AdmitChild(childOf(root.RunID, "kid", "kid-wf"))
	if !child.OK {
		t.Fatalf("child: %+v", child)
	}
	// kid may spawn kid, so reachability passes: only the depth refuses.
	got := e.h.AdmitChild(childOf(child.ChildRunID, "kid", "kid-wf"))
	e.wantChildRefused(t, got, child.ChildRunID, "p-org", points.ReasonChildDepth, http.StatusForbidden)
	if len(e.witness(t, "p-org", root.RunID)) != 1 {
		t.Fatal("the refusal landed on the root rather than the asking parent")
	}
}

func TestAdmitChildGrandchildWithinDepthIsLinkedToItsParent(t *testing.T) {
	extra := childExtra()
	extra["gateway.yaml"] = strings.Replace(extra["gateway.yaml"], "max_depth: 1", "max_depth: 2", 1)
	e := admitSetupWith(t, extra)
	root := e.root(t)
	child := e.h.AdmitChild(childOf(root.RunID, "kid", "kid-wf"))
	grand := e.h.AdmitChild(childOf(child.ChildRunID, "kid", "kid-wf"))
	if !child.OK || !grand.OK || grand.Depth != 2 || grand.Binding.ParentRunID != child.ChildRunID || grand.ConfigHash != root.ConfigHash {
		t.Fatalf("child %+v grandchild %+v", child, grand)
	}
}

func TestAdmitChildContendedParentIsTransientNotAFakeRecord(t *testing.T) {
	if testing.Short() {
		t.Skip("waits out the witness lock timeout")
	}
	e := childEnv(t)
	root := e.root(t)
	held, err := points.OpenWitnessExisting(filepath.Dir(e.ctl), "p-org", root.RunID)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = held.Close() }()
	got := e.h.AdmitChild(childOf(root.RunID, "solo-role", "solo-wf"))
	wantChildAuthRefused(t, got, http.StatusServiceUnavailable)
	_ = held.Close()
	if n := len(e.witness(t, "p-org", root.RunID)); n != 1 {
		t.Fatalf("a refusal was recorded though the parent could not be opened: %d records", n)
	}
}

func TestAdmitChildConcurrentRefusalsKeepTheParentChainWhole(t *testing.T) {
	e := childEnv(t)
	root := e.root(t)
	const n = 5
	var wg sync.WaitGroup
	res := make([]serve.AdmitChildResult, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res[i] = e.h.AdmitChild(childOf(root.RunID, "solo-role", "solo-wf"))
		}()
	}
	wg.Wait()
	for _, r := range res {
		if !r.Refused || !r.RecordedOnParent {
			t.Fatalf("concurrent refusal: %+v", r)
		}
	}
	evs := e.witness(t, "p-org", root.RunID) // chain-verifies end to end
	if len(evs) != 1+n {
		t.Fatalf("parent witness has %d records, want %d", len(evs), 1+n)
	}
}

func TestAdmitChildConcurrentAdmissionsKeepEveryWitnessWhole(t *testing.T) {
	e := childEnv(t)
	root := e.root(t)
	const n = 4 // the parent's whole budget (max_total_spawns)
	var wg sync.WaitGroup
	res := make([]serve.AdmitChildResult, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res[i] = e.h.AdmitChild(childOf(root.RunID, "kid", "kid-wf"))
		}()
	}
	wg.Wait()
	seen := map[string]bool{}
	for _, r := range res {
		if !r.OK || seen[r.ChildRunID] {
			t.Fatalf("concurrent admit: %+v (dup=%v)", r, seen[r.ChildRunID])
		}
		seen[r.ChildRunID] = true
		if evs := e.witness(t, "p-org", r.ChildRunID); len(evs) != 1 {
			t.Fatalf("child witness %+v", evs)
		}
	}
	if len(e.witness(t, "p-org", root.RunID)) != 1 {
		t.Fatal("the parent witness changed")
	}
}

// wantTotalSpawnsRefused asserts the per-run spawn cap refused the request and
// recorded it on the asking parent.
func (e *admitEnv) wantTotalSpawnsRefused(t *testing.T, got serve.AdmitChildResult, parent string) {
	t.Helper()
	last := e.wantChildRefused(t, got, parent, "p-org", points.ReasonChildTotalSpawns, http.StatusForbidden)
	if last.InstallHash != e.hash(t) {
		t.Fatalf("cap refusal carries install %q, want the current %q", last.InstallHash, e.hash(t))
	}
}

func TestAdmitChildTotalSpawnCapRefusesTheNextAndNeverRefunds(t *testing.T) {
	e := childEnv(t) // max_total_spawns: 4
	root := e.root(t)
	var first string
	for i := range 4 {
		got := e.h.AdmitChild(childOf(root.RunID, "kid", "kid-wf"))
		if !got.OK {
			t.Fatalf("child %d: %+v", i, got)
		}
		if i == 0 {
			first = got.ChildRunID
		}
	}
	e.wantTotalSpawnsRefused(t, e.h.AdmitChild(childOf(root.RunID, "kid", "kid-wf")), root.RunID)
	// A child whose run failed gives nothing back: its witness still stands.
	cw, err := points.OpenWitnessExisting(filepath.Dir(e.ctl), "p-org", first)
	if err != nil {
		t.Fatal(err)
	}
	if err := cw.AppendClosed(0, "", "failed"); err != nil {
		t.Fatal(err)
	}
	_ = cw.Close()
	e.wantTotalSpawnsRefused(t, e.h.AdmitChild(childOf(root.RunID, "kid", "kid-wf")), root.RunID)
}

// capEnv is a child fixture with the given depth and per-run spawn caps.
func capEnv(t *testing.T, depth, total string) *admitEnv {
	t.Helper()
	extra := childExtra()
	extra["gateway.yaml"] = strings.Replace(extra["gateway.yaml"], "max_depth: 1", "max_depth: "+depth, 1)
	extra["gateway.yaml"] = strings.Replace(extra["gateway.yaml"], "max_total_spawns: 4", "max_total_spawns: "+total, 1)
	return admitSetupWith(t, extra)
}

// The cap is per run: each parent may admit max_total_spawns direct children,
// so a tree is not capped at that number overall.
func TestAdmitChildTotalSpawnCapIsPerRunNotPerTree(t *testing.T) {
	e := capEnv(t, "2", "2")
	root := e.root(t)
	var kids []serve.AdmitChildResult
	for range 2 {
		k := e.h.AdmitChild(childOf(root.RunID, "kid", "kid-wf"))
		if !k.OK {
			t.Fatalf("root's child: %+v", k)
		}
		kids = append(kids, k)
	}
	for _, k := range kids {
		for i := range 2 {
			if g := e.h.AdmitChild(childOf(k.ChildRunID, "kid", "kid-wf")); !g.OK {
				t.Fatalf("grandchild %d of %s: %+v", i, k.ChildRunID, g)
			}
		}
	}
	if n := e.witnessCount(t); n != 1+2+4 {
		t.Fatalf("%d witnesses, want 7", n)
	}
	// Every parent is now at its own cap.
	e.wantTotalSpawnsRefused(t, e.h.AdmitChild(childOf(root.RunID, "kid", "kid-wf")), root.RunID)
	e.wantTotalSpawnsRefused(t, e.h.AdmitChild(childOf(kids[0].ChildRunID, "kid", "kid-wf")), kids[0].ChildRunID)
}

// Only a parent's direct children count against it: its descendants, its
// siblings' children and another tree's runs do not.
func TestAdmitChildTotalSpawnCapCountsOnlyTheAskingParentsDirectChildren(t *testing.T) {
	e := capEnv(t, "2", "2")
	root := e.root(t)
	k1 := e.h.AdmitChild(childOf(root.RunID, "kid", "kid-wf"))
	k2 := e.h.AdmitChild(childOf(root.RunID, "kid", "kid-wf"))
	if !k1.OK || !k2.OK {
		t.Fatalf("k1=%+v k2=%+v", k1, k2)
	}
	// k1 fills its own cap.
	for i := range 2 {
		if g := e.h.AdmitChild(childOf(k1.ChildRunID, "kid", "kid-wf")); !g.OK {
			t.Fatalf("k1 child %d: %+v", i, g)
		}
	}
	e.wantTotalSpawnsRefused(t, e.h.AdmitChild(childOf(k1.ChildRunID, "kid", "kid-wf")), k1.ChildRunID)
	// Its cousin k2 is unaffected by k1's children, and by the root's two.
	for i := range 2 {
		if g := e.h.AdmitChild(childOf(k2.ChildRunID, "kid", "kid-wf")); !g.OK {
			t.Fatalf("k2 child %d: %+v", i, g)
		}
	}
	// A second root of the same point is another tree with its own budget.
	root2 := e.root(t)
	if got := e.h.AdmitChild(childOf(root2.RunID, "kid", "kid-wf")); !got.OK {
		t.Fatalf("another tree's first child: %+v", got)
	}
}

func TestAdmitChildConcurrentAdmissionsNeverPassTheTotalCap(t *testing.T) {
	e := childEnv(t) // max_total_spawns: 4
	root := e.root(t)
	for i := range 2 {
		if got := e.h.AdmitChild(childOf(root.RunID, "kid", "kid-wf")); !got.OK {
			t.Fatalf("seed child %d: %+v", i, got)
		}
	}
	const n = 8
	var wg sync.WaitGroup
	res := make([]serve.AdmitChildResult, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res[i] = e.h.AdmitChild(childOf(root.RunID, "kid", "kid-wf"))
		}()
	}
	wg.Wait()
	admitted := 0
	for _, r := range res {
		switch {
		case r.OK:
			admitted++
		case r.Refused && r.Reason == points.ReasonChildTotalSpawns:
		default:
			t.Fatalf("unexpected outcome %+v", r)
		}
	}
	if admitted != 2 {
		t.Fatalf("admitted %d of %d concurrent children, want exactly the 2 remaining slots", admitted, n)
	}
	links, err := points.AdmissionLinks(filepath.Dir(e.ctl), "p-org")
	if err != nil {
		t.Fatal(err)
	}
	if len(links) != 1+4 {
		t.Fatalf("%d witnesses, want the root and 4 children", len(links))
	}
	for _, l := range links {
		e.witness(t, "p-org", l.RunID) // each chain-verifies end to end
	}
	if got := len(e.witness(t, "p-org", root.RunID)); got != 1+(n-2) {
		t.Fatalf("root witness has %d records, want admission + %d refusals", got, n-2)
	}
}

func TestAdmitChildPointReEnrolledUnderAnotherClassCannotContinueTheTree(t *testing.T) {
	e := childEnv(t)
	root := e.root(t)
	if code, _, stderr := runPoint(e.ctl, "ops", "revoke", "--name", "p-org"); code != 0 {
		t.Fatalf("revoke: %s", stderr)
	}
	if code, _, stderr := runPoint(e.ctl, "ops", "enroll", "--name", "p-org", "--issuer", admitIssuer, "--subject", "client-org",
		"--class", "user-operated", "--invoker-issuer", admitIssuer, "--invoker-subject", userInvoker); code != 0 {
		t.Fatalf("re-enroll: %s", stderr)
	}
	got := e.h.AdmitChild(childOf(root.RunID, "kid", "kid-wf"))
	wantChildAuthRefused(t, got, http.StatusForbidden)
	if !strings.Contains(got.LogReason, "class") {
		t.Fatalf("reason %q", got.LogReason)
	}
	if len(e.witness(t, "p-org", root.RunID)) != 1 {
		t.Fatal("the refused request wrote to the old tree")
	}
}

// A user-operated point revoked and re-enrolled bound to a different invoker
// is not the enrollment that admitted the tree: the witnessed invoker no
// longer satisfies the one-invoker rule.
func TestAdmitChildUserPointReEnrolledForAnotherInvokerCannotContinueTheTree(t *testing.T) {
	e := childEnv(t)
	req := e.req(t)
	req.Point.Subject = "client-user"
	req.Role, req.Workflow = "lead-role", "lead-wf"
	root := e.h.AdmitRoot(req)
	if !root.OK {
		t.Fatalf("root: %+v", root)
	}
	if code, _, stderr := runPoint(e.ctl, "ops", "revoke", "--name", "p-user"); code != 0 {
		t.Fatalf("revoke: %s", stderr)
	}
	if code, _, stderr := runPoint(e.ctl, "ops", "enroll", "--name", "p-user", "--issuer", admitIssuer, "--subject", "client-user",
		"--class", "user-operated", "--invoker-issuer", admitIssuer, "--invoker-subject", "someone-else"); code != 0 {
		t.Fatalf("re-enroll: %s", stderr)
	}
	creq := childOf(root.RunID, "kid", "kid-wf")
	creq.Point = identity.Workload{Issuer: admitIssuer, Subject: "client-user"}
	got := e.h.AdmitChild(creq)
	wantChildAuthRefused(t, got, http.StatusForbidden)
	if !strings.Contains(got.LogReason, "enrollment changed") {
		t.Fatalf("reason %q", got.LogReason)
	}
	if len(e.witness(t, "p-user", root.RunID)) != 1 || e.witnessCount(t) != 1 {
		t.Fatal("the refused request wrote to the old tree")
	}
}

// A user-operated point still bound to the invoker its root was admitted for
// continues its own tree: the enrollment re-check must not over-refuse.
func TestAdmitChildUserPointWithTheSameBoundInvokerAdmitsAChild(t *testing.T) {
	e := childEnv(t)
	req := e.req(t)
	req.Point.Subject = "client-user"
	req.Role, req.Workflow = "lead-role", "lead-wf"
	root := e.h.AdmitRoot(req)
	if !root.OK {
		t.Fatalf("root: %+v", root)
	}
	creq := childOf(root.RunID, "kid", "kid-wf")
	creq.Point = identity.Workload{Issuer: admitIssuer, Subject: "client-user"}
	got := e.h.AdmitChild(creq)
	if !got.OK || got.Binding.ParentRunID != root.RunID || got.Binding.Invoker.Subject != userInvoker {
		t.Fatalf("want admitted under the same bound invoker, got %+v", got)
	}
	if evs := e.witness(t, "p-user", got.ChildRunID); len(evs) != 1 || evs[0].Kind != points.KindRunAdmitted {
		t.Fatalf("child witness %+v", evs)
	}
}

func TestAdmitChildRefusalsAreBoundedOnTheParent(t *testing.T) {
	e := childEnv(t)
	root := e.root(t)
	for i := range points.MaxChildRefusalsPerRun + 10 {
		got := e.h.AdmitChild(childOf(root.RunID, "solo-role", "solo-wf"))
		if !got.Refused || got.Reason != points.ReasonChildNotAllowed {
			t.Fatalf("refusal: %+v", got)
		}
		// Only the bounded records and the one suppression record are written;
		// a dropped refusal must not claim to be on the parent.
		if want := i <= points.MaxChildRefusalsPerRun; got.RecordedOnParent != want {
			t.Fatalf("refusal %d: RecordedOnParent=%v, want %v", i, got.RecordedOnParent, want)
		}
	}
	evs := e.witness(t, "p-org", root.RunID)
	if len(evs) != 1+points.MaxChildRefusalsPerRun+1 || evs[len(evs)-1].Reason != points.ReasonChildRefusalsSuppressed {
		t.Fatalf("parent witness has %d records, last %+v", len(evs), evs[len(evs)-1])
	}
}

func TestDirectChildCountCountsOnlyTheParentsChildrenAndFailsClosed(t *testing.T) {
	k := func(id, parent string) points.AdmissionLink {
		return points.AdmissionLink{RunID: id, ParentRunID: parent, Known: true}
	}
	t.Run("counts direct children, not the root, descendants or other trees", func(t *testing.T) {
		got := directChildCount([]points.AdmissionLink{k("r", ""), k("a", "r"), k("a2", "r"), k("b", "a"), k("r2", ""), k("c", "r2")}, "r")
		if got != 2 {
			t.Fatalf("got %d, want 2", got)
		}
	})
	t.Run("an unreadable witness counts against every parent", func(t *testing.T) {
		if got := directChildCount([]points.AdmissionLink{k("r", ""), {RunID: "x"}}, "r"); got != 1 {
			t.Fatalf("got %d, want 1", got)
		}
	})
}

func TestAdmitChildEmptyWitnessFileDoesNotCountTowardTheCap(t *testing.T) {
	e := childEnv(t) // max_total_spawns: 4
	root := e.root(t)
	for i := range 3 {
		if got := e.h.AdmitChild(childOf(root.RunID, "kid", "kid-wf")); !got.OK {
			t.Fatalf("child %d: %+v", i, got)
		}
	}
	// A witness that was created but not yet written (or left empty by a
	// crash) is not an admission.
	if err := os.WriteFile(points.WitnessPath(filepath.Dir(e.ctl), "p-org", "r-orphan"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := e.h.AdmitChild(childOf(root.RunID, "kid", "kid-wf")); !got.OK {
		t.Fatalf("the last free slot was refused: %+v", got)
	}
	// A non-empty but unreadable witness still counts: it could be a torn admission.
	torn := points.WitnessPath(filepath.Dir(e.ctl), "p-org", "r-torn")
	if err := os.WriteFile(torn, []byte("{\"prev\":"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.wantTotalSpawnsRefused(t, e.h.AdmitChild(childOf(root.RunID, "kid", "kid-wf")), root.RunID)
}
