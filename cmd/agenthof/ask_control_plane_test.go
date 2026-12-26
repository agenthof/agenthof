package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agenthof/agenthof/internal/engine"
)

// askAdoptedRoot is an adopted host whose installed configuration carries the
// ask orchestrator, open to any verified invoker.
func askAdoptedRoot(t *testing.T) adoptedHost {
	t.Helper()
	root := pullSample(t)
	for name, body := range askDisableFiles {
		if strings.HasPrefix(name, "roles/admin") {
			continue
		}
		writeFileIn(t, root, name, body)
	}
	writeFileIn(t, root, "roles/orchestrator.yaml", "name: orchestrator\nworkflows: [ask]\nallowed_groups: [\"*\"]\n")
	return adoptedRootFrom(t, root)
}

func cpAsk(t *testing.T, ctl, logs, tok string, extra ...string) (int, string, string) {
	t.Helper()
	args := []string{"--token", tok, "--control-log", ctl, "--log-dir", logs, "--artifact-dir", t.TempDir()}
	args = append(append(args, extra...), "what is a mutex")
	var out, errb bytes.Buffer
	code := cmdAsk(args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestAskControlPlaneAdmitsAsAskRootThenRunsUnderTheAdmittedID(t *testing.T) {
	t.Chdir(t.TempDir())
	tok := cpEnv(t)
	h := askAdoptedRoot(t)
	cp := newFakeControlPlane(t)
	logs := t.TempDir()
	code, _, stderr := cpAsk(t, h.Ctl, logs, tok, "--control-plane", cp.URL, "--approve", "dev/generic-chat")
	// The adopted host has no compartment supervisor, so the classifier pick
	// is admitted centrally and then refused for want of compartments: the ask
	// fails, and the refused child still has its own ledger under the id it
	// was admitted under.
	if code != 1 || !strings.Contains(stderr, reasonCompartmentUnavailable) {
		t.Fatalf("ask exit %d, want 1 with the fixed compartment reason\n%s", code, stderr)
	}
	if cp.childCount() != 1 || cp.childReq.ParentRunID != cpAdmittedRunID || cp.childReq.Role != "router-chat" {
		t.Fatalf("child admissions = %d, req %+v", cp.childCount(), cp.childReq)
	}
	if evs, _, err := engine.ReadLog(logs, cpChildRunID); err != nil || len(evs) != 1 || evs[0].Type != "run_refused" || evs[0].Binding.ParentRunID != cpAdmittedRunID {
		t.Fatalf("child ledger under the admitted child id = %+v (%v)", evs, err)
	}
	if cp.count() != 1 {
		t.Fatalf("admit called %d times\n%s", cp.count(), stderr)
	}
	if !cp.req.IsAsk || cp.req.ConfigHash != h.Hash {
		t.Fatalf("admit request %+v, want an ask root at %s", cp.req, h.Hash)
	}
	if cp.invoker != "Bearer "+tok || !strings.HasPrefix(cp.point, "Bearer ") || cp.point == cp.invoker {
		t.Fatalf("tokens: invoker %q point %q", cp.invoker, cp.point)
	}
	evs, _, err := engine.ReadLog(logs, cpAdmittedRunID)
	if err != nil || len(evs) == 0 {
		t.Fatalf("no ask ledger under the admitted id: %v\n%s", err, stderr)
	}
	if evs[0].Binding.RunID != cpAdmittedRunID || evs[0].Binding.Role != orchestratorRole {
		t.Fatalf("first event binding %+v", evs[0].Binding)
	}
}

func TestAskControlPlaneWithServerIsAUsageError(t *testing.T) {
	t.Chdir(t.TempDir())
	tok := cpEnv(t)
	h := askAdoptedRoot(t)
	cp := newFakeControlPlane(t)
	logs := t.TempDir()
	code, _, stderr := cpAsk(t, h.Ctl, logs, tok, "--control-plane", cp.URL, "--server", cp.URL)
	if code != 2 || !strings.Contains(stderr, "--control-plane") || !strings.Contains(stderr, "--server") {
		t.Fatalf("exit %d\n%s", code, stderr)
	}
	t.Setenv("AGENTHOF_SERVER", cp.URL)
	if code, _, _ := cpAsk(t, h.Ctl, logs, tok, "--control-plane", cp.URL); code != 2 {
		t.Fatalf("AGENTHOF_SERVER: exit %d", code)
	}
	t.Setenv("AGENTHOF_SERVER", "")
	t.Setenv("AGENTHOF_CONTROL_PLANE", "")
	t.Setenv("AGENTHOF_CONTROL_PLANE", cp.URL)
	if code, _, _ := cpAsk(t, h.Ctl, logs, tok, "--server", cp.URL); code != 2 {
		t.Fatalf("AGENTHOF_CONTROL_PLANE with --server: exit %d", code)
	}
	if cp.count() != 0 {
		t.Fatal("nothing may be sent")
	}
	noRunLogs(t, logs)
}

func TestAskControlPlaneRefusesAsAndNeedsAVerifiedToken(t *testing.T) {
	t.Chdir(t.TempDir())
	tok := cpEnv(t)
	h := askAdoptedRoot(t)
	cp := newFakeControlPlane(t)
	logs := t.TempDir()
	code, _, stderr := cpAsk(t, h.Ctl, logs, tok, "--control-plane", cp.URL, "--as", "dana@example.com")
	if code != 2 || !strings.Contains(stderr, "--as") {
		t.Fatalf("--as: exit %d\n%s", code, stderr)
	}
	code, _, stderr = cpAsk(t, h.Ctl, logs, "", "--control-plane", cp.URL)
	if code != 2 || !strings.Contains(stderr, "token") {
		t.Fatalf("no token: exit %d\n%s", code, stderr)
	}
	if cp.count() != 0 {
		t.Fatal("nothing may be sent")
	}
	noRunLogs(t, logs)
}

func TestAskControlPlaneFailsClosedAtStartup(t *testing.T) {
	t.Chdir(t.TempDir())
	tok := cpEnv(t)
	h := askAdoptedRoot(t)
	if err := os.Remove(verifyPubPath(h.Ctl)); err != nil {
		t.Fatal(err)
	}
	cp := newFakeControlPlane(t)
	logs := t.TempDir()
	code, _, stderr := cpAsk(t, h.Ctl, logs, tok, "--control-plane", cp.URL)
	if code != 1 || !strings.Contains(stderr, "pinned") || strings.Contains(stderr, filepath.Dir(h.Ctl)) {
		t.Fatalf("no pinned key: exit %d\n%s", code, stderr)
	}
	ctl, _, _ := signedRoot(t)
	if err := os.WriteFile(verifyPubPath(ctl), mustRead(t, signingPubPath(ctl)), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr = cpAsk(t, ctl, logs, tok, "--control-plane", cp.URL)
	if code != 1 || !strings.Contains(stderr, "adopted") {
		t.Fatalf("not adopted: exit %d\n%s", code, stderr)
	}
	if cp.count() != 0 {
		t.Fatal("nothing may be sent")
	}
	noRunLogs(t, logs)
}

func TestAskControlPlaneRefusedOrUnreachableRunsNothing(t *testing.T) {
	t.Chdir(t.TempDir())
	tok := cpEnv(t)
	h := askAdoptedRoot(t)
	logs := t.TempDir()

	cp := newFakeControlPlane(t)
	cp.respCode = 403
	cp.resp.Outcome = "refused"
	cp.resp.Reason = "not today"
	code, _, stderr := cpAsk(t, h.Ctl, logs, tok, "--control-plane", cp.URL)
	if code != 1 || !strings.Contains(stderr, "not admitted") || !strings.Contains(stderr, "not today") {
		t.Fatalf("refused: exit %d\n%s", code, stderr)
	}
	noRunLogs(t, logs)

	dead := newFakeControlPlane(t)
	url := dead.URL
	dead.Close()
	code, _, stderr = cpAsk(t, h.Ctl, logs, tok, "--control-plane", url)
	if code != 1 || !strings.Contains(stderr, "control plane") {
		t.Fatalf("unreachable: exit %d\n%s", code, stderr)
	}
	noRunLogs(t, logs)
}

// Without the flag ask is purely local: no control plane is contacted and the
// run id is minted here.
func TestAskWithoutControlPlaneFlagStaysLocal(t *testing.T) {
	t.Chdir(t.TempDir())
	tok := cpEnv(t)
	h := askAdoptedRoot(t)
	cp := newFakeControlPlane(t)
	logs := t.TempDir()
	cpAsk(t, h.Ctl, logs, tok, "--approve", "dev/generic-chat")
	if cp.count() != 0 {
		t.Fatalf("a local ask reached a control plane %d time(s)", cp.count())
	}
	if _, _, err := engine.ReadLog(logs, cpAdmittedRunID); err == nil {
		t.Fatal("a control-plane id was used locally")
	}
	ents, _ := os.ReadDir(logs)
	if len(ents) == 0 {
		t.Fatal("the local ask wrote no ledger")
	}
}

// An orchestrator with nothing to route to exits before the control plane is
// asked: no admission is recorded, so no witness is left without a ledger.
func TestAskControlPlaneEmptyMenuMakesNoAdmission(t *testing.T) {
	t.Chdir(t.TempDir())
	tok := cpEnv(t)
	root := pullSample(t)
	for name, body := range askDisableFiles {
		if strings.HasPrefix(name, "roles/admin") {
			continue
		}
		writeFileIn(t, root, name, body)
	}
	writeFileIn(t, root, "agents/orchestrator.yaml", "name: orchestrator\nmodel: fast\ninstruction: route\noutput: text\nendpoint: http://127.0.0.1:8080/\nmay_spawn:\n  - {role: router-chat, workflow: router-chat}\n")
	writeFileIn(t, root, "roles/orchestrator.yaml", "name: orchestrator\nworkflows: [ask]\nallowed_groups: [\"*\"]\n")
	h := adoptedRootFrom(t, root)
	cp := newFakeControlPlane(t)
	logs := t.TempDir()
	code, _, stderr := cpAsk(t, h.Ctl, logs, tok, "--control-plane", cp.URL)
	if code != 1 || !strings.Contains(stderr, "lists no workflow") {
		t.Fatalf("ask exit %d, want 1 with the empty-menu message\n%s", code, stderr)
	}
	if cp.count() != 0 {
		t.Fatalf("control plane admitted %d times before an exit that opens no ledger", cp.count())
	}
}

// An ask under a control plane reports the orchestrator's ledger and every
// pick's, and the reporting finishes before the receipt is printed.
func TestAskControlPlaneReportsOrchestratorAndPick(t *testing.T) {
	t.Chdir(t.TempDir())
	fastReporting(t)
	tok := cpEnv(t)
	h := askAdoptedRoot(t)
	cp := newFakeControlPlane(t)
	logs := t.TempDir()
	code, _, stderr := cpAsk(t, h.Ctl, logs, tok, "--control-plane", cp.URL, "--approve", "dev/generic-chat")
	if code != 1 {
		t.Fatalf("ask exit %d\n%s", code, stderr)
	}
	for _, id := range []string{cpAdmittedRunID, cpChildRunID} {
		local := localLines(t, logs, id)
		if held := cp.heldLinesFor(id); strings.Join(held, "\n") != strings.Join(local, "\n") {
			t.Fatalf("run %s: the door holds %d line(s), the local ledger %d", id, len(held), len(local))
		}
	}
}
