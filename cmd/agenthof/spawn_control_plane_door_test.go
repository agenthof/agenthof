package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/agenthof/agenthof/internal/completeness"
	"github.com/agenthof/agenthof/internal/engine"
)

// cpLeadRun runs lead-role/lead-wf of the spawn sample under the control-plane
// flag, through the real command and the real gateway door, with the supervisor
// pointed at a socket nobody listens on when deadSupervisor is set. It returns
// the log directory and the root's ledger.
func cpLeadRun(t *testing.T, cp *fakeControlPlane, input string, deadSupervisor bool) (string, []engine.Event) {
	t.Helper()
	t.Chdir(t.TempDir())
	tok := cpEnv(t)
	root, _ := writeSpawnSample(t)
	if deadSupervisor {
		gw, err := os.ReadFile(filepath.Join(root, "gateway.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		re := regexp.MustCompile(`(?m)^spawn_supervisor: .*$`)
		dead := "spawn_supervisor: unix://" + filepath.Join(shortDir(t), "nobody.sock")
		if err := os.WriteFile(filepath.Join(root, "gateway.yaml"), re.ReplaceAll(gw, []byte(dead)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	h := adoptedRootFrom(t, root)
	logs := t.TempDir()
	var out bytes.Buffer
	code := cmdRun([]string{"lead-role", "lead-wf", "--input", input, "--token", tok, "--control-plane", cp.URL,
		"--control-log", h.Ctl, "--log-dir", logs, "--artifact-dir", t.TempDir()}, &out, io.Discard)
	if code != 0 {
		t.Fatalf("run exited %d:\n%s", code, out.String())
	}
	events, _, err := engine.ReadLog(logs, cpAdmittedRunID)
	if err != nil {
		t.Fatal(err)
	}
	return logs, events
}

// A child that was admitted and then could not be provisioned must leave a
// ledger the parent's spawn event names, at the depth the event records, so the
// run tree verifies with no gap.
func TestRunControlPlaneProvisionFailureLeavesAVerifiableTree(t *testing.T) {
	cp := newFakeControlPlane(t)
	logs, events := cpLeadRun(t, cp, "spawn:worker/child-wf:x", true)
	sp := onlySpawn(t, events)
	if sp.Status != "refused" || sp.Reason != reasonCompartmentUnavailable || sp.ChildRunID != cpChildRunID || sp.Depth != 1 {
		t.Fatalf("spawn event = %+v", sp)
	}
	if cp.childCount() != 1 || cp.childReq.ParentRunID != cpAdmittedRunID || cp.childReq.Role != "worker" || cp.childReq.Workflow != "child-wf" {
		t.Fatalf("child admissions = %d, req %+v", cp.childCount(), cp.childReq)
	}
	onlyRefusedAt(t, logs, cpChildRunID, cpAdmittedRunID, 1, reasonCompartmentUnavailable)
	root, _, err := engine.ReadLog(logs, cpAdmittedRunID)
	tree := completeness.VerifyTree(logs, cpAdmittedRunID, root, err)
	if tree.Root.Report.Verdict != completeness.Complete {
		t.Fatalf("the run tree is %q, want complete: %s", tree.Root.Report.Verdict, tree.Root.Report.Detail)
	}
	if len(tree.Children) != 1 || tree.Children[0].RunID != cpChildRunID {
		t.Fatalf("tree children = %+v", tree.Children)
	}
}

func onlyRefusedAt(t *testing.T, logs, id, parent string, depth int, reason string) {
	t.Helper()
	evs, _, err := engine.ReadLog(logs, id)
	if err != nil || len(evs) != 1 || evs[0].Type != "run_refused" || evs[0].Reason != reason {
		t.Fatalf("ledger %s = %+v (%v)", id, evs, err)
	}
	if b := evs[0].Binding; b.ParentRunID != parent || b.Depth != depth || b.RunID != id {
		t.Fatalf("binding = %+v, want parent %s depth %d", b, parent, depth)
	}
}

// The local gate runs first: a spawn the door itself refuses never reaches the
// control plane.
func TestRunControlPlaneLocallyRefusedSpawnNeverCallsTheControlPlane(t *testing.T) {
	cp := newFakeControlPlane(t)
	// lead may not spawn lead-role/lead-wf: not on its may_spawn list.
	_, events := cpLeadRun(t, cp, "spawn:lead-role/lead-wf:x", false)
	sp := onlySpawn(t, events)
	if sp.Status != "refused" || sp.ChildRunID != "" || !strings.Contains(sp.Reason, "may_spawn") {
		t.Fatalf("spawn event = %+v", sp)
	}
	if cp.childCount() != 0 {
		t.Fatalf("a locally refused spawn made %d child admissions", cp.childCount())
	}
	if cp.count() != 1 {
		t.Fatalf("root admissions = %d, want 1", cp.count())
	}
}

// A spawning root run under a control plane reports its children live: the
// refused child's ledger reaches the door as well as the root's.
func TestRunControlPlaneReportsTree(t *testing.T) {
	fastReporting(t)
	cp := newFakeControlPlane(t)
	logs, _ := cpLeadRun(t, cp, "spawn:worker/child-wf:x", true)
	for _, id := range []string{cpAdmittedRunID, cpChildRunID} {
		local := localLines(t, logs, id)
		if held := cp.heldLinesFor(id); strings.Join(held, "\n") != strings.Join(local, "\n") {
			t.Fatalf("run %s: the door holds %d line(s), the local ledger %d", id, len(held), len(local))
		}
	}
}
