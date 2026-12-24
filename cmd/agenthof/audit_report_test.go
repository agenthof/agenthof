package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agenthof/agenthof/internal/engine"
	"github.com/agenthof/agenthof/internal/identity"
	"github.com/agenthof/agenthof/internal/points"
)

func TestAuditReportCommand(t *testing.T) {
	root := t.TempDir()
	b := engine.Binding{Invoker: identity.Invoker{Subject: "dana@example.com"}, Role: "analyst", Workflow: "report", RunID: "run-0001"}
	w, err := points.OpenWitness(root, "p1", b)
	if err != nil {
		t.Fatal(err)
	}
	_ = w.AppendAdmitted("cfg1", "standard", "cfg1", time.Time{}, time.Time{}, false)
	_ = w.Close()

	var out bytes.Buffer
	if code := cmdAudit([]string{"report", "--point", "p1", "--run", "run-0001", "--control-root", root}, &out); code != 0 {
		t.Fatalf("code %d\n%s", code, out.String())
	}
	if !strings.Contains(out.String(), "silent") || !strings.Contains(out.String(), "witnessed (") {
		t.Errorf("%s", out.String())
	}

	dir := filepath.Dir(points.ReportedPath(root, "p1", "run-0001"))
	_ = os.MkdirAll(dir, 0o755)
	l, _ := engine.OpenLog(dir, "run-0001")
	_ = l.Append(engine.Event{Type: "workflow_started", ConfigHash: "cfg1", Binding: b})
	_ = l.Close()
	out.Reset()
	if code := cmdAudit([]string{"report", "--point", "p1", "--run", "run-0001", "--control-root", root, "--json"}, &out); code != 0 {
		t.Fatalf("code %d\n%s", code, out.String())
	}
	if !strings.Contains(out.String(), `"state": "incomplete"`) || !strings.Contains(out.String(), `"completeness": "unterminated"`) {
		t.Errorf("%s", out.String())
	}

	out.Reset()
	if code := cmdAudit([]string{"report", "--point", "p1", "--run", "run-9999", "--control-root", root}, &out); code != 2 {
		t.Errorf("no witness: code %d", code)
	}
	if code := cmdAudit([]string{"report", "--point", "../x", "--run", "run-0001", "--control-root", root}, &out); code != 2 {
		t.Errorf("bad name: code %d", code)
	}
	if code := cmdAudit([]string{"report", "--point", "p1"}, &out); code != 2 {
		t.Errorf("usage: code %d", code)
	}
}

func TestAuditReportShowsWitnessVerdict(t *testing.T) {
	root := t.TempDir()
	b := engine.Binding{Invoker: identity.Invoker{Subject: "dana@example.com"}, Role: "analyst", Workflow: "report", RunID: "run-0001"}
	w, err := points.OpenWitness(root, "p1", b)
	if err != nil {
		t.Fatal(err)
	}
	_ = w.AppendAdmitted("cfg1", "standard", "cfg1", time.Time{}, time.Time{}, false)
	_ = w.AppendClosed(1, "h", "succeeded")
	_ = w.AppendReportRefused(points.ReasonReportMalformed)
	_ = w.Close()
	var out bytes.Buffer
	cmdAudit([]string{"report", "--point", "p1", "--run", "run-0001", "--control-root", root}, &out)
	if !strings.Contains(out.String(), "witness verdict: complete") {
		t.Errorf("%s", out.String())
	}
}

func TestAuditReportCannotForgeWitnessedLines(t *testing.T) {
	root := t.TempDir()
	b := engine.Binding{Invoker: identity.Invoker{Subject: "dana@example.com"}, Role: "analyst", Workflow: "report", RunID: "run-0001"}
	w, err := points.OpenWitness(root, "p1", b)
	if err != nil {
		t.Fatal(err)
	}
	_ = w.AppendAdmitted("cfg1", "standard", "cfg1", time.Time{}, time.Time{}, false)
	_ = w.Close()
	dir := filepath.Dir(points.ReportedPath(root, "p1", "run-0001"))
	_ = os.MkdirAll(dir, 0o755)
	l, _ := engine.OpenLog(dir, "run-0001")
	_ = l.Append(engine.Event{Type: "workflow_started", ConfigHash: "cfg1", DoorAccounting: engine.DoorAccountingAdmission, Binding: b})
	_ = l.Append(engine.Event{Type: "step_succeeded", Step: "s1\n\x1bwitnessed: closed succeeded", Binding: b})
	_ = l.Append(engine.Event{Type: "workflow_finished", Status: "failed", Binding: b})
	_ = l.Close()
	var out bytes.Buffer
	cmdAudit([]string{"report", "--point", "p1", "--run", "run-0001", "--control-root", root}, &out)
	inReported := false
	for _, ln := range strings.Split(out.String(), "\n") {
		if strings.HasPrefix(ln, "reported ") {
			inReported = true
			continue
		}
		if inReported && strings.Contains(ln, "witnessed") && !strings.HasPrefix(ln, "  completeness (reported)") && !strings.HasPrefix(ln, "neither class") {
			t.Errorf("forged line outside its place: %q", ln)
		}
		if !inReported && strings.HasPrefix(ln, "witnessed") && ln != "witnessed (recorded by the control plane):" {
			t.Errorf("forged witnessed line: %q", ln)
		}
	}
	for _, ln := range strings.Split(out.String(), "\n") {
		if strings.HasPrefix(strings.TrimSpace(ln), "witnessed:") {
			t.Errorf("line starts with forged witnessed: %q", ln)
		}
	}
	if strings.Contains(out.String(), "\x1b") {
		t.Errorf("escape in output")
	}
}
