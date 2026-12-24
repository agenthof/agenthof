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
	if !strings.Contains(out.String(), `"State": "incomplete"`) || !strings.Contains(out.String(), `"Completeness": "unterminated"`) {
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
