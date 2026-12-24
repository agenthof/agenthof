package points_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/agenthof/agenthof/internal/completeness"
	"github.com/agenthof/agenthof/internal/engine"
	"github.com/agenthof/agenthof/internal/identity"
	"github.com/agenthof/agenthof/internal/points"
	"github.com/agenthof/agenthof/internal/sidecar"
)

func binding() engine.Binding {
	return engine.Binding{
		Invoker: identity.Invoker{Subject: "dana@example.com"},
		Role:    "analyst", Workflow: "report", RunID: "run-0001",
	}
}

func TestPointsSubtreeInvisibleToRunLedgerWalkers(t *testing.T) {
	logDir := t.TempDir()
	w, _ := points.OpenWitness(logDir, "p1", binding())
	_ = w.AppendClosed(1, "h", "done")
	_ = w.Close()
	if err := points.AppendPointRefusal(logDir, "p1", points.ReasonPointRefused, time.Now()); err != nil {
		t.Fatal(err)
	}
	rep := points.ReportedPath(logDir, "p1", "run-0001")
	if err := os.MkdirAll(filepath.Dir(rep), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rep, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ids, err := sidecar.Candidates(logDir, nil)
	if err != nil || len(ids) != 0 {
		t.Fatalf("Candidates: %v %v", ids, err)
	}
	par, err := completeness.Parents(logDir)
	if err != nil || len(par) != 0 {
		t.Fatalf("Parents: %v %v", par, err)
	}
}
