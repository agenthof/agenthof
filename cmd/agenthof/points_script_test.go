package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/rogpeppe/go-internal/testscript"

	"github.com/agenthof/agenthof/internal/engine"
	"github.com/agenthof/agenthof/internal/identity"
	"github.com/agenthof/agenthof/internal/points"
)

// seedpoint <control-log> <point> <run-id> <closed|open> <age-days> [parent-id]:
// lays down one point run's set under the control root beside <control-log>,
// admitted <age-days> ago with a one-hour child deadline. "closed" also holds
// a finished reported ledger and the control plane's close of it; "open" holds
// the admission alone. A parent id makes the run its child, one level down.
// Every file in the set is dated to the admission.
func cmdSeedPoint(ts *testscript.TestScript, neg bool, args []string) {
	if len(args) != 5 && len(args) != 6 {
		ts.Fatalf("usage: seedpoint <control-log> <point> <run-id> <closed|open> <age-days> [parent-id]")
	}
	root := filepath.Dir(ts.MkAbs(args[0]))
	point, id, state := args[1], args[2], args[3]
	days, err := strconv.Atoi(args[4])
	ts.Check(err)
	parent, depth := "", 0
	if len(args) == 6 {
		parent, depth = args[5], 1
	}
	if state != "closed" && state != "open" {
		ts.Fatalf("seedpoint: state %q is not closed or open", state)
	}
	admitted := time.Now().Add(-time.Duration(days) * 24 * time.Hour)
	b := engine.Binding{Invoker: identity.Static("dana@example.com"), Role: "r", Workflow: "w", RunID: id, ParentRunID: parent, Depth: depth}
	w, err := points.OpenWitness(root, point, b)
	ts.Check(err)
	ts.Check(w.Append(points.WitnessEvent{
		Kind: points.KindRunAdmitted, Time: admitted, Point: point, Class: "standard",
		ConfigHash: "cfg-abc", InstallHash: "cfg-abc", ChildDeadline: admitted.Add(time.Hour),
	}))
	ts.Check(w.Close())
	if state == "closed" {
		var lines [][]byte
		head := ""
		for _, e := range []engine.Event{
			{Type: "workflow_started", ConfigHash: "cfg-abc"},
			{Type: "step_started", Step: "a"},
			{Type: "workflow_finished", Status: "succeeded"},
		} {
			e.Binding, e.Time, e.Prev = b, admitted, head
			raw, err := json.Marshal(e)
			ts.Check(err)
			sum := sha256.Sum256(raw)
			head = hex.EncodeToString(sum[:])
			lines = append(lines, raw)
		}
		res, err := points.Ingest(root, point, false, id, 1, lines, admitted)
		ts.Check(err)
		if !res.Closed {
			ts.Fatalf("seedpoint: run %s did not close", id)
		}
	}
	for _, p := range []string{points.WitnessPath(root, point, id), points.ReportedPath(root, point, id)} {
		if _, err := os.Stat(p); err == nil {
			ts.Check(os.Chtimes(p, admitted, admitted))
		}
	}
}
