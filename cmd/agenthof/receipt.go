package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"

	"github.com/agenthof/agenthof/internal/clientenv"
	"github.com/agenthof/agenthof/internal/engine"
	"github.com/agenthof/agenthof/internal/receipt"
)

// cmdReceipt prints the honest receipt for a local ask run — the same receipt
// the ask command prints after a run — rebuilt from that run's ledgers alone.
// It reads only local ledgers; the served form is GET /v1/runs/{id}/receipt.
func cmdReceipt(args []string, out io.Writer) int {
	if len(args) < 1 {
		_, _ = fmt.Fprintln(out, "receipt needs a run id")
		return 2
	}
	runID := args[0]
	fs := flag.NewFlagSet("receipt", flag.ContinueOnError)
	logDir := fs.String("log-dir", ".agenthof/runs", "run log directory")
	asJSON := fs.Bool("json", false, "print the structured receipt as JSON instead of text")
	server := fs.String("server", "", "read the receipt from an agenthof serve API at this base URL (env AGENTHOF_SERVER)")
	token := fs.String("token", "", "bearer for --server (env AGENTHOF_TOKEN)")
	fs.SetOutput(out)
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if base := clientenv.ServerBase(*server); base != "" {
		if *asJSON {
			_, _ = fmt.Fprintln(out, "receipt: --json is local-only; the server sends both forms, the client prints the text")
			return 2
		}
		return receiptViaServer(base, clientenv.ServerToken(*token), runID, out)
	}
	// Only an ask-orchestrator run has a receipt. Refuse a leaf or any non-ask
	// run id rather than render a misleading "receipt for ask <id>". The run's
	// binding is on its first event whatever its type — a refusal carries it on
	// run_refused — so a lone run_refused for another role is refused too.
	if events, _, err := engine.ReadLog(*logDir, runID); err == nil && len(events) > 0 {
		if b := events[0].Binding; b.Role != orchestratorRole || b.Workflow != askWorkflow {
			_, _ = fmt.Fprintf(out, "receipt: run %s is not an ask run (role %q, workflow %q)\n", runID, b.Role, b.Workflow)
			return 2
		}
	}
	r, err := receipt.Build(*logDir, runID)
	if err != nil {
		_, _ = fmt.Fprintf(out, "receipt unavailable: %v\n", err)
		return 1
	}
	if *asJSON {
		b, err := json.MarshalIndent(r, "", "  ")
		if err != nil {
			_, _ = fmt.Fprintf(out, "receipt: %v\n", err)
			return 1
		}
		_, _ = fmt.Fprintln(out, string(b))
		return 0
	}
	r.RenderText(out)
	return 0
}
