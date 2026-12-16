package serve

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agenthof/agenthof/internal/apiclient"
	"github.com/agenthof/agenthof/internal/engine"
)

// writeServeLedger seeds a run ledger in the server's log dir.
func writeServeLedger(t *testing.T, logDir, runID, parent, role, workflow string, evs []engine.Event) {
	t.Helper()
	log, err := engine.OpenLog(logDir, runID)
	if err != nil {
		t.Fatalf("OpenLog(%s): %v", runID, err)
	}
	for i := range evs {
		evs[i].Time = time.Date(2026, 12, 16, 0, 0, i, 0, time.UTC)
		evs[i].Binding = engine.Binding{Invoker: testInvoker, Role: role, Workflow: workflow, RunID: runID, ParentRunID: parent}
		if err := log.Append(evs[i]); err != nil {
			t.Fatalf("Append(%s): %v", runID, err)
		}
	}
	if err := log.Close(); err != nil {
		t.Fatalf("Close(%s): %v", runID, err)
	}
}

// writeAskRun seeds an ask-orchestrator run (r-a5c) that spawned a grounded
// leaf (r-b1e). With terminated=false the ask run has no final record (a
// clean in-flight run).
func writeAskRun(t *testing.T, logDir string, terminated bool) {
	t.Helper()
	root := []engine.Event{
		{Type: "workflow_started", DoorAccounting: engine.DoorAccountingAdmission},
		{Type: "spawn", ChildRunID: "r-b1e", ChildRole: "rag-retrieve", ChildWorkflow: "rag-retrieve", ChildConfiner: "seatbelt", OutputSHA: "sha-ans"},
	}
	if terminated {
		root = append(root, engine.Event{Type: "workflow_finished", Status: "succeeded"})
	}
	writeServeLedger(t, logDir, "r-a5c", "", OrchestratorRole, AskWorkflow, root)
	writeServeLedger(t, logDir, "r-b1e", "r-a5c", "rag-retrieve", "rag-retrieve", []engine.Event{
		{Type: "workflow_started"},
		{Type: "step_started", Agent: "rag-retrieve", DeclaredGrounding: "grounded"},
		{Type: "tool_call", Agent: "rag-retrieve", Tool: "memory_search", ToolClass: "read_only", Status: "succeeded", ResourcesTouched: []string{"memory"}},
		{Type: "model_call", Agent: "rag-retrieve", CallKind: "chat", Status: "succeeded", Model: "chat"},
		{Type: "workflow_finished", Status: "succeeded"},
	})
}

// An answered ask run: 200, JSON {receipt, text}, with grounding in both forms
// and no answer body; reachable by any authenticated caller (open like /audit).
func TestReceiptEndpoint(t *testing.T) {
	ts := newTestServer(t, &fakeHost{}, fakeAuth{}, 1)
	writeAskRun(t, ts.logDir, true)

	resp, body := ts.do(t, http.MethodGet, "/v1/runs/r-a5c/receipt", goodToken, nil)
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
		t.Fatalf("receipt r-a5c: %d %q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	res := decode[apiclient.ReceiptResult](t, body)
	if !strings.Contains(res.Text, "receipt for ask r-a5c") || !strings.Contains(res.Text, "grounded — declared to answer from your data") {
		t.Fatalf("served receipt text missing grounding:\n%s", res.Text)
	}
	if !strings.Contains(string(res.Receipt), `"outcome":"answered"`) || !strings.Contains(string(res.Receipt), `"declared_grounding":"grounded"`) {
		t.Fatalf("structured receipt missing fields: %s", res.Receipt)
	}
	for _, forbidden := range []string{`"body"`, `"answer_body"`, `"preview"`} {
		if strings.Contains(string(res.Receipt), forbidden) {
			t.Fatalf("structured receipt carries a forbidden field %s: %s", forbidden, res.Receipt)
		}
	}
}

// A clean in-flight ask run (no terminal) renders its outcome, never a 409.
func TestReceiptEndpointUnterminated(t *testing.T) {
	ts := newTestServer(t, &fakeHost{}, fakeAuth{}, 1)
	writeAskRun(t, ts.logDir, false)
	resp, body := ts.do(t, http.MethodGet, "/v1/runs/r-a5c/receipt", goodToken, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("in-flight receipt must render (no 409), got %d", resp.StatusCode)
	}
	res := decode[apiclient.ReceiptResult](t, body)
	if !strings.Contains(string(res.Receipt), `"outcome":"unterminated"`) {
		t.Fatalf("in-flight run must be outcome unterminated: %s", res.Receipt)
	}
}

// A non-ask run id is refused 400 rather than rendered as "receipt for ask".
func TestReceiptEndpointNonAsk(t *testing.T) {
	ts := newTestServer(t, &fakeHost{}, fakeAuth{}, 1)
	writeServeLedger(t, ts.logDir, "r-c0de", "", "se", "fix-bug", []engine.Event{
		{Type: "workflow_started"}, {Type: "workflow_finished", Status: "succeeded"},
	})
	resp, _ := ts.do(t, http.MethodGet, "/v1/runs/r-c0de/receipt", goodToken, nil)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("a non-ask run id must be 400, got %d", resp.StatusCode)
	}
}

// An unknown run id is 404.
func TestReceiptEndpointUnknown(t *testing.T) {
	ts := newTestServer(t, &fakeHost{}, fakeAuth{}, 1)
	resp, _ := ts.do(t, http.MethodGet, "/v1/runs/r-dead/receipt", goodToken, nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown run id must be 404, got %d", resp.StatusCode)
	}
}

// A finished run whose ledger is torn/broken (not a live mid-write) is 422 —
// the receipt is unavailable, not a partial render.
func TestReceiptEndpointFinishedTornIs422(t *testing.T) {
	ts := newTestServer(t, &fakeHost{}, fakeAuth{}, 1)
	writeAskRun(t, ts.logDir, true)
	f, err := os.OpenFile(filepath.Join(ts.logDir, "r-a5c.jsonl"), os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("{\"type\":\"garbage\",\"not\":\"chained\"}\n")
	_ = f.Close()
	resp, _ := ts.do(t, http.MethodGet, "/v1/runs/r-a5c/receipt", goodToken, nil)
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("a finished torn/broken ledger must be 422, got %d", resp.StatusCode)
	}
}
