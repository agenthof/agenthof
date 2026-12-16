package receipt

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agenthof/agenthof/internal/engine"
	"github.com/agenthof/agenthof/internal/identity"
)

// writeLedger writes a run ledger with the given events, stamping each with an
// ordered time and a binding (invoker + run/parent link).
func writeLedger(t *testing.T, dir, runID, parent string, inv identity.Invoker, evs []engine.Event) {
	t.Helper()
	log, err := engine.OpenLog(dir, runID)
	if err != nil {
		t.Fatalf("OpenLog(%s): %v", runID, err)
	}
	for i := range evs {
		evs[i].Time = time.Date(2026, 12, 16, 0, 0, i, 0, time.UTC)
		evs[i].Binding = engine.Binding{Invoker: inv, RunID: runID, ParentRunID: parent}
		if err := log.Append(evs[i]); err != nil {
			t.Fatalf("Append(%s): %v", runID, err)
		}
	}
	if err := log.Close(); err != nil {
		t.Fatalf("Close(%s): %v", runID, err)
	}
}

var oidc = identity.Invoker{Subject: "dana", Email: "dana@example.com", Issuer: "iss", Method: "oidc"}

// answeredRoot writes a root ask ledger that spawned the router and one leaf,
// and finished succeeded.
func answeredRoot(t *testing.T, dir, leafRole, leafRunID string) {
	writeLedger(t, dir, "ask1", "", oidc, []engine.Event{
		{Type: "workflow_started", DoorAccounting: engine.DoorAccountingAdmission},
		{Type: "spawn", ChildRunID: "router1", ChildRole: RouterRole, ChildWorkflow: RouterWorkflow, ChildConfiner: "seatbelt"},
		{Type: "spawn", ChildRunID: leafRunID, ChildRole: leafRole, ChildWorkflow: leafRole, ChildConfiner: "seatbelt", OutputSHA: "sha-answer"},
		{Type: "workflow_finished", Status: "succeeded"},
	})
}

func TestBuildAnswered(t *testing.T) {
	dir := t.TempDir()
	answeredRoot(t, dir, "rag-retrieve", "leaf1")
	writeLedger(t, dir, "router1", "ask1", oidc, []engine.Event{
		{Type: "workflow_started"}, {Type: "workflow_finished", Status: "succeeded"},
	})
	writeLedger(t, dir, "leaf1", "ask1", oidc, []engine.Event{
		{Type: "workflow_started"},
		{Type: "step_started", Agent: "rag-retrieve", DeclaredGrounding: "grounded"},
		{Type: "model_call", Agent: "rag-retrieve", CallKind: "chat", Status: "succeeded", Model: "chat"},
		{Type: "tool_call", Agent: "rag-retrieve", Tool: "memory_search", ToolClass: "read_only", Status: "succeeded", ResourcesTouched: []string{"memory"}},
		{Type: "workflow_finished", Status: "succeeded"},
	})

	r, err := Build(dir, "ask1")
	if err != nil {
		t.Fatal(err)
	}
	if r.Outcome != "answered" {
		t.Fatalf("Outcome = %q, want answered", r.Outcome)
	}
	if r.Observed.InvokerVerified != "dana@example.com" {
		t.Fatalf("InvokerVerified = %q", r.Observed.InvokerVerified)
	}
	if len(r.Declared.Agents) != 1 {
		t.Fatalf("Declared.Agents = %+v, want 1", r.Declared.Agents)
	}
	a := r.Declared.Agents[0]
	if a.Grounding != "grounded" || a.Reads != 1 {
		t.Fatalf("agent = %+v, want grounded/reads 1", a)
	}
	if !strings.Contains(a.Line, "grounded — declared to answer from your data") || !strings.Contains(a.Line, "retrieval observed (read-tool call ×1)") {
		t.Fatalf("line = %q", a.Line)
	}
}

func TestBuildPreFeatureDegradesHonestly(t *testing.T) {
	dir := t.TempDir()
	answeredRoot(t, dir, "rag-retrieve", "leaf1")
	writeLedger(t, dir, "router1", "ask1", oidc, []engine.Event{{Type: "workflow_started"}, {Type: "workflow_finished", Status: "succeeded"}})
	// A pre-feature leaf: step_started carries NO declared_grounding and the
	// tool_call carries NO tool_class.
	writeLedger(t, dir, "leaf1", "ask1", oidc, []engine.Event{
		{Type: "workflow_started"},
		{Type: "step_started", Agent: "rag-retrieve"},
		{Type: "model_call", Agent: "rag-retrieve", CallKind: "chat", Status: "succeeded", Model: "chat"},
		{Type: "tool_call", Agent: "rag-retrieve", Tool: "memory_search", Status: "succeeded", ResourcesTouched: []string{"memory"}},
		{Type: "workflow_finished", Status: "succeeded"},
	})

	r, err := Build(dir, "ask1")
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Declared.Agents) != 1 || r.Declared.Agents[0].Grounding != "" {
		t.Fatalf("agents = %+v, want 1 with empty grounding", r.Declared.Agents)
	}
	if !strings.Contains(r.Declared.Agents[0].Line, "grounding not recorded for this run (predates receipt recording)") {
		t.Fatalf("pre-feature grounding line = %q", r.Declared.Agents[0].Line)
	}
	var buf bytes.Buffer
	r.RenderText(&buf)
	out := buf.String()
	// Scope to the leaf's block: the leaf made tool calls pre-feature, so it
	// must show the not-recorded line and NEVER a "write-tool calls succeeded:"
	// count. (The router legitimately shows "0" — it made no tool calls.)
	leafBlock := out[strings.Index(out, "run leaf1"):]
	if end := strings.Index(leafBlock, "  ledger "); end >= 0 {
		leafBlock = leafBlock[:end]
	}
	if strings.Contains(leafBlock, "write-tool calls succeeded:") {
		t.Fatalf("pre-feature leaf printed a (false) write-count line:\n%s", leafBlock)
	}
	if !strings.Contains(leafBlock, "read/write not recorded for this run") {
		t.Fatalf("pre-feature leaf missing the not-recorded line:\n%s", leafBlock)
	}
}

func TestBuildNoRoute(t *testing.T) {
	dir := t.TempDir()
	// Succeeded, but only the router spawned — no answering leaf.
	writeLedger(t, dir, "ask1", "", oidc, []engine.Event{
		{Type: "workflow_started"},
		{Type: "spawn", ChildRunID: "router1", ChildRole: RouterRole, ChildWorkflow: RouterWorkflow},
		{Type: "workflow_finished", Status: "succeeded"},
	})
	writeLedger(t, dir, "router1", "ask1", oidc, []engine.Event{{Type: "workflow_started"}, {Type: "workflow_finished", Status: "succeeded"}})
	r, err := Build(dir, "ask1")
	if err != nil {
		t.Fatal(err)
	}
	if r.Outcome != "no_route" {
		t.Fatalf("Outcome = %q, want no_route", r.Outcome)
	}
	if len(r.Declared.Agents) != 0 {
		t.Fatalf("no_route must declare no provenance, got %+v", r.Declared.Agents)
	}
}

func TestBuildUnterminated(t *testing.T) {
	dir := t.TempDir()
	// No terminal event (crash / in-flight).
	writeLedger(t, dir, "ask1", "", oidc, []engine.Event{
		{Type: "workflow_started"},
		{Type: "spawn", ChildRunID: "leaf1", ChildRole: "rag-retrieve", ChildWorkflow: "rag-retrieve"},
	})
	r, err := Build(dir, "ask1")
	if err != nil {
		t.Fatal(err)
	}
	if r.Outcome != "unterminated" {
		t.Fatalf("Outcome = %q, want unterminated", r.Outcome)
	}
	if r.Observed.NoAnswerLeafRunID != "leaf1" {
		t.Fatalf("NoAnswerLeafRunID = %q, want leaf1", r.Observed.NoAnswerLeafRunID)
	}
	if len(r.Declared.Agents) != 0 {
		t.Fatalf("unterminated must declare no provenance, got %+v", r.Declared.Agents)
	}
}

func TestBuildRefused(t *testing.T) {
	dir := t.TempDir()
	writeLedger(t, dir, "ask1", "", oidc, []engine.Event{{Type: "run_refused", Reason: "no role"}})
	r, err := Build(dir, "ask1")
	if err != nil {
		t.Fatal(err)
	}
	if r.Outcome != "refused" {
		t.Fatalf("Outcome = %q, want refused", r.Outcome)
	}
}

func TestBuildTornRootErrors(t *testing.T) {
	dir := t.TempDir()
	answeredRoot(t, dir, "rag-retrieve", "leaf1")
	// Append a chain-breaking junk line to the root ledger.
	f, err := os.OpenFile(filepath.Join(dir, "ask1.jsonl"), os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("{\"type\":\"garbage\",\"not\":\"chained\"}\n")
	_ = f.Close()
	if _, err := Build(dir, "ask1"); err == nil {
		t.Fatal("Build must error on a torn/broken root ledger, never return a partial receipt")
	}
}

func TestBuildOrphanSurfaced(t *testing.T) {
	dir := t.TempDir()
	answeredRoot(t, dir, "rag-retrieve", "leaf1")
	writeLedger(t, dir, "router1", "ask1", oidc, []engine.Event{{Type: "workflow_started"}, {Type: "workflow_finished", Status: "succeeded"}})
	writeLedger(t, dir, "leaf1", "ask1", oidc, []engine.Event{{Type: "workflow_started"}, {Type: "workflow_finished", Status: "succeeded"}})
	// An ORPHAN: a ledger that claims descent from ask1 but that the root never
	// recorded spawning. A governance receipt must still surface it.
	writeLedger(t, dir, "orphan1", "ask1", oidc, []engine.Event{{Type: "workflow_started"}, {Type: "workflow_finished", Status: "succeeded"}})
	r, err := Build(dir, "ask1")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, l := range r.Observed.Ledgers {
		if l.ID == "orphan1" {
			found = true
		}
	}
	if !found {
		t.Fatalf("orphan ledger claiming descent was not surfaced: %+v", r.Observed.Ledgers)
	}
}

func TestReceiptCarriesNoAnswerBody(t *testing.T) {
	dir := t.TempDir()
	answeredRoot(t, dir, "rag-retrieve", "leaf1")
	writeLedger(t, dir, "router1", "ask1", oidc, []engine.Event{{Type: "workflow_started"}, {Type: "workflow_finished", Status: "succeeded"}})
	// The leaf's tool_call carries a result-preview and an error reason as
	// sentinels: neither must reach the receipt (struct, JSON, or text).
	const previewSentinel = "SECRET-PREVIEW-9137"
	const reasonSentinel = "SECRET-REASON-4242"
	writeLedger(t, dir, "leaf1", "ask1", oidc, []engine.Event{
		{Type: "workflow_started"},
		{Type: "step_started", Agent: "rag-retrieve", DeclaredGrounding: "grounded"},
		{Type: "tool_call", Agent: "rag-retrieve", Tool: "memory_search", ToolClass: "read_only", Status: "succeeded", ResourcesTouched: []string{"memory"}, Artifact: previewSentinel, Reason: reasonSentinel},
		{Type: "model_call", Agent: "rag-retrieve", CallKind: "chat", Status: "succeeded", Model: "chat"},
		{Type: "workflow_finished", Status: "succeeded"},
	})
	r, err := Build(dir, "ask1")
	if err != nil {
		t.Fatal(err)
	}
	blob, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var text bytes.Buffer
	r.RenderText(&text)
	both := string(blob) + text.String()
	for _, forbidden := range []string{"\"body\"", "\"answer_body\"", "\"preview\"", "\"args\"", "\"arguments\"", previewSentinel, reasonSentinel} {
		if strings.Contains(both, forbidden) {
			t.Fatalf("receipt carries forbidden content %q:\nJSON:%s\nTEXT:%s", forbidden, blob, text.String())
		}
	}
}

func TestReceiptJSONRoundTrips(t *testing.T) {
	dir := t.TempDir()
	answeredRoot(t, dir, "rag-retrieve", "leaf1")
	writeLedger(t, dir, "router1", "ask1", oidc, []engine.Event{{Type: "workflow_started"}, {Type: "workflow_finished", Status: "succeeded"}})
	writeLedger(t, dir, "leaf1", "ask1", oidc, []engine.Event{
		{Type: "workflow_started"},
		{Type: "step_started", Agent: "rag-retrieve", DeclaredGrounding: "grounded"},
		{Type: "model_call", Agent: "rag-retrieve", CallKind: "chat", Status: "succeeded", Model: "chat"},
		{Type: "workflow_finished", Status: "succeeded"},
	})
	r, err := Build(dir, "ask1")
	if err != nil {
		t.Fatal(err)
	}
	first, _ := json.Marshal(r)
	var back Receipt
	if err := json.Unmarshal(first, &back); err != nil {
		t.Fatal(err)
	}
	second, _ := json.Marshal(back)
	if !bytes.Equal(first, second) {
		t.Fatalf("structured receipt JSON not stable across a round trip:\n%s\n%s", first, second)
	}
	if back.Schema != Schema {
		t.Fatalf("schema = %q, want %q", back.Schema, Schema)
	}
}

// TestBuildDedupesBouncedStep: a fail-back bounce re-emits a step's
// step_started; the receipt prints one provenance line per workflow step.
func TestBuildDedupesBouncedStep(t *testing.T) {
	dir := t.TempDir()
	answeredRoot(t, dir, "rag-research", "leaf1")
	writeLedger(t, dir, "router1", "ask1", oidc, []engine.Event{{Type: "workflow_started"}, {Type: "workflow_finished", Status: "succeeded"}})
	writeLedger(t, dir, "leaf1", "ask1", oidc, []engine.Event{
		{Type: "workflow_started"},
		{Type: "step_started", Step: "draft", Agent: "writer", DeclaredGrounding: "mixed"},
		{Type: "model_call", Agent: "writer", CallKind: "chat", Status: "succeeded", Model: "chat"},
		{Type: "step_failed", Step: "draft"},
		{Type: "step_started", Step: "draft", Agent: "writer", DeclaredGrounding: "mixed"}, // the bounce
		{Type: "model_call", Agent: "writer", CallKind: "chat", Status: "succeeded", Model: "chat"},
		{Type: "workflow_finished", Status: "succeeded"},
	})
	r, err := Build(dir, "ask1")
	if err != nil {
		t.Fatal(err)
	}
	if n := len(r.Declared.Agents); n != 1 {
		t.Fatalf("a bounced step must print one provenance line, got %d: %+v", n, r.Declared.Agents)
	}
}

// TestBuildLeafMayShareRouterRole: a leaf carrying the router's role under
// another workflow is the answering leaf, not the excluded router.
func TestBuildLeafMayShareRouterRole(t *testing.T) {
	dir := t.TempDir()
	writeLedger(t, dir, "ask1", "", oidc, []engine.Event{
		{Type: "workflow_started"},
		{Type: "spawn", ChildRunID: "router1", ChildRole: RouterRole, ChildWorkflow: RouterWorkflow},
		{Type: "spawn", ChildRunID: "leaf1", ChildRole: RouterRole, ChildWorkflow: "summarize", OutputSHA: "sha"},
		{Type: "workflow_finished", Status: "succeeded"},
	})
	writeLedger(t, dir, "router1", "ask1", oidc, []engine.Event{{Type: "workflow_started"}, {Type: "workflow_finished", Status: "succeeded"}})
	writeLedger(t, dir, "leaf1", "ask1", oidc, []engine.Event{
		{Type: "workflow_started"},
		{Type: "step_started", Step: "s", Agent: "summarizer", DeclaredGrounding: "grounded"},
		{Type: "model_call", Agent: "summarizer", CallKind: "chat", Status: "succeeded", Model: "chat"},
		{Type: "workflow_finished", Status: "succeeded"},
	})
	r, err := Build(dir, "ask1")
	if err != nil {
		t.Fatal(err)
	}
	if r.Outcome != "answered" {
		t.Fatalf("a router-role leaf under another workflow must be answered, got %q", r.Outcome)
	}
	if len(r.Declared.Agents) != 1 || r.Declared.Agents[0].Name != "summarizer" {
		t.Fatalf("the router-role leaf's provenance was dropped: %+v", r.Declared.Agents)
	}
}

// TestRenderTextStatesNonAnsweredOutcome: a refused / no-route receipt names
// its outcome instead of rendering a hollow block.
func TestRenderTextStatesNonAnsweredOutcome(t *testing.T) {
	dir := t.TempDir()
	writeLedger(t, dir, "ask1", "", oidc, []engine.Event{{Type: "run_refused", Reason: "no configuration installed"}})
	r, err := Build(dir, "ask1")
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	r.RenderText(&b)
	if !strings.Contains(b.String(), "this run was refused (no configuration installed)") {
		t.Fatalf("refused receipt does not state the outcome:\n%s", b.String())
	}

	dir = t.TempDir()
	writeLedger(t, dir, "ask1", "", oidc, []engine.Event{
		{Type: "workflow_started"},
		{Type: "spawn", ChildRunID: "router1", ChildRole: RouterRole, ChildWorkflow: RouterWorkflow},
		{Type: "workflow_finished", Status: "succeeded"},
	})
	writeLedger(t, dir, "router1", "ask1", oidc, []engine.Event{{Type: "workflow_started"}, {Type: "workflow_finished", Status: "succeeded"}})
	r, _ = Build(dir, "ask1")
	b.Reset()
	r.RenderText(&b)
	if !strings.Contains(b.String(), "no agent matched the request") {
		t.Fatalf("no_route receipt does not state the outcome:\n%s", b.String())
	}
}

// TestReceiptJSONRenderDoesNotPanic: a receipt reconstructed from JSON (whose
// per-run door facts are not serialized) renders without a nil panic.
func TestReceiptJSONRenderDoesNotPanic(t *testing.T) {
	dir := t.TempDir()
	answeredRoot(t, dir, "rag-retrieve", "leaf1")
	writeLedger(t, dir, "router1", "ask1", oidc, []engine.Event{{Type: "workflow_started"}, {Type: "workflow_finished", Status: "succeeded"}})
	writeLedger(t, dir, "leaf1", "ask1", oidc, []engine.Event{
		{Type: "workflow_started"},
		{Type: "step_started", Step: "s", Agent: "rag-retrieve", DeclaredGrounding: "grounded"},
		{Type: "model_call", Agent: "rag-retrieve", CallKind: "chat", Status: "succeeded", Model: "chat"},
		{Type: "workflow_finished", Status: "succeeded"},
	})
	r, err := Build(dir, "ask1")
	if err != nil {
		t.Fatal(err)
	}
	blob, _ := json.Marshal(r)
	var back Receipt
	if err := json.Unmarshal(blob, &back); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	back.RenderText(&b) // must not panic
	if !strings.Contains(b.String(), "door detail not carried in this form") {
		t.Fatalf("a JSON-sourced receipt should note the missing door detail:\n%s", b.String())
	}
}
