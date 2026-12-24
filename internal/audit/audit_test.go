package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agenthof/agenthof/internal/completeness"
	"github.com/agenthof/agenthof/internal/engine"
	"github.com/agenthof/agenthof/internal/identity"
	"github.com/agenthof/agenthof/internal/ledger"
)

func ts(s int) time.Time { return time.Date(2026, 9, 17, 12, 4, s, 0, time.UTC) }

func TestRenderFullRun(t *testing.T) {
	bind := engine.Binding{Invoker: identity.Static("dana@example.com"), Role: "software-engineer", Workflow: "fix-bug", RunID: "r-1a2b3c4d"}
	events := []engine.Event{
		{Time: ts(5), Type: "workflow_started", Binding: bind},
		{Time: ts(5), Type: "step_started", Step: "plan", Agent: "planner", Binding: bind},
		{Time: ts(6), Type: "step_succeeded", Step: "plan", Agent: "planner", Artifact: "[planner] fix", ArtifactSHA: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd", Binding: bind},
		{Time: ts(6), Type: "step_failed", Step: "code", Agent: "coder", Reason: "synthetic", Binding: bind},
		{Time: ts(6), Type: "bounced_back", Step: "code", Status: "plan", Binding: bind},
		{Time: ts(7), Type: "workflow_finished", Status: "succeeded", Binding: bind},
	}
	out := Render(events, ledger.Head{Count: len(events)}, nil, completeness.Check(events), "")
	for _, want := range []string{
		"run r-1a2b3c4d — fix-bug (role software-engineer)",
		"invoked by dana@example.com (asserted, issuer local)",
		"status: succeeded",
		"12:04:05  workflow started",
		"step plan (agent planner) started",
		"step plan succeeded — artifact 01234567: [planner] fix",
		"step code (agent coder) failed — synthetic",
		"bounced back to plan",
		"workflow finished: succeeded",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in:\n%s", want, out)
		}
	}
}

func TestRenderExecAttested(t *testing.T) {
	exit := 0
	bind := engine.Binding{Invoker: identity.Static("dana@example.com"), Role: "software-engineer", Workflow: "fix-bug", RunID: "r-exec1"}
	events := []engine.Event{
		{Type: "exec", Status: "succeeded", Command: []string{"true"}, ExitCode: &exit, Mode: "attested",
			Time: time.Unix(0, 0).UTC(), Binding: bind},
	}
	out := Render(events, ledger.Head{Count: len(events)}, nil, completeness.Check(events), "")
	if !strings.Contains(out, "exec true — exit 0 (attested)") {
		t.Fatalf("exec not rendered:\n%s", out)
	}
}

func TestRenderExecRefused(t *testing.T) {
	bind := engine.Binding{Invoker: identity.Static("dana@example.com"), Role: "software-engineer", Workflow: "fix-bug", RunID: "r-exec2"}
	events := []engine.Event{
		{Type: "exec", Status: "refused", Command: []string{"rm", "-rf", "/"},
			Reason: "command is not on the exec allowlist", Time: time.Unix(0, 0).UTC(), Binding: bind},
	}
	out := Render(events, ledger.Head{Count: len(events)}, nil, completeness.Check(events), "")
	if !strings.Contains(out, "exec rm -rf / refused — command is not on the exec allowlist") {
		t.Fatalf("refused exec not rendered:\n%s", out)
	}
}

func TestRenderModelCallSucceeded(t *testing.T) {
	pt, ct := 11, 5
	events := []engine.Event{{
		Type: "model_call", Status: "succeeded", Model: "fast",
		PromptTokens: &pt, CompletionTokens: &ct, Time: time.Unix(0, 0).UTC(),
	}}
	out := Render(events, ledger.Head{Count: len(events)}, nil, completeness.Check(events), "")
	if !strings.Contains(out, "model fast — 11 prompt / 5 completion tokens") {
		t.Fatalf("model_call not rendered:\n%s", out)
	}
}

func TestRenderModelCallPromptOnly(t *testing.T) {
	pt := 7
	events := []engine.Event{{
		Type: "model_call", Status: "succeeded", Model: "embed",
		PromptTokens: &pt, Time: time.Unix(0, 0).UTC(),
	}}
	out := Render(events, ledger.Head{Count: len(events)}, nil, completeness.Check(events), "")
	if !strings.Contains(out, "model embed — 7 prompt tokens") || strings.Contains(out, "completion") {
		t.Fatalf("prompt-only model_call not rendered:\n%s", out)
	}
}

func TestRenderModelCallNoUsage(t *testing.T) {
	events := []engine.Event{{
		Type: "model_call", Status: "succeeded", Model: "embed", Time: time.Unix(0, 0).UTC(),
	}}
	out := Render(events, ledger.Head{Count: len(events)}, nil, completeness.Check(events), "")
	if !strings.Contains(out, "model embed — ? prompt tokens") || strings.Contains(out, "completion") {
		t.Fatalf("no-usage model_call not rendered:\n%s", out)
	}
}

func TestRenderModelCallZeroCompletion(t *testing.T) {
	pt, ct := 12, 0
	events := []engine.Event{{
		Type: "model_call", Status: "succeeded", Model: "fast",
		PromptTokens: &pt, CompletionTokens: &ct, Time: time.Unix(0, 0).UTC(),
	}}
	out := Render(events, ledger.Head{Count: len(events)}, nil, completeness.Check(events), "")
	if !strings.Contains(out, "model fast — 12 prompt / 0 completion tokens") {
		t.Fatalf("zero-completion model_call not rendered:\n%s", out)
	}
}

func TestRenderModelCallRefused(t *testing.T) {
	events := []engine.Event{{
		Type: "model_call", Status: "refused", Model: "gpt-9",
		Reason: `model "gpt-9" is not allowed for this agent`, Time: time.Unix(0, 0).UTC(),
	}}
	out := Render(events, ledger.Head{Count: len(events)}, nil, completeness.Check(events), "")
	if !strings.Contains(out, `model gpt-9 refused — model "gpt-9" is not allowed for this agent`) {
		t.Fatalf("refused model_call not rendered:\n%s", out)
	}
}

func TestRenderModelCallStarted(t *testing.T) {
	events := []engine.Event{{
		Type: "model_call", Status: "started", Model: "fast", Time: time.Unix(0, 0).UTC(),
	}}
	out := Render(events, ledger.Head{Count: len(events)}, nil, completeness.Check(events), "")
	if !strings.Contains(out, "model fast — streaming (usage not captured)") {
		t.Fatalf("started model_call not rendered:\n%s", out)
	}
}

func TestRenderModelCallFailed(t *testing.T) {
	events := []engine.Event{{
		Type: "model_call", Status: "failed", Model: "fast",
		Reason: "upstream timeout", Time: time.Unix(0, 0).UTC(),
	}}
	out := Render(events, ledger.Head{Count: len(events)}, nil, completeness.Check(events), "")
	if !strings.Contains(out, "model fast failed — upstream timeout") {
		t.Fatalf("failed model_call not rendered:\n%s", out)
	}
}

func TestRenderToolCallSucceeded(t *testing.T) {
	events := []engine.Event{{
		Type: "tool_call", Status: "succeeded", Tool: "echo",
		ArgsSHA: "abcdef1234567890", AuthMode: "static_env", Time: time.Unix(0, 0).UTC(),
	}}
	out := Render(events, ledger.Head{Count: len(events)}, nil, completeness.Check(events), "")
	if !strings.Contains(out, "tool echo — args abcdef12 (static_env)") {
		t.Fatalf("tool_call not rendered:\n%s", out)
	}
}

func TestRenderToolCallFailed(t *testing.T) {
	events := []engine.Event{{
		Type: "tool_call", Status: "failed", Tool: "echo",
		Reason: "upstream unreachable", Time: time.Unix(0, 0).UTC(),
	}}
	out := Render(events, ledger.Head{Count: len(events)}, nil, completeness.Check(events), "")
	if !strings.Contains(out, "tool echo failed — upstream unreachable") {
		t.Fatalf("failed tool_call not rendered:\n%s", out)
	}
}

func TestRenderToolCallRefused(t *testing.T) {
	events := []engine.Event{{
		Type: "tool_call", Status: "refused", Tool: "danger",
		Reason: "tool not allowed", Time: time.Unix(0, 0).UTC(),
	}}
	out := Render(events, ledger.Head{Count: len(events)}, nil, completeness.Check(events), "")
	if !strings.Contains(out, "tool danger refused — tool not allowed") {
		t.Fatalf("refused tool_call not rendered:\n%s", out)
	}
}

func TestRenderRefusedAndEmpty(t *testing.T) {
	bind := engine.Binding{Invoker: identity.Static("dev@x"), Role: "se", Workflow: "fix-bug", RunID: "r-ffffffff"}
	events := []engine.Event{{Time: ts(5), Type: "run_refused", Reason: "role \"se\" is not in the registry", Binding: bind}}
	out := Render(events, ledger.Head{Count: 1}, nil, completeness.Check(events), "")
	if !strings.Contains(out, "status: refused") || !strings.Contains(out, "not in the registry") {
		t.Fatalf("refusal render:\n%s", out)
	}
	if Render(nil, ledger.Head{}, nil, completeness.Check(nil), "") != "no events for this run\nledger completeness: UNTERMINATED — no final event; still running or tail lost (this reader cannot tell which)\n" {
		t.Fatal("empty render contract")
	}
}

func TestRenderLedgerIntegrityVerified(t *testing.T) {
	dir := t.TempDir()
	id := "r-1a2b3c4d"
	log, err := engine.OpenLog(dir, id)
	if err != nil {
		t.Fatal(err)
	}
	bind := engine.Binding{Invoker: identity.Static("dana@example.com"), Role: "software-engineer", Workflow: "fix-bug", RunID: id}
	events := []engine.Event{
		{Time: ts(5), Type: "workflow_started", Binding: bind},
		{Time: ts(6), Type: "step_started", Step: "plan", Agent: "planner", Binding: bind},
		{Time: ts(7), Type: "workflow_finished", Status: "succeeded", Binding: bind},
	}
	for _, e := range events {
		if err := log.Append(e); err != nil {
			t.Fatal(err)
		}
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	got, head, err := engine.ReadLog(dir, id)
	if err != nil {
		t.Fatal(err)
	}
	out := Render(got, head, err, completeness.Check(got), "")
	if !strings.Contains(out, "ledger integrity: verified (3 events)") {
		t.Fatalf("missing verified integrity line in:\n%s", out)
	}
}

func TestRenderRefuseHelper(t *testing.T) {
	dir := t.TempDir()
	inv := identity.Invoker{Subject: "dev@x", Groups: []string{"engineering"}}
	id, err := engine.Refuse(dir, "fin", "simple", inv, `role "fin" does not allow the invoker: allowed groups [finance]`, nil)
	if err != nil {
		t.Fatal(err)
	}
	events, head, err := engine.ReadLog(dir, id)
	if err != nil {
		t.Fatalf("Refuse's single event must form a valid chain: %v", err)
	}
	if len(events) != 1 || events[0].Type != "run_refused" {
		t.Fatalf("Refuse must write exactly one run_refused event: %+v", events)
	}
	out := Render(events, head, err, completeness.Check(events), "")
	if !strings.Contains(out, "status: refused") {
		t.Fatalf("missing refused status in:\n%s", out)
	}
	if !strings.Contains(out, "ledger integrity: verified (1 events)") {
		t.Fatalf("missing verified integrity line in:\n%s", out)
	}
}

func TestRenderLedgerIntegrityTorn(t *testing.T) {
	dir := t.TempDir()
	id := "r-1a2b3c4d"
	log, err := engine.OpenLog(dir, id)
	if err != nil {
		t.Fatal(err)
	}
	bind := engine.Binding{Invoker: identity.Static("dana@example.com"), Role: "software-engineer", Workflow: "fix-bug", RunID: id}
	events := []engine.Event{
		{Time: ts(5), Type: "workflow_started", Binding: bind},
		{Time: ts(6), Type: "step_started", Step: "plan", Agent: "planner", Binding: bind},
	}
	for _, e := range events {
		if err := log.Append(e); err != nil {
			t.Fatal(err)
		}
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}

	// Simulate a crash mid-write: append an incomplete trailing record with
	// no terminating newline — a torn tail, not a broken chain.
	path := filepath.Join(dir, id+".jsonl")
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte(`{"type":"workflow_finished","prev":"`)); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	got, head, rerr := engine.ReadLog(dir, id)
	out := Render(got, head, rerr, completeness.Report{}, "")
	if !strings.Contains(out, "ledger integrity: TORN — last record incomplete") {
		t.Fatalf("missing torn integrity line in:\n%s", out)
	}
	if !strings.Contains(out, "workflow started") || !strings.Contains(out, "step plan (agent planner) started") {
		t.Fatalf("torn render must still show the valid prefix:\n%s", out)
	}
}

func TestRenderLedgerIntegrityBroken(t *testing.T) {
	dir := t.TempDir()
	id := "r-1a2b3c4d"
	log, err := engine.OpenLog(dir, id)
	if err != nil {
		t.Fatal(err)
	}
	bind := engine.Binding{Invoker: identity.Static("dana@example.com"), Role: "software-engineer", Workflow: "fix-bug", RunID: id}
	for i, typ := range []string{"workflow_started", "step_started", "workflow_finished"} {
		e := engine.Event{Time: ts(5 + i), Type: typ, Binding: bind}
		if typ == "step_started" {
			e.Step, e.Agent = "plan", "planner"
		}
		if err := log.Append(e); err != nil {
			t.Fatal(err)
		}
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}

	// Tamper with the on-disk second line's content, leaving its own
	// "prev" field untouched, so the chain breaks one line later — see
	// the identical technique in internal/engine/events_test.go.
	path := filepath.Join(dir, id+".jsonl")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 lines, got %d", len(lines))
	}
	tampered := strings.Replace(lines[1], `"step":"plan"`, `"step":"tampered"`, 1)
	if tampered == lines[1] {
		t.Fatal("tamper substring not found; test fixture drifted")
	}
	lines[1] = tampered
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	events, head, rerr := engine.ReadLog(dir, id)
	out := Render(events, head, rerr, completeness.Report{}, "")
	if !strings.Contains(out, "ledger integrity: BROKEN at event") {
		t.Fatalf("missing broken integrity line in:\n%s", out)
	}
}

func TestRenderToolCallRuntimeAttested(t *testing.T) {
	att := &engine.RuntimeAttestation{Runtime: "refbridge", Session: "s1", Command: []string{"/stdio-tool", "-credential-env", "DEMO_TOKEN"},
		PID: 4242, Spawn: 2, CredentialEnv: "DEMO_TOKEN", EnvNames: []string{"DEMO_TOKEN"}, Materialization: "respawn-on-rotation"}
	events := []engine.Event{
		{Type: "tool_call", Status: "succeeded", Tool: "echo", ArgsSHA: "abcdef1234567890", AuthMode: "static_env",
			RuntimeAttestation: att, Time: time.Unix(0, 0).UTC()},
		{Type: "tool_call", Status: "failed", Tool: "echo", Reason: "boom", RuntimeAttestation: att, Time: time.Unix(0, 0).UTC()},
	}
	out := Render(events, ledger.Head{Count: len(events)}, nil, completeness.Check(events), "")
	want := "[runtime-attested: refbridge /stdio-tool -credential-env DEMO_TOKEN pid 4242 spawn 2]"
	if !strings.Contains(out, "tool echo — args abcdef12 (static_env) "+want) {
		t.Fatalf("succeeded tool_call not rendered with its attestation:\n%s", out)
	}
	if !strings.Contains(out, "tool echo failed — boom "+want) {
		t.Fatalf("failed tool_call not rendered with its attestation:\n%s", out)
	}
}

func TestRenderExecRuntimeAttested(t *testing.T) {
	att := &engine.RuntimeAttestation{Runtime: "refexec", Session: "refexec-0a1b", Command: []string{"cat", "/work/agent-note.txt"}, PID: 4242, Spawn: 1, EnvNames: []string{}}
	zero, one := 0, 1
	events := []engine.Event{
		{Type: "exec", Status: "succeeded", Command: []string{"cat", "/work/agent-note.txt"}, ExitCode: &zero, Mode: "runtime", RuntimeAttestation: att, Time: time.Unix(0, 0).UTC()},
		{Type: "exec", Status: "failed", Command: []string{"cat", "/work/agent-note.txt"}, ExitCode: &one, Mode: "runtime", RuntimeAttestation: att, Time: time.Unix(0, 0).UTC()},
		{Type: "exec", Status: "failed", Command: []string{"cat", "/work/agent-note.txt"}, Reason: "exec runtime unreachable", Mode: "runtime", Time: time.Unix(0, 0).UTC()},
	}
	out := Render(events, ledger.Head{Count: len(events)}, nil, completeness.Check(events), "")
	want := "[runtime-attested: refexec cat /work/agent-note.txt pid 4242 spawn 1]"
	for _, line := range []string{
		"exec cat /work/agent-note.txt — exit 0 (runtime) " + want,
		"exec cat /work/agent-note.txt — exit 1 (runtime) " + want,
		"exec cat /work/agent-note.txt failed — exec runtime unreachable",
	} {
		if !strings.Contains(out, line) {
			t.Fatalf("missing %q in:\n%s", line, out)
		}
	}
}

// TestRenderToolCallTokenExchangeMode pins that the on-behalf-of mode
// renders as configured: Render prints AuthMode verbatim, so no rendering
// code changes with a new grant, but the contract is worth a line.
func TestRenderToolCallTokenExchangeMode(t *testing.T) {
	events := []engine.Event{{
		Type: "tool_call", Status: "succeeded", Tool: "whoami",
		ArgsSHA: "abcdef1234567890", AuthMode: "token_exchange", Time: time.Unix(0, 0).UTC(),
	}}
	out := Render(events, ledger.Head{Count: len(events)}, nil, completeness.Check(events), "")
	if !strings.Contains(out, "tool whoami — args abcdef12 (token_exchange)") {
		t.Fatalf("token_exchange mode not rendered:\n%s", out)
	}
}

func TestRenderSpawn(t *testing.T) {
	bind := engine.Binding{Invoker: identity.Static("dana@example.com"), Role: "lead-role", Workflow: "lead-wf", RunID: "r-parent"}
	cases := []struct {
		e    engine.Event
		want string
	}{
		{engine.Event{Type: "spawn", Status: "succeeded", ChildRole: "worker", ChildWorkflow: "child-wf", ChildRunID: "r-child", Depth: 1, OutputSHA: "0123456789abcdef"},
			"spawn worker/child-wf → run r-child succeeded (depth 1) — artifact 01234567"},
		{engine.Event{Type: "spawn", Status: "failed", ChildRole: "worker", ChildWorkflow: "child-wf", ChildRunID: "r-child", Depth: 1},
			"spawn worker/child-wf → run r-child failed (depth 1) — see the child run's ledger"},
		{engine.Event{Type: "spawn", Status: "failed", ChildRole: "worker", ChildWorkflow: "child-wf", Depth: 1, Reason: "spawn did not complete"},
			"spawn worker/child-wf → no child run failed (depth 1) — spawn did not complete"},
		{engine.Event{Type: "spawn", Status: "refused", ChildRole: "locked", ChildWorkflow: "locked-wf", ChildRunID: "r-child", Depth: 1, Reason: "role \"locked\" requires membership"},
			"spawn locked/locked-wf → run r-child refused (depth 1) — role \"locked\" requires membership"},
		{engine.Event{Type: "spawn", Status: "refused", ChildRole: "worker", ChildWorkflow: "child-wf", Depth: 3, Reason: "spawn would exceed max_depth"},
			"spawn worker/child-wf → no child run refused (depth 3) — spawn would exceed max_depth"},
		{engine.Event{Type: "spawn", Status: "sideways", ChildRole: "worker", ChildWorkflow: "child-wf", ChildRunID: "r-child"},
			"spawn worker/child-wf → run r-child sideways"},
	}
	for _, c := range cases {
		c.e.Time = time.Unix(0, 0).UTC()
		c.e.Binding = bind
		out := Render([]engine.Event{c.e}, ledger.Head{Count: 1}, nil, completeness.Check([]engine.Event{c.e}), "")
		if !strings.Contains(out, c.want) {
			t.Errorf("status %q: missing %q in:\n%s", c.e.Status, c.want, out)
		}
	}
}

const (
	podmanGrade   = "shared-kernel container tier (rootless podman, --userns=keep-id); below any VM/microVM tier"
	seatbeltGrade = "shared-kernel OS-sandbox tier (macOS Seatbelt): same trust basis as podman — shared kernel, below any VM/microVM tier; direct network denied; writes scoped; host-readable; no resource caps; process teardown best-effort"
)

// renderConfined renders one succeeded exec event carrying a runtime
// attestation with the given confiner tier and opts.
func renderConfined(tier string, opts []string) string {
	zero := 0
	att := &engine.RuntimeAttestation{Runtime: "refexec", Command: []string{"true"}, PID: 4242, Spawn: 1, Confiner: tier, ConfinerOpts: opts}
	events := []engine.Event{{Type: "exec", Status: "succeeded", Command: []string{"true"}, ExitCode: &zero, Mode: "runtime", RuntimeAttestation: att, Time: time.Unix(0, 0).UTC()}}
	return Render(events, ledger.Head{Count: len(events)}, nil, completeness.Check(events), "")
}

func TestRenderConfinerGradePodman(t *testing.T) {
	out := renderConfined("podman", nil)
	want := "[runtime-attested: refexec true pid 4242 spawn 1; confiner: podman — " + podmanGrade + "]"
	if !strings.Contains(out, want) {
		t.Fatalf("missing %q in:\n%s", want, out)
	}
}

func TestRenderConfinerGradeSeatbeltIsUnconditional(t *testing.T) {
	// The ledger never records whether limits: was configured, so the
	// seatbelt grade must not depend on it: two events with the identical
	// attestation render the identical full grade.
	zero := 0
	att := &engine.RuntimeAttestation{Runtime: "refexec", Command: []string{"true"}, PID: 4242, Spawn: 1, Confiner: "seatbelt"}
	events := []engine.Event{
		{Type: "exec", Status: "succeeded", Command: []string{"true"}, ExitCode: &zero, Mode: "runtime", RuntimeAttestation: att, Time: time.Unix(0, 0).UTC()},
		{Type: "exec", Status: "succeeded", Command: []string{"true"}, ExitCode: &zero, Mode: "runtime", RuntimeAttestation: att, Time: time.Unix(0, 0).UTC()},
	}
	out := Render(events, ledger.Head{Count: len(events)}, nil, completeness.Check(events), "")
	want := "; confiner: seatbelt — " + seatbeltGrade + "]"
	if n := strings.Count(out, want); n != 2 {
		t.Fatalf("want the full seatbelt grade on both events, found %d in:\n%s", n, out)
	}
	for _, banned := range []string{"no network", "isolated", "tamper", "backstop", "reads confined"} {
		if strings.Contains(out, banned) {
			t.Fatalf("render must never contain %q:\n%s", banned, out)
		}
	}
}

func TestRenderConfinerOptsQualifyAndUnknownRenderVerbatim(t *testing.T) {
	out := renderConfined("podman", []string{"shared-host-scratch"})
	if want := "spawn 1; confiner: podman — " + podmanGrade + "; shared host scratch]"; !strings.Contains(out, want) {
		t.Fatalf("missing %q in:\n%s", want, out)
	}
	out = renderConfined("podman", []string{"zz-future"})
	if want := "spawn 1; confiner: podman — " + podmanGrade + "; zz-future]"; !strings.Contains(out, want) {
		t.Fatalf("missing %q in:\n%s", want, out)
	}
	out = renderConfined("seatbelt", []string{"shared-host-scratch", "zz-future"})
	if want := seatbeltGrade + "; shared host scratch; zz-future]"; !strings.Contains(out, want) {
		t.Fatalf("opts must render in order, qualified or verbatim; missing %q in:\n%s", want, out)
	}
}

func TestRenderUnknownTierVerbatimNoGrade(t *testing.T) {
	out := renderConfined("wsl2", nil)
	if want := "pid 4242 spawn 1; confiner: wsl2]"; !strings.Contains(out, want) {
		t.Fatalf("missing %q in:\n%s", want, out)
	}
	if strings.Contains(out, "confiner: wsl2 —") {
		t.Fatalf("an unknown tier must carry no grade:\n%s", out)
	}
}

func TestRenderWithoutConfinerIsUnchanged(t *testing.T) {
	zero := 0
	att := &engine.RuntimeAttestation{Runtime: "refexec", Session: "refexec-0a1b", Command: []string{"cat", "/work/agent-note.txt"}, PID: 4242, Spawn: 1, EnvNames: []string{}}
	events := []engine.Event{{Type: "exec", Status: "succeeded", Command: []string{"cat", "/work/agent-note.txt"}, ExitCode: &zero, Mode: "runtime", RuntimeAttestation: att, Time: time.Unix(0, 0).UTC()}}
	out := Render(events, ledger.Head{Count: len(events)}, nil, completeness.Check(events), "")
	want := "exec cat /work/agent-note.txt — exit 0 (runtime) [runtime-attested: refexec cat /work/agent-note.txt pid 4242 spawn 1]\n"
	if !strings.Contains(out, want) {
		t.Fatalf("the no-confiner line must render byte-for-byte unchanged; missing %q in:\n%s", want, out)
	}
}

func TestRenderSpawnChildConfiner(t *testing.T) {
	bind := engine.Binding{Invoker: identity.Static("dana@example.com"), Role: "lead-role", Workflow: "lead-wf", RunID: "r-parent"}
	render := func(e engine.Event) string {
		e.Time = time.Unix(0, 0).UTC()
		e.Binding = bind
		return Render([]engine.Event{e}, ledger.Head{Count: 1}, nil, completeness.Check([]engine.Event{e}), "")
	}
	child := func(status, reason, tier string, opts []string) engine.Event {
		return engine.Event{Type: "spawn", Status: status, ChildRole: "worker", ChildWorkflow: "child-wf", ChildRunID: "r-child", Depth: 1, OutputSHA: "0123456789abcdef", Reason: reason, ChildConfiner: tier, ChildConfinerOpts: opts}
	}
	note := " [child-confiner: seatbelt — " + seatbeltGrade + "]\n"

	cases := []struct {
		e    engine.Event
		want string
	}{
		{child("succeeded", "", "seatbelt", nil),
			"spawn worker/child-wf → run r-child succeeded (depth 1) — artifact 01234567" + note},
		{child("failed", "boom", "seatbelt", nil),
			"spawn worker/child-wf → run r-child failed (depth 1) — boom" + note},
		{child("refused", "not allowed", "seatbelt", nil),
			"spawn worker/child-wf → run r-child refused (depth 1) — not allowed" + note},
		{child("succeeded", "", "seatbelt", []string{"shared-host-scratch", "zz-future"}),
			"artifact 01234567 [child-confiner: seatbelt — " + seatbeltGrade + "; shared host scratch; zz-future]\n"},
		{child("succeeded", "", "wsl2", nil),
			"artifact 01234567 [child-confiner: wsl2]\n"},
		{child("succeeded", "", "", nil),
			"spawn worker/child-wf → run r-child succeeded (depth 1) — artifact 01234567\n"},
	}
	for _, c := range cases {
		out := render(c.e)
		if !strings.Contains(out, c.want) {
			t.Errorf("status %q tier %q: missing %q in:\n%s", c.e.Status, c.e.ChildConfiner, c.want, out)
		}
	}
	if out := render(child("succeeded", "", "", nil)); strings.Contains(out, "child-confiner") {
		t.Errorf("no child confiner must add nothing:\n%s", out)
	}
}

func TestRenderSpawnChildArtifact(t *testing.T) {
	bind := engine.Binding{Invoker: identity.Static("dana@example.com"), Role: "lead-role", Workflow: "lead-wf", RunID: "r-parent"}
	render := func(e engine.Event) string {
		e.Time = time.Unix(0, 0).UTC()
		e.Binding = bind
		return Render([]engine.Event{e}, ledger.Head{Count: 1}, nil, completeness.Check([]engine.Event{e}), "")
	}
	spawn := func(status, tier string, art map[string]engine.ChildArtifactRef) engine.Event {
		return engine.Event{Type: "spawn", Status: status, ChildRole: "worker", ChildWorkflow: "child-wf", ChildRunID: "r-child", Depth: 1, OutputSHA: "0123456789abcdef", Reason: "boom", ChildConfiner: tier, ChildArtifact: art}
	}
	art := map[string]engine.ChildArtifactRef{
		"writer":   {Kind: "oci-image", Values: []string{"sha256:bb", "sha256:aa"}},
		"analyser": {Kind: "host-program", Values: []string{"sha256:cc"}},
	}
	const note = " [child-artifact (runtime-reported, not proof): analyser=host-program:sha256:cc; writer=oci-image:sha256:bb,sha256:aa]\n"

	cases := []struct{ status, want string }{
		{"succeeded", "artifact 01234567" + note},
		{"failed", "— boom" + note},
		{"refused", "— boom" + note},
	}
	for _, c := range cases {
		if out := render(spawn(c.status, "", art)); !strings.Contains(out, c.want) {
			t.Errorf("%s: missing %q in:\n%s", c.status, c.want, out)
		}
	}
	// With a confiner too: confiner first, artifact after.
	if out := render(spawn("succeeded", "wsl2", art)); !strings.Contains(out, "[child-confiner: wsl2]"+note) {
		t.Errorf("confiner then artifact expected:\n%s", out)
	}
	// Full-length measured values render intact (origin.Clean must not cap them).
	full := "sha256:" + strings.Repeat("ab", 32)
	ref := "registry.example.com/team/agent-image@" + full
	fullArt := map[string]engine.ChildArtifactRef{"writer": {Kind: "oci-image", Values: []string{full, ref}}}
	if out := render(spawn("succeeded", "", fullArt)); !strings.Contains(out, "writer=oci-image:"+full+","+ref+"]") {
		t.Errorf("full-length values truncated:\n%s", out)
	}
	// Deterministic across renders (map iteration order).
	first := render(spawn("succeeded", "", art))
	for i := 0; i < 20; i++ {
		if render(spawn("succeeded", "", art)) != first {
			t.Fatal("render is not deterministic")
		}
	}
	// None recorded: the line is unchanged.
	for _, a := range []map[string]engine.ChildArtifactRef{nil, {}} {
		out := render(spawn("succeeded", "", a))
		if strings.Contains(out, "child-artifact") {
			t.Errorf("no artifact must add nothing:\n%s", out)
		}
		if !strings.Contains(out, "— artifact 01234567\n") {
			t.Errorf("line changed:\n%s", out)
		}
	}
}

func TestRenderPrintsCompletenessAfterIntegrity(t *testing.T) {
	bind := engine.Binding{Invoker: identity.Static("dana@example.com"), Role: "r", Workflow: "w", RunID: "r-1a2b3c4d"}
	n := 0
	events := []engine.Event{
		{Time: ts(5), Type: "workflow_started", DoorAccounting: engine.DoorAccountingAdmission, Binding: bind},
		{Time: ts(5), Type: "step_started", Step: "plan", Agent: "planner", Binding: bind},
		{Time: ts(6), Type: "step_succeeded", Step: "plan", Agent: "planner", DoorCalls: &n, Binding: bind},
		{Time: ts(7), Type: "workflow_finished", Status: "succeeded", Binding: bind},
	}
	out := Render(events, ledger.Head{Count: 4}, nil, completeness.Check(events), "")
	want := "ledger integrity: verified (4 events)\nledger completeness: complete (0 door call(s) accounted)\n\n"
	if !strings.Contains(out, want) {
		t.Fatalf("the completeness line follows the integrity line directly:\n%s", out)
	}
	torn := Render(events, ledger.Head{Count: 4}, &ledger.TornError{}, completeness.Report{}, "")
	if strings.Contains(torn, "ledger completeness") {
		t.Fatalf("completeness is not judged on a torn chain:\n%s", torn)
	}
	empty := Render(nil, ledger.Head{}, nil, completeness.Check(nil), "")
	if empty != "no events for this run\nledger completeness: UNTERMINATED — no final event; still running or tail lost (this reader cannot tell which)\n" {
		t.Fatalf("%q", empty)
	}
}

func TestRenderRefusalHeadlineFullyRefusedRun(t *testing.T) {
	bind := engine.Binding{Invoker: identity.Static("dana@example.com"), Role: "se", Workflow: "fix-bug", RunID: "r-refhead1"}
	events := []engine.Event{{Time: ts(5), Type: "run_refused", Reason: "role \"se\" is not in the registry", Binding: bind}}
	out := Render(events, ledger.Head{Count: 1}, nil, completeness.Check(events), "")
	for _, want := range []string{
		"status: refused\n",
		"refused: 1 refusal in this run\n",
		"  - run refused — role \"se\" is not in the registry\n",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in:\n%s", want, out)
		}
	}
}

func TestRenderRefusalHeadlineSurfacesBuriedDoorRefusal(t *testing.T) {
	bind := engine.Binding{Invoker: identity.Static("dana@example.com"), Role: "software-engineer", Workflow: "fix-bug", RunID: "r-refhead2"}
	events := []engine.Event{
		{Time: ts(5), Type: "workflow_started", Binding: bind},
		{Time: ts(6), Type: "tool_call", Status: "refused", Tool: "danger", Reason: "tool not allowed", Binding: bind},
		{Time: ts(6), Type: "exec", Status: "refused", Command: []string{"rm", "-rf", "/"}, Reason: "command is not on the exec allowlist", Binding: bind},
		{Time: ts(6), Type: "model_call", Status: "refused", Model: "big", Reason: "model not allowed", Binding: bind},
		{Time: ts(6), Type: "spawn", Status: "refused", ChildRole: "reviewer", ChildWorkflow: "review", Reason: "depth limit", Binding: bind},
		{Time: ts(7), Type: "workflow_finished", Status: "succeeded", Binding: bind},
	}
	out := Render(events, ledger.Head{Count: len(events)}, nil, completeness.Check(events), "")
	for _, want := range []string{
		"status: succeeded\n", // a blocked door call does not change the workflow outcome
		"refused: 4 refusals in this run\n",
		"  - tool danger refused — tool not allowed\n",
		"  - exec rm -rf / refused — command is not on the exec allowlist\n",
		"  - model big refused — model not allowed\n",
		"  - spawn reviewer/review refused — depth limit\n",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Index(out, "refused: 4") > strings.Index(out, "12:04:05  workflow started") {
		t.Fatalf("headline must precede the event list:\n%s", out)
	}
	// A failed (not refused) door call is not a refusal.
	failed := []engine.Event{
		{Time: ts(5), Type: "tool_call", Status: "failed", Tool: "echo", Reason: "upstream unreachable", Binding: bind},
		{Time: ts(6), Type: "workflow_finished", Status: "succeeded", Binding: bind},
	}
	if strings.Contains(Render(failed, ledger.Head{Count: 2}, nil, completeness.Check(failed), ""), "refused:") {
		t.Fatal("a failed door call must not produce a refusal headline")
	}
}

func TestRenderNoRefusalHeadlineOnCleanRun(t *testing.T) {
	bind := engine.Binding{Invoker: identity.Static("dana@example.com"), Role: "software-engineer", Workflow: "fix-bug", RunID: "r-refhead3"}
	exit := 0
	events := []engine.Event{
		{Time: ts(5), Type: "workflow_started", Binding: bind},
		{Time: ts(6), Type: "exec", Status: "succeeded", Command: []string{"true"}, ExitCode: &exit, Mode: "runtime", Binding: bind},
		{Time: ts(6), Type: "tool_call", Status: "succeeded", Tool: "echo", ArgsSHA: "abcdef1234", AuthMode: "static_env", Binding: bind},
		{Time: ts(7), Type: "workflow_finished", Status: "succeeded", Binding: bind},
	}
	out := Render(events, ledger.Head{Count: len(events)}, nil, completeness.Check(events), "")
	if strings.Contains(out, "refusal") || strings.Contains(out, "refused:") {
		t.Fatalf("clean run must print no refusal headline:\n%s", out)
	}
}

// TestRenderPrintsTheAnchorLineAfterCompleteness: a run's anchor line, already
// rendered by the caller, follows the completeness line; an empty one prints
// nothing, so the output is what it was before the parameter existed.
func TestRenderPrintsTheAnchorLineAfterCompleteness(t *testing.T) {
	bind := engine.Binding{Invoker: identity.Static("dana@example.com"), Role: "r", Workflow: "w", RunID: "r-1a2b3c4d"}
	events := []engine.Event{
		{Time: ts(5), Type: "workflow_started", Binding: bind},
		{Time: ts(7), Type: "workflow_finished", Status: "succeeded", Binding: bind},
	}
	comp := completeness.Check(events)
	bare := Render(events, ledger.Head{Count: 2}, nil, comp, "")
	withLine := Render(events, ledger.Head{Count: 2}, nil, comp, "ledger anchor: not anchored\n")
	if !strings.Contains(withLine, comp.Line()+"ledger anchor: not anchored\n\n") {
		t.Fatalf("the anchor line follows ledger completeness:\n%s", withLine)
	}
	if got := strings.Replace(withLine, "ledger anchor: not anchored\n", "", 1); got != bare {
		t.Fatalf("an empty anchor line prints nothing:\nbare:\n%s\nwith it removed:\n%s", bare, got)
	}
	if strings.Contains(bare, "ledger anchor") {
		t.Fatalf("no anchor line was given:\n%s", bare)
	}
	// A torn chain judges nothing else: no anchor line even if one is passed.
	torn := Render(events, ledger.Head{Count: 2}, &ledger.TornError{}, completeness.Report{}, "ledger anchor: not anchored\n")
	if !strings.Contains(torn, "ledger integrity: TORN") {
		t.Fatalf("torn output lost:\n%s", torn)
	}
}

func TestRenderModelCallPrefersCallKind(t *testing.T) {
	pt, ct := 7, 3
	cases := []struct {
		name string
		ev   engine.Event
		want string
		not  string
	}{
		{"embeddings kind wins over a stray completion count", engine.Event{CallKind: "embeddings", PromptTokens: &pt, CompletionTokens: &ct}, "model m — 7 prompt tokens", "completion"},
		{"chat kind without completion usage", engine.Event{CallKind: "chat", PromptTokens: &pt}, "model m — 7 prompt / ? completion tokens", ""},
		{"unknown kind renders by usage", engine.Event{CallKind: "rerank", PromptTokens: &pt, CompletionTokens: &ct}, "model m — 7 prompt / 3 completion tokens", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.ev.Type, tc.ev.Status, tc.ev.Model, tc.ev.Time = "model_call", "succeeded", "m", time.Unix(0, 0).UTC()
			events := []engine.Event{tc.ev}
			out := Render(events, ledger.Head{Count: len(events)}, nil, completeness.Check(events), "")
			if !strings.Contains(out, tc.want) || (tc.not != "" && strings.Contains(out, tc.not)) {
				t.Fatalf("render:\n%s", out)
			}
		})
	}
}

func TestRenderConsent(t *testing.T) {
	inv := identity.Static("dana@example.com")
	events := []engine.Event{
		{Time: ts(5), Type: "approval_requested", ConsentKind: "computed_risk", ConsentSubject: "dev/chat via dev/writer", Reason: "write"},
		{Time: ts(5), Type: "approval_resolved", ConsentSubject: "dev/chat via dev/writer", Decision: "granted", DecisionMode: "pre_consented", Approver: &inv},
		{Time: ts(6), Type: "approval_resolved", ConsentSubject: "dev/chat", Decision: "denied", DecisionMode: "no_consent"},
		{Time: ts(6), Type: "approval_resolved", ConsentSubject: "dev/chat", Decision: "denied", DecisionMode: "future_mode", Approver: &inv},
	}
	out := Render(events, ledger.Head{Count: len(events)}, nil, completeness.Check(events), "")
	for _, want := range []string{
		"consent requested — dev/chat via dev/writer (write)",
		"consent granted (pre_consented) — dev/chat via dev/writer by dana@example.com",
		"consent denied (no_consent) — dev/chat\n",
		"consent denied (future_mode) — dev/chat by dana@example.com",
		"refused: 2 refusals in this run",
		"consent dev/chat denied (no_consent)",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in:\n%s", want, out)
		}
	}
}

// An OIDC invoker (Subject = opaque sub, Email = verified email) renders as
// the email; one without an email falls back to the subject.
func TestRenderInvokerPrefersEmail(t *testing.T) {
	render := func(inv identity.Invoker) string {
		bind := engine.Binding{Invoker: inv, Role: "r", Workflow: "w", RunID: "r-1a2b3c4d"}
		events := []engine.Event{{Time: ts(5), Type: "workflow_started", Binding: bind}}
		return Render(events, ledger.Head{Count: 1}, nil, completeness.Check(events), "")
	}
	oidc := identity.Invoker{Subject: "s-1", Email: "dana@example.com", Issuer: "iss", Method: "oidc"}
	if out := render(oidc); !strings.Contains(out, "invoked by dana@example.com (oidc, issuer iss)") || strings.Contains(out, "s-1") {
		t.Fatalf("want email shown, not sub:\n%s", out)
	}
	asserted := identity.Invoker{Subject: "s-1", Issuer: "local", Method: "asserted"}
	if out := render(asserted); !strings.Contains(out, "invoked by s-1 (asserted") {
		t.Fatalf("want subject fallback:\n%s", out)
	}
}

// The consent approver renders as the verified email, falling back to the subject.
func TestRenderConsentApproverPrefersEmail(t *testing.T) {
	oidc := identity.Invoker{Subject: "s-1", Email: "dana@example.com", Method: "oidc"}
	asserted := identity.Invoker{Subject: "s-2", Method: "asserted"}
	events := []engine.Event{
		{Time: ts(5), Type: "approval_resolved", ConsentSubject: "a/b", Decision: "granted", DecisionMode: "pre_consented", Approver: &oidc},
		{Time: ts(6), Type: "approval_resolved", ConsentSubject: "c/d", Decision: "granted", DecisionMode: "pre_consented", Approver: &asserted},
	}
	out := Render(events, ledger.Head{Count: len(events)}, nil, completeness.Check(events), "")
	if !strings.Contains(out, "a/b by dana@example.com") || strings.Contains(out, "s-1") || !strings.Contains(out, "c/d by s-2") {
		t.Fatalf("approver render:\n%s", out)
	}
}

func TestRenderRefusedNamesTheExecutionPoint(t *testing.T) {
	bind := engine.Binding{Invoker: identity.Static("dev@x"), Role: "se", Workflow: "fix-bug", RunID: "r-ffffffff"}
	events := []engine.Event{{Time: ts(5), Type: "run_refused", Reason: "not allowed", Point: "edge-1", Binding: bind}}
	out := Render(events, ledger.Head{Count: 1}, nil, completeness.Check(events), "")
	if strings.Count(out, `execution point "edge-1"`) != 2 {
		t.Fatalf("the point must be named in the headline and the event line:\n%s", out)
	}
	events[0].Point = ""
	if out := Render(events, ledger.Head{Count: 1}, nil, completeness.Check(events), ""); strings.Contains(out, "execution point") {
		t.Fatalf("no point, no mention:\n%s", out)
	}
}
