package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/agenthof/agenthof/internal/artifact"
	"github.com/agenthof/agenthof/internal/clientenv"
	"github.com/agenthof/agenthof/internal/completeness"
	"github.com/agenthof/agenthof/internal/config"
	"github.com/agenthof/agenthof/internal/engine"
	"github.com/agenthof/agenthof/internal/identity"
	"github.com/agenthof/agenthof/internal/registry"
	"github.com/agenthof/agenthof/internal/rungateway"
)

// askCfg is an orchestrator that may spawn the classifier and one leaf, with
// both targets present in the registry.
func askCfg() config.Config {
	return config.Config{
		Agents: []config.AgentDef{
			{Name: orchestratorAgent, Endpoint: "https://x", SourceFile: "a/orch.yaml",
				MaySpawn: []config.SpawnTarget{
					{Role: routerRole, Workflow: routerWorkflow},
					{Role: "dev", Workflow: "generic-chat"},
				}},
			{Name: "router", Endpoint: "https://x", SourceFile: "a/router.yaml"},
			{Name: "chat", Description: "a general chat agent", Endpoint: "https://x", SourceFile: "a/chat.yaml"},
		},
		Workflows: []config.WorkflowDef{
			{Name: "ask", SourceFile: "w/ask.yaml", Steps: []config.Step{{Name: "s", Agent: orchestratorAgent}}},
			{Name: routerWorkflow, Description: "classifies a request", SourceFile: "w/router.yaml", Steps: []config.Step{{Name: "s", Agent: "router"}}},
			{Name: "generic-chat", Description: "answers general questions", SourceFile: "w/chat.yaml", Steps: []config.Step{{Name: "s", Agent: "chat"}}},
		},
		Roles: []config.RoleDef{
			{Name: "orchestrator", Workflows: []string{"ask"}, AllowedGroups: []string{"*"}, SourceFile: "r/orch.yaml"},
			{Name: routerRole, Workflows: []string{routerWorkflow}, AllowedGroups: []string{"*"}, SourceFile: "r/router.yaml"},
			{Name: "dev", Workflows: []string{"generic-chat"}, AllowedGroups: []string{"*"}, SourceFile: "r/dev.yaml"},
		},
		Gateway: config.GatewayConfig{Spawn: config.SpawnPolicy{MaxDepth: 2, MaxParallel: 2, MaxTotalSpawns: 4}, SpawnSupervisor: "unix:///run/agenthof-spawn/refspawn.sock"},
	}
}

// answerSpawner is a stub Spawner: it records the input it was given and
// answers with a body stored in the artifact store, as a real child does.
type answerSpawner struct {
	store  *artifact.Store
	answer string
	mu     sync.Mutex
	input  string
	role   string
	wf     string
}

func (s *answerSpawner) Spawn(_ context.Context, role, workflow, input string, _ engine.Binding) (rungateway.SpawnResult, error) {
	s.mu.Lock()
	s.input, s.role, s.wf = input, role, workflow
	s.mu.Unlock()
	sha, prev, err := s.store.Put(s.answer)
	if err != nil {
		return rungateway.SpawnResult{}, err
	}
	return rungateway.SpawnResult{ChildRunID: "r-child", Status: "succeeded", OutputSHA: sha, OutputPreview: prev, Provisioned: true}, nil
}

func newAskFixture(t *testing.T, answer string) (*rungateway.Gateway, *answerSpawner, config.AgentDef, *registry.Registry, *artifact.Store) {
	t.Helper()
	cfg := askCfg()
	reg, errs := registry.Build(cfg)
	if len(errs) > 0 {
		t.Fatalf("registry: %v", errs)
	}
	store, err := artifact.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sp := &answerSpawner{store: store, answer: answer}
	gw := rungateway.New(cfg.Gateway, ".", nil, slog.New(slog.NewTextHandler(io.Discard, nil)), "").WithSpawner(sp)
	orch, ok := reg.Agent(orchestratorAgent)
	if !ok {
		t.Fatal("no orchestrator agent")
	}
	return gw, sp, orch, reg, store
}

// askSpawn wraps a gateway as the orchestrator's spawnFunc for tests, without
// the door counting or fail-closed latch cmdAsk layers on in production.
func askSpawn(gw *rungateway.Gateway, bind engine.Binding, orch config.AgentDef, appendEvent func(engine.Event)) spawnFunc {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	return func(ctx context.Context, role, workflow, input string) (rungateway.SpawnResult, error) {
		return gw.AuthorizeAndSpawn(ctx, bind, orch, role, workflow, input, appendEvent, logger)
	}
}

func classifyFor(t *testing.T, answer, prompt string) (role, wf string, matched bool, sp *answerSpawner) {
	t.Helper()
	gw, sp, orch, reg, store := newAskFixture(t, answer)
	bind := engine.Binding{Role: orchestratorRole, Workflow: askWorkflow, RunID: "r-orch"}
	var events []engine.Event
	spawn := askSpawn(gw, bind, orch, func(e engine.Event) { events = append(events, e) })
	role, wf, matched, err := classify(context.Background(), spawn, projectMenu(orch, reg), prompt, store)
	if err != nil {
		t.Fatalf("classify: %v", err)
	}
	if len(events) != 1 || events[0].Type != "spawn" || events[0].ChildRole != routerRole {
		t.Fatalf("want one parent spawn event for the classifier, got %+v", events)
	}
	return role, wf, matched, sp
}

func TestProjectMenuFromMaySpawn(t *testing.T) {
	_, _, orch, reg, _ := newAskFixture(t, "null")
	got := projectMenu(orch, reg)
	want := []menuEntry{{Role: "dev", Workflow: "generic-chat", Description: "answers general questions"}}
	if len(got) != len(want) || got[0] != want[0] {
		t.Fatalf("menu = %+v, want %+v (the classifier itself is not a menu choice)", got, want)
	}
}

func TestClassifyInputEnvelopeIsFrozenShape(t *testing.T) {
	_, _, _, sp := classifyFor(t, "null", "what is a goroutine?")
	if sp.role != routerRole || sp.wf != routerWorkflow {
		t.Fatalf("spawned %s/%s, want the classifier", sp.role, sp.wf)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal([]byte(sp.input), &top); err != nil {
		t.Fatalf("envelope is not JSON: %v", err)
	}
	if len(top) != 2 {
		t.Fatalf("envelope keys = %v, want exactly menu and utterance", top)
	}
	var utterance string
	if err := json.Unmarshal(top["utterance"], &utterance); err != nil || utterance != "what is a goroutine?" {
		t.Fatalf("utterance = %q (%v)", utterance, err)
	}
	var menu []map[string]string
	if err := json.Unmarshal(top["menu"], &menu); err != nil {
		t.Fatal(err)
	}
	if len(menu) != 1 || len(menu[0]) != 3 ||
		menu[0]["role"] != "dev" || menu[0]["workflow"] != "generic-chat" || menu[0]["description"] != "answers general questions" {
		t.Fatalf("menu = %v", menu)
	}
}

func TestClassifyParsesPickAndNull(t *testing.T) {
	role, wf, matched, _ := classifyFor(t, `{"role":"dev","workflow":"generic-chat"}`, "hi")
	if !matched || role != "dev" || wf != "generic-chat" {
		t.Fatalf("pick = %v %q %q", matched, role, wf)
	}
	_, _, matched, _ = classifyFor(t, "null", "hi")
	if matched {
		t.Fatal("null must be no match")
	}
}

func TestClassifyMalformedAnswerIsAnError(t *testing.T) {
	gw, _, orch, reg, store := newAskFixture(t, `{"role":"dev"}`)
	spawn := askSpawn(gw, engine.Binding{RunID: "r-orch"}, orch, func(engine.Event) {})
	_, _, matched, err := classify(context.Background(), spawn, projectMenu(orch, reg), "hi", store)
	if err == nil || matched {
		t.Fatalf("a pick missing its workflow must be an error, got matched=%v err=%v", matched, err)
	}
}

// stubSpawner returns a fixed outcome, for the fail-closed paths.
type stubSpawner struct {
	res rungateway.SpawnResult
	err error
}

func (s stubSpawner) Spawn(context.Context, string, string, string, engine.Binding) (rungateway.SpawnResult, error) {
	return s.res, s.err
}

func TestClassifyFailsClosed(t *testing.T) {
	missing := "0000000000000000000000000000000000000000000000000000000000000000"
	cases := []struct {
		name string
		sp   stubSpawner
	}{
		{"spawner error", stubSpawner{res: rungateway.SpawnResult{Status: "succeeded", OutputSHA: missing}, err: errors.New("boom")}},
		{"failed status", stubSpawner{res: rungateway.SpawnResult{Status: "failed", Provisioned: true}}},
		{"empty output sha", stubSpawner{res: rungateway.SpawnResult{Status: "succeeded", Provisioned: true}}},
		{"store miss", stubSpawner{res: rungateway.SpawnResult{Status: "succeeded", OutputSHA: missing, Provisioned: true}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, _, orch, reg, store := newAskFixture(t, "null")
			gw := rungateway.New(askCfg().Gateway, ".", nil, slog.New(slog.NewTextHandler(io.Discard, nil)), "").WithSpawner(c.sp)
			spawn := askSpawn(gw, engine.Binding{RunID: "r-orch"}, orch, func(engine.Event) {})
			role, wf, matched, err := classify(context.Background(), spawn, projectMenu(orch, reg), "hi", store)
			if err == nil || matched || role != "" || wf != "" {
				t.Fatalf("want an error and no pick, got %q %q matched=%v err=%v", role, wf, matched, err)
			}
		})
	}
}

// approveDev pre-consents the one pick most fixtures route to; noEvent drops
// the consent events for tests that do not read the ledger.
var approveDev = map[string]bool{"dev/generic-chat": true}

func noEvent(engine.Event) {}

func approveSet(on bool, role, wf string) map[string]bool {
	if !on {
		return nil
	}
	return map[string]bool{role + "/" + wf: true}
}

// pickEnv is a dispatch fixture: stdout and stderr are captured apart.
type pickEnv struct {
	out, msg strings.Builder
	code     int
	sp       *answerSpawner
	store    *artifact.Store
	served   servedLeaf
}

// runPick dispatches a pick against a fixture whose "chat" agent has the given
// grounding. interactive says whether stdin counts as a terminal.
func runPick(t *testing.T, grounding, role, wf string, matched, approved, interactive bool, input, answer string) *pickEnv {
	t.Helper()
	return runPickTools(t, grounding, nil, role, wf, matched, approved, interactive, input, answer)
}

// runPickTools is runPick with tool grants on the "chat" agent.
func runPickTools(t *testing.T, grounding string, tools []config.ToolGrant, role, wf string, matched, approved, interactive bool, input, answer string) *pickEnv {
	t.Helper()
	cfg := askCfg()
	if len(tools) > 0 {
		cfg.Gateway.Tools = map[string]config.ToolResource{
			"memory": {Kind: "mcp", URL: "https://mcp.example.com/", CredentialSource: "static_env", TokenEnv: "T",
				ReadOnlyTools: []string{"memory_search"}},
		}
	}
	for i := range cfg.Agents {
		if cfg.Agents[i].Name == "chat" {
			cfg.Agents[i].Grounding = grounding
			cfg.Agents[i].Tools = tools
		}
	}
	reg, errs := registry.Build(cfg)
	if len(errs) > 0 {
		t.Fatalf("registry: %v", errs)
	}
	store, err := artifact.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	e := &pickEnv{sp: &answerSpawner{store: store, answer: answer}, store: store}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	orch, _ := reg.Agent(orchestratorAgent)
	gw := rungateway.New(cfg.Gateway, ".", nil, logger, "").WithSpawner(e.sp)
	menu := projectMenu(orch, reg)
	_, _, e.code = dispatchPick(context.Background(), pickRun{
		spawn: askSpawn(gw, engine.Binding{RunID: "r-orch"}, orch, func(engine.Event) {}),
		reg:   reg, menu: menu, admitted: menu,
		prompt: "hello", store: store, approve: approveSet(approved, role, wf), appendEvent: noEvent, interactive: interactive,
		in: strings.NewReader(input), out: &e.out, msg: &e.msg, runID: "r-orch",
		logger: logger, served: &e.served,
	}, role, wf, matched)
	return e
}

func TestGateConfirmsGenerated(t *testing.T) {
	e := runPick(t, "generated", "dev", "generic-chat", true, false, true, "y\n", "the answer")
	if e.code != 0 || e.sp.role != "dev" || strings.TrimSpace(e.out.String()) != "the answer" {
		t.Fatalf("y must proceed: code=%d role=%q out=%q", e.code, e.sp.role, e.out.String())
	}
	e = runPick(t, "generated", "dev", "generic-chat", true, false, true, "n\n", "the answer")
	if e.code == 0 || e.sp.role != "" || e.out.Len() != 0 {
		t.Fatalf("n must abort with nothing spawned: code=%d role=%q out=%q", e.code, e.sp.role, e.out.String())
	}
}

func TestGateAutoRunsGrounded(t *testing.T) {
	e := runPick(t, "grounded", "dev", "generic-chat", true, false, true, "", "grounded answer")
	if e.code != 0 || e.sp.role != "dev" || strings.Contains(e.msg.String(), "[y/N]") || strings.TrimSpace(e.out.String()) != "grounded answer" {
		t.Fatalf("grounded must run without a prompt: code=%d msg=%q out=%q", e.code, e.msg.String(), e.out.String())
	}
}

func TestApproveSkipsPrompt(t *testing.T) {
	e := runPick(t, "generated", "dev", "generic-chat", true, true, false, "", "yes answer")
	if e.code != 0 || e.sp.role != "dev" || strings.Contains(e.msg.String(), "[y/N]") {
		t.Fatalf("--approve must proceed without asking: code=%d msg=%q", e.code, e.msg.String())
	}
}

func TestNonInteractiveWithoutApproveRefuses(t *testing.T) {
	// A non-terminal stdin is never read as consent, even when it says "y".
	for _, input := range []string{"", "y\n"} {
		e := runPick(t, "", "dev", "generic-chat", true, false, false, input, "x")
		if e.code == 0 || e.sp.role != "" || !strings.Contains(e.msg.String(), "--approve") || e.out.Len() != 0 {
			t.Fatalf("non-terminal without --approve must refuse (input %q): code=%d role=%q msg=%q", input, e.code, e.sp.role, e.msg.String())
		}
	}
	// A terminal that yields nothing is a refusal too, not a hang.
	e := runPick(t, "", "dev", "generic-chat", true, false, true, "", "x")
	if e.code == 0 || e.sp.role != "" || !strings.Contains(e.msg.String(), "--approve") {
		t.Fatalf("empty terminal input must refuse: code=%d msg=%q", e.code, e.msg.String())
	}
}

func TestConfirmCancelledByContext(t *testing.T) {
	pr, pw := io.Pipe()
	defer func() { _ = pw.Close() }()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	var ok bool
	var err error
	go func() {
		ok, err = confirm(ctx, io.Discard, pr, "run?", "this answer is not grounded")
		close(done)
	}()
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("confirm stayed blocked after cancellation")
	}
	if ok || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled prompt must decline with the context error, got ok=%v err=%v", ok, err)
	}
}

func TestAnswerReadFromStoreBySHA(t *testing.T) {
	store, err := artifact.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := askCfg()
	// The spawner points at a known body while a decoy sits under another digest.
	e := &pickEnv{}
	reg, _ := registry.Build(cfg)
	orch, _ := reg.Agent(orchestratorAgent)
	known, _, err := store.Put("the known answer")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.Put("a decoy body"); err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	sp := stubSpawner{res: rungateway.SpawnResult{Status: "succeeded", OutputSHA: known, Provisioned: true}}
	gw := rungateway.New(cfg.Gateway, ".", nil, logger, "").WithSpawner(sp)
	menu := projectMenu(orch, reg)
	_, _, code := dispatchPick(context.Background(), pickRun{
		spawn: askSpawn(gw, engine.Binding{RunID: "r-orch"}, orch, func(engine.Event) {}),
		reg:   reg, menu: menu, admitted: menu,
		prompt: "hello", store: store, approve: approveDev, appendEvent: noEvent, in: strings.NewReader(""), out: &e.out, msg: &e.msg,
		runID: "r-orch", logger: logger,
	}, "dev", "generic-chat", true)
	if code != 0 || e.out.String() != "the known answer\n" {
		t.Fatalf("printed answer must be exactly the body under the returned digest: code=%d out=%q", code, e.out.String())
	}
}

func TestPickOutsideMaySpawnRefused(t *testing.T) {
	for _, p := range [][2]string{{routerRole, routerWorkflow}, {"dev", "nope"}, {"other", "generic-chat"}} {
		e := runPick(t, "grounded", p[0], p[1], true, true, false, "", "x")
		m := e.msg.String()
		if e.sp.role != "" || !strings.Contains(m, "Here is what I can do") || !strings.Contains(m, "dev/generic-chat") || strings.Contains(m, routerRole+"/") || e.code != 0 || e.out.Len() != 0 {
			t.Fatalf("pick %v must list the menu and spawn nothing: code=%d role=%q msg=%q", p, e.code, e.sp.role, m)
		}
	}
	e := runPick(t, "grounded", "", "", false, true, false, "", "x")
	if e.sp.role != "" || !strings.Contains(e.msg.String(), "Here is what I can do") {
		t.Fatalf("no match must list the menu: %q", e.msg.String())
	}
}

func TestFailedSpawnNeverPrintsBody(t *testing.T) {
	cases := map[string]func(sha string) stubSpawner{
		"failed status with a stored answer": func(sha string) stubSpawner {
			return stubSpawner{res: rungateway.SpawnResult{Status: "failed", Reason: "boom", OutputSHA: sha, Provisioned: true}}
		},
		"spawner error with a stored answer": func(sha string) stubSpawner {
			return stubSpawner{res: rungateway.SpawnResult{Status: "succeeded", OutputSHA: sha}, err: errors.New("boom")}
		},
	}
	for name, mk := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := askCfg()
			reg, _ := registry.Build(cfg)
			orch, _ := reg.Agent(orchestratorAgent)
			st, err := artifact.NewStore(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			sha, _, err := st.Put("SECRET BODY")
			if err != nil {
				t.Fatal(err)
			}
			e := &pickEnv{}
			logger := slog.New(slog.NewTextHandler(io.Discard, nil))
			gw := rungateway.New(cfg.Gateway, ".", nil, logger, "").WithSpawner(mk(sha))
			menu := projectMenu(orch, reg)
			_, _, code := dispatchPick(context.Background(), pickRun{
				spawn: askSpawn(gw, engine.Binding{RunID: "r-orch"}, orch, func(engine.Event) {}),
				reg:   reg, menu: menu, admitted: menu,
				prompt: "hello", store: st, approve: approveDev, appendEvent: noEvent, in: strings.NewReader(""), out: &e.out, msg: &e.msg,
				runID: "r-orch", logger: logger,
			}, "dev", "generic-chat", true)
			if code != 1 || strings.Contains(e.out.String()+e.msg.String(), "SECRET BODY") {
				t.Fatalf("a failed spawn must exit 1 and print no body: code=%d out=%q msg=%q", code, e.out.String(), e.msg.String())
			}
		})
	}
}

func TestEmptyOrMissingAnswer(t *testing.T) {
	missing := "0000000000000000000000000000000000000000000000000000000000000000"
	cases := map[string]struct {
		body string // stored and returned when non-empty
		res  rungateway.SpawnResult
		want string
	}{
		"empty sha":  {res: rungateway.SpawnResult{Status: "succeeded", Provisioned: true}, want: "no answer"},
		"store miss": {res: rungateway.SpawnResult{Status: "succeeded", OutputSHA: missing, Provisioned: true}, want: "missing from the artifact store"},
		"empty body": {body: "  \n", want: "empty answer"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := askCfg()
			reg, _ := registry.Build(cfg)
			orch, _ := reg.Agent(orchestratorAgent)
			st, err := artifact.NewStore(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			res := c.res
			if c.body != "" {
				sha, _, err := st.Put(c.body)
				if err != nil {
					t.Fatal(err)
				}
				res = rungateway.SpawnResult{Status: "succeeded", OutputSHA: sha, Provisioned: true}
			}
			e := &pickEnv{}
			logger := slog.New(slog.NewTextHandler(io.Discard, nil))
			gw := rungateway.New(cfg.Gateway, ".", nil, logger, "").WithSpawner(stubSpawner{res: res})
			menu := projectMenu(orch, reg)
			_, _, code := dispatchPick(context.Background(), pickRun{
				spawn: askSpawn(gw, engine.Binding{RunID: "r-orch"}, orch, func(engine.Event) {}),
				reg:   reg, menu: menu, admitted: menu,
				prompt: "hello", store: st, approve: approveDev, appendEvent: noEvent, in: strings.NewReader(""), out: &e.out, msg: &e.msg,
				runID: "r-orch", logger: logger,
			}, "dev", "generic-chat", true)
			if code != 1 || !strings.Contains(e.msg.String(), c.want) || e.out.Len() != 0 {
				t.Fatalf("want exit 1 and %q, got code=%d msg=%q out=%q", c.want, code, e.msg.String(), e.out.String())
			}
		})
	}
}

var memoryTools = map[string]config.ToolResource{
	"memory": {Kind: "mcp", URL: "https://mcp.example.com/", CredentialSource: "static_env", TokenEnv: "T", ReadOnlyTools: []string{"memory_search"}},
}

func TestDecideConfirm(t *testing.T) {
	rw := []config.ToolGrant{{Resource: "memory", Tools: []string{"memory_upsert"}, Mode: "read-write"}}
	// build makes a registry from agents and workflows; each workflow "n" is
	// owned by a role "r-n".
	build := func(t *testing.T, agents []config.AgentDef, wfs []config.WorkflowDef) *registry.Registry {
		t.Helper()
		cfg := config.Config{Gateway: config.GatewayConfig{
			Spawn:           config.SpawnPolicy{MaxDepth: 4, MaxParallel: 2, MaxTotalSpawns: 8},
			SpawnSupervisor: "unix:///run/agenthof-spawn/refspawn.sock",
			Tools:           memoryTools,
		}}
		for _, a := range agents {
			a.Endpoint, a.SourceFile = "https://x", "a/"+a.Name+".yaml"
			cfg.Agents = append(cfg.Agents, a)
		}
		for _, w := range wfs {
			w.SourceFile = "w/" + w.Name + ".yaml"
			cfg.Workflows = append(cfg.Workflows, w)
			cfg.Roles = append(cfg.Roles, config.RoleDef{Name: "r-" + w.Name, Workflows: []string{w.Name}, AllowedGroups: []string{"*"}, SourceFile: "r/" + w.Name + ".yaml"})
		}
		reg, errs := registry.Build(cfg)
		if len(errs) > 0 {
			t.Fatalf("registry: %v", errs)
		}
		return reg
	}
	wf := func(name, agent string) config.WorkflowDef {
		return config.WorkflowDef{Name: name, Steps: []config.Step{{Name: "s", Agent: agent}}}
	}
	ex := config.ExecConfig{Runtime: "refexec", URL: "unix:///run/agenthof-exec/refexec.sock", Timeout: 30 * time.Second, Allow: []config.ExecEntry{{Exe: "cat"}}}
	tgt := func(n string) config.SpawnTarget { return config.SpawnTarget{Role: "r-" + n, Workflow: n} }
	leafWF := wf("leaf", "lead")

	cases := []struct {
		name   string
		agents []config.AgentDef
		wfs    []config.WorkflowDef
		want   confirmDecision
	}{
		{"leaf-own grounded", []config.AgentDef{{Name: "lead", Grounding: "grounded"}}, []config.WorkflowDef{leafWF}, confirmDecision{}},
		{"leaf-own ungrounded", []config.AgentDef{{Name: "lead"}}, []config.WorkflowDef{leafWF}, confirmDecision{confirm: true, reason: reasonGrounding}},
		{"leaf-own write", []config.AgentDef{{Name: "lead", Grounding: "grounded", Tools: rw}}, []config.WorkflowDef{leafWF}, confirmDecision{confirm: true, reason: reasonWrite}},
		{"second step ungrounded",
			[]config.AgentDef{{Name: "lead", Grounding: "grounded"}, {Name: "g2"}},
			[]config.WorkflowDef{{Name: "leaf", Steps: []config.Step{{Name: "a", Agent: "lead"}, {Name: "b", Agent: "g2"}}}},
			confirmDecision{confirm: true, reason: reasonGrounding}},
		{"spawned ungrounded child",
			[]config.AgentDef{{Name: "lead", Grounding: "grounded", MaySpawn: []config.SpawnTarget{tgt("kid")}}, {Name: "kid"}},
			[]config.WorkflowDef{leafWF, wf("kid", "kid")},
			confirmDecision{confirm: true, reason: reasonGrounding, viaSpawn: true, role: "r-kid", workflow: "kid"}},
		{"spawned writing child",
			[]config.AgentDef{{Name: "lead", Grounding: "grounded", MaySpawn: []config.SpawnTarget{tgt("kid")}}, {Name: "kid", Grounding: "grounded", Tools: rw}},
			[]config.WorkflowDef{leafWF, wf("kid", "kid")},
			confirmDecision{confirm: true, reason: reasonWrite, viaSpawn: true, role: "r-kid", workflow: "kid"}},
		{"transitive writer names the first hop",
			[]config.AgentDef{{Name: "lead", Grounding: "grounded", MaySpawn: []config.SpawnTarget{tgt("mid")}}, {Name: "mid", Grounding: "grounded", MaySpawn: []config.SpawnTarget{tgt("deep")}}, {Name: "deep", Grounding: "grounded", Tools: rw}},
			[]config.WorkflowDef{leafWF, wf("mid", "mid"), wf("deep", "deep")},
			confirmDecision{confirm: true, reason: reasonWrite, viaSpawn: true, role: "r-mid", workflow: "mid"}},
		{"grounded-only cycle",
			[]config.AgentDef{{Name: "lead", Grounding: "grounded", MaySpawn: []config.SpawnTarget{tgt("leaf")}}},
			[]config.WorkflowDef{leafWF}, confirmDecision{}},
		{"leaf-own exec", []config.AgentDef{{Name: "lead", Grounding: "grounded", Exec: ex}}, []config.WorkflowDef{leafWF}, confirmDecision{confirm: true, reason: reasonExec}},
		{"spawned exec child",
			[]config.AgentDef{{Name: "lead", Grounding: "grounded", MaySpawn: []config.SpawnTarget{tgt("kid")}}, {Name: "kid", Grounding: "grounded", Exec: ex}},
			[]config.WorkflowDef{leafWF, wf("kid", "kid")},
			confirmDecision{confirm: true, reason: reasonExec, viaSpawn: true, role: "r-kid", workflow: "kid"}},
		{"write outranks exec on one agent", []config.AgentDef{{Name: "lead", Grounding: "grounded", Tools: rw, Exec: ex}}, []config.WorkflowDef{leafWF}, confirmDecision{confirm: true, reason: reasonWrite}},
		{"exec outranks ungrounded on one agent", []config.AgentDef{{Name: "lead", Exec: ex}}, []config.WorkflowDef{leafWF}, confirmDecision{confirm: true, reason: reasonExec}},
		{"write child outranks leaf-own exec",
			[]config.AgentDef{{Name: "lead", Grounding: "grounded", Exec: ex, MaySpawn: []config.SpawnTarget{tgt("kid")}}, {Name: "kid", Grounding: "grounded", Tools: rw}},
			[]config.WorkflowDef{leafWF, wf("kid", "kid")},
			confirmDecision{confirm: true, reason: reasonWrite, viaSpawn: true, role: "r-kid", workflow: "kid"}},
		{"exec child outranks leaf-own grounding",
			[]config.AgentDef{{Name: "lead", MaySpawn: []config.SpawnTarget{tgt("kid")}}, {Name: "kid", Grounding: "grounded", Exec: ex}},
			[]config.WorkflowDef{leafWF, wf("kid", "kid")},
			confirmDecision{confirm: true, reason: reasonExec, viaSpawn: true, role: "r-kid", workflow: "kid"}},
		{"leaf-own exec outranks ungrounded child",
			[]config.AgentDef{{Name: "lead", Grounding: "grounded", Exec: ex, MaySpawn: []config.SpawnTarget{tgt("kid")}}, {Name: "kid"}},
			[]config.WorkflowDef{leafWF, wf("kid", "kid")},
			confirmDecision{confirm: true, reason: reasonExec}},
		{"write outranks leaf-own grounding",
			[]config.AgentDef{{Name: "lead", MaySpawn: []config.SpawnTarget{tgt("kid")}}, {Name: "kid", Grounding: "grounded", Tools: rw}},
			[]config.WorkflowDef{leafWF, wf("kid", "kid")},
			confirmDecision{confirm: true, reason: reasonWrite, viaSpawn: true, role: "r-kid", workflow: "kid"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := decideConfirm(build(t, c.agents, c.wfs), "leaf"); got != c.want {
				t.Fatalf("got %+v, want %+v", got, c.want)
			}
		})
	}

	// A diamond: the writer is reachable directly and through another child.
	// The direct hop is named whatever order the leaf lists its targets in.
	for _, order := range [][]string{{"wa", "ww"}, {"ww", "wa"}} {
		var spawns []config.SpawnTarget
		for _, n := range order {
			spawns = append(spawns, tgt(n))
		}
		reg := build(t,
			[]config.AgentDef{
				{Name: "lead", Grounding: "grounded", MaySpawn: spawns},
				{Name: "wa", Grounding: "grounded", MaySpawn: []config.SpawnTarget{tgt("ww")}},
				{Name: "ww", Grounding: "grounded", Tools: rw},
			},
			[]config.WorkflowDef{leafWF, wf("wa", "wa"), wf("ww", "ww")})
		want := confirmDecision{confirm: true, reason: reasonWrite, viaSpawn: true, role: "r-ww", workflow: "ww"}
		if got := decideConfirm(reg, "leaf"); got != want {
			t.Fatalf("diamond %v: got %+v, want %+v", order, got, want)
		}
	}

	// The same diamond with an exec agent: the direct hop is named in both orders.
	for _, order := range [][]string{{"ea", "ee"}, {"ee", "ea"}} {
		var spawns []config.SpawnTarget
		for _, n := range order {
			spawns = append(spawns, tgt(n))
		}
		reg := build(t,
			[]config.AgentDef{
				{Name: "lead", Grounding: "grounded", MaySpawn: spawns},
				{Name: "ea", Grounding: "grounded", MaySpawn: []config.SpawnTarget{tgt("ee")}},
				{Name: "ee", Grounding: "grounded", Exec: ex},
			},
			[]config.WorkflowDef{leafWF, wf("ea", "ea"), wf("ee", "ee")})
		want := confirmDecision{confirm: true, reason: reasonExec, viaSpawn: true, role: "r-ee", workflow: "ee"}
		if got := decideConfirm(reg, "leaf"); got != want {
			t.Fatalf("exec diamond %v: got %+v, want %+v", order, got, want)
		}
	}

	// An unknown workflow fails closed. (A dangling spawn target or step agent
	// is rejected by registry.Build, so the walk's own fail-closed branches for
	// them are defensive and cannot be reached through a built registry.)
	reg := build(t, []config.AgentDef{{Name: "lead", Grounding: "grounded"}}, []config.WorkflowDef{leafWF})
	if got := decideConfirm(reg, "no-such-workflow"); got != (confirmDecision{confirm: true, reason: reasonGrounding}) {
		t.Fatalf("unknown workflow must need confirmation: %+v", got)
	}
}

// runSpawnPick dispatches dev/generic-chat, whose agent "chat" is grounded and
// read-only but may spawn the agent kid through kidrole/kid-wf.
func runSpawnPick(t *testing.T, kid config.AgentDef, interactive bool, input string) *pickEnv {
	t.Helper()
	cfg := askCfg()
	for i := range cfg.Agents {
		if cfg.Agents[i].Name == "chat" {
			cfg.Agents[i].Grounding = "grounded"
			cfg.Agents[i].MaySpawn = []config.SpawnTarget{{Role: "kidrole", Workflow: "kid-wf"}}
		}
	}
	kid.Name, kid.Endpoint, kid.SourceFile = "kid", "https://x", "a/kid.yaml"
	cfg.Agents = append(cfg.Agents, kid)
	cfg.Workflows = append(cfg.Workflows, config.WorkflowDef{Name: "kid-wf", SourceFile: "w/kid.yaml", Steps: []config.Step{{Name: "s", Agent: "kid"}}})
	cfg.Roles = append(cfg.Roles, config.RoleDef{Name: "kidrole", Workflows: []string{"kid-wf"}, AllowedGroups: []string{"*"}, SourceFile: "r/kid.yaml"})
	cfg.Gateway.Tools = memoryTools
	reg, errs := registry.Build(cfg)
	if len(errs) > 0 {
		t.Fatalf("registry: %v", errs)
	}
	store, err := artifact.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	e := &pickEnv{sp: &answerSpawner{store: store, answer: "x"}, store: store}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	orch, _ := reg.Agent(orchestratorAgent)
	gw := rungateway.New(cfg.Gateway, ".", nil, logger, "").WithSpawner(e.sp)
	menu := projectMenu(orch, reg)
	_, _, e.code = dispatchPick(context.Background(), pickRun{
		spawn: askSpawn(gw, engine.Binding{RunID: "r-orch"}, orch, func(engine.Event) {}),
		reg:   reg, menu: menu, admitted: menu,
		prompt: "hello", store: store, appendEvent: noEvent, interactive: interactive,
		in: strings.NewReader(input), out: &e.out, msg: &e.msg, runID: "r-orch",
		logger: logger, served: &e.served,
	}, "dev", "generic-chat", true)
	return e
}

func TestConfirmNamesSpawnedChild(t *testing.T) {
	writer := config.AgentDef{Grounding: "grounded", Tools: []config.ToolGrant{{Resource: "memory", Tools: []string{"memory_upsert"}, Mode: "read-write"}}}
	for _, c := range []struct {
		name string
		kid  config.AgentDef
		want string
	}{
		{"write", writer, "write to your store"},
		{"grounding", config.AgentDef{}, "ungrounded answer"},
	} {
		t.Run(c.name+" interactive", func(t *testing.T) {
			e := runSpawnPick(t, c.kid, true, "n\n")
			m := e.msg.String()
			if e.code != 1 || e.sp.role != "" || !strings.Contains(m, "can spawn kidrole/kid-wf") || !strings.Contains(m, c.want) || !strings.Contains(m, "not run") {
				t.Fatalf("declined prompt must name the child and reason: code=%d spawned=%q msg=%q", e.code, e.sp.role, m)
			}
		})
		t.Run(c.name+" non-interactive", func(t *testing.T) {
			e := runSpawnPick(t, c.kid, false, "")
			m := e.msg.String()
			if e.code != 1 || e.sp.role != "" || e.out.Len() != 0 || !strings.Contains(m, "can spawn kidrole/kid-wf") || !strings.Contains(m, c.want) || !strings.Contains(m, "re-run with --approve") {
				t.Fatalf("non-terminal refusal must name the child and reason: code=%d msg=%q out=%q", e.code, m, e.out.String())
			}
		})
	}
}

func TestConfirmSpawnPickProceedsOnYes(t *testing.T) {
	e := runSpawnPick(t, config.AgentDef{}, true, "y\n")
	if e.code != 0 || e.sp.role != "dev" {
		t.Fatalf("an accepted via-spawn pick must run the leaf: code=%d spawned=%q msg=%q", e.code, e.sp.role, e.msg.String())
	}
}

func TestConfirmSpawnClosedInputNamesTheReason(t *testing.T) {
	writer := config.AgentDef{Grounding: "grounded", Tools: []config.ToolGrant{{Resource: "memory", Tools: []string{"memory_upsert"}, Mode: "read-write"}}}
	for _, c := range []struct {
		name string
		kid  config.AgentDef
		want string
	}{
		{"write", writer, "no confirmation available: this run can spawn an agent that writes to your store, which cannot be undone, so it needs --approve"},
		{"grounding", config.AgentDef{}, "no confirmation available: this run can spawn an agent whose answer is not grounded, so it needs --approve"},
	} {
		e := runSpawnPick(t, c.kid, true, "")
		if e.code == 0 || e.sp.role != "" || !strings.Contains(e.msg.String(), c.want) {
			t.Fatalf("%s: closed input must refuse with the via-spawn reason: code=%d spawned=%q msg=%q", c.name, e.code, e.sp.role, e.msg.String())
		}
	}
}

const execWhy = "can run allowlisted commands through its exec runtime"

func TestConfirmExecWording(t *testing.T) {
	ex := config.ExecConfig{Runtime: "refexec", URL: "unix:///run/agenthof-exec/refexec.sock", Timeout: 30 * time.Second, Allow: []config.ExecEntry{{Exe: "cat"}}}
	kid := config.AgentDef{Grounding: "grounded", Exec: ex}

	// reachable child, interactive, declined
	e := runSpawnPick(t, kid, true, "n\n")
	m := e.msg.String()
	if e.code != 1 || e.sp.role != "" || !strings.Contains(m, "can spawn kidrole/kid-wf") || !strings.Contains(m, execWhy) || !strings.Contains(m, "not run") {
		t.Fatalf("declined exec child prompt: code=%d spawned=%q msg=%q", e.code, e.sp.role, m)
	}
	// reachable child, non-interactive
	e = runSpawnPick(t, kid, false, "")
	m = e.msg.String()
	if e.code != 1 || e.out.Len() != 0 || !strings.Contains(m, "can spawn kidrole/kid-wf") || !strings.Contains(m, execWhy) || !strings.Contains(m, "re-run with --approve") {
		t.Fatalf("non-terminal exec child refusal: code=%d msg=%q", e.code, m)
	}
	// reachable child, closed input
	e = runSpawnPick(t, kid, true, "")
	if e.code == 0 || e.sp.role != "" || !strings.Contains(e.msg.String(), "no confirmation available: this run can spawn an agent that "+execWhy+", so it needs --approve") {
		t.Fatalf("closed-input exec child: code=%d msg=%q", e.code, e.msg.String())
	}

	// leaf-own: the leaf agent "chat" itself declares exec.
	leafOwn := func(interactive bool, input string) *pickEnv {
		cfg := askCfg()
		for i := range cfg.Agents {
			if cfg.Agents[i].Name == "chat" {
				cfg.Agents[i].Grounding = "grounded"
				cfg.Agents[i].Exec = ex
			}
		}
		reg, errs := registry.Build(cfg)
		if len(errs) > 0 {
			t.Fatalf("registry: %v", errs)
		}
		store, err := artifact.NewStore(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		e := &pickEnv{sp: &answerSpawner{store: store, answer: "x"}, store: store}
		logger := slog.New(slog.NewTextHandler(io.Discard, nil))
		orch, _ := reg.Agent(orchestratorAgent)
		gw := rungateway.New(cfg.Gateway, ".", nil, logger, "").WithSpawner(e.sp)
		menu := projectMenu(orch, reg)
		_, _, e.code = dispatchPick(context.Background(), pickRun{
			spawn: askSpawn(gw, engine.Binding{RunID: "r-orch"}, orch, func(engine.Event) {}),
			reg:   reg, menu: menu, admitted: menu,
			prompt: "hello", store: store, appendEvent: noEvent, interactive: interactive,
			in: strings.NewReader(input), out: &e.out, msg: &e.msg, runID: "r-orch",
			logger: logger, served: &e.served,
		}, "dev", "generic-chat", true)
		return e
	}
	e = leafOwn(true, "n\n")
	if e.code == 0 || e.sp.role != "" || !strings.Contains(e.msg.String(), "Run dev/generic-chat? It "+execWhy+".") {
		t.Fatalf("leaf-own exec prompt: code=%d spawned=%q msg=%q", e.code, e.sp.role, e.msg.String())
	}
	e = leafOwn(false, "")
	if e.code != 1 || e.sp.role != "" || e.out.Len() != 0 || !strings.Contains(e.msg.String(), "dev/generic-chat "+execWhy+" and there is no terminal to confirm on; re-run with --approve") {
		t.Fatalf("leaf-own exec non-interactive: code=%d msg=%q out=%q", e.code, e.msg.String(), e.out.String())
	}
	e = leafOwn(true, "")
	if e.code == 0 || e.sp.role != "" || !strings.Contains(e.msg.String(), "no confirmation available: this run "+execWhy+", so it needs --approve") {
		t.Fatalf("leaf-own exec closed input: code=%d spawned=%q msg=%q", e.code, e.sp.role, e.msg.String())
	}
}

func TestConfirmLeafOwnWordingUnchanged(t *testing.T) {
	e0 := runPick(t, "generated", "dev", "generic-chat", true, false, false, "", "x")
	if !strings.Contains(e0.msg.String(), "dev/generic-chat is not grounded and there is no terminal to confirm on; re-run with --approve") {
		t.Fatalf("leaf-own non-interactive grounding sentence changed: %q", e0.msg.String())
	}
	wtools := []config.ToolGrant{{Resource: "memory", Tools: []string{"memory_upsert"}, Mode: "read-write"}}
	e0 = runPickTools(t, "grounded", wtools, "dev", "generic-chat", true, false, false, "", "x")
	if !strings.Contains(e0.msg.String(), "dev/generic-chat will write to your store (this cannot be undone) and there is no terminal to confirm on; re-run with --approve") {
		t.Fatalf("leaf-own non-interactive write sentence changed: %q", e0.msg.String())
	}
	e := runPick(t, "generated", "dev", "generic-chat", true, false, true, "n\n", "x")
	if !strings.Contains(e.msg.String(), "Run dev/generic-chat? Its answer is not grounded.") {
		t.Fatalf("leaf-own grounding prompt changed: %q", e.msg.String())
	}
	tools := []config.ToolGrant{{Resource: "memory", Tools: []string{"memory_upsert"}, Mode: "read-write"}}
	e = runPickTools(t, "grounded", tools, "dev", "generic-chat", true, false, true, "n\n", "x")
	if !strings.Contains(e.msg.String(), "Run dev/generic-chat? It will write to your store; this cannot be undone.") {
		t.Fatalf("leaf-own write prompt changed: %q", e.msg.String())
	}
}

// Door events as the leaf's doors record them, for the fixtures below. The
// leaf agent is "chat".
func chatCall(status string) engine.Event {
	return engine.Event{Type: "model_call", Agent: "chat", CallKind: "chat", Status: status, Model: "m"}
}

func embedCall(status string) engine.Event {
	return engine.Event{Type: "model_call", Agent: "chat", CallKind: "embeddings", Status: status, Model: "e"}
}

// toolCall records a leaf tool call carrying its operator-declared tool_class,
// as the gateway stamps it: on "memory", memory_search is read-only and
// anything else is a write.
func toolCall(tool, status string) engine.Event {
	class := "write"
	if tool == "memory_search" {
		class = "read_only"
	}
	return engine.Event{Type: "tool_call", Agent: "chat", Tool: tool, ToolClass: class, Status: status, ResourcesTouched: []string{"memory"}}
}

// receiptLedgers writes the ledgers of an answered ask run with a plain chat
// leaf (one succeeded chat call), the leaf stamped with the given grounding.
// It returns the log dir.
func receiptLedgers(t *testing.T, grounding string) string {
	t.Helper()
	return receiptLedgersAs(t, identity.Invoker{Subject: "dana@example.com", Method: "asserted"}, grounding)
}

func receiptLedgersAs(t *testing.T, inv identity.Invoker, grounding string) string {
	t.Helper()
	return receiptLedgersWith(t, inv, grounding, []engine.Event{chatCall("succeeded")})
}

// receiptLedgersWith writes an orchestrator ledger whose parent spawn events
// carry each child's containment tier, the classifier's child ledger (one
// succeeded chat call of its own — which must never count as the leaf's), and
// the leaf's child ledger with the given door events. The leaf's step_started
// records the operator-declared grounding as the engine does (empty → "none").
// It returns the log dir.
func receiptLedgersWith(t *testing.T, inv identity.Invoker, grounding string, leafDoors []engine.Event) string {
	t.Helper()
	dir := t.TempDir()
	write := func(runID string, evs []engine.Event) {
		l, err := engine.OpenLog(dir, runID)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = l.Close() }()
		for _, e := range evs {
			e.Time = time.Now().UTC()
			if err := l.Append(e); err != nil {
				t.Fatal(err)
			}
		}
	}
	groundingToken := grounding
	if groundingToken == "" {
		groundingToken = "none"
	}
	orch := engine.Binding{Invoker: inv, Role: orchestratorRole, Workflow: askWorkflow, RunID: "r-orch"}
	router := engine.Binding{Invoker: inv, Role: routerRole, Workflow: routerWorkflow, RunID: "r-router", ParentRunID: "r-orch", Depth: 1}
	child := engine.Binding{Invoker: inv, Role: "dev", Workflow: "generic-chat", RunID: "r-leaf", ParentRunID: "r-orch", Depth: 1}
	// Every ledger carries the step-window shape a real run writes (the
	// orchestrator's own from runOrchestration), so every door event sits
	// inside a step and the receipt reports completeness, not a gap.
	one, two, n := 1, 2, len(leafDoors)
	write("r-orch", []engine.Event{
		{Type: "workflow_started", Binding: orch, DoorAccounting: engine.DoorAccountingAdmission},
		{Type: "step_started", Binding: orch, Step: orchestrateStep, Agent: orchestratorAgent},
		{Type: "spawn", Binding: orch, ChildRunID: "r-router", ChildRole: routerRole, ChildWorkflow: routerWorkflow, Depth: 1,
			ChildConfiner: "podman", ChildConfinerOpts: []string{"userns"}},
		{Type: "spawn", Binding: orch, Status: "succeeded", ChildRunID: "r-leaf", ChildRole: "dev", ChildWorkflow: "generic-chat", Depth: 1,
			OutputSHA: "0a1b", ChildConfiner: "podman", ChildConfinerOpts: []string{"userns"}},
		{Type: "step_succeeded", Binding: orch, Step: orchestrateStep, DoorCalls: &two},
		{Type: "workflow_finished", Binding: orch, Status: "succeeded"},
	})
	write("r-router", []engine.Event{
		{Type: "workflow_started", Binding: router, DoorAccounting: engine.DoorAccountingAdmission},
		{Type: "step_started", Binding: router, Step: "s", Agent: routerRole},
		{Type: "model_call", Binding: router, Agent: routerRole, CallKind: "chat", Status: "succeeded", Model: "m"},
		{Type: "step_succeeded", Binding: router, Step: "s", DoorCalls: &one},
		{Type: "workflow_finished", Binding: router, Status: "succeeded"},
	})
	leaf := []engine.Event{
		{Type: "workflow_started", Binding: child, DoorAccounting: engine.DoorAccountingAdmission},
		{Type: "step_started", Binding: child, Step: "s", Agent: "chat", DeclaredGrounding: groundingToken},
	}
	for _, d := range leafDoors {
		d.Binding = child
		leaf = append(leaf, d)
	}
	leaf = append(leaf,
		engine.Event{Type: "step_succeeded", Binding: child, Step: "s", DoorCalls: &n},
		engine.Event{Type: "workflow_finished", Binding: child, Status: "succeeded"})
	write("r-leaf", leaf)
	return dir
}

func receiptFor(t *testing.T, grounding string) string {
	t.Helper()
	var b strings.Builder
	renderReceipt(&b, receiptLedgers(t, grounding), "r-orch")
	return b.String()
}

// receiptWith renders the receipt of a leaf stamped grounding whose ledger
// recorded doors, split at the agent-asserted heading.
func receiptWith(t *testing.T, grounding string, doors ...engine.Event) (enforced, asserted string) {
	t.Helper()
	var b strings.Builder
	dir := receiptLedgersWith(t, identity.Invoker{Subject: "dana@example.com", Method: "asserted"}, grounding, doors)
	renderReceipt(&b, dir, "r-orch")
	enforced, asserted, ok := strings.Cut(b.String(), "agent-asserted (")
	if !ok {
		t.Fatalf("no agent-asserted section:\n%s", b.String())
	}
	return enforced, asserted
}

// leafBlock returns the answering leaf's own lines of the enforced section:
// its "run r-leaf:" line and the indented facts under it, and nothing of any
// other run's (the classifier's block prints the same kinds of line).
func leafBlock(t *testing.T, enforced string) string {
	t.Helper()
	var b strings.Builder
	in := false
	for _, l := range strings.Split(enforced, "\n") {
		switch {
		case strings.Contains(l, " run r-leaf: "):
			in = true
		case in && !strings.HasPrefix(l, "    "):
			return b.String()
		}
		if in {
			b.WriteString(l + "\n")
		}
	}
	if !in {
		t.Fatalf("no block for run r-leaf:\n%s", enforced)
	}
	return b.String()
}

// provenanceLine returns the leaf agent's line in the agent-asserted
// section, or "" when the receipt prints none.
func provenanceLine(asserted string) string {
	for _, l := range strings.Split(asserted, "\n") {
		if strings.HasPrefix(l, "  chat: ") {
			return l
		}
	}
	return ""
}

// An ingest leaf writes and never generates: the receipt counts its succeeded
// writes from the ledger and prints no provenance line — whatever its stamp,
// and although the classifier beside it made a succeeded chat call.
func TestReceiptIngestWriteLineNoProvenance(t *testing.T) {
	doors := []engine.Event{embedCall("succeeded"), embedCall("succeeded"),
		toolCall("memory_upsert", "succeeded"), toolCall("memory_upsert", "succeeded"), toolCall("memory_upsert", "failed")}
	for _, stamp := range []string{"", "generated", "grounded", "mixed"} {
		enforced, asserted := receiptWith(t, stamp, doors...)
		if !strings.Contains(leafBlock(t, enforced), "write-tool calls succeeded: 2 (memory_upsert on memory ×2)") {
			t.Errorf("stamp %q: missing the ledger-counted write line:\n%s", stamp, enforced)
		}
		// It printed an output; an output alone is not a provenance signal.
		if !strings.Contains(leafBlock(t, enforced), "    output: artifact 0a1b\n") {
			t.Errorf("stamp %q: missing the recorded output:\n%s", stamp, enforced)
		}
		if l := provenanceLine(asserted); l != "" {
			t.Errorf("stamp %q: a leaf with no chat call must print no provenance line, got %q", stamp, l)
		}
		for _, bad := range []string{"your data", "notes and the model", "own knowledge", "retrieval observed", "no provenance declared"} {
			if strings.Contains(enforced+asserted, bad) {
				t.Errorf("stamp %q: receipt of a write-only leaf must not say %q:\n%s%s", stamp, bad, enforced, asserted)
			}
		}
	}
}

// The write count is the ledger's: only a tool call the ledger records as a
// succeeded write (its tool_class) counts. A refused or failed write, or a
// read, does not — regardless of any grant.
func TestReceiptWriteCountIsFromLedgerNotGrant(t *testing.T) {
	enforced, _ := receiptWith(t, "",
		toolCall("memory_upsert", "refused"), toolCall("memory_upsert", "failed"), toolCall("memory_search", "succeeded"))
	block := leafBlock(t, enforced)
	if !strings.Contains(block, "write-tool calls succeeded: 0\n") || strings.Contains(block, "memory_upsert on memory") {
		t.Errorf("a refused, a failed and a read call are not writes:\n%s", block)
	}
	if !strings.Contains(block, "tool resource memory: attempted ×3 (succeeded ×1)\n") {
		t.Errorf("the leaf's three tool calls must be counted as attempts:\n%s", block)
	}
}

func TestReceiptRetrieveGroundedWithObservedRetrieval(t *testing.T) {
	enforced, asserted := receiptWith(t, "grounded", embedCall("succeeded"), toolCall("memory_search", "succeeded"), chatCall("succeeded"))
	l := provenanceLine(asserted)
	for _, want := range []string{"from your data", "retrieval observed (read-tool call ×1)"} {
		if !strings.Contains(l, want) {
			t.Errorf("grounded retrieve line missing %q: %q", want, l)
		}
	}
	if strings.Contains(l, "no retrieval observed") || strings.Contains(enforced, "from your data") {
		t.Errorf("grounded retrieve mislabelled: line=%q\nenforced:\n%s", l, enforced)
	}
	if block := leafBlock(t, enforced); !strings.Contains(block, "write-tool calls succeeded: 0\n") || !strings.Contains(block, "tool resource memory: attempted ×1 (succeeded ×1)\n") {
		t.Errorf("a read-only retrieve must count its read and zero writes:\n%s", block)
	}
}

func TestReceiptResearchMixedWithObservedRetrieval(t *testing.T) {
	_, asserted := receiptWith(t, "mixed", embedCall("succeeded"), toolCall("memory_search", "succeeded"), toolCall("memory_search", "succeeded"), chatCall("succeeded"))
	l := provenanceLine(asserted)
	for _, want := range []string{"notes and the model", "retrieval observed (read-tool call ×2)"} {
		if !strings.Contains(l, want) {
			t.Errorf("mixed research line missing %q: %q", want, l)
		}
	}
	if strings.Contains(l, "not your data") || strings.Contains(l, "from your data") {
		t.Errorf("mixed must be neither grounded nor generated: %q", l)
	}
}

// A streamed answer records its chat call once, as started, and never as
// succeeded; it is still a generation and still gets its provenance line.
func TestReceiptStreamedChatKeepsProvenance(t *testing.T) {
	enforced, asserted := receiptWith(t, "grounded", toolCall("memory_search", "succeeded"), chatCall("started"))
	if l := provenanceLine(asserted); !strings.Contains(l, "from your data") || !strings.Contains(l, "retrieval observed (read-tool call ×1)") {
		t.Errorf("a streamed chat call must keep the provenance line, got %q", l)
	}
	if !strings.Contains(leafBlock(t, enforced), "model chat: attempted ×1 (succeeded ×0), streaming ×1") {
		t.Errorf("a streamed call is attempted, not succeeded, and shown as streaming:\n%s", enforced)
	}
	_, asserted = receiptWith(t, "generated", chatCall("started"))
	if l := provenanceLine(asserted); !strings.Contains(l, "generated from the model's own knowledge — not your data; no retrieval observed in the run ledger") {
		t.Errorf("a streamed generated answer must keep its label, got %q", l)
	}
}

// The stamp is the agent's word; the retrieval is the evidence. A stamp with
// no succeeded read-classified call behind it is printed as a mismatch.
func TestReceiptStampWithoutRetrievalEvidence(t *testing.T) {
	cases := map[string][]engine.Event{
		"no tool call":         {chatCall("succeeded")},
		"search failed":        {toolCall("memory_search", "failed"), chatCall("succeeded")},
		"search refused":       {toolCall("memory_search", "refused"), chatCall("succeeded")},
		"only a write":         {toolCall("memory_upsert", "succeeded"), chatCall("succeeded")},
		"only embeddings":      {embedCall("succeeded"), chatCall("succeeded")},
		"another agent's read": {{Type: "tool_call", Agent: "other", Tool: "memory_search", ToolClass: "read_only", Status: "succeeded", ResourcesTouched: []string{"memory"}}, chatCall("succeeded")},
	}
	for name, doors := range cases {
		_, asserted := receiptWith(t, "grounded", doors...)
		l := provenanceLine(asserted)
		if !strings.Contains(l, "declared grounded; no retrieval observed") {
			t.Errorf("%s: want the stamp-vs-evidence line, got %q", name, l)
		}
		if strings.Contains(l, "from your data") || strings.Contains(l, "retrieval observed (") {
			t.Errorf("%s: an unevidenced stamp must not read as grounded: %q", name, l)
		}
		_, asserted = receiptWith(t, "mixed", doors...)
		l = provenanceLine(asserted)
		if !strings.Contains(l, "declared mixed; no retrieval observed") || strings.Contains(l, "notes and the model") {
			t.Errorf("%s: an unevidenced mixed stamp must not read as from your notes: %q", name, l)
		}
	}
}

// Only a chat call that succeeded or was streamed is a generation: an
// embeddings call, or a chat call that failed or was refused, is not, and the
// classifier's own chat call never counts for the leaf.
func TestReceiptNoProvenanceWithoutChatEvidence(t *testing.T) {
	cases := map[string][]engine.Event{
		"embeddings only": {embedCall("succeeded"), toolCall("memory_search", "succeeded")},
		"chat failed":     {toolCall("memory_search", "succeeded"), chatCall("failed")},
		"chat refused":    {toolCall("memory_search", "succeeded"), chatCall("refused")},
		"kind unrecorded": {{Type: "model_call", Agent: "chat", Status: "succeeded"}},
		"other agent":     {{Type: "model_call", Agent: "other", CallKind: "chat", Status: "succeeded"}},
		"no doors":        nil,
	}
	for name, doors := range cases {
		for _, stamp := range []string{"", "generated", "grounded", "mixed"} {
			_, asserted := receiptWith(t, stamp, doors...)
			if l := provenanceLine(asserted); l != "" {
				t.Errorf("%s, stamp %q: no chat evidence must mean no provenance line, got %q", name, stamp, l)
			}
		}
	}
	// A run that named no leaf (a no-route ask) prints no provenance line: see
	// receipt.TestBuildNoRoute, where the leaf is derived from the ledger.
}

func TestReceiptDoorSummarySplitsModelCallsByKind(t *testing.T) {
	enforced, _ := receiptWith(t, "grounded", embedCall("succeeded"), embedCall("succeeded"), embedCall("succeeded"), embedCall("failed"),
		toolCall("memory_search", "succeeded"), chatCall("succeeded"))
	if !strings.Contains(leafBlock(t, enforced), "door calls: model_call chat x1, embeddings x4, tool_call x1\n") {
		t.Errorf("door summary must split model_call by call kind:\n%s", enforced)
	}
}

// What went out the door is worded as attempts and successes per call kind
// and resource — never as sent, which the ledger cannot evidence.
func TestReceiptAttemptedSucceededWording(t *testing.T) {
	enforced, asserted := receiptWith(t, "grounded", embedCall("succeeded"), embedCall("failed"), embedCall("refused"),
		toolCall("memory_search", "succeeded"), toolCall("memory_upsert", "refused"), chatCall("succeeded"))
	for _, want := range []string{
		"model chat: attempted ×1 (succeeded ×1)\n",
		"model embeddings: attempted ×3 (succeeded ×1)\n",
		"tool resource memory: attempted ×2 (succeeded ×1)\n",
		"refused model or tool calls: 2 (model embeddings ×1, tool resource memory ×1)\n",
	} {
		if block := leafBlock(t, enforced); !strings.Contains(block, want) {
			t.Errorf("leaf block missing %q:\n%s", want, block)
		}
	}
	all := strings.ToLower(enforced + asserted)
	for _, bad := range []string{"sent", "left the machine"} {
		if strings.Contains(all, bad) {
			t.Errorf("receipt must not claim %q:\n%s", bad, all)
		}
	}
}

// The ledger facts sit in the enforced section and the agent's declaration in
// the asserted one; the ledger-derived retrieval note is marked as such.
func TestReceiptKeepsLedgerFactsAndDeclarationsApart(t *testing.T) {
	enforced, asserted := receiptWith(t, "grounded", toolCall("memory_search", "succeeded"), toolCall("memory_upsert", "succeeded"), chatCall("succeeded"))
	block := leafBlock(t, enforced)
	for _, want := range []string{"door calls: model_call chat x1, tool_call x2\n", "tool resource memory: attempted ×2 (succeeded ×2)\n", "write-tool calls succeeded: 1 (memory_upsert on memory ×1)\n", "refused model or tool calls: 0\n"} {
		if !strings.Contains(block, want) || strings.Contains(asserted, want) {
			t.Errorf("%q belongs in the enforced section only:\nenforced:\n%s\nasserted:\n%s", want, enforced, asserted)
		}
	}
	if strings.Contains(enforced, "grounded") || strings.Contains(enforced, "your data") {
		t.Errorf("the declared stamp leaked into the enforced section:\n%s", enforced)
	}
	if l := provenanceLine(asserted); !strings.Contains(l, "retrieval observed (read-tool call ×1) in the run ledger") {
		t.Errorf("the retrieval note must be marked as the ledger's: %q", l)
	}
}

// (Under receipt recording the gateway always stamps a tool_call's class at
// write time, so there is no "unclassified on an unknown resource" case to
// test here; a run recorded before the feature is covered by
// receipt.TestBuildPreFeatureDegradesHonestly.)

// A leaf with no grounding stamp made no declaration: the receipt says so
// and never prints the "generated" claim nobody made.
func TestReceiptUnstampedDeclaresNoProvenance(t *testing.T) {
	cases := map[string]struct {
		doors []engine.Event
		want  string
	}{
		"chat succeeded, no read": {[]engine.Event{chatCall("succeeded")}, "chat: no provenance declared; no retrieval observed in the run ledger"},
		"chat succeeded, read":    {[]engine.Event{toolCall("memory_search", "succeeded"), chatCall("succeeded")}, "chat: no provenance declared; retrieval observed (read-tool call ×1) in the run ledger"},
		"chat streamed, no read":  {[]engine.Event{chatCall("started")}, "chat: no provenance declared; no retrieval observed in the run ledger"},
		"chat streamed, read":     {[]engine.Event{toolCall("memory_search", "succeeded"), chatCall("started")}, "chat: no provenance declared; retrieval observed (read-tool call ×1) in the run ledger"},
	}
	for name, c := range cases {
		enforced, asserted := receiptWith(t, "", c.doors...)
		if l := provenanceLine(asserted); l != "  "+c.want {
			t.Errorf("%s: got %q, want %q", name, l, c.want)
		}
		for _, bad := range []string{"own knowledge", "not your data", "from your data", "notes and the model"} {
			if strings.Contains(enforced+asserted, bad) {
				t.Errorf("%s: an unstamped leaf's receipt must not say %q:\n%s%s", name, bad, enforced, asserted)
			}
		}
	}
	// An explicit generated stamp is a declaration and keeps its wording,
	// beside what the ledger observed either way.
	_, asserted := receiptWith(t, "generated", chatCall("succeeded"))
	if l := provenanceLine(asserted); l != "  chat: agent-asserted: generated from the model's own knowledge — not your data; no retrieval observed in the run ledger" {
		t.Errorf("generated without retrieval: %q", l)
	}
	_, asserted = receiptWith(t, "generated", toolCall("memory_search", "succeeded"), chatCall("succeeded"))
	if l := provenanceLine(asserted); l != "  chat: agent-asserted: generated from the model's own knowledge — not your data; retrieval observed (read-tool call ×1) in the run ledger" {
		t.Errorf("generated with retrieval: %q", l)
	}
}

// A provenance line rests on the leaf ledger's records. When that ledger's
// chain does not verify, the line carries the qualification itself.
func TestReceiptQualifiesProvenanceOnUnverifiedLeafLedger(t *testing.T) {
	dir := receiptLedgersWith(t, identity.Invoker{Subject: "dana@example.com", Method: "asserted"}, "grounded",
		[]engine.Event{toolCall("memory_search", "succeeded"), chatCall("succeeded")})
	breakLeafChain(t, dir)
	var b strings.Builder
	renderReceipt(&b, dir, "r-orch")
	enforced, asserted, _ := strings.Cut(b.String(), "agent-asserted (")
	if strings.Contains(enforced, "ledger r-leaf: chain verified") {
		t.Fatalf("the edited leaf ledger must not verify:\n%s", enforced)
	}
	if l := provenanceLine(asserted); l != "  chat: grounded — declared to answer from your data; retrieval observed (read-tool call ×1) in the run ledger (leaf ledger integrity not verified)" {
		t.Errorf("a provenance line over an unverified leaf ledger must be qualified, got %q\n%s", l, b.String())
	}
}

// Exec and spawn calls are counted as doors, but their refusals are not in
// the refused count; the receipt says so wherever such a call is present.
func TestReceiptDisclosesUncountedExecAndSpawnRefusals(t *testing.T) {
	const note = "exec and spawn refusals are not counted here"
	enforced, _ := receiptWith(t, "", engine.Event{Type: "exec", Agent: "chat", Status: "refused"}, chatCall("succeeded"))
	block := leafBlock(t, enforced)
	if !strings.Contains(block, "refused model or tool calls: 0\n    "+note+"\n") {
		t.Errorf("an exec call must bring the scope note under the refusal line:\n%s", block)
	}
	enforced, _ = receiptWith(t, "", chatCall("succeeded"))
	if strings.Contains(enforced, note) {
		t.Errorf("no exec or spawn call, no note:\n%s", enforced)
	}
}

func TestReceiptComposesSubtree(t *testing.T) {
	got := receiptFor(t, "generated")
	// The tier is on the parent's spawn event; the door is in the child's ledger.
	for _, want := range []string{"dana@example.com", "ledger r-orch: chain verified", "ledger r-leaf: chain verified"} {
		if !strings.Contains(got, want) {
			t.Errorf("receipt missing %q:\n%s", want, got)
		}
	}
	leaf := leafBlock(t, got)
	for _, want := range []string{"containment tier podman (userns)", "door calls: model_call chat x1\n"} {
		if !strings.Contains(leaf, want) {
			t.Errorf("leaf block missing %q:\n%s", want, leaf)
		}
	}
}

// The receipt prints each verified ledger's head as `head <hex> (<n> events)`,
// equal to that ledger's real head: n records and the sha256 of the final
// record's line. The head is what commits the tail: a rewrite that recomputes
// every later link — the trivial case being an edit to the sole final record —
// still verifies, so only a head recorded off the machine catches it. The head
// is computed here straight from the file bytes, independently of ledgerHead's
// own engine.ReadLog call; TestReceiptHeadReplaysThroughAuditVerify below
// drives the --expect-head round trip.
func TestReceiptPrintsVerifiedLedgerHead(t *testing.T) {
	dir := receiptLedgers(t, "generated")
	var b strings.Builder
	renderReceipt(&b, dir, "r-orch")
	got := b.String()
	for _, id := range []string{"r-orch", "r-router", "r-leaf"} {
		n, hash := fileHead(t, filepath.Join(dir, id+".jsonl"))
		want := fmt.Sprintf(", head %s (%d events)", hash, n)
		line := receiptLedgerLine(t, got, id)
		if !strings.HasSuffix(line, want) {
			t.Errorf("ledger %s line must end with its head %q:\n%s", id, want, line)
		}
	}
}

// fileHead computes a ledger's head independently of the production code: the
// record count and the sha256 of the final record's line — the bytes the chain
// hashes, without the trailing newline, exactly as Chain.Append does.
func fileHead(t *testing.T, path string) (int, string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	sum := sha256.Sum256([]byte(lines[len(lines)-1]))
	return len(lines), hex.EncodeToString(sum[:])
}

// An unverified ledger's head is not to be trusted, so no head is printed for
// a broken chain: breakLeafChain edits r-leaf's penultimate record, breaking
// the next link, so its line reports a broken chain and carries no head.
func TestReceiptOmitsHeadForUnverifiedLedger(t *testing.T) {
	dir := receiptLedgers(t, "generated")
	breakLeafChain(t, dir)
	var b strings.Builder
	renderReceipt(&b, dir, "r-orch")
	line := receiptLedgerLine(t, b.String(), "r-leaf")
	if strings.Contains(line, "chain verified") {
		t.Fatalf("the edited r-leaf ledger must not verify: %q", line)
	}
	if strings.Contains(line, ", head ") {
		t.Errorf("an unverified ledger line must carry no head: %q", line)
	}
}

// The head the receipt prints replays through `audit verify --expect-head`:
// it holds for the untouched ledger (exit 0), and after the final record is
// edited the chain still verifies — nothing links after it — yet the recorded
// head no longer matches (exit 4): a tail edit leaves "chain verified", and
// only a head kept off the machine catches it.
func TestReceiptHeadReplaysThroughAuditVerify(t *testing.T) {
	dir := receiptLedgers(t, "generated")
	var b strings.Builder
	renderReceipt(&b, dir, "r-orch")
	_, head, err := engine.ReadLog(dir, "r-orch")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), fmt.Sprintf(", head %s (%d events)", head.Hash, head.Count)) {
		t.Fatalf("the receipt did not print r-orch's head:\n%s", b.String())
	}
	// The control log is used only to find anchor.pub; the unanchored run has
	// no sidecar, so an absent path is never read.
	ctl := filepath.Join(dir, "control.jsonl")
	verify := func(expect string) (int, string) {
		var out strings.Builder
		code := cmdAudit([]string{"verify", "r-orch", "--log-dir", dir, "--control-log", ctl, "--expect-head", expect}, &out)
		return code, out.String()
	}
	if code, out := verify(head.Hash); code != 0 {
		t.Fatalf("the printed head must replay clean, got exit %d:\n%s", code, out)
	}
	editFinalRecord(t, filepath.Join(dir, "r-orch.jsonl"))
	_, h2, err := engine.ReadLog(dir, "r-orch")
	if err != nil {
		t.Fatalf("a final-record edit must leave the chain verified, got: %v", err)
	}
	if h2.Hash == head.Hash {
		t.Fatal("the final-record edit did not change the head")
	}
	// The re-rendered receipt still says the chain verifies — the tail edit
	// left no broken link — but now prints the new head, so the old recorded
	// head no longer matches.
	var b2 strings.Builder
	renderReceipt(&b2, dir, "r-orch")
	line := receiptLedgerLine(t, b2.String(), "r-orch")
	if !strings.Contains(line, "chain verified") || !strings.Contains(line, fmt.Sprintf(", head %s (", h2.Hash)) {
		t.Fatalf("after a tail edit the receipt must still verify and print the new head: %q", line)
	}
	code, out := verify(head.Hash)
	if code != 4 || !strings.Contains(out, "expect-head mismatch") {
		t.Fatalf("the recorded head must now mismatch (exit 4), got exit %d:\n%s", code, out)
	}
}

// editFinalRecord rewrites the invoker subject in a ledger's last record in
// place. Nothing links after the final record, so the chain still verifies;
// the subject is not part of door accounting, so completeness stays complete;
// only the head changes — the tail-edit case the receipt head defends against.
func editFinalRecord(t *testing.T, path string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	i := len(lines) - 1
	edited := strings.Replace(lines[i], `"subject":"dana@example.com"`, `"subject":"mallory@example.com"`, 1)
	if edited == lines[i] {
		t.Fatalf("final-record edit did not apply: %s", lines[i])
	}
	lines[i] = edited
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// receiptLedgerLine returns the receipt's "  ledger <id>: ..." line.
func receiptLedgerLine(t *testing.T, receipt, id string) string {
	t.Helper()
	for _, l := range strings.Split(receipt, "\n") {
		if strings.HasPrefix(l, "  ledger "+id+":") {
			return l
		}
	}
	t.Fatalf("no ledger line for %s:\n%s", id, receipt)
	return ""
}

func TestReceiptLabelsProvenance(t *testing.T) {
	got := receiptFor(t, "generated")
	enforced, asserted, ok := strings.Cut(got, "agent-asserted (")
	if !ok {
		t.Fatalf("no agent-asserted section:\n%s", got)
	}
	if !strings.Contains(asserted, "agent-asserted: generated from the model's own knowledge — not your data; no retrieval observed in the run ledger") {
		t.Errorf("missing generated label:\n%s", asserted)
	}
	if strings.Contains(enforced, "not your data") || !strings.Contains(enforced, "containment tier") {
		t.Errorf("the asserted claim leaked into the enforced section:\n%s", enforced)
	}
	// This leaf made a chat call and no retrieval: its grounded stamp is shown
	// as declared, without the unqualified "from your data".
	if g := receiptFor(t, "grounded"); !strings.Contains(g, "declared grounded; no retrieval observed") || strings.Contains(g, "not your data") || strings.Contains(g, "from your data") {
		t.Errorf("grounded leaf mislabelled:\n%s", g)
	}
}

func TestReceiptHonestWording(t *testing.T) {
	got := strings.ToLower(receiptFor(t, "generated"))
	for _, bad := range []string{"tamper-proof", "sandboxed"} {
		if strings.Contains(got, bad) {
			t.Errorf("receipt must not claim %q", bad)
		}
	}
	if !strings.Contains(got, "enforced by construction") || !strings.Contains(got, "agent-asserted (") {
		t.Errorf("enforced-vs-asserted split not explicit:\n%s", got)
	}
}

func TestReceiptInvokerHonesty(t *testing.T) {
	render := func(inv identity.Invoker) (enforced, asserted string) {
		var b strings.Builder
		renderReceipt(&b, receiptLedgersAs(t, inv, "generated"), "r-orch")
		enforced, asserted, _ = strings.Cut(b.String(), "agent-asserted (")
		return
	}
	enf, asr := render(identity.Invoker{Subject: "ci", Method: "asserted"})
	if strings.Contains(enf, "invoker:") || !strings.Contains(asr, "invoker: ci (asserted by the caller, not verified)") {
		t.Errorf("an asserted invoker must not sit under enforced:\nenforced=%s\nasserted=%s", enf, asr)
	}
	enf, asr = render(identity.Invoker{Subject: "dana", Issuer: "https://idp", Method: "oidc"})
	if !strings.Contains(enf, "invoker: dana (oidc, verified)") || strings.Contains(asr, "invoker:") {
		t.Errorf("an oidc invoker belongs under enforced:\nenforced=%s\nasserted=%s", enf, asr)
	}
	enf, _ = render(identity.Invoker{Subject: "s-1", Email: "dana@example.com", Issuer: "https://idp", Method: "oidc"})
	if !strings.Contains(enf, "invoker: dana@example.com (oidc, verified)") || strings.Contains(enf, "s-1") {
		t.Fatalf("an OIDC invoker with a verified email must show the email, not the sub:\n%s", enf)
	}
}

func TestReceiptMissingChildLedger(t *testing.T) {
	dir := receiptLedgers(t, "generated")
	if err := os.Remove(filepath.Join(dir, "r-leaf.jsonl")); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	renderReceipt(&b, dir, "r-orch")
	if !strings.Contains(b.String(), "no ledger found for this run") || strings.Contains(b.String(), "door calls: none") {
		t.Errorf("a missing child ledger must not read as no doors:\n%s", b.String())
	}
}

func TestReceiptUnreadableLedgerIsUnavailable(t *testing.T) {
	var b strings.Builder
	renderReceipt(&b, t.TempDir(), "r-absent")
	if !strings.Contains(b.String(), "receipt unavailable") {
		t.Errorf("want an unavailable line, got %q", b.String())
	}
}

// The receipt gates a leaf's provenance on that leaf's own ledger, so the
// answered pick must record the child run the spawn gate reported. (The leaf's
// agents are read from that run's ledger by the receipt, not carried here.)
func TestAnsweredPickRecordsLeafRun(t *testing.T) {
	e := runPick(t, "grounded", "dev", "generic-chat", true, true, false, "", "the answer")
	if !e.served.answered || e.served.runID != "r-child" {
		t.Fatalf("an answered pick must record the leaf's run, got %+v", e.served)
	}
	e = runPick(t, "generated", "dev", "generic-chat", true, false, true, "n\n", "the answer")
	if e.served.answered || e.served.runID != "" {
		t.Fatalf("a declined pick answered nothing, got %+v", e.served)
	}
}

func TestAnswerStaysOnStdout(t *testing.T) {
	e := runPick(t, "grounded", "dev", "generic-chat", true, true, false, "", "the answer")
	if e.out.String() != "the answer\n" || strings.Contains(e.msg.String(), "the answer") {
		t.Errorf("answer must be the only stdout content: out=%q msg=%q", e.out.String(), e.msg.String())
	}
}

func TestSanitizeForTerminalKeepsTextDropsEscapes(t *testing.T) {
	// The ESC (0x1b) and the carriage return (0x0d) are dropped; the "[2J"
	// left behind is inert text once its ESC is gone. Non-ASCII spaces (NBSP,
	// the ideographic space) and CJK text survive — IsGraphic, not IsPrint.
	got := clientenv.SanitizeForTerminal("line one\n\tindented\x1b[2Jcleared\rpast café　日本語")
	if want := "line one\n\tindented[2Jclearedpast café　日本語"; got != want {
		t.Fatalf("sanitize = %q, want %q", got, want)
	}
}

func TestDispatchPrintsRawWhenPipedSanitizedOnTerminal(t *testing.T) {
	// The leaf answer carries an escape sequence. Piped (outIsTerminal false)
	// it is byte-exact; on a terminal it is stripped to inert text.
	answer := "answer\x1b[31m!"
	for _, tc := range []struct {
		name     string
		terminal bool
		want     string
	}{
		{"piped keeps raw bytes", false, answer + "\n"},
		{"terminal strips the escape", true, "answer[31m!\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := askCfg()
			reg, _ := registry.Build(cfg)
			orch, _ := reg.Agent(orchestratorAgent)
			store, err := artifact.NewStore(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			sha, _, err := store.Put(answer)
			if err != nil {
				t.Fatal(err)
			}
			logger := slog.New(slog.NewTextHandler(io.Discard, nil))
			gw := rungateway.New(cfg.Gateway, ".", nil, logger, "").WithSpawner(stubSpawner{res: rungateway.SpawnResult{Status: "succeeded", OutputSHA: sha, Provisioned: true}})
			menu := projectMenu(orch, reg)
			var out, msg strings.Builder
			_, _, code := dispatchPick(context.Background(), pickRun{
				spawn: askSpawn(gw, engine.Binding{RunID: "r-orch"}, orch, func(engine.Event) {}),
				reg:   reg, menu: menu, admitted: menu, prompt: "hi", store: store,
				approve: approveDev, appendEvent: noEvent, outIsTerminal: tc.terminal,
				in: strings.NewReader(""), out: &out, msg: &msg, runID: "r-orch", logger: logger,
			}, "dev", "generic-chat", true)
			if code != 0 || out.String() != tc.want {
				t.Fatalf("code=%d out=%q, want %q", code, out.String(), tc.want)
			}
		})
	}
}

func TestAdmittedMenuFiltersByInvoker(t *testing.T) {
	// The orchestrator may spawn generic-chat, owned by role "dev" whose
	// allowed_groups is restricted to "eng". An invoker outside that group is
	// not offered it in the listing; one inside is.
	cfg := askCfg()
	for i := range cfg.Roles {
		if cfg.Roles[i].Name == "dev" {
			cfg.Roles[i].AllowedGroups = []string{"eng"}
		}
	}
	reg, errs := registry.Build(cfg)
	if len(errs) > 0 {
		t.Fatalf("registry: %v", errs)
	}
	orch, _ := reg.Agent(orchestratorAgent)
	menu := projectMenu(orch, reg)
	if got := admittedMenu(reg, menu, identity.Invoker{Subject: "mallory", Groups: []string{"other"}}); len(got) != 0 {
		t.Fatalf("an invoker outside the role's groups must be offered nothing, got %+v", got)
	}
	if got := admittedMenu(reg, menu, identity.Invoker{Subject: "dana", Groups: []string{"eng"}}); len(got) != 1 || got[0].Workflow != "generic-chat" {
		t.Fatalf("an invoker in the role's groups must be offered generic-chat, got %+v", got)
	}
}

// scriptSpawner answers each spawn by the child's ROLE: a stored body for a
// role in byRole, a fixed non-succeeded result for a role in fail. It records
// a real child answer the way a leaf does, so the full orchestrate ledger can
// be written and checked.
type scriptSpawner struct {
	store  *artifact.Store
	byRole map[string]string
	fail   map[string]rungateway.SpawnResult
}

func (s *scriptSpawner) Spawn(_ context.Context, role, _, _ string, _ engine.Binding) (rungateway.SpawnResult, error) {
	if r, ok := s.fail[role]; ok {
		return r, nil
	}
	sha, prev, err := s.store.Put(s.byRole[role])
	if err != nil {
		return rungateway.SpawnResult{}, err
	}
	return rungateway.SpawnResult{ChildRunID: "r-" + role, Status: "succeeded", OutputSHA: sha, OutputPreview: prev, Provisioned: true}, nil
}

// orchResult is what runOrchestrationFixture reports: the whole orchestrator
// ledger it wrote, the exit code, and the captured streams.
type orchResult struct {
	events   []engine.Event
	code     int
	out, msg string
	answered bool
}

// runOrchestrationFixture drives runOrchestration against a scripted spawner
// over a real on-disk log, then reads the ledger back — so each test asserts
// completeness against the bytes the production path wrote, not a hand-built
// shape.
func runOrchestrationFixture(t *testing.T, sp *scriptSpawner, approved bool) orchResult {
	t.Helper()
	cfg := askCfg()
	reg, errs := registry.Build(cfg)
	if len(errs) > 0 {
		t.Fatalf("registry: %v", errs)
	}
	orch, _ := reg.Agent(orchestratorAgent)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	gw := rungateway.New(cfg.Gateway, ".", nil, logger, "").WithSpawner(sp)
	dir := t.TempDir()
	runID := engine.NewRunID()
	log, err := engine.OpenLog(dir, runID)
	if err != nil {
		t.Fatal(err)
	}
	menu := projectMenu(orch, reg)
	var served servedLeaf
	var out, msg strings.Builder
	code := runOrchestration(context.Background(), orchestration{
		gw: gw, bind: engine.Binding{Role: orchestratorRole, Workflow: askWorkflow, RunID: runID},
		orch: orch, reg: reg, menu: menu, admitted: menu, prompt: "hi", store: sp.store,
		log: log, logger: logger, approve: approveSet(approved, "dev", "generic-chat"), interactive: false,
		in: strings.NewReader(""), out: &out, msg: &msg, served: &served,
	})
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	events, _, err := engine.ReadLog(dir, runID)
	if err != nil {
		t.Fatalf("read ledger: %v", err)
	}
	return orchResult{events: events, code: code, out: out.String(), msg: msg.String(), answered: served.answered}
}

func TestOrchestrationLedgerAccountsForItself(t *testing.T) {
	pick := `{"role":"dev","workflow":"generic-chat"}`
	cases := map[string]struct {
		sp         *scriptSpawner
		approved   bool
		wantCode   int
		wantAnswer bool
	}{
		"answered": {
			sp: func() *scriptSpawner {
				s, _ := newStore(t)
				return &scriptSpawner{store: s, byRole: map[string]string{routerRole: pick, "dev": "the answer"}}
			}(),
			approved:   true,
			wantCode:   0,
			wantAnswer: true,
		},
		"no match lists the menu": {
			sp: func() *scriptSpawner {
				s, _ := newStore(t)
				return &scriptSpawner{store: s, byRole: map[string]string{routerRole: "null"}}
			}(),
			approved: true,
			wantCode: 0,
		},
		"not confirmed": {
			sp: func() *scriptSpawner {
				s, _ := newStore(t)
				return &scriptSpawner{store: s, byRole: map[string]string{routerRole: pick, "dev": "x"}}
			}(),
			approved: false,
			wantCode: 1,
		},
		"classifier fails": {
			sp: func() *scriptSpawner {
				s, _ := newStore(t)
				return &scriptSpawner{store: s, fail: map[string]rungateway.SpawnResult{routerRole: {Status: "failed", Reason: "boom", Provisioned: true}}}
			}(),
			approved: true,
			wantCode: 1,
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			r := runOrchestrationFixture(t, c.sp, c.approved)
			if r.code != c.wantCode {
				t.Fatalf("code = %d, want %d (msg=%q)", r.code, c.wantCode, r.msg)
			}
			if rep := completeness.Check(r.events); rep.Verdict != completeness.Complete {
				t.Fatalf("ledger must be complete, got %s — %s", rep.Verdict, rep.Detail)
			}
			if r.answered != c.wantAnswer {
				t.Fatalf("answered = %v, want %v", r.answered, c.wantAnswer)
			}
			if c.wantAnswer && strings.TrimSpace(r.out) != "the answer" {
				t.Fatalf("answer = %q", r.out)
			}
		})
	}
}

func newStore(t *testing.T) (*artifact.Store, error) {
	t.Helper()
	return artifact.NewStore(t.TempDir())
}

// countingSpawner fails the test if ever asked to spawn; it proves the
// orchestrator did not start a child.
type countingSpawner struct{ calls int }

func (s *countingSpawner) Spawn(context.Context, string, string, string, engine.Binding) (rungateway.SpawnResult, error) {
	s.calls++
	return rungateway.SpawnResult{Status: "succeeded", Provisioned: true}, nil
}

func TestOrchestrationFailsClosedOnLedgerWriteError(t *testing.T) {
	// A log that cannot be appended (closed before use) must stop the run
	// before the first spawn: no child started, nothing on stdout, exit 1.
	cfg := askCfg()
	reg, _ := registry.Build(cfg)
	orch, _ := reg.Agent(orchestratorAgent)
	store, err := artifact.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	sp := &countingSpawner{}
	gw := rungateway.New(cfg.Gateway, ".", nil, logger, "").WithSpawner(sp)
	dir := t.TempDir()
	runID := engine.NewRunID()
	log, err := engine.OpenLog(dir, runID)
	if err != nil {
		t.Fatal(err)
	}
	if err := log.Close(); err != nil { // closed: every Append now fails
		t.Fatal(err)
	}
	menu := projectMenu(orch, reg)
	var out, msg strings.Builder
	code := runOrchestration(context.Background(), orchestration{
		gw: gw, bind: engine.Binding{Role: orchestratorRole, Workflow: askWorkflow, RunID: runID},
		orch: orch, reg: reg, menu: menu, admitted: menu, prompt: "hi", store: store,
		log: log, logger: logger, approve: approveDev, in: strings.NewReader(""), out: &out, msg: &msg, served: &servedLeaf{},
	})
	if code != 1 || sp.calls != 0 || out.Len() != 0 {
		t.Fatalf("a ledger write failure must fail closed: code=%d spawns=%d out=%q", code, sp.calls, out.String())
	}
}

func TestReceiptReportsCompleteness(t *testing.T) {
	got := receiptFor(t, "generated")
	if !strings.Contains(got, "completeness complete") {
		t.Fatalf("receipt must report completeness, not a gap:\n%s", got)
	}
}

func TestGroundedWriterStillConfirms(t *testing.T) {
	rw := []config.ToolGrant{{Resource: "memory", Tools: []string{"memory_upsert"}, Mode: "read-write"}}
	ro := []config.ToolGrant{{Resource: "memory", Tools: []string{"memory_search"}, Mode: "read-only"}}

	// Non-terminal: refused, with write-aware wording.
	e := runPickTools(t, "grounded", rw, "dev", "generic-chat", true, false, false, "", "x")
	msg := e.msg.String()
	if e.code == 0 || e.sp.role != "" || !strings.Contains(msg, "write") || !strings.Contains(msg, "cannot be undone") || !strings.Contains(msg, "--approve") {
		t.Fatalf("grounded writer without a terminal must refuse with write wording: code=%d role=%q msg=%q", e.code, e.sp.role, msg)
	}
	// Terminal: prompted with write wording; n aborts.
	e = runPickTools(t, "grounded", rw, "dev", "generic-chat", true, false, true, "n\n", "x")
	if e.code == 0 || e.sp.role != "" || !strings.Contains(e.msg.String(), "write to your store") {
		t.Fatalf("grounded writer must prompt with write wording: code=%d msg=%q", e.code, e.msg.String())
	}
	// Grounded read-only still auto-runs.
	e = runPickTools(t, "grounded", ro, "dev", "generic-chat", true, false, true, "", "ok")
	if e.code != 0 || strings.Contains(e.msg.String(), "[y/N]") {
		t.Fatalf("grounded read-only must not confirm: code=%d msg=%q", e.code, e.msg.String())
	}
	// Ungrounded read-only keeps the provenance wording.
	e = runPickTools(t, "generated", ro, "dev", "generic-chat", true, false, false, "", "x")
	if !strings.Contains(e.msg.String(), "not grounded") || strings.Contains(e.msg.String(), "write") {
		t.Fatalf("ungrounded reader keeps provenance wording: %q", e.msg.String())
	}
}

// ledgerSpawner is a leaf that does governed work and then fails: for the
// leaf role it writes the child's own run ledger (doors, then a failed
// terminal) and reports the run failed; the classifier is answered from the
// store like any child.
type ledgerSpawner struct {
	store *artifact.Store
	dir   string
	pick  string
	doors []engine.Event
	err   error // returned beside the leaf's result when set
}

func (s *ledgerSpawner) Spawn(_ context.Context, role, workflow, _ string, parent engine.Binding) (rungateway.SpawnResult, error) {
	if role == routerRole {
		sha, prev, err := s.store.Put(s.pick)
		if err != nil {
			return rungateway.SpawnResult{}, err
		}
		return rungateway.SpawnResult{ChildRunID: "r-router", Status: "succeeded", OutputSHA: sha, OutputPreview: prev, Provisioned: true}, nil
	}
	l, err := engine.OpenLog(s.dir, "r-leaf")
	if err != nil {
		return rungateway.SpawnResult{}, err
	}
	defer func() { _ = l.Close() }()
	bind := engine.Binding{Role: role, Workflow: workflow, RunID: "r-leaf", ParentRunID: parent.RunID, Depth: 1}
	n := len(s.doors)
	evs := []engine.Event{
		{Type: "workflow_started", DoorAccounting: engine.DoorAccountingAdmission},
		{Type: "step_started", Step: "s", Agent: "chat"},
	}
	evs = append(evs, s.doors...)
	evs = append(evs,
		engine.Event{Type: "step_failed", Step: "s", DoorCalls: &n},
		engine.Event{Type: "workflow_finished", Status: "failed", Reason: "boom"})
	for _, e := range evs {
		e.Time, e.Binding = time.Now().UTC(), bind
		if err := l.Append(e); err != nil {
			return rungateway.SpawnResult{}, err
		}
	}
	return rungateway.SpawnResult{ChildRunID: "r-leaf", Status: "failed", Reason: "boom", Provisioned: true}, s.err
}

// A leaf that wrote and then failed has still changed the store. The receipt
// follows the failure and counts its succeeded writes from the leaf's ledger;
// with no answer shown, it prints no provenance line even though the leaf's
// chat call succeeded.
func TestFailedLeafStillReportsItsWrites(t *testing.T) {
	for name, spawnErr := range map[string]error{"failed status": nil, "spawn error": errors.New("lost the compartment")} {
		t.Run(name, func(t *testing.T) {
			cfg := askCfg()
			reg, errs := registry.Build(cfg)
			if len(errs) > 0 {
				t.Fatalf("registry: %v", errs)
			}
			orch, _ := reg.Agent(orchestratorAgent)
			logger := slog.New(slog.NewTextHandler(io.Discard, nil))
			store, err := newStore(t)
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			sp := &ledgerSpawner{store: store, dir: dir, pick: `{"role":"dev","workflow":"generic-chat"}`, err: spawnErr,
				doors: []engine.Event{toolCall("memory_upsert", "succeeded"), toolCall("memory_upsert", "succeeded"), chatCall("succeeded")}}
			gw := rungateway.New(cfg.Gateway, ".", nil, logger, "").WithSpawner(sp)
			log, err := engine.OpenLog(dir, "r-orch")
			if err != nil {
				t.Fatal(err)
			}
			menu := projectMenu(orch, reg)
			var served servedLeaf
			var out, msg strings.Builder
			code := runOrchestration(context.Background(), orchestration{
				gw: gw, bind: engine.Binding{Role: orchestratorRole, Workflow: askWorkflow, RunID: "r-orch"},
				orch: orch, reg: reg, menu: menu, admitted: menu, prompt: "hi", store: store,
				log: log, logger: logger, approve: approveDev,
				in: strings.NewReader(""), out: &out, msg: &msg, served: &served,
			})
			if err := log.Close(); err != nil {
				t.Fatal(err)
			}
			if code != 1 || out.Len() != 0 || served.answered || served.runID != "r-leaf" {
				t.Fatalf("a failed leaf must exit 1 with no answer and its run recorded: code=%d out=%q served=%+v", code, out.String(), served)
			}
			var b strings.Builder
			receiptAfter(&b, dir, "r-orch", served)
			got := b.String()
			enforced, asserted, ok := strings.Cut(got, "agent-asserted (")
			if !ok {
				t.Fatalf("a failed leaf that ran must still get a receipt:\n%s", got)
			}
			if !strings.Contains(leafBlock(t, enforced), "    write-tool calls succeeded: 2 (memory_upsert on memory ×2)\n") {
				t.Errorf("the failed leaf's succeeded writes must be counted:\n%s", got)
			}
			if !strings.Contains(enforced, "no answer was printed; run r-leaf was recorded, and what the ledgers hold of it follows\n") {
				t.Errorf("the receipt of a failed run must say no answer was printed:\n%s", got)
			}
			if l := provenanceLine(asserted); l != "" {
				t.Errorf("no answer was shown, so no provenance line may print, got %q", l)
			}
		})
	}
}

// A run that never started a leaf has no receipt: nothing ran to report on.
func TestNoReceiptWithoutAStartedLeaf(t *testing.T) {
	var b strings.Builder
	receiptAfter(&b, receiptLedgers(t, "generated"), "r-orch", servedLeaf{})
	if b.Len() != 0 {
		t.Fatalf("no leaf started, no receipt, got:\n%s", b.String())
	}
}

// breakLeafChain edits the leaf ledger's step terminal, after its door
// records: the records before the break are still read, and the chain no
// longer verifies.
func breakLeafChain(t *testing.T, dir string) {
	t.Helper()
	path := filepath.Join(dir, "r-leaf.jsonl")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	i := len(lines) - 2
	edited := strings.Replace(lines[i], `"step":"s"`, `"step":"t"`, 1)
	if edited == lines[i] {
		t.Fatal("fixture edit did not apply")
	}
	lines[i] = edited
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// The door, write and refusal counts rest on the leaf ledger's records too.
// When that ledger's chain does not verify, every count in its block says so,
// and a verified ledger's block stays unqualified.
func TestReceiptQualifiesDoorFactsOnUnverifiedLeafLedger(t *testing.T) {
	const q = " (ledger integrity not verified)"
	doors := []engine.Event{toolCall("memory_upsert", "succeeded"), toolCall("memory_search", "refused"), chatCall("succeeded")}
	dir := receiptLedgersWith(t, identity.Invoker{Subject: "dana@example.com", Method: "asserted"}, "grounded", doors)
	breakLeafChain(t, dir)
	var b strings.Builder
	renderReceipt(&b, dir, "r-orch")
	enforced, _, _ := strings.Cut(b.String(), "agent-asserted (")
	block := leafBlock(t, enforced)
	for _, want := range []string{
		"    this run's ledger chain did not verify (broken): the counts below are from the records that could be read and may be partial\n",
		"    door calls: model_call chat x1, tool_call x2" + q + "\n",
		"    model chat: attempted ×1 (succeeded ×1)" + q + "\n",
		"    write-tool calls succeeded: 1 (memory_upsert on memory ×1)" + q + "\n",
		"    refused model or tool calls: 1 (tool resource memory ×1)" + q + "\n",
	} {
		if !strings.Contains(block, want) {
			t.Errorf("unverified leaf block missing %q:\n%s", want, block)
		}
	}
	// The classifier's ledger verified: its block carries no qualifier.
	if rest := strings.Replace(enforced, block, "", 1); strings.Contains(rest, q) || strings.Contains(rest, "did not verify") {
		t.Errorf("a verified ledger's block must stay unqualified:\n%s", rest)
	}
	enforced, _ = receiptWith(t, "grounded", doors...)
	if strings.Contains(enforced, q) || strings.Contains(enforced, "did not verify") || strings.Contains(enforced, "completeness gap:") {
		t.Errorf("a verified, complete leaf ledger must print unqualified facts:\n%s", enforced)
	}
}

// A ledger whose chain verifies but which does not account for every door
// call can be short of calls: the block says so.
func TestReceiptNotesCompletenessGapOnLeafBlock(t *testing.T) {
	dir := t.TempDir()
	inv := identity.Invoker{Subject: "dana@example.com", Method: "asserted"}
	src := receiptLedgersWith(t, inv, "grounded", []engine.Event{toolCall("memory_upsert", "succeeded")})
	for _, id := range []string{"r-orch", "r-router"} {
		raw, err := os.ReadFile(filepath.Join(src, id+".jsonl"))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, id+".jsonl"), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// The leaf's step terminal admits two door calls; one is recorded.
	child := engine.Binding{Invoker: inv, Role: "dev", Workflow: "generic-chat", RunID: "r-leaf", ParentRunID: "r-orch", Depth: 1}
	two := 2
	l, err := engine.OpenLog(dir, "r-leaf")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range []engine.Event{
		{Type: "workflow_started", DoorAccounting: engine.DoorAccountingAdmission},
		{Type: "step_started", Step: "s", Agent: "chat"},
		toolCall("memory_upsert", "succeeded"),
		{Type: "step_succeeded", Step: "s", DoorCalls: &two},
		{Type: "workflow_finished", Status: "succeeded"},
	} {
		e.Time, e.Binding = time.Now().UTC(), child
		if err := l.Append(e); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	renderReceipt(&b, dir, "r-orch")
	enforced, _, _ := strings.Cut(b.String(), "agent-asserted (")
	if !strings.Contains(enforced, "ledger r-leaf: chain verified, completeness gap") {
		t.Fatalf("fixture: the leaf ledger must verify with a completeness gap:\n%s", enforced)
	}
	block := leafBlock(t, enforced)
	if !strings.Contains(block, "    ledger completeness gap: this ledger does not account for every door call the run made, so the counts below may be short\n") {
		t.Errorf("a completeness gap must be noted on the leaf's block:\n%s", block)
	}
	if !strings.Contains(block, "    write-tool calls succeeded: 1 (memory_upsert on memory ×1)\n") {
		t.Errorf("a verified chain's counts carry no integrity qualifier:\n%s", block)
	}
}

// A run's block counts that run's own ledger only. A spawn call there means a
// further run may exist whose calls the block does not hold: it says so.
func TestReceiptDisclosesUncountedChildRuns(t *testing.T) {
	const note = "this leaf made spawn calls; a run it started has a ledger of its own, and that run's door calls are not counted here"
	enforced, _ := receiptWith(t, "", engine.Event{Type: "spawn", Agent: "chat", Status: "succeeded", ChildRunID: "r-grandchild"}, chatCall("succeeded"))
	block := leafBlock(t, enforced)
	if !strings.Contains(block, "    exec and spawn refusals are not counted here\n    "+note+"\n") {
		t.Errorf("a spawn call must bring the uncounted-child note:\n%s", block)
	}
	enforced, _ = receiptWith(t, "", engine.Event{Type: "exec", Agent: "chat", Status: "succeeded"}, chatCall("succeeded"))
	if strings.Contains(enforced, note) {
		t.Errorf("no spawn call, no note:\n%s", enforced)
	}
}

// Closed input on a terminal is no consent. The refusal names the reason the
// question was asked: a write for a writer, the provenance otherwise.
func TestConfirmClosedInputNamesTheReason(t *testing.T) {
	rw := []config.ToolGrant{{Resource: "memory", Tools: []string{"memory_upsert"}, Mode: "read-write"}}
	e := runPickTools(t, "grounded", rw, "dev", "generic-chat", true, false, true, "", "x")
	msg := e.msg.String()
	if e.code == 0 || e.sp.role != "" || !strings.Contains(msg, "no confirmation available: this run will write to your store, which cannot be undone, so it needs --approve") || strings.Contains(msg, "not grounded") {
		t.Fatalf("a grounded writer with closed input must refuse with write wording: code=%d msg=%q", e.code, msg)
	}
	e = runPick(t, "generated", "dev", "generic-chat", true, false, true, "", "x")
	msg = e.msg.String()
	if e.code == 0 || e.sp.role != "" || !strings.Contains(msg, "no confirmation available: this answer is not grounded, so it needs --approve") {
		t.Fatalf("an ungrounded reader with closed input keeps the provenance wording: code=%d msg=%q", e.code, msg)
	}
}

// A ledger with no final record may be missing whatever came after its last
// one: the block says the counts stop there.
func TestReceiptNotesUnterminatedLeafLedger(t *testing.T) {
	dir := receiptLedgersWith(t, identity.Invoker{Subject: "dana@example.com", Method: "asserted"}, "grounded",
		[]engine.Event{toolCall("memory_upsert", "succeeded")})
	path := filepath.Join(dir, "r-leaf.jsonl")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	if err := os.WriteFile(path, []byte(strings.Join(lines[:len(lines)-1], "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	renderReceipt(&b, dir, "r-orch")
	block := leafBlock(t, b.String())
	if !strings.Contains(block, "    ledger completeness unterminated: this ledger has no final record, so calls made after its last record are not counted below\n") ||
		!strings.Contains(block, "    write-tool calls succeeded: 1 (memory_upsert on memory ×1)\n") {
		t.Errorf("an unterminated leaf ledger must be noted on its block, its counts unqualified:\n%s", b.String())
	}
}

// roleRecorder is a scriptSpawner that also records which roles it was asked
// to start, so a consent test can prove the leaf was or was not spawned.
type roleRecorder struct {
	*scriptSpawner
	roles []string
}

func (r *roleRecorder) Spawn(ctx context.Context, role, wf, in string, b engine.Binding) (rungateway.SpawnResult, error) {
	r.roles = append(r.roles, role)
	return r.scriptSpawner.Spawn(ctx, role, wf, in, b)
}

// runConsentFixture drives runOrchestration with the classifier picking
// dev/generic-chat, whose "chat" agent has the given grounding, and reads the
// ledger back from disk.
// consentOpts configures runConsentFixture. in, when set, builds the input
// stream from the run's open ledger (so a test can break the log mid-prompt);
// otherwise input is read as given.
type consentOpts struct {
	mut         func(*config.Config)
	approve     map[string]bool
	interactive bool
	input       string
	in          func(*engine.Log) io.Reader
	ctx         context.Context
}

func runConsentFixture(t *testing.T, grounding string, o consentOpts) (orchResult, *roleRecorder, identity.Invoker) {
	t.Helper()
	cfg := askCfg()
	for i := range cfg.Agents {
		if cfg.Agents[i].Name == "chat" {
			cfg.Agents[i].Grounding = grounding
		}
	}
	if o.mut != nil {
		o.mut(&cfg)
	}
	reg, errs := registry.Build(cfg)
	if len(errs) > 0 {
		t.Fatalf("registry: %v", errs)
	}
	orch, _ := reg.Agent(orchestratorAgent)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	store, err := newStore(t)
	if err != nil {
		t.Fatal(err)
	}
	sp := &roleRecorder{scriptSpawner: &scriptSpawner{store: store, byRole: map[string]string{
		routerRole: `{"role":"dev","workflow":"generic-chat"}`, "dev": "the answer",
	}}}
	gw := rungateway.New(cfg.Gateway, ".", nil, logger, "").WithSpawner(sp)
	dir := t.TempDir()
	runID := engine.NewRunID()
	log, err := engine.OpenLog(dir, runID)
	if err != nil {
		t.Fatal(err)
	}
	inv := identity.Invoker{Subject: "dana@example.com", Groups: []string{"eng"}}
	menu := projectMenu(orch, reg)
	var in io.Reader = strings.NewReader(o.input)
	if o.in != nil {
		in = o.in(log)
	}
	ctx := o.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	var served servedLeaf
	var out, msg strings.Builder
	code := runOrchestration(ctx, orchestration{
		gw: gw, bind: engine.Binding{Invoker: inv, Role: orchestratorRole, Workflow: askWorkflow, RunID: runID},
		orch: orch, reg: reg, menu: menu, admitted: menu, prompt: "hi", store: store,
		log: log, logger: logger, approve: o.approve, interactive: o.interactive,
		in: in, out: &out, msg: &msg, served: &served,
	})
	if o.in == nil {
		if err := log.Close(); err != nil {
			t.Fatal(err)
		}
	}
	events, _, err := engine.ReadLog(dir, runID)
	if err != nil {
		t.Fatalf("read ledger: %v", err)
	}
	return orchResult{events: events, code: code, out: out.String(), msg: msg.String(), answered: served.answered}, sp, inv
}

// consentEvents returns the approval events on the ledger, in order.
func consentEvents(events []engine.Event) (reqs, resolved []engine.Event) {
	for _, e := range events {
		switch e.Type {
		case "approval_requested":
			reqs = append(reqs, e)
		case "approval_resolved":
			resolved = append(resolved, e)
		}
	}
	return reqs, resolved
}

// writeLeaf gives the picked leaf's agent a read-write tool grant, so the
// gate's reason is "write".
func writeLeaf(c *config.Config) {
	c.Gateway.Tools = memoryTools
	for i := range c.Agents {
		if c.Agents[i].Name == "chat" {
			c.Agents[i].Grounding = "grounded"
			c.Agents[i].Tools = []config.ToolGrant{{Resource: "memory", Tools: []string{"memory_upsert"}, Mode: "read-write"}}
		}
	}
}

// execLeaf gives the picked leaf's agent an exec grant, so the reason is "exec".
func execLeaf(c *config.Config) {
	for i := range c.Agents {
		if c.Agents[i].Name == "chat" {
			c.Agents[i].Grounding = "grounded"
			c.Agents[i].Exec = config.ExecConfig{Runtime: "refexec", URL: "unix:///run/agenthof-exec/refexec.sock", Timeout: 30 * time.Second, Allow: []config.ExecEntry{{Exe: "cat"}}}
		}
	}
}

// viaWriteLeaf makes the picked leaf grounded but able to spawn a writer, so
// the gate fires through the may_spawn tree.
func viaWriteLeaf(c *config.Config) {
	writeLeaf(c)
	for i := range c.Agents {
		if c.Agents[i].Name == "chat" {
			c.Agents[i].Tools = nil
			c.Agents[i].MaySpawn = []config.SpawnTarget{{Role: "wrole", Workflow: "wwf"}}
		}
	}
	c.Agents = append(c.Agents, config.AgentDef{Name: "writer", Endpoint: "https://x", SourceFile: "a/writer.yaml", Grounding: "grounded",
		Tools: []config.ToolGrant{{Resource: "memory", Tools: []string{"memory_upsert"}, Mode: "read-write"}}})
	c.Workflows = append(c.Workflows, config.WorkflowDef{Name: "wwf", SourceFile: "w/wwf.yaml", Steps: []config.Step{{Name: "s", Agent: "writer"}}})
	c.Roles = append(c.Roles, config.RoleDef{Name: "wrole", Workflows: []string{"wwf"}, AllowedGroups: []string{"*"}, SourceFile: "r/wrole.yaml"})
}

func TestAskConsent(t *testing.T) {
	devPick := map[string]bool{"dev/generic-chat": true}
	cases := []struct {
		name        string
		grounding   string
		mut         func(*config.Config)
		approve     map[string]bool
		interactive bool
		input       string
		reason      string
		subject     string
		wantGate    bool
		decision    string
		mode        string
		noApprover  bool
		wantLeaf    bool
	}{
		{name: "grounded pick has no gate", grounding: "grounded", wantLeaf: true},
		{name: "approve match is granted", grounding: "generated", approve: devPick, wantGate: true, decision: "granted", mode: "pre_consented", wantLeaf: true},
		{name: "approve mismatch is denied", grounding: "generated", approve: map[string]bool{"dev/other": true}, wantGate: true, decision: "denied", mode: "no_consent", noApprover: true},
		{name: "non-interactive without approve is denied", grounding: "generated", wantGate: true, decision: "denied", mode: "no_consent", noApprover: true},
		{name: "interactive yes is granted", grounding: "generated", interactive: true, input: "y\n", wantGate: true, decision: "granted", mode: "interactive", wantLeaf: true},
		{name: "interactive no is declined", grounding: "generated", interactive: true, input: "n\n", wantGate: true, decision: "denied", mode: "declined"},
		{name: "interactive empty input is no_consent", grounding: "generated", interactive: true, input: "", wantGate: true, decision: "denied", mode: "no_consent", noApprover: true},
		{name: "interactive approve mismatch still prompts", grounding: "generated", approve: map[string]bool{"dev/other": true}, interactive: true, input: "y\n", wantGate: true, decision: "granted", mode: "interactive", wantLeaf: true},
		{name: "write reason approved", mut: writeLeaf, reason: "write", approve: devPick, wantGate: true, decision: "granted", mode: "pre_consented", wantLeaf: true},
		{name: "write reason denied", mut: writeLeaf, reason: "write", wantGate: true, decision: "denied", mode: "no_consent", noApprover: true},
		{name: "exec reason denied", mut: execLeaf, reason: "exec", wantGate: true, decision: "denied", mode: "no_consent", noApprover: true},
		{name: "via-spawn subject names the hop", mut: viaWriteLeaf, reason: "write", subject: "dev/generic-chat via wrole/wwf", wantGate: true, decision: "denied", mode: "no_consent", noApprover: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r, sp, inv := runConsentFixture(t, c.grounding, consentOpts{mut: c.mut, approve: c.approve, interactive: c.interactive, input: c.input})
			rep := completeness.Check(r.events)
			if rep.Verdict != completeness.Complete {
				t.Fatalf("ledger must be complete, got %s — %s", rep.Verdict, rep.Detail)
			}
			reqs, resolved := consentEvents(r.events)
			leaf := 0
			for _, role := range sp.roles {
				if role == "dev" {
					leaf++
				}
			}
			if (leaf == 1) != c.wantLeaf || leaf > 1 {
				t.Fatalf("leaf spawns = %d, want spawned=%v (msg=%q)", leaf, c.wantLeaf, r.msg)
			}
			wantDoors := 1 // the classifier
			if c.wantLeaf {
				wantDoors = 2
			}
			if rep.DoorCalls != wantDoors {
				t.Fatalf("door calls = %d, want %d", rep.DoorCalls, wantDoors)
			}
			if !c.wantGate {
				if len(reqs) != 0 || len(resolved) != 0 || r.code != 0 || !r.answered {
					t.Fatalf("a grounded pick must not gate: reqs=%d resolved=%d code=%d answered=%v", len(reqs), len(resolved), r.code, r.answered)
				}
				return
			}
			if len(reqs) != 1 || len(resolved) != 1 {
				t.Fatalf("want one request and one resolution, got %d and %d", len(reqs), len(resolved))
			}
			reason, subject := c.reason, c.subject
			if reason == "" {
				reason = "grounding"
			}
			if subject == "" {
				subject = "dev/generic-chat"
			}
			if q := reqs[0]; q.ConsentKind != "computed_risk" || q.ConsentSubject != subject || q.Reason != reason {
				t.Fatalf("request = %+v", q)
			}
			a := resolved[0]
			if a.Decision != c.decision || a.DecisionMode != c.mode || a.RequestID != "" || a.ConsentSubject != subject {
				t.Fatalf("resolution = %+v", a)
			}
			var wantApprover *identity.Invoker
			if !c.noApprover {
				wantApprover = &inv
			}
			if !reflect.DeepEqual(a.Approver, wantApprover) {
				t.Fatalf("approver = %+v, want %+v", a.Approver, wantApprover)
			}
			if c.wantLeaf {
				if r.code != 0 || !r.answered {
					t.Fatalf("granted run must answer: code=%d msg=%q", r.code, r.msg)
				}
				return
			}
			if r.code != 1 || r.answered || r.out != "" {
				t.Fatalf("denied run must fail with nothing printed: code=%d out=%q", r.code, r.out)
			}
			last := r.events[len(r.events)-1]
			if last.Type != "workflow_finished" || last.Status != "failed" || last.Reason != "not confirmed" {
				t.Fatalf("terminal = %+v", last)
			}
			sawStepFailed := false
			for _, e := range r.events {
				sawStepFailed = sawStepFailed || e.Type == "step_failed"
			}
			if !sawStepFailed {
				t.Fatal("a denied run must record step_failed")
			}
			// The ordering is part of the contract: request, then resolution,
			// both before the workflow's terminal.
			var order []string
			for _, e := range r.events {
				if e.Type == "approval_requested" || e.Type == "approval_resolved" {
					order = append(order, e.Type)
				}
			}
			if strings.Join(order, ",") != "approval_requested,approval_resolved" {
				t.Fatalf("order = %v", order)
			}
		})
	}
}

// cancelOnRead cancels the run's context from inside the first read and then
// blocks, so the cancellation lands while the prompt is waiting for input.
type cancelOnRead struct {
	cancel context.CancelFunc
	block  chan struct{}
}

func (c *cancelOnRead) Read([]byte) (int, error) {
	c.cancel()
	<-c.block
	return 0, io.EOF
}

// A cancelled prompt is recorded as cancelled, not as a human's decline, and
// names no approver: nobody decided.
func TestAskConsentCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	rd := &cancelOnRead{cancel: cancel, block: make(chan struct{})}
	defer close(rd.block)
	r, sp, _ := runConsentFixture(t, "generated", consentOpts{interactive: true, ctx: ctx, in: func(*engine.Log) io.Reader { return rd }})
	_, resolved := consentEvents(r.events)
	if len(resolved) != 1 || resolved[0].Decision != "denied" || resolved[0].DecisionMode != "cancelled" || resolved[0].Approver != nil {
		t.Fatalf("resolved = %+v", resolved)
	}
	for _, role := range sp.roles {
		if role == "dev" {
			t.Fatal("a cancelled consent must not spawn the leaf")
		}
	}
}

// closeThenYes closes the run's ledger on its first read and then answers
// yes: the grant is real but its record cannot be written.
type closeThenYes struct {
	log  *engine.Log
	done bool
	r    io.Reader
}

func (c *closeThenYes) Read(p []byte) (int, error) {
	if !c.done {
		c.done = true
		_ = c.log.Close()
		c.r = strings.NewReader("y\n")
	}
	return c.r.Read(p)
}

// A granted consent whose approval_resolved cannot be written must not launch
// the leaf: an unrecorded consent never starts anything.
func TestAskConsentGrantNotRecordedDoesNotSpawn(t *testing.T) {
	r, sp, _ := runConsentFixture(t, "generated", consentOpts{interactive: true, in: func(l *engine.Log) io.Reader { return &closeThenYes{log: l} }})
	for _, role := range sp.roles {
		if role == "dev" {
			t.Fatalf("leaf was spawned although the consent was not recorded (msg=%q)", r.msg)
		}
	}
	if r.code != 1 || r.answered || r.out != "" {
		t.Fatalf("must fail closed: code=%d answered=%v out=%q", r.code, r.answered, r.out)
	}
	// Positive preconditions: the gate was reached (the request landed) and
	// the failure is the resolution write, so the test cannot pass vacuously.
	requested, resolved := consentEvents(r.events)
	if len(requested) != 1 || len(resolved) != 0 {
		t.Fatalf("want request recorded and no resolution: requested=%d resolved=%d", len(requested), len(resolved))
	}
	if !strings.Contains(r.msg, "run ledger write failed") {
		t.Fatalf("msg = %q", r.msg)
	}
}

// When the request itself could not be recorded, the prompt is not shown and
// the leaf does not run.
func TestAskConsentRequestNotRecordedSkipsPrompt(t *testing.T) {
	cfg := askCfg()
	for i := range cfg.Agents {
		if cfg.Agents[i].Name == "chat" {
			cfg.Agents[i].Grounding = "generated"
		}
	}
	reg, errs := registry.Build(cfg)
	if len(errs) > 0 {
		t.Fatalf("registry: %v", errs)
	}
	orch, _ := reg.Agent(orchestratorAgent)
	menu := projectMenu(orch, reg)
	var out, msg strings.Builder
	spawned := false
	_, _, code := dispatchPick(context.Background(), pickRun{
		spawn: func(context.Context, string, string, string) (rungateway.SpawnResult, error) {
			spawned = true
			return rungateway.SpawnResult{}, nil
		},
		reg: reg, menu: menu, admitted: menu, prompt: "hi", appendEvent: noEvent,
		ledgerFailed: func() bool { return true }, interactive: true,
		in: strings.NewReader("y\n"), out: &out, msg: &msg, runID: "r",
		logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}, "dev", "generic-chat", true)
	if strings.Contains(msg.String(), "[y/N]") || spawned || code != 1 {
		t.Fatalf("must skip the prompt and fail closed: code=%d spawned=%v msg=%q", code, spawned, msg.String())
	}
}

// The removed --yes flag is refused with a pointer to its replacement.
func TestAskYesFlagHint(t *testing.T) {
	var out, errb strings.Builder
	if code := cmdAsk([]string{"--yes", "hi"}, &out, &errb); code != 2 {
		t.Fatalf("code = %d", code)
	}
	if !strings.Contains(errb.String(), "use --approve <role>/<workflow> instead of --yes") {
		t.Fatalf("stderr = %q", errb.String())
	}
}

func TestCliResolverDecisions(t *testing.T) {
	inv := identity.Static("dev@x")
	d := confirmDecision{confirm: true, reason: reasonWrite}
	mk := func(approve map[string]bool, interactive bool, in string) (*cliResolver, *bytes.Buffer) {
		var msg bytes.Buffer
		return &cliResolver{approve: approve, interactive: interactive, in: strings.NewReader(in), msg: &msg,
			invoker: inv, runID: "r-1", role: "se", workflow: "fix", d: d}, &msg
	}
	req := approvalRequest{Subject: "se/fix", Reason: string(reasonWrite)}

	r, msg := mk(map[string]bool{"se/fix": true}, false, "")
	if got := r.resolve(context.Background(), req, "h"); !got.Granted || got.Mode != "pre_consented" || got.Approver == nil || !reflect.DeepEqual(*got.Approver, inv) || got.RequestID != "" {
		t.Fatalf("pre_consented: %+v", got)
	}
	if msg.Len() != 0 {
		t.Fatalf("pre_consented printed %q", msg.String())
	}

	r, msg = mk(nil, false, "")
	if got := r.resolve(context.Background(), req, "h"); got.Granted || got.Mode != "no_consent" || got.Approver != nil || got.RequestID != "" {
		t.Fatalf("no_consent: %+v", got)
	}
	want := "ask r-1: se/fix will write to your store (this cannot be undone) and there is no terminal to confirm on; re-run with --approve se/fix\n"
	if msg.String() != want {
		t.Fatalf("no_consent msg:\n got %q\nwant %q", msg.String(), want)
	}

	r, _ = mk(nil, true, "y\n")
	if got := r.resolve(context.Background(), req, "h"); !got.Granted || got.Mode != "interactive" || got.Approver == nil || !reflect.DeepEqual(*got.Approver, inv) || got.RequestID != "" {
		t.Fatalf("interactive: %+v", got)
	}

	r, msg = mk(nil, true, "n\n")
	if got := r.resolve(context.Background(), req, "h"); got.Granted || got.Mode != "declined" || got.Approver == nil {
		t.Fatalf("declined: %+v", got)
	}
	if !strings.HasSuffix(msg.String(), "ask r-1: not run\n") {
		t.Fatalf("declined msg %q", msg.String())
	}
}

// runAskFixture drives runAsk over a real on-disk log with a grounded "chat"
// agent and a scripted classifier pick, then reads the ledger back.
func runAskFixture(t *testing.T, origin *engine.Origin) (status string, code int, events []engine.Event) {
	t.Helper()
	cfg := askCfg()
	for i := range cfg.Agents {
		if cfg.Agents[i].Name == "chat" {
			cfg.Agents[i].Grounding = "grounded"
		}
	}
	reg, errs := registry.Build(cfg)
	if len(errs) > 0 {
		t.Fatalf("registry: %v", errs)
	}
	orch, _ := reg.Agent(orchestratorAgent)
	store, err := newStore(t)
	if err != nil {
		t.Fatal(err)
	}
	sp := &scriptSpawner{store: store, byRole: map[string]string{routerRole: `{"role":"dev","workflow":"generic-chat"}`, "dev": "the answer"}}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	gw := rungateway.New(cfg.Gateway, ".", nil, logger, "").WithSpawner(sp)
	dir := t.TempDir()
	runID := engine.NewRunID()
	log, err := engine.OpenLog(dir, runID)
	if err != nil {
		t.Fatal(err)
	}
	menu := projectMenu(orch, reg)
	var served servedLeaf
	var out, msg strings.Builder
	status, _, code = runAsk(context.Background(), askAssembly{
		reg: reg, gw: gw, orch: orch, store: store, log: log,
		bind:   engine.Binding{Role: orchestratorRole, Workflow: askWorkflow, RunID: runID},
		prompt: "hi", origin: origin, menu: menu, admitted: menu,
		out: &out, msg: &msg, in: strings.NewReader(""), logger: logger, served: &served,
	})
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	events, _, err = engine.ReadLog(dir, runID)
	if err != nil {
		t.Fatalf("read ledger: %v", err)
	}
	return status, code, events
}

func TestRunAskGroundedPick(t *testing.T) {
	status, code, events := runAskFixture(t, nil)
	if status != "succeeded" || code != 0 {
		t.Fatalf("status=%q code=%d, want succeeded/0", status, code)
	}
	var types []string
	for _, e := range events {
		if e.Type == "approval_requested" {
			t.Fatalf("a grounded pick must not ask for approval")
		}
		switch e.Type {
		case "workflow_started", "step_started", "step_succeeded", "workflow_finished":
			types = append(types, e.Type)
		}
	}
	want := []string{"workflow_started", "step_started", "step_succeeded", "workflow_finished"}
	if strings.Join(types, ",") != strings.Join(want, ",") {
		t.Fatalf("events = %v, want %v", types, want)
	}
}

func TestWorkflowStartedCarriesOrigin(t *testing.T) {
	started := func(events []engine.Event) engine.Event {
		for _, e := range events {
			if e.Type == "workflow_started" {
				return e
			}
		}
		t.Fatal("no workflow_started")
		return engine.Event{}
	}
	_, _, events := runAskFixture(t, &engine.Origin{Via: "api"})
	if o := started(events).Origin; o == nil || o.Via != "api" {
		t.Fatalf("workflow_started origin = %+v, want Via api", o)
	}
	_, _, events = runAskFixture(t, nil)
	if o := started(events).Origin; o != nil {
		t.Fatalf("CLI path must record no origin, got %+v", o)
	}
}

// servedAskFixture drives the real runAsk with the serve resolver over a stub
// AskPause and a confirm-required (ungrounded) pick, over an on-disk ledger.
func servedAskFixture(t *testing.T, pause *stubPause) (status, reason string, code int, events []engine.Event, spawned []string) {
	t.Helper()
	status, reason, code, events, spawned, _ = servedAskFixtureLeaf(t, pause)
	return status, reason, code, events, spawned
}

// servedAskFixtureLeaf is servedAskFixture that also reports the served leaf
// the run recorded.
func servedAskFixtureLeaf(t *testing.T, pause *stubPause) (status, reason string, code int, events []engine.Event, spawned []string, leaf servedLeaf) {
	t.Helper()
	status, reason, code, events, spawned, leaf, _ = servedAskFixtureScript(t, pause,
		map[string]string{routerRole: `{"role":"dev","workflow":"generic-chat"}`, "dev": "the answer"}, nil)
	return
}

// servedAskFixtureScript is the served fixture over a scripted spawner: byRole
// is what each role answers, fail is a role's refused or failed spawn. It also
// reports the run id the ask ran under.
func servedAskFixtureScript(t *testing.T, pause *stubPause, byRole map[string]string, fail map[string]rungateway.SpawnResult) (status, reason string, code int, events []engine.Event, spawned []string, leaf servedLeaf, runID string) {
	t.Helper()
	cfg := askCfg()
	reg, errs := registry.Build(cfg)
	if len(errs) > 0 {
		t.Fatalf("registry: %v", errs)
	}
	orch, _ := reg.Agent(orchestratorAgent)
	store, err := newStore(t)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	runID = engine.NewRunID()
	log, err := engine.OpenLog(dir, runID)
	if err != nil {
		t.Fatal(err)
	}
	sp := &recordingSpawner{scriptSpawner: scriptSpawner{store: store, byRole: byRole, fail: fail}}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	gw := rungateway.New(cfg.Gateway, ".", nil, logger, "").WithSpawner(sp)
	menu := projectMenu(orch, reg)
	var served servedLeaf
	var out, msg strings.Builder
	status, reason, code = runAsk(context.Background(), askAssembly{
		reg: reg, gw: gw, orch: orch, store: store, log: log,
		bind:   engine.Binding{Role: orchestratorRole, Workflow: askWorkflow, RunID: runID},
		prompt: "hi", resolver: servePauseResolver{runID: runID, pause: pause}, menu: menu, admitted: menu,
		out: &out, msg: &msg, in: strings.NewReader(""), logger: logger, served: &served,
	})
	_ = log.Close()
	events, _, err = engine.ReadLog(dir, runID)
	if err != nil {
		t.Fatalf("read ledger: %v", err)
	}
	return status, reason, code, events, sp.roles, served, runID
}

// recordingSpawner is a scriptSpawner that records the roles it spawned.
type recordingSpawner struct {
	scriptSpawner
	roles []string
}

func (s *recordingSpawner) Spawn(ctx context.Context, role, wf, in string, b engine.Binding) (rungateway.SpawnResult, error) {
	s.roles = append(s.roles, role)
	return s.scriptSpawner.Spawn(ctx, role, wf, in, b)
}

// The served resolver through the real runAsk seam: the resolved event keys on
// the chain hash of the request record, carries the decision the pause gave,
// and the leaf spawns only on a grant.
func TestRunAskServedPauseSeam(t *testing.T) {
	appr := identity.Static("approver@x")
	for _, tc := range []struct {
		name    string
		pause   *stubPause
		want    string
		spawned bool
		code    int
	}{
		{"grant", &stubPause{granted: true, mode: "resume", approver: &appr}, "granted", true, 0},
		{"deny", &stubPause{mode: "timeout"}, "denied", false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, _, code, events, roles := servedAskFixture(t, tc.pause)
			leaf := false
			for _, r := range roles {
				if r == "dev" {
					leaf = true
				}
			}
			if leaf != tc.spawned || code != tc.code {
				t.Fatalf("status=%q code=%d roles=%v, want spawned=%v code=%d", status, code, roles, tc.spawned, tc.code)
			}
			ri, qi := -1, -1
			for i, e := range events {
				switch e.Type {
				case "approval_requested":
					qi = i
				case "approval_resolved":
					ri = i
				}
			}
			if qi < 0 || ri != qi+1 {
				t.Fatalf("want approval_resolved right after approval_requested: req=%d res=%d", qi, ri)
			}
			res := events[ri]
			if res.RequestID == "" || res.RequestID != events[ri].Prev || res.RequestID != tc.pause.requestID {
				t.Fatalf("request_id %q, prev %q, handed to pause %q: want all equal (chain hash of the request)", res.RequestID, events[ri].Prev, tc.pause.requestID)
			}
			if res.Decision != tc.want || res.DecisionMode != tc.pause.mode || !reflect.DeepEqual(res.Approver, tc.pause.approver) {
				t.Fatalf("resolved = %+v, want %s/%s/%v", res, tc.want, tc.pause.mode, tc.pause.approver)
			}
		})
	}
}

// A request that could not be recorded must not reach the served pause: the
// run fails closed, with nothing parked and nothing spawned.
func TestDispatchPickLedgerFailedSkipsServedPause(t *testing.T) {
	reg, errs := registry.Build(askCfg())
	if len(errs) > 0 {
		t.Fatalf("registry: %v", errs)
	}
	orch, _ := reg.Agent(orchestratorAgent)
	menu := projectMenu(orch, reg)
	pause := &stubPause{granted: true, mode: "resume"}
	spawned := false
	status, reason, code := dispatchPick(context.Background(), pickRun{
		spawn: func(context.Context, string, string, string) (rungateway.SpawnResult, error) {
			spawned = true
			return rungateway.SpawnResult{}, nil
		},
		reg: reg, menu: menu, admitted: menu, prompt: "hi", appendEvent: noEvent,
		ledgerFailed: func() bool { return true }, head: func() string { return "stale" },
		resolver: servePauseResolver{runID: "r", pause: pause},
		in:       strings.NewReader(""), out: io.Discard, msg: io.Discard, runID: "r",
		logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}, "dev", "generic-chat", true)
	if pause.runID != "" || spawned {
		t.Fatalf("pause reached=%v spawned=%v although the request was not recorded", pause.runID != "", spawned)
	}
	if status != "failed" || reason != "run ledger write failed" || code != 1 {
		t.Fatalf("status=%q reason=%q code=%d", status, reason, code)
	}
}

// A served leaf that answered carries its answer digest for serve's /answer; a
// run whose confirmation was denied (no leaf spawned) carries none.
func TestServedLeafRecordsAnswerSHAOnlyWhenAnswered(t *testing.T) {
	appr := identity.Static("approver@x")
	_, _, code, _, _, leaf := servedAskFixtureLeaf(t, &stubPause{granted: true, mode: "resume", approver: &appr})
	sum := sha256.Sum256([]byte("the answer"))
	if code != 0 || !leaf.answered || leaf.answerSHA != hex.EncodeToString(sum[:]) {
		t.Fatalf("code %d leaf %+v: want the answer's sha256", code, leaf)
	}
	_, _, code, _, _, leaf = servedAskFixtureLeaf(t, &stubPause{mode: "timeout"})
	if code == 0 || leaf.answered || leaf.answerSHA != "" {
		t.Fatalf("code %d leaf %+v: a denied pick records no answer", code, leaf)
	}
}

// announceAnswer through the real runAsk seam: Answered fires exactly once,
// with the leaf's answer digest, on an answered run, and never on a denied,
// no-match or leaf-failed run.
func TestAnnounceAnswerOnlyForAnsweredRun(t *testing.T) {
	appr := identity.Static("approver@x")
	route := `{"role":"dev","workflow":"generic-chat"}`
	for _, tc := range []struct {
		name   string
		pause  *stubPause
		byRole map[string]string
		fail   map[string]rungateway.SpawnResult
		want   bool
	}{
		{"answered", &stubPause{granted: true, mode: "resume", approver: &appr}, map[string]string{routerRole: route, "dev": "the answer"}, nil, true},
		{"denied", &stubPause{mode: "timeout"}, map[string]string{routerRole: route, "dev": "the answer"}, nil, false},
		{"no match", &stubPause{granted: true, mode: "resume", approver: &appr}, map[string]string{routerRole: `null`}, nil, false},
		{"leaf failed", &stubPause{granted: true, mode: "resume", approver: &appr}, map[string]string{routerRole: route},
			map[string]rungateway.SpawnResult{"dev": {Status: "failed", Reason: "boom"}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, _, _, _, _, leaf, runID := servedAskFixtureScript(t, tc.pause, tc.byRole, tc.fail)
			announceAnswer(tc.pause, runID, status, leaf)
			if !tc.want {
				if len(tc.pause.answered) != 0 {
					t.Fatalf("status %q: Answered called %v on a run with no answer", status, tc.pause.answered)
				}
				return
			}
			sum := sha256.Sum256([]byte("the answer"))
			want := [][2]string{{runID, hex.EncodeToString(sum[:])}}
			if !reflect.DeepEqual(tc.pause.answered, want) {
				t.Fatalf("Answered calls = %v, want %v", tc.pause.answered, want)
			}
		})
	}
}

// askDisableFiles is an installable configuration whose ask workflow's own
// step names "front", NOT the orchestrator agent: disabling the orchestrator
// therefore pauses no step of the ask workflow, so only the orchestrator-
// specific check can refuse it.
var askDisableFiles = map[string]string{
	"gateway.yaml":                "models:\n  fast:\n    endpoint: http://localhost:4000\n    model: fast\nspawn:\n  max_depth: 2\n  max_parallel: 2\n  max_total_spawns: 4\nspawn_supervisor: unix:///nonexistent/agenthof-spawn/refspawn.sock\n",
	"agents/orchestrator.yaml":    "name: orchestrator\nmodel: fast\ninstruction: route\noutput: text\nendpoint: http://127.0.0.1:8080/\nmay_spawn:\n  - {role: router-chat, workflow: router-chat}\n  - {role: dev, workflow: generic-chat}\n",
	"agents/front.yaml":           "name: front\nmodel: fast\ninstruction: front\noutput: text\nendpoint: http://127.0.0.1:8080/\n",
	"agents/router.yaml":          "name: router\nmodel: fast\ninstruction: classify\noutput: text\nendpoint: http://127.0.0.1:8080/\n",
	"agents/chat.yaml":            "name: chat\ndescription: a general chat agent\nmodel: fast\ninstruction: answer\noutput: text\ngrounding: generated\nendpoint: http://127.0.0.1:8080/\n",
	"workflows/ask.yaml":          "name: ask\nsteps:\n  - name: s\n    agent: front\n",
	"workflows/router-chat.yaml":  "name: router-chat\ndescription: classifies a request\nsteps:\n  - name: s\n    agent: router\n",
	"workflows/generic-chat.yaml": "name: generic-chat\ndescription: answers general questions\nsteps:\n  - name: s\n    agent: chat\n",
	"roles/orchestrator.yaml":     "name: orchestrator\nworkflows: [ask]\nallowed_groups: [eng]\n",
	"roles/router-chat.yaml":      "name: router-chat\nworkflows: [router-chat]\nallowed_groups: [\"*\"]\n",
	"roles/dev.yaml":              "name: dev\nworkflows: [generic-chat]\nallowed_groups: [\"*\"]\n",
	"roles/admin.yaml":            "name: admin\ndescription: applies configuration\nallowed_groups: [eng]\ncontrol: [apply, enable, disable]\n",
}

func TestAsk_DisabledOrchestrator_Native(t *testing.T) {
	t.Setenv("AGENTHOF_TOKEN", "")
	root := t.TempDir()
	for name, body := range askDisableFiles {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ctl := filepath.Join(t.TempDir(), "control.jsonl")
	var out bytes.Buffer
	if code := cmdApply([]string{"--config", root, "--control-log", ctl, "--as", "dana@example.com", "--groups", "eng"}, &out); code != 0 {
		t.Fatalf("apply: %d\n%s", code, out.String())
	}
	if code := cmdRegistry([]string{"disable", "orchestrator", "--config", root, "--control-log", ctl, "--as", "dana@example.com", "--groups", "eng"}, &out); code != 0 {
		t.Fatalf("disable: %d\n%s", code, out.String())
	}
	logs := t.TempDir()
	var stderr bytes.Buffer
	code := cmdAsk([]string{"--approve", "dev/generic-chat", "--as", "dana@example.com", "--groups", "eng", "--config", root, "--control-log", ctl, "--log-dir", logs, "--artifact-dir", t.TempDir(), "what is a mutex"}, io.Discard, &stderr)
	want := engine.DisabledAgentReason(askWorkflow, orchestratorAgent)
	m := regexp.MustCompile(`ask (r-[0-9a-f]{16}) refused: `).FindStringSubmatch(stderr.String())
	if code != 1 || m == nil || !strings.Contains(stderr.String(), want) {
		t.Fatalf("a disabled orchestrator must be a recorded refusal: code=%d\n%s", code, stderr.String())
	}
	ev, _, err := engine.ReadLog(logs, m[1])
	if err != nil || len(ev) != 1 || ev[0].Type != "run_refused" || ev[0].Reason != want {
		t.Fatalf("ledger: %+v %v", ev, err)
	}
}

func TestAsk_DisabledOrchestrator_Serve(t *testing.T) {
	cfg := askCfg()
	for i := range cfg.Agents {
		if cfg.Agents[i].Name == orchestratorAgent {
			f := false
			cfg.Agents[i].Enabled = &f
		}
	}
	// The ask workflow's own step names a different, enabled agent.
	cfg.Workflows[0].Steps[0].Agent = "chat"
	reg, errs := registry.Build(cfg)
	if reg == nil {
		t.Fatal(errs)
	}
	p := preparedRun{deps: &runDeps{cfg: cfg, reg: reg}}
	inv := identity.Static("dana@example.com")
	// A plain run of the ask workflow never executes the orchestrator: the
	// shared gate admits it.
	if reason, _, ok := p.Admit(orchestratorRole, askWorkflow, inv); !ok {
		t.Fatalf("a plain run must not be refused by the orchestrator check: %q", reason)
	}
	// The ask door's own synchronous gate refuses it.
	reason, kind, ok := p.AdmitAsk(inv)
	if ok || kind != engine.RefuseConfigState || reason != engine.DisabledAgentReason(askWorkflow, orchestratorAgent) {
		t.Fatalf("the ask gate must refuse a disabled orchestrator: %q kind=%v ok=%v", reason, kind, ok)
	}
}

func TestAsk_PausedPick_RefusedBeforeConsent(t *testing.T) {
	cfg := askCfg()
	for i := range cfg.Agents {
		if cfg.Agents[i].Name == "chat" {
			f := false
			cfg.Agents[i].Enabled = &f
			cfg.Agents[i].Grounding = "generated" // would normally need confirmation
		}
	}
	reg, errs := registry.Build(cfg)
	if reg == nil {
		t.Fatal(errs)
	}
	store, err := artifact.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sp := &answerSpawner{store: store, answer: "x"}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	orch, _ := reg.Agent(orchestratorAgent)
	gw := rungateway.New(cfg.Gateway, ".", nil, logger, "").WithSpawner(sp)
	menu := projectMenu(orch, reg)
	var events []engine.Event
	var out, msg strings.Builder
	status, reason, code := dispatchPick(context.Background(), pickRun{
		spawn: askSpawn(gw, engine.Binding{RunID: "r-orch"}, orch, func(engine.Event) {}),
		reg:   reg, menu: menu, admitted: menu, prompt: "hello", store: store,
		appendEvent: func(e engine.Event) { events = append(events, e) }, interactive: true,
		in: strings.NewReader("y\n"), out: &out, msg: &msg, runID: "r-orch", logger: logger,
	}, "dev", "generic-chat", true)
	want := engine.DisabledAgentReason("generic-chat", "chat")
	if status != "failed" || reason != want || code == 0 {
		t.Fatalf("a paused pick must finish failed with the disabled reason: %q %q %d", status, reason, code)
	}
	for _, e := range events {
		if e.Type == "approval_requested" || e.Type == "approval_resolved" {
			t.Fatalf("no consent may be requested for a pick that cannot run: %+v", e)
		}
	}
	if sp.role != "" || strings.Contains(msg.String(), "[y/N]") {
		t.Fatalf("nothing may be asked or spawned: role=%q msg=%q", sp.role, msg.String())
	}
}

// An invoker outside the orchestrator role's groups gets the authorization
// refusal, never the kill-switch state of the orchestrator.
func TestAsk_DisabledOrchestrator_UnadmittedGetsAuthReason(t *testing.T) {
	t.Setenv("AGENTHOF_TOKEN", "")
	root := t.TempDir()
	for name, body := range askDisableFiles {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ctl := filepath.Join(t.TempDir(), "control.jsonl")
	var out bytes.Buffer
	if code := cmdApply([]string{"--config", root, "--control-log", ctl, "--as", "dana@example.com", "--groups", "eng"}, &out); code != 0 {
		t.Fatalf("apply: %d\n%s", code, out.String())
	}
	if code := cmdRegistry([]string{"disable", "orchestrator", "--config", root, "--control-log", ctl, "--as", "dana@example.com", "--groups", "eng"}, &out); code != 0 {
		t.Fatalf("disable: %d\n%s", code, out.String())
	}
	logs := t.TempDir()
	var stderr bytes.Buffer
	code := cmdAsk([]string{"--approve", "dev/generic-chat", "--as", "mallory", "--groups", "other", "--config", root, "--control-log", ctl, "--log-dir", logs, "--artifact-dir", t.TempDir(), "what is a mutex"}, io.Discard, &stderr)
	m := regexp.MustCompile(`ask (r-[0-9a-f]{16}) refused: `).FindStringSubmatch(stderr.String())
	if code != 1 || m == nil || !strings.Contains(stderr.String(), "requires membership") || strings.Contains(stderr.String(), "disabled") {
		t.Fatalf("an unadmitted caller must get the authorization reason: code=%d\n%s", code, stderr.String())
	}
	ev, _, err := engine.ReadLog(logs, m[1])
	if err != nil || len(ev) != 1 || ev[0].Type != "run_refused" || !strings.Contains(ev[0].Reason, "requires membership") {
		t.Fatalf("ledger: %+v %v", ev, err)
	}
}

// A pick the invoker is not admitted to finishes failed with the
// authorization reason, before any consent is requested.
func TestAsk_UnadmittedPick_RefusedBeforeConsent(t *testing.T) {
	cfg := askCfg()
	for i := range cfg.Roles {
		if cfg.Roles[i].Name == "dev" {
			cfg.Roles[i].AllowedGroups = []string{"nobody"}
		}
	}
	reg, errs := registry.Build(cfg)
	if reg == nil {
		t.Fatal(errs)
	}
	store, err := artifact.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sp := &answerSpawner{store: store, answer: "x"}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	orch, _ := reg.Agent(orchestratorAgent)
	gw := rungateway.New(cfg.Gateway, ".", nil, logger, "").WithSpawner(sp)
	menu := projectMenu(orch, reg)
	var events []engine.Event
	var out, msg strings.Builder
	status, reason, code := dispatchPick(context.Background(), pickRun{
		spawn: askSpawn(gw, engine.Binding{RunID: "r-orch"}, orch, func(engine.Event) {}),
		reg:   reg, menu: menu, admitted: menu, prompt: "hello", store: store,
		invoker:     identity.Static("mallory"),
		appendEvent: func(e engine.Event) { events = append(events, e) }, interactive: true,
		in: strings.NewReader("y\n"), out: &out, msg: &msg, runID: "r-orch", logger: logger,
	}, "dev", "generic-chat", true)
	if status != "failed" || code == 0 || !strings.Contains(reason, "requires membership") {
		t.Fatalf("an unadmitted pick must finish failed with the authorization reason: %q %q %d", status, reason, code)
	}
	for _, e := range events {
		if e.Type == "approval_requested" {
			t.Fatalf("no consent may be requested: %+v", e)
		}
	}
	if sp.role != "" {
		t.Fatal("nothing may be spawned")
	}
}
