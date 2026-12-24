package registry

import (
	"strings"
	"testing"
	"time"

	"github.com/agenthof/agenthof/internal/authz"
	"github.com/agenthof/agenthof/internal/config"
)

func baseCfg() config.Config {
	f := false
	_ = f
	return config.Config{
		Agents: []config.AgentDef{
			{Name: "planner", Model: "fast", Endpoint: "https://example.test/run", SourceFile: "agents/planner.yaml"},
			{Name: "coder", Model: "fast", Endpoint: "https://example.test/run", SourceFile: "agents/coder.yaml"},
		},
		Workflows: []config.WorkflowDef{{
			Name:       "fix-bug",
			SourceFile: "workflows/fix-bug.yaml",
			Steps: []config.Step{
				{Name: "plan", Agent: "planner"},
				{Name: "code", Agent: "coder", OnFailure: "plan"},
			},
		}},
		Roles: []config.RoleDef{{Name: "se", Workflows: []string{"fix-bug"}, AllowedGroups: []string{"*"}, SourceFile: "roles/se.yaml"}},
		Gateway: config.GatewayConfig{Models: map[string]config.ModelRoute{
			"fast": {Endpoint: "https://x/v1", Model: "m", APIKeyEnv: "K"},
		}},
	}
}

func codes(errs []ValidationError) map[string]int {
	m := map[string]int{}
	for _, e := range errs {
		m[e.Code]++
	}
	return m
}

func hasCode(errs []ValidationError, code string) bool {
	for _, e := range errs {
		if e.Code == code {
			return true
		}
	}
	return false
}

func TestValidateHappyPath(t *testing.T) {
	if errs := Validate(baseCfg()); len(errs) != 0 {
		t.Fatalf("unexpected: %v", errs)
	}
}

func TestValidate_DanglingRef_StillFatal(t *testing.T) {
	cfg := baseCfg()
	cfg.Workflows[0].Steps = append(cfg.Workflows[0].Steps, config.Step{Name: "ghost", Agent: "reviewer", OnFailure: "code"})
	errs := Validate(cfg)
	if codes(errs)["dangling-agent-ref"] != 1 {
		t.Fatalf("a step referencing a missing agent must stay a fatal dangling-agent-ref: %v", errs)
	}
}

// A disabled agent that a workflow still references is no longer a validation
// finding: the configuration is valid and installable: the workflow is paused
// at admission, not rejected at load.
func TestValidate_DisabledRef_NotFatal(t *testing.T) {
	cfg := baseCfg()
	f := false
	cfg.Agents[1].Enabled = &f // disable coder, which fix-bug's "code" step references
	errs := Validate(cfg)
	if hasCode(errs, "disabled-agent-ref") {
		t.Fatalf("a disabled-but-referenced agent must no longer be a validation finding: %v", errs)
	}
	if len(errs) != 0 {
		t.Fatalf("a config whose only oddity is a disabled referenced agent must validate clean: %v", errs)
	}
}

func TestValidateGraphRules(t *testing.T) {
	cfg := baseCfg()
	cfg.Workflows[0].Steps[0].OnFailure = "code" // forward fail-back: illegal
	if c := codes(Validate(cfg)); c["bad-graph"] != 1 {
		t.Fatalf("forward on_failure must be bad-graph: %v", c)
	}
	cfg = baseCfg()
	cfg.Workflows[0].Steps[0].OnSuccess = "plan" // self/backward success: illegal
	if c := codes(Validate(cfg)); c["bad-graph"] != 1 {
		t.Fatalf("non-linear on_success must be bad-graph: %v", c)
	}
	cfg = baseCfg()
	cfg.Workflows[0].Steps[1].OnSuccess = "finish" // allowed on last step
	if errs := Validate(cfg); len(errs) != 0 {
		t.Fatalf("finish on last step must be legal: %v", errs)
	}
}

func TestValidateModelsRolesBounces(t *testing.T) {
	cfg := baseCfg()
	cfg.Roles[0].Workflows = []string{"nope"}
	cfg.Workflows[0].Steps[1].MaxBounces = 99
	c := codes(Validate(cfg))
	if c["dangling-workflow-ref"] != 1 || c["bad-bounces"] != 1 {
		t.Fatalf("codes: %v", c)
	}
	cfg = baseCfg()
	cfg.Agents[0].Model = "" // an agent that names no model cannot call chat; it still applies
	if errs := Validate(cfg); len(errs) != 0 {
		t.Fatalf("an agent that names no model must be legal: %v", errs)
	}
}

func TestValidateDuplicatesAndEmptiness(t *testing.T) {
	cfg := baseCfg()
	cfg.Agents = append(cfg.Agents, config.AgentDef{Name: "planner", Model: "fast", SourceFile: "agents/dup.yaml"})
	cfg.Workflows = append(cfg.Workflows, config.WorkflowDef{Name: "empty", SourceFile: "workflows/empty.yaml"})
	cfg.Roles = append(cfg.Roles, config.RoleDef{Name: "idle", AllowedGroups: []string{"*"}, SourceFile: "roles/idle.yaml"})
	c := codes(Validate(cfg))
	if c["duplicate-name"] != 1 || c["no-steps"] != 1 || c["no-capability"] != 1 {
		t.Fatalf("codes: %v", c)
	}
}

func TestValidateRejectsRoleWithNoAccessFloor(t *testing.T) {
	cfg := config.Config{
		Workflows: []config.WorkflowDef{{Name: "fix-bug", Steps: []config.Step{{Name: "s", Agent: "a"}}, SourceFile: "workflows/fix-bug.yaml"}},
		Agents:    []config.AgentDef{{Name: "a", Instruction: "x", Output: "o", SourceFile: "agents/a.yaml"}},
		Roles:     []config.RoleDef{{Name: "se", Workflows: []string{"fix-bug"}, SourceFile: "roles/se.yaml"}},
	}
	errs := Validate(cfg)
	if !hasCode(errs, "no-access-floor") {
		t.Fatalf("expected no-access-floor error, got %v", errs)
	}
}

func TestValidateAcceptsPublicMarker(t *testing.T) {
	cfg := config.Config{
		Workflows: []config.WorkflowDef{{Name: "fix-bug", Steps: []config.Step{{Name: "s", Agent: "a"}}, SourceFile: "workflows/fix-bug.yaml"}},
		Agents:    []config.AgentDef{{Name: "a", Instruction: "x", Output: "o", SourceFile: "agents/a.yaml"}},
		Roles:     []config.RoleDef{{Name: "se", Workflows: []string{"fix-bug"}, AllowedGroups: []string{"*"}, SourceFile: "roles/se.yaml"}},
	}
	if hasCode(Validate(cfg), "no-access-floor") {
		t.Fatalf("public role [\"*\"] must not trigger no-access-floor")
	}
}

func TestValidateExecutionTiers(t *testing.T) {
	cfg := baseCfg()
	cfg.Agents[0].Execution = "invalid"
	c := codes(Validate(cfg))
	if c["bad-execution"] != 1 {
		t.Fatalf("invalid execution must be bad-execution: %v", c)
	}

	cfg = baseCfg()
	cfg.Agents[0].Execution = "contained"
	cfg.Agents[0].Endpoint = "https://example.com/agent"
	c = codes(Validate(cfg))
	if c["bad-execution"] != 1 || c["contained-has-endpoint"] != 0 {
		t.Fatalf("contained must be bad-execution: %v", c)
	}
	var containedMsg string
	for _, e := range Validate(cfg) {
		if e.Code == "bad-execution" {
			containedMsg = e.Msg
		}
	}
	if !strings.Contains(containedMsg, "was removed") {
		t.Fatalf("contained rejection must explain the migration: %q", containedMsg)
	}

	cfg = baseCfg()
	cfg.Agents[0].Execution = "fronted"
	cfg.Agents[0].Endpoint = ""
	c = codes(Validate(cfg))
	if c["fronted-needs-endpoint"] != 1 {
		t.Fatalf("fronted without endpoint must be fronted-needs-endpoint: %v", c)
	}

	cfg = baseCfg()
	cfg.Agents[0].Execution = ""
	cfg.Agents[0].Endpoint = ""
	errs := Validate(cfg)
	if codes(errs)["fronted-needs-endpoint"] != 1 {
		t.Fatalf("empty execution without endpoint must be fronted-needs-endpoint: %v", errs)
	}
	var emptyMsg string
	for _, e := range errs {
		if e.Code == "fronted-needs-endpoint" && e.Entity == "planner" {
			emptyMsg = e.Msg
		}
	}
	if !strings.Contains(emptyMsg, "contained tier was removed") {
		t.Fatalf("omitted execution must explain the migration: %q", emptyMsg)
	}

	cfg = baseCfg()
	cfg.Agents[0].Execution = ""
	cfg.Agents[0].Endpoint = "https://example.com/agent"
	if errs := Validate(cfg); len(errs) != 0 {
		t.Fatalf("empty execution with an endpoint is fronted and valid: %v", errs)
	}

	cfg = baseCfg()
	cfg.Agents[0].Execution = "fronted"
	cfg.Agents[0].Endpoint = "http://remote.example/run"
	if !hasCode(Validate(cfg), "bad-endpoint") {
		t.Fatal("plaintext remote endpoint must be bad-endpoint")
	}
	cfg.Agents[0].Endpoint = "https://example.com/agent"
	if hasCode(Validate(cfg), "bad-endpoint") {
		t.Fatal("https endpoint must be accepted")
	}
	cfg.Agents[0].Endpoint = "http://127.0.0.1:8080/"
	if hasCode(Validate(cfg), "bad-endpoint") {
		t.Fatal("loopback http endpoint must be accepted")
	}

	cfg = baseCfg()
	cfg.Agents[0].Execution = "fronted"
	cfg.Agents[0].Endpoint = "https://example.com/agent"
	cfg.Agents[0].Tools = []config.ToolGrant{{Resource: "github", Tools: []string{"*"}, Mode: "read-write"}}
	cfg.Gateway.Tools = map[string]config.ToolResource{
		"github": {Kind: "mcp", URL: "https://mcp/x", CredentialSource: "static_env", TokenEnv: "T"},
	}
	c = codes(Validate(cfg))
	if c["unknown-tool"] != 0 || c["bad-execution"] != 0 {
		t.Fatalf("fronted agent with declared gateway tool must be valid: %v", c)
	}

	cfg = baseCfg()
	cfg.Agents[0].Execution = "contained"
	cfg.Agents[0].Endpoint = "https://example.com/agent"
	cfg.Agents[0].Tools = []config.ToolGrant{{Resource: "nope", Tools: []string{"*"}, Mode: "read-write"}}
	if codes(Validate(cfg))["unknown-tool"] != 1 {
		t.Fatal("unknown-tool must run for every agent, including one marked contained")
	}

	cfg = baseCfg()
	cfg.Agents[0].Execution = "fronted"
	cfg.Agents[0].Endpoint = "https://example.com/agent"
	cfg.Agents[0].Model = ""
	cfg.Agents[0].Tools = nil
	agentErrs := []ValidationError{}
	for _, e := range Validate(cfg) {
		if e.Entity == "planner" {
			agentErrs = append(agentErrs, e)
		}
	}
	if len(agentErrs) != 0 {
		t.Fatalf("fronted agent with endpoint and no model should pass: %v", agentErrs)
	}
}

func TestFrontedAgentDeclaredToolValid(t *testing.T) {
	cfg := baseCfg()
	cfg.Agents[0].Execution = "fronted"
	cfg.Agents[0].Endpoint = "https://x"
	cfg.Agents[0].Tools = []config.ToolGrant{{Resource: "github", Tools: []string{"*"}, Mode: "read-write"}}
	cfg.Gateway.Tools = map[string]config.ToolResource{
		"github": {Kind: "mcp", URL: "https://mcp/x", CredentialSource: "static_env", TokenEnv: "T"},
	}
	if c := codes(Validate(cfg)); c["unknown-tool"] != 0 || c["bad-execution"] != 0 {
		t.Fatalf("declared fronted tool must be valid: %v", c)
	}
}

func TestFrontedAgentUndeclaredToolRejected(t *testing.T) {
	cfg := baseCfg()
	cfg.Agents[0].Execution = "fronted"
	cfg.Agents[0].Endpoint = "https://x"
	cfg.Agents[0].Tools = []config.ToolGrant{{Resource: "nope", Tools: []string{"*"}, Mode: "read-write"}}
	if codes(Validate(cfg))["unknown-tool"] != 1 {
		t.Fatalf("undeclared tool must be unknown-tool")
	}
}

// TestValidateToolGrants covers the grant-level rules: a grant must name a
// declared resource, both tools and mode, non-empty tool names, "*" alone
// when present, and a mode in the closed enum (mode: all is retired). A
// resource may be granted more than once only when every grant of it is
// every-tool read-write (tools: ["*"], mode: read-write); any other grant
// makes a second grant of that resource bad-tool-grant. Each malformed
// grant is reported exactly once — the shape rules continue past it — so a
// bad mode can never also land in a duplicate bucket.
func TestValidateToolGrants(t *testing.T) {
	withGrants := func(grants []config.ToolGrant) config.Config {
		cfg := baseCfg()
		cfg.Agents[0].Tools = grants
		cfg.Gateway.Tools = map[string]config.ToolResource{
			"github": {
				Kind: "mcp", URL: "https://mcp/x", CredentialSource: "static_env", TokenEnv: "T",
				ReadOnlyTools: []string{"list_issues", "get_issue"},
			},
		}
		return cfg
	}
	star := []string{"*"}
	cases := []struct {
		name   string
		grants []config.ToolGrant
		code   string // "" = the agent must validate clean
	}{
		{"grant with neither tools nor mode", []config.ToolGrant{{Resource: "github"}}, "bad-tool-grant"},
		{"named read-write", []config.ToolGrant{{Resource: "github", Tools: []string{"list_issues", "get_issue"}, Mode: "read-write"}}, ""},
		{"every-tool read-write duplicates tolerated", []config.ToolGrant{{Resource: "github", Tools: star, Mode: "read-write"}, {Resource: "github", Tools: star, Mode: "read-write"}}, ""},
		{"unknown resource on a named grant", []config.ToolGrant{{Resource: "nope", Tools: []string{"x"}, Mode: "read-write"}}, "unknown-tool"},
		{"empty tool name", []config.ToolGrant{{Resource: "github", Tools: []string{"list_issues", ""}, Mode: "read-write"}}, "bad-tool-grant"},
		{"empty resource", []config.ToolGrant{{Resource: ""}}, "bad-tool-grant"},
		{"every-tool then named duplicate", []config.ToolGrant{{Resource: "github", Tools: star, Mode: "read-write"}, {Resource: "github", Tools: []string{"x"}, Mode: "read-write"}}, "bad-tool-grant"},
		{"named then every-tool duplicate", []config.ToolGrant{{Resource: "github", Tools: []string{"x"}, Mode: "read-write"}, {Resource: "github", Tools: star, Mode: "read-write"}}, "bad-tool-grant"},
		{"two named duplicates", []config.ToolGrant{{Resource: "github", Tools: []string{"x"}, Mode: "read-write"}, {Resource: "github", Tools: []string{"y"}, Mode: "read-write"}}, "bad-tool-grant"},
		{"every-tool read-write", []config.ToolGrant{{Resource: "github", Tools: star, Mode: "read-write"}}, ""},
		{"every read-only tool", []config.ToolGrant{{Resource: "github", Tools: star, Mode: "read-only"}}, ""},
		{"named read-only", []config.ToolGrant{{Resource: "github", Tools: []string{"list_issues"}, Mode: "read-only"}}, ""},
		{"every-tool then every-read-only duplicate", []config.ToolGrant{{Resource: "github", Tools: star, Mode: "read-write"}, {Resource: "github", Tools: star, Mode: "read-only"}}, "bad-tool-grant"},
		{"named then every-read-only duplicate", []config.ToolGrant{{Resource: "github", Tools: []string{"list_issues"}, Mode: "read-write"}, {Resource: "github", Tools: star, Mode: "read-only"}}, "bad-tool-grant"},
		{"two every-read-only duplicates", []config.ToolGrant{{Resource: "github", Tools: star, Mode: "read-only"}, {Resource: "github", Tools: star, Mode: "read-only"}}, "bad-tool-grant"},
		{"mutating tool under read-only", []config.ToolGrant{{Resource: "github", Tools: []string{"delete_repo"}, Mode: "read-only"}}, "bad-tool-grant"},
		{"bad mode", []config.ToolGrant{{Resource: "github", Tools: star, Mode: "write"}}, "bad-tool-grant"},
		{"mode all retired", []config.ToolGrant{{Resource: "github", Mode: "all"}}, "bad-tool-grant"},
		{"mode all retired even with tools", []config.ToolGrant{{Resource: "github", Tools: []string{"list_issues"}, Mode: "all"}}, "bad-tool-grant"},
		{"mode absent on a named grant", []config.ToolGrant{{Resource: "github", Tools: []string{"list_issues"}}}, "bad-tool-grant"},
		{"mode absent on a star grant never widens", []config.ToolGrant{{Resource: "github", Tools: star}}, "bad-tool-grant"},
		{"star not alone", []config.ToolGrant{{Resource: "github", Tools: []string{"*", "list_issues"}, Mode: "read-write"}}, "bad-tool-grant"},
		{"tools absent with a mode", []config.ToolGrant{{Resource: "github", Mode: "read-write"}}, "bad-tool-grant"},
		{"unknown resource every read-only", []config.ToolGrant{{Resource: "nope", Tools: star, Mode: "read-only"}}, "unknown-tool"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var agentErrs []ValidationError
			for _, e := range Validate(withGrants(tc.grants)) {
				if e.Entity == "planner" {
					agentErrs = append(agentErrs, e)
				}
			}
			c := codes(agentErrs)
			if tc.code == "" {
				if len(agentErrs) != 0 {
					t.Fatalf("expected a clean agent, got %v", agentErrs)
				}
				return
			}
			if c[tc.code] != 1 {
				t.Fatalf("codes = %v, want exactly one %s (errs: %v)", c, tc.code, agentErrs)
			}
			if tc.name == "empty resource" && c["unknown-tool"] != 0 {
				t.Fatalf("an empty resource must be reported once, as bad-tool-grant, not also as unknown-tool: %v", agentErrs)
			}
		})
	}
}

// TestValidateRejectsGrantWithoutScope: a Go-built {Resource} grant — the
// struct twin of the retired bare id — is bad-tool-grant, reported once,
// naming both remedies, and never widened to every tool. Validate stops at
// that grant (as it does for an empty resource), so an unknown resource on
// the same grant is not also unknown-tool, and the grant lands in no
// duplicate bucket.
func TestValidateRejectsGrantWithoutScope(t *testing.T) {
	for _, res := range []string{"github", "nope"} {
		cfg := baseCfg()
		cfg.Agents[0].Tools = []config.ToolGrant{{Resource: res}, {Resource: res}}
		cfg.Gateway.Tools = map[string]config.ToolResource{
			"github": {Kind: "mcp", URL: "https://mcp/x", CredentialSource: "static_env", TokenEnv: "T"},
		}
		var agentErrs []ValidationError
		for _, e := range Validate(cfg) {
			if e.Entity == "planner" {
				agentErrs = append(agentErrs, e)
			}
		}
		c := codes(agentErrs)
		if c["bad-tool-grant"] != 2 || c["unknown-tool"] != 0 || len(agentErrs) != 2 {
			t.Fatalf("resource %q: codes = %v, want one bad-tool-grant per grant and nothing else (errs: %v)", res, c, agentErrs)
		}
		for _, e := range agentErrs {
			if !strings.Contains(e.Msg, "needs tools and mode") || !strings.Contains(e.Msg, `tools: ["*"], mode: read-write`) {
				t.Fatalf("resource %q: msg = %q, want the combined remedy naming the every-tool shape", res, e.Msg)
			}
		}
	}
}

// TestValidateRetiredModeAllIsReportedOnce: the old every-tool spelling is
// rejected naming its replacement, once, and — like every shape rule — before
// the resource is looked up, so an unknown resource under mode: all is not
// also unknown-tool and the grant lands in no duplicate bucket.
func TestValidateRetiredModeAllIsReportedOnce(t *testing.T) {
	for _, res := range []string{"github", "nope"} {
		cfg := baseCfg()
		cfg.Agents[0].Tools = []config.ToolGrant{{Resource: res, Mode: "all"}, {Resource: res, Tools: []string{"*"}, Mode: "read-write"}}
		cfg.Gateway.Tools = map[string]config.ToolResource{
			"github": {Kind: "mcp", URL: "https://mcp/x", CredentialSource: "static_env", TokenEnv: "T"},
		}
		var agentErrs []ValidationError
		for _, e := range Validate(cfg) {
			if e.Entity == "planner" {
				agentErrs = append(agentErrs, e)
			}
		}
		c := codes(agentErrs)
		wantUnknown := 0
		if res == "nope" {
			wantUnknown = 1 // from the well-formed second grant only
		}
		if c["bad-tool-grant"] != 1 || c["unknown-tool"] != wantUnknown || len(agentErrs) != 1+wantUnknown {
			t.Fatalf("resource %q: codes = %v, want one bad-tool-grant for mode: all and no duplicate (errs: %v)", res, c, agentErrs)
		}
		for _, e := range agentErrs {
			if e.Code == "bad-tool-grant" && (!strings.Contains(e.Msg, "mode: all is retired") || !strings.Contains(e.Msg, `tools: ["*"], mode: read-write`)) {
				t.Fatalf("resource %q: msg = %q, want the retirement naming its replacement", res, e.Msg)
			}
		}
	}
}

func TestValidateReadOnlyRequiresClassification(t *testing.T) {
	cfg := baseCfg()
	cfg.Agents[0].Tools = []config.ToolGrant{{Resource: "github", Tools: []string{"*"}, Mode: "read-only"}}
	cfg.Gateway.Tools = map[string]config.ToolResource{
		"github": {Kind: "mcp", URL: "https://mcp/x", CredentialSource: "static_env", TokenEnv: "T"},
	}
	var agentErrs []ValidationError
	for _, e := range Validate(cfg) {
		if e.Entity == "planner" {
			agentErrs = append(agentErrs, e)
		}
	}
	c := codes(agentErrs)
	if c["bad-tool-grant"] != 1 {
		t.Fatalf("read-only without classification must be exactly one bad-tool-grant, got %v (errs: %v)", c, agentErrs)
	}
	if c["unknown-tool"] != 0 {
		t.Fatalf("expected zero unknown-tool, got %v (errs: %v)", c, agentErrs)
	}
}

func TestValidateUnknownReadOnlyIsOnlyUnknownTool(t *testing.T) {
	cfg := baseCfg()
	cfg.Agents[0].Tools = []config.ToolGrant{{Resource: "nope", Tools: []string{"*"}, Mode: "read-only"}}
	var agentErrs []ValidationError
	for _, e := range Validate(cfg) {
		if e.Entity == "planner" {
			agentErrs = append(agentErrs, e)
		}
	}
	c := codes(agentErrs)
	if c["unknown-tool"] != 1 {
		t.Fatalf("unknown-tool count = %v, want 1 (errs: %v)", c, agentErrs)
	}
	if c["bad-tool-grant"] != 0 {
		t.Fatalf("unknown resource plus mode read-only must not also be bad-tool-grant: %v", agentErrs)
	}
}

func TestValidateReadOnlyToolsEntries(t *testing.T) {
	base := func(names []string) config.Config {
		cfg := baseCfg()
		cfg.Gateway.Tools = map[string]config.ToolResource{
			"github": {Kind: "mcp", URL: "https://mcp/x", CredentialSource: "static_env", TokenEnv: "T", ReadOnlyTools: names},
		}
		return cfg
	}
	if codes(Validate(base([]string{"echo", "echo"})))["bad-tool-resource"] != 1 {
		t.Fatal("duplicate read_only_tools entry must be bad-tool-resource")
	}
	if codes(Validate(base([]string{"echo", ""})))["bad-tool-resource"] != 1 {
		t.Fatal("empty read_only_tools entry must be bad-tool-resource")
	}
	if errs := Validate(base([]string{"echo"})); len(errs) != 0 {
		t.Fatalf("a unique non-empty read_only_tools list is valid, got %v", errs)
	}
}

func TestBadCredentialSourceRejected(t *testing.T) {
	cfg := baseCfg()
	cfg.Gateway.Tools = map[string]config.ToolResource{
		"github": {Kind: "mcp", URL: "https://mcp/x", CredentialSource: "client_credentials", TokenEnv: "T"},
	}
	if codes(Validate(cfg))["bad-tool-resource"] != 1 {
		t.Fatalf("unimplemented credential_source must be bad-tool-resource")
	}
}

func TestValidateRefbridgeLaunchSpec(t *testing.T) {
	base := func(mut func(*config.ToolResource)) config.Config {
		r := config.ToolResource{
			Kind: "mcp", URL: "unix:///run/rb/t.sock", Runtime: "refbridge",
			CredentialSource: "static_env", TokenEnv: "TOK",
		}
		mut(&r)
		return config.Config{Gateway: config.GatewayConfig{Tools: map[string]config.ToolResource{"t": r}}}
	}
	cases := []struct {
		name string
		mut  func(*config.ToolResource)
		want bool // want a bad-tool-resource finding
	}{
		{"no launch spec (legacy side-file)", func(*config.ToolResource) {}, false},
		{"absolute command", func(r *config.ToolResource) { r.Command = []string{"/opt/mcp/server", "--flag"} }, false},
		{"valid env_passthrough", func(r *config.ToolResource) {
			r.Command, r.EnvPassthrough = []string{"/opt/mcp/server"}, []string{"API_KEY", "_x1"}
		}, false},
		{"command with egress", func(r *config.ToolResource) {
			r.Command, r.Egress = []string{"/opt/mcp/server"}, []string{"api.example.com:443", "host.example"}
		}, false},
		{"egress alone on refbridge", func(r *config.ToolResource) { r.Egress = []string{"api.example.com:443"} }, true},
		{"env_passthrough alone on refbridge", func(r *config.ToolResource) { r.EnvPassthrough = []string{"API_KEY"} }, true},
		{"egress with scheme/path", func(r *config.ToolResource) {
			r.Command, r.Egress = []string{"/opt/mcp/server"}, []string{"https://api.example.com/x"}
		}, true},
		{"egress with credential shape", func(r *config.ToolResource) {
			r.Command, r.Egress = []string{"/opt/mcp/server"}, []string{"user@host"}
		}, true},
		{"egress bad port", func(r *config.ToolResource) {
			r.Command, r.Egress = []string{"/opt/mcp/server"}, []string{"host:99999"}
		}, true},
		{"egress empty entry", func(r *config.ToolResource) {
			r.Command, r.Egress = []string{"/opt/mcp/server"}, []string{""}
		}, true},
		{"env_passthrough equals client_id_env", func(r *config.ToolResource) {
			r.Command, r.ClientIDEnv, r.EnvPassthrough = []string{"/opt/mcp/server"}, "CID", []string{"CID"}
		}, true},
		{"env_passthrough equals client_secret_env", func(r *config.ToolResource) {
			r.Command, r.ClientSecretEnv, r.EnvPassthrough = []string{"/opt/mcp/server"}, "CSEC", []string{"CSEC"}
		}, true},
		{"relative command", func(r *config.ToolResource) { r.Command = []string{"server"} }, true},
		{"empty-string command", func(r *config.ToolResource) { r.Command = []string{""} }, true},
		{"npx", func(r *config.ToolResource) { r.Command = []string{"/usr/bin/npx", "pkg"} }, true},
		{"uvx", func(r *config.ToolResource) { r.Command = []string{"/usr/bin/uvx", "pkg"} }, true},
		{"npm exec -y", func(r *config.ToolResource) { r.Command = []string{"/usr/bin/npm", "exec", "-y", "pkg"} }, true},
		{"bad env name", func(r *config.ToolResource) {
			r.Command, r.EnvPassthrough = []string{"/opt/mcp/server"}, []string{"1BAD"}
		}, true},
		{"env name with dash", func(r *config.ToolResource) {
			r.Command, r.EnvPassthrough = []string{"/opt/mcp/server"}, []string{"A-B"}
		}, true},
		{"empty env name", func(r *config.ToolResource) { r.Command, r.EnvPassthrough = []string{"/opt/mcp/server"}, []string{""} }, true},
		{"env_passthrough equals token_env", func(r *config.ToolResource) {
			r.Command, r.EnvPassthrough = []string{"/opt/mcp/server"}, []string{"TOK"}
		}, true},
		{"token_env holds a value, not a name", func(r *config.ToolResource) { r.TokenEnv = "sk-live-abc123" }, true},
		{"command on non-refbridge", func(r *config.ToolResource) {
			r.Runtime, r.URL = "", "https://mcp/x"
			r.Command = []string{"/bin/x"}
		}, true},
		{"env_passthrough on non-refbridge", func(r *config.ToolResource) {
			r.Runtime, r.URL = "", "https://mcp/x"
			r.EnvPassthrough = []string{"A"}
		}, true},
		{"egress on non-refbridge", func(r *config.ToolResource) {
			r.Runtime, r.URL = "", "https://mcp/x"
			r.Egress = []string{"a:1"}
		}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			errs := Validate(base(tc.mut))
			if got := hasCode(errs, "bad-tool-resource"); got != tc.want {
				t.Fatalf("bad-tool-resource finding = %v, want %v (errs: %v)", got, tc.want, errs)
			}
		})
	}
}

func TestIsFetchAtSpawn(t *testing.T) {
	cases := []struct {
		argv []string
		want bool
	}{
		{nil, false},
		{[]string{"/opt/mcp/server"}, false},
		{[]string{"/usr/local/bin/npx", "pkg"}, true},
		{[]string{"npm", "exec", "pkg"}, true},
		{[]string{"/x/uvx", "pkg"}, true},
		{[]string{"pipx", "run", "pkg"}, true},
		{[]string{"/x/bunx", "pkg"}, true},
		{[]string{"/opt/server", "-y"}, false},
		{[]string{"/usr/bin/pipx", "run", "--yes", "pkg"}, true},
	}
	for _, tc := range cases {
		if got := IsFetchAtSpawn(tc.argv); got != tc.want {
			t.Errorf("IsFetchAtSpawn(%v) = %v, want %v", tc.argv, got, tc.want)
		}
	}
}

func TestValidateClientCredentialsToolResource(t *testing.T) {
	base := func(mut func(*config.ToolResource)) config.Config {
		r := config.ToolResource{
			Kind: "mcp", URL: "https://mcp.example.com/", CredentialSource: "static_env",
			GrantType: "client_credentials", ClientAuth: "client_secret_basic",
			Issuer: "https://id.example.com", TokenEndpoint: "https://id.example.com/token",
			ClientIDEnv: "CC_ID", ClientSecretEnv: "CC_SECRET",
		}
		mut(&r)
		return config.Config{Gateway: config.GatewayConfig{Tools: map[string]config.ToolResource{"t": r}}}
	}
	cases := []struct {
		name string
		mut  func(*config.ToolResource)
		want bool // want a bad-tool-resource finding
	}{
		{"valid", func(*config.ToolResource) {}, false},
		{"loopback http ok", func(r *config.ToolResource) { r.TokenEndpoint = "http://127.0.0.1:9/token" }, false},
		{"unknown grant", func(r *config.ToolResource) { r.GrantType = "device_code" }, true},
		{"reserved client_auth", func(r *config.ToolResource) { r.ClientAuth = "private_key_jwt" }, true},
		{"missing issuer", func(r *config.ToolResource) { r.Issuer = "" }, true},
		{"missing token_endpoint", func(r *config.ToolResource) { r.TokenEndpoint = "" }, true},
		{"missing client_id_env", func(r *config.ToolResource) { r.ClientIDEnv = "" }, true},
		{"missing client_secret_env", func(r *config.ToolResource) { r.ClientSecretEnv = "" }, true},
		{"plaintext non-loopback endpoint", func(r *config.ToolResource) { r.TokenEndpoint = "http://id.example.com/token" }, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			errs := Validate(base(tc.mut))
			if got := hasCode(errs, "bad-tool-resource"); got != tc.want {
				t.Fatalf("bad-tool-resource finding = %v, want %v (errs: %v)", got, tc.want, errs)
			}
		})
	}
}

func TestValidateTokenExchangeToolResource(t *testing.T) {
	base := func(mut func(*config.ToolResource)) config.Config {
		r := config.ToolResource{
			Kind: "mcp", URL: "https://mcp.example.com/", CredentialSource: "static_env",
			GrantType: "token_exchange", ClientAuth: "client_secret_basic",
			TokenEndpoint: "https://idp.example.com/token", Audience: "https://mcp.example.com",
			ClientIDEnv: "TE_ID", ClientSecretEnv: "TE_SECRET",
		}
		mut(&r)
		return config.Config{Gateway: config.GatewayConfig{Tools: map[string]config.ToolResource{"t": r}}}
	}
	cases := []struct {
		name string
		mut  func(*config.ToolResource)
		want string // "" = valid; otherwise a substring of the one expected message
	}{
		{"valid", func(*config.ToolResource) {}, ""},
		{"loopback http token_endpoint ok", func(r *config.ToolResource) { r.TokenEndpoint = "http://127.0.0.1:9/token" }, ""},
		{"scope is optional", func(r *config.ToolResource) { r.Scope = "mcp.read" }, ""},
		{"missing audience", func(r *config.ToolResource) { r.Audience = "" }, "audience is required for token_exchange"},
		{"missing client_id_env", func(r *config.ToolResource) { r.ClientIDEnv = "" }, "client_id_env is required for token_exchange"},
		{"missing client_secret_env", func(r *config.ToolResource) { r.ClientSecretEnv = "" }, "client_secret_env is required for token_exchange"},
		{"missing token_endpoint", func(r *config.ToolResource) { r.TokenEndpoint = "" }, "token_endpoint must be set and https"},
		{"plaintext remote token_endpoint", func(r *config.ToolResource) { r.TokenEndpoint = "http://idp.example.com/token" }, "token_endpoint must be set and https"},
		{"unimplemented client_auth", func(r *config.ToolResource) { r.ClientAuth = "private_key_jwt" }, "client_auth \"private_key_jwt\" is not implemented"},
		{"token_env on an OBO resource", func(r *config.ToolResource) { r.TokenEnv = "DIRECT" }, "token_env must not be set with grant_type token_exchange"},
		{"issuer on an OBO resource", func(r *config.ToolResource) { r.Issuer = "https://idp.example.com/" }, "issuer must not be set with grant_type token_exchange"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			errs := Validate(base(tc.mut))
			if tc.want == "" {
				if len(errs) != 0 {
					t.Fatalf("expected a valid resource, got %v", errs)
				}
				return
			}
			if codes(errs)["bad-tool-resource"] != 1 {
				t.Fatalf("expected exactly one bad-tool-resource finding, got %v", errs)
			}
			if !strings.Contains(errs[0].Msg, tc.want) {
				t.Fatalf("message %q does not mention %q", errs[0].Msg, tc.want)
			}
		})
	}
}

// audience belongs to token_exchange alone: on the direct-bearer or
// client_credentials grant it is a mismatch, not an ignored key.
func TestAudienceRejectedOffTokenExchange(t *testing.T) {
	direct := config.ToolResource{Kind: "mcp", URL: "https://mcp.example.com/", CredentialSource: "static_env", TokenEnv: "T", Audience: "https://mcp.example.com"}
	cc := config.ToolResource{
		Kind: "mcp", URL: "https://mcp.example.com/", CredentialSource: "static_env",
		GrantType: "client_credentials", ClientAuth: "client_secret_basic",
		Issuer: "https://id.example.com", TokenEndpoint: "https://id.example.com/token",
		ClientIDEnv: "CC_ID", ClientSecretEnv: "CC_SECRET", Audience: "https://mcp.example.com",
	}
	for name, r := range map[string]config.ToolResource{"direct-bearer": direct, "client_credentials": cc} {
		errs := Validate(config.Config{Gateway: config.GatewayConfig{Tools: map[string]config.ToolResource{"t": r}}})
		if codes(errs)["bad-tool-resource"] != 1 || !strings.Contains(errs[0].Msg, "audience is only valid with grant_type token_exchange") {
			t.Fatalf("%s: expected the audience mismatch finding, got %v", name, errs)
		}
	}
}

func TestUnknownGrantMessageNamesBothGrants(t *testing.T) {
	r := config.ToolResource{Kind: "mcp", URL: "https://mcp.example.com/", CredentialSource: "static_env", GrantType: "device_code"}
	errs := Validate(config.Config{Gateway: config.GatewayConfig{Tools: map[string]config.ToolResource{"t": r}}})
	if len(errs) != 1 || !strings.Contains(errs[0].Msg, "is not implemented (client_credentials or token_exchange)") {
		t.Fatalf("got %v", errs)
	}
}

func TestValidateToolResourceURLMustBeSecure(t *testing.T) {
	cfg := func(u string) config.Config {
		return config.Config{Gateway: config.GatewayConfig{Tools: map[string]config.ToolResource{
			"t": {Kind: "mcp", URL: u, CredentialSource: "static_env", TokenEnv: "T"},
		}}}
	}
	cases := []struct {
		url string
		bad bool
	}{
		{"https://mcp.example.com/", false},
		{"http://127.0.0.1:8080/", false}, // loopback ok (tests/local)
		{"http://localhost:8080/", false},
		{"http://[::1]:8080/", false},                    // ::1 is loopback too
		{"unix:///run/agenthof-bridge/tool.sock", false}, // a bridge socket only Agenthof can reach
		{"unix://run/agenthof-bridge/tool.sock", true},   // relative socket path → rejected
		{"unix://", true},                                // empty socket path → rejected
		{"http://mcp.example.com/", true},                // plaintext remote → rejected
		{"", true},                                       // empty → rejected (as today)
	}
	for _, tc := range cases {
		t.Run(tc.url, func(t *testing.T) {
			if got := hasCode(Validate(cfg(tc.url)), "bad-tool-resource"); got != tc.bad {
				t.Fatalf("url %q: bad-tool-resource = %v, want %v", tc.url, got, tc.bad)
			}
		})
	}
}

func TestValidateExecConfig(t *testing.T) {
	agent := func(mut func(*config.AgentDef)) config.Config {
		a := config.AgentDef{Name: "a", Execution: "fronted", Endpoint: "https://a.internal/run",
			Exec: config.ExecConfig{Runtime: "refexec", URL: "unix:///run/agenthof-exec/refexec.sock", Timeout: 5 * time.Minute,
				Allow: []config.ExecEntry{{Exe: "go", ArgsPrefix: []string{"test"}}}}}
		mut(&a)
		return config.Config{Agents: []config.AgentDef{a}}
	}
	cases := []struct {
		name string
		mut  func(*config.AgentDef)
		bad  bool
	}{
		{"valid", func(*config.AgentDef) {}, false},
		{"empty allow", func(a *config.AgentDef) { a.Exec.Allow = nil }, true},
		{"empty exe", func(a *config.AgentDef) { a.Exec.Allow = []config.ExecEntry{{Exe: ""}} }, true},
		{"exec on contained", func(a *config.AgentDef) { a.Execution = "contained"; a.Endpoint = "" }, true},
		{"allow only, no runtime fields (the retired agent-reported shape)", func(a *config.AgentDef) {
			a.Exec.Runtime, a.Exec.URL, a.Exec.Timeout = "", "", 0
		}, true},
		{"without runtime name", func(a *config.AgentDef) { a.Exec.Runtime = "" }, true},
		{"runtime not refexec", func(a *config.AgentDef) { a.Exec.Runtime = "refbox" }, true},
		{"enforced is not a runtime", func(a *config.AgentDef) { a.Exec.Runtime = "enforced" }, true},
		{"without url", func(a *config.AgentDef) { a.Exec.URL = "" }, true},
		{"relative unix url", func(a *config.AgentDef) { a.Exec.URL = "unix://run/refexec.sock" }, true},
		{"https url", func(a *config.AgentDef) { a.Exec.URL = "https://exec.example/run" }, true},
		{"loopback http url", func(a *config.AgentDef) { a.Exec.URL = "http://127.0.0.1:9/run" }, true},
		{"without timeout", func(a *config.AgentDef) { a.Exec.Timeout = 0 }, true},
		{"timeout below 1s", func(a *config.AgentDef) { a.Exec.Timeout = 500 * time.Millisecond }, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := hasCode(Validate(agent(tc.mut)), "bad-exec-config"); got != tc.bad {
				t.Fatalf("bad-exec-config = %v, want %v: %v", got, tc.bad, Validate(agent(tc.mut)))
			}
		})
	}
}

// TestValidateExecNamesEachMissingRuntimeField: the retired allow-only shape
// is rejected for what it is missing — each required field by name — so an
// operator migrating an old config sees the replacement, not one vague error.
func TestValidateExecNamesEachMissingRuntimeField(t *testing.T) {
	a := config.AgentDef{Name: "a", Execution: "fronted", Endpoint: "https://a.internal/run", SourceFile: "agents/a.yaml",
		Exec: config.ExecConfig{Allow: []config.ExecEntry{{Exe: "go"}}}}
	errs := Validate(config.Config{Agents: []config.AgentDef{a}})
	for _, want := range []string{
		"exec.runtime is required",
		"exec.url must be a unix:// socket path",
		"exec.timeout is required",
	} {
		found := false
		for _, e := range errs {
			if e.Code == "bad-exec-config" && strings.Contains(e.Msg, want) {
				found = true
			}
		}
		if !found {
			t.Errorf("want a bad-exec-config error containing %q, got %v", want, errs)
		}
	}
}

func TestValidateExecURLInsideRefboxSocketDir(t *testing.T) {
	build := func(url string) config.Config {
		a := config.AgentDef{Name: "a", Execution: "fronted", Endpoint: "https://a.internal/run",
			Exec: config.ExecConfig{Runtime: "refexec", URL: url, Timeout: 5 * time.Minute,
				Allow: []config.ExecEntry{{Exe: "go", ArgsPrefix: []string{"test"}}}}}
		return config.Config{Gateway: config.GatewayConfig{RefboxSocketDir: "/run/agenthof"}, Agents: []config.AgentDef{a}}
	}
	// Inside the refbox socket dir (mounted into the agent's compartment) → rejected.
	if !hasCode(Validate(build("unix:///run/agenthof/refexec.sock")), "bad-exec-config") {
		t.Fatal("a refexec socket inside refbox_socket_dir must be rejected")
	}
	// A sibling directory is fine.
	if errs := Validate(build("unix:///run/agenthof-exec/refexec.sock")); hasCode(errs, "bad-exec-config") {
		t.Fatalf("a refexec socket outside refbox_socket_dir must be accepted: %v", errs)
	}
}

func TestValidSecureOrUnixEndpoint(t *testing.T) {
	cases := []struct {
		in   string
		want bool
	}{
		{"https://agent.example/", true},
		{"http://127.0.0.1:8080/", true},
		{"http://evil.example/", false},
		{"unix:///run/agenthof/agent.sock", true},
		{"unix://run/agenthof/agent.sock", false}, // relative path (two slashes) rejected
		{"unix://", false},
		{"", false},
	}
	for _, c := range cases {
		if got := validSecureOrUnixEndpoint(c.in); got != c.want {
			t.Errorf("validSecureOrUnixEndpoint(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

// A unix:// token_endpoint is never acceptable: it is a remote endpoint that
// receives a client secret, so it keeps the https-or-loopback rule even now
// that a tool url may be a local socket.
func TestUnixTokenEndpointRejected(t *testing.T) {
	if validSecureEndpoint("unix:///run/x.sock") {
		t.Fatal("validSecureEndpoint accepted unix:// — token endpoints must stay https/loopback only")
	}
	cfg := config.Config{Gateway: config.GatewayConfig{Tools: map[string]config.ToolResource{
		"t": {Kind: "mcp", URL: "https://mcp.example.com/", CredentialSource: "static_env",
			GrantType: "client_credentials", ClientAuth: "client_secret_basic", Issuer: "https://issuer.example",
			TokenEndpoint: "unix:///run/x.sock", ClientIDEnv: "ID", ClientSecretEnv: "SECRET"},
	}}}
	if !hasCode(Validate(cfg), "bad-tool-resource") {
		t.Fatal("a unix:// token_endpoint must be bad-tool-resource")
	}
}

func TestValidateToolResourceRuntime(t *testing.T) {
	base := func(url, runtime string) config.Config {
		return config.Config{Gateway: config.GatewayConfig{Tools: map[string]config.ToolResource{
			"t": {Kind: "mcp", URL: url, CredentialSource: "static_env", TokenEnv: "TOK", Runtime: runtime},
		}}}
	}
	cases := []struct {
		name         string
		url, runtime string
		bad          bool
	}{
		{"no runtime, https", "https://mcp.example.com/", "", false},
		{"refbridge over unix", "unix:///run/agenthof-bridge/tool.sock", "refbridge", false},
		{"refbridge over https", "https://mcp.example.com/", "refbridge", true}, // a trusted runtime is socket-local by design
		{"refbridge over loopback http", "http://127.0.0.1:8080/", "refbridge", true},
		{"unknown runtime", "unix:///run/agenthof-bridge/tool.sock", "refbox", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := hasCode(Validate(base(c.url, c.runtime)), "bad-tool-resource"); got != c.bad {
				t.Fatalf("bad-tool-resource = %v, want %v", got, c.bad)
			}
		})
	}
}

func roleOnlyCfg(role config.RoleDef) config.Config {
	cfg := baseCfg()
	role.SourceFile = "roles/x.yaml"
	cfg.Roles = append(cfg.Roles, role)
	return cfg
}

// TestValidateControlGrants covers the four control: rules: known
// tokens only, present-empty rejected, no public control role, and a role
// must own a workflow OR grant a control operation.
func TestValidateControlGrants(t *testing.T) {
	cases := []struct {
		name     string
		role     config.RoleDef
		wantCode string
		wantMsg  string
	}{
		{"unknown token", config.RoleDef{Name: "x", AllowedGroups: []string{"ops"}, Control: []string{"apply", "nuke"}},
			"control-bad-op", `control names "nuke", which is not a control operation (` + strings.Join(authz.ControlOps, ", ") + `)`},
		{"vouch is not grantable", config.RoleDef{Name: "x", AllowedGroups: []string{"ops"}, Control: []string{"vouch"}},
			"control-bad-op", `control names "vouch", which is not a control operation`},
		{"present-empty", config.RoleDef{Name: "x", Workflows: []string{"fix-bug"}, AllowedGroups: []string{"ops"}, Control: []string{}},
			"control-empty", "control is present but names no operations"},
		{"public control role", config.RoleDef{Name: "x", AllowedGroups: []string{"*"}, Control: []string{"disable"}},
			"public-control-role", `must name real groups in allowed_groups, not ["*"]`},
		{"neither workflows nor control", config.RoleDef{Name: "x", AllowedGroups: []string{"ops"}},
			"no-capability", "role owns no workflows and grants no control operations"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			errs := Validate(roleOnlyCfg(tc.role))
			found := false
			for _, e := range errs {
				if e.Code == tc.wantCode {
					found = true
					if !strings.Contains(e.Msg, tc.wantMsg) {
						t.Fatalf("%s message = %q, want it to contain %q", tc.wantCode, e.Msg, tc.wantMsg)
					}
				}
			}
			if !found {
				t.Fatalf("expected %s, got %v", tc.wantCode, errs)
			}
		})
	}
}

// TestValidateControlMessagesDeriveFromControlOps: the two messages that
// enumerate the operation set are produced from authz.ControlOps, so they
// name every operation — provision and prune included — and cannot drift
// from the gate; a role that grants the two new operations validates.
func TestValidateControlMessagesDeriveFromControlOps(t *testing.T) {
	want := "(" + strings.Join(authz.ControlOps, ", ") + ")"
	if want != "(apply, enable, disable, repair, provision, prune, pull, anchor, seal, enroll, grant, revoke, point-enroll, point-revoke)" {
		t.Fatalf("ControlOps = %v", authz.ControlOps)
	}
	msgFor := func(role config.RoleDef, code string) string {
		t.Helper()
		for _, e := range Validate(roleOnlyCfg(role)) {
			if e.Code == code {
				return e.Msg
			}
		}
		t.Fatalf("no %s for %+v", code, role)
		return ""
	}
	bad := msgFor(config.RoleDef{Name: "x", AllowedGroups: []string{"ops"}, Control: []string{"deploy"}}, "control-bad-op")
	empty := msgFor(config.RoleDef{Name: "y", AllowedGroups: []string{"ops"}, Control: []string{}}, "control-empty")
	for _, msg := range []string{bad, empty} {
		if !strings.Contains(msg, want) {
			t.Fatalf("message must enumerate ControlOps %s: %q", want, msg)
		}
		for _, op := range authz.ControlOps {
			if !strings.Contains(msg, op) {
				t.Fatalf("message must name %q: %q", op, msg)
			}
		}
	}
	if errs := Validate(roleOnlyCfg(config.RoleDef{Name: "z", AllowedGroups: []string{"ops"}, Control: []string{"provision", "prune"}})); len(errs) != 0 {
		t.Fatalf("a role granting provision and prune must validate: %v", errs)
	}
	if errs := Validate(roleOnlyCfg(config.RoleDef{Name: "p", AllowedGroups: []string{"ops"}, Control: []string{"point-enroll", "point-revoke"}})); len(errs) != 0 {
		t.Fatalf("a role granting point-enroll and point-revoke must validate: %v", errs)
	}
}

// TestValidateControlOnlyRoleIsACapability: a role that grants control
// operations and owns no workflows is legitimate (an operator role) — the
// old no-workflows rule is relaxed to no-capability.
func TestValidateControlOnlyRoleIsACapability(t *testing.T) {
	errs := Validate(roleOnlyCfg(config.RoleDef{Name: "platform-admin", AllowedGroups: []string{"platform-eng"}, Control: []string{"apply", "enable", "disable", "repair"}}))
	if len(errs) != 0 {
		t.Fatalf("a control-only role must validate; got %v", errs)
	}
	if hasCode(Validate(baseCfg()), "no-workflows") {
		t.Fatal("no-workflows no longer exists")
	}
}

// TestValidateAbsentControlIsFine: no control: key grants nothing and is not
// an error — the grant is optional.
func TestValidateAbsentControlIsFine(t *testing.T) {
	c := codes(Validate(baseCfg()))
	for _, code := range []string{"control-empty", "control-bad-op", "public-control-role", "no-capability"} {
		if c[code] != 0 {
			t.Fatalf("unexpected %s on a role with no control key: %v", code, c)
		}
	}
}

func TestValidateSpawnOnly(t *testing.T) {
	prov := &config.Provenance{Image: "r.example/a@sha256:" + strings.Repeat("a", 64), CardSHA256: strings.Repeat("b", 64), CardVersion: "1"}

	cfg := baseCfg()
	cfg.Agents[0].Provenance = prov
	cfg.Agents[0].Endpoint = ""
	if c := codes(Validate(cfg)); len(c) != 0 {
		t.Fatalf("spawn-only agent with no endpoint and no exec must be valid: %v", c)
	}

	cfg = baseCfg()
	cfg.Agents[0].Provenance = prov
	if c := codes(Validate(cfg)); c["spawn-only-endpoint"] != 1 || c["bad-endpoint"] != 0 || c["fronted-needs-endpoint"] != 0 {
		t.Fatalf("spawn-only with endpoint must be spawn-only-endpoint: %v", c)
	}

	cfg = baseCfg()
	cfg.Agents[0].Provenance = prov
	cfg.Agents[0].Endpoint = ""
	cfg.Agents[0].Exec = config.ExecConfig{URL: "unix:///run/x.sock"}
	if c := codes(Validate(cfg)); c["spawn-only-exec"] != 1 || c["fronted-needs-endpoint"] != 0 {
		t.Fatalf("spawn-only with exec must be spawn-only-exec only: %v", c)
	}

	cfg = baseCfg()
	cfg.Agents[0].Endpoint = ""
	if c := codes(Validate(cfg)); c["fronted-needs-endpoint"] != 1 {
		t.Fatalf("non-spawn-only without endpoint must still be fronted-needs-endpoint: %v", c)
	}
}

func TestValidateRegistryProvenance(t *testing.T) {
	build := "localhost/a@sha256:" + strings.Repeat("a", 64)
	reg := "ghcr.io/agenthof/a@sha256:" + strings.Repeat("b", 64)
	hostBuild := config.HostBuild{OS: "linux", Arch: "amd64", SHA256: "sha256:" + strings.Repeat("c", 64)}
	run := func(p *config.Provenance) map[string]int {
		cfg := baseCfg()
		cfg.Agents[0].Provenance = p
		cfg.Agents[0].Endpoint = ""
		return codes(Validate(cfg))
	}
	card := func(p *config.Provenance) *config.Provenance {
		p.CardSHA256 = strings.Repeat("d", 64)
		p.CardVersion = "1"
		return p
	}

	// build + valid registry ref: valid (dual-pin).
	if c := run(card(&config.Provenance{Image: build, Registry: reg})); len(c) != 0 {
		t.Fatalf("build+registry both digest-pinned must be valid: %v", c)
	}
	// malformed registry ref beside a valid build image: exactly one bad-provenance.
	if c := run(card(&config.Provenance{Image: build, Registry: "ghcr.io/agenthof/a:latest"})); c["bad-provenance"] != 1 {
		t.Fatalf("malformed registry ref must be exactly one bad-provenance: %v", c)
	}
	// a registry ref with a host-program form but NO build image: registry requires the image form.
	if c := run(card(&config.Provenance{Registry: reg, Program: "a", Builds: []config.HostBuild{hostBuild}})); c["bad-provenance"] != 1 {
		t.Fatalf("registry ref without a build image must be exactly one bad-provenance: %v", c)
	}
	// no registry (a card without the distribution extension): unchanged, valid.
	if c := run(card(&config.Provenance{Image: build})); len(c) != 0 {
		t.Fatalf("no-registry provenance must stay valid: %v", c)
	}
}

func TestGroundingRejectsUnknown(t *testing.T) {
	for _, g := range []string{"", "generated", "grounded", "mixed"} {
		cfg := baseCfg()
		cfg.Agents[0].Grounding = g
		if c := codes(Validate(cfg)); c["bad-grounding"] != 0 {
			t.Fatalf("grounding %q must be accepted: %v", g, c)
		}
	}
	cfg := baseCfg()
	cfg.Agents[0].Grounding = "bogus"
	maybe := baseCfg()
	maybe.Agents[0].Grounding = "maybe"
	if c := codes(Validate(maybe)); c["bad-grounding"] != 1 {
		t.Fatalf("maybe must be rejected: %v", c)
	}
	var msg string
	for _, e := range Validate(cfg) {
		if e.Code == "bad-grounding" {
			msg = e.Msg
			if e.Entity != "planner" {
				t.Fatalf("error must name the agent: %+v", e)
			}
		}
	}
	if !strings.Contains(msg, "grounding") || !strings.Contains(msg, "bogus") {
		t.Fatalf("message must name the field and value: %q", msg)
	}
}
