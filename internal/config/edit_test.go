package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const editGatewayFixture = `# Gateway config, hand-maintained.
models:
  m1:
    url: http://127.0.0.1:1/v1 # trailing note on url
tools:
  # the drive resource
  drive:
    kind: mcp
    url: unix:///run/drive.sock
    runtime: refbridge
  # the memory resource
  memory:
    kind: mcp
    url: unix:///run/memory.sock
    runtime: refbridge
`

func TestInsertToolResourcePreservesComments(t *testing.T) {
	root := t.TempDir()
	p := filepath.Join(root, "gateway.yaml")
	if err := os.WriteFile(p, []byte(editGatewayFixture), 0o644); err != nil {
		t.Fatal(err)
	}
	res := ToolResource{Kind: "mcp", URL: "unix:///run/new.sock", Runtime: "refbridge",
		Command: []string{"/usr/bin/new-mcp", "--stdio"}, EnvPassthrough: []string{"NEW_TOKEN"}}
	if err := InsertToolResource(p, "newres", res); err != nil {
		t.Fatalf("InsertToolResource: %v", err)
	}
	b, _ := os.ReadFile(p)
	out := string(b)
	for _, want := range []string{
		"# Gateway config, hand-maintained.",
		"# the drive resource",
		"# the memory resource",
		"# trailing note on url",
		"drive:", "memory:", "newres:",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lost %q:\n%s", want, out)
		}
	}
	if strings.Index(out, "drive:") > strings.Index(out, "memory:") ||
		strings.Index(out, "memory:") > strings.Index(out, "newres:") {
		t.Errorf("key order not preserved:\n%s", out)
	}
	cfg, errs := LoadDir(root)
	if len(errs) != 0 {
		t.Fatalf("LoadDir: %v", errs)
	}
	got, ok := cfg.Gateway.Tools["newres"]
	if !ok {
		t.Fatalf("newres missing: %v", cfg.Gateway.Tools)
	}
	if len(got.Command) != 2 || got.Command[0] != "/usr/bin/new-mcp" || got.EnvPassthrough[0] != "NEW_TOKEN" {
		t.Errorf("parsed resource = %+v", got)
	}
	if cfg.Gateway.Tools["drive"].URL != "unix:///run/drive.sock" {
		t.Errorf("existing resource damaged: %+v", cfg.Gateway.Tools["drive"])
	}
}

func TestInsertToolResourceMissingFile(t *testing.T) {
	root := t.TempDir()
	p := filepath.Join(root, "gateway.yaml")
	res := ToolResource{Kind: "mcp", URL: "unix:///run/x.sock", Runtime: "refbridge", Command: []string{"/bin/x"}}
	if err := InsertToolResource(p, "x", res); err != nil {
		t.Fatalf("InsertToolResource: %v", err)
	}
	cfg, errs := LoadDir(root)
	if len(errs) != 0 {
		t.Fatalf("LoadDir: %v", errs)
	}
	if len(cfg.Gateway.Tools) != 1 || cfg.Gateway.Tools["x"].Command[0] != "/bin/x" {
		t.Errorf("tools = %+v", cfg.Gateway.Tools)
	}
}

func TestInsertToolResourceNoToolsKey(t *testing.T) {
	root := t.TempDir()
	p := filepath.Join(root, "gateway.yaml")
	if err := os.WriteFile(p, []byte("# only models\nmodels:\n  m1:\n    url: http://x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := InsertToolResource(p, "x", ToolResource{Kind: "mcp", URL: "unix:///a"}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	if !strings.Contains(string(b), "# only models") {
		t.Errorf("comment lost:\n%s", b)
	}
	cfg, errs := LoadDir(root)
	if len(errs) != 0 || cfg.Gateway.Tools["x"].URL != "unix:///a" {
		t.Errorf("errs=%v tools=%+v", errs, cfg.Gateway.Tools)
	}
}

func TestInsertToolResourceDuplicate(t *testing.T) {
	root := t.TempDir()
	p := filepath.Join(root, "gateway.yaml")
	if err := os.WriteFile(p, []byte(editGatewayFixture), 0o644); err != nil {
		t.Fatal(err)
	}
	err := InsertToolResource(p, "drive", ToolResource{Kind: "mcp", URL: "unix:///other"})
	if !errors.Is(err, ErrResourceExists) {
		t.Fatalf("err = %v, want ErrResourceExists", err)
	}
	b, _ := os.ReadFile(p)
	if string(b) != editGatewayFixture {
		t.Errorf("file changed on duplicate")
	}
}

// A `<<` merge key inside the gateway tools mapping hides ids from the
// direct-key exists-check, so a new resource could be added that shadows a
// merged one; the insert is refused rather than guessed.
func TestInsertToolResourceRefusesMergeInTools(t *testing.T) {
	root := t.TempDir()
	p := filepath.Join(root, "gateway.yaml")
	const src = "x-shared: &shared\n  foo: {kind: mcp, url: unix:///foo}\ntools:\n  <<: *shared\n  bar: {kind: mcp, url: unix:///bar}\n"
	if err := os.WriteFile(p, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	err := InsertToolResource(p, "baz", ToolResource{Kind: "mcp", URL: "unix:///baz"})
	if err == nil || !strings.Contains(err.Error(), "merge key") {
		t.Fatalf("err = %v, want merge-key refusal", err)
	}
	if b, _ := os.ReadFile(p); string(b) != src {
		t.Errorf("refused insert changed the file:\n%s", b)
	}
}

// A grant for the same resource reachable only through an alias item or a
// merged item is missed by the direct-key exists-check; InsertGrant must
// refuse rather than append a duplicate it cannot see. The alias item is the
// reachable case; the merged item (`- {<<: *g}`) would not survive a config
// load (ToolGrant.UnmarshalYAML rejects `<<` as an unknown grant key), so that
// row is defence in depth on the node before any typed decode.
func TestInsertGrantRefusesUnreadableSameResource(t *testing.T) {
	const anchor = "name: a1\nx-g: &g {resource: drive, tools: [\"*\"], mode: read-only}\n"
	for name, src := range map[string]string{
		"alias item": anchor + "tools:\n  - *g\n",
		"merge item": anchor + "tools:\n  - {<<: *g}\n",
	} {
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "a1.yaml")
			if err := os.WriteFile(p, []byte(src), 0o644); err != nil {
				t.Fatal(err)
			}
			err := InsertGrant(p, ToolGrant{Resource: "drive", Tools: []string{"x"}, Mode: "read-write"})
			if err == nil {
				t.Fatalf("want refusal inserting a grant for a resource held via %s", name)
			}
			if b, _ := os.ReadFile(p); string(b) != src {
				t.Errorf("refused insert changed the file:\n%s", b)
			}
		})
	}
}

const editAgentFixture = `# agent file
name: a1
enabled: true
tools:
  # existing grant
  - resource: drive
    tools: ["*"]
    mode: read-only
`

func TestInsertGrant(t *testing.T) {
	root := t.TempDir()
	p := filepath.Join(root, "a1.yaml")
	if err := os.WriteFile(p, []byte(editAgentFixture), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := InsertGrant(p, ToolGrant{Resource: "memory", Tools: []string{"*"}, Mode: "read-write"}); err != nil {
		t.Fatalf("InsertGrant: %v", err)
	}
	b, _ := os.ReadFile(p)
	out := string(b)
	for _, want := range []string{"# agent file", "# existing grant", "resource: drive", "resource: memory"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lost %q:\n%s", want, out)
		}
	}
	var a AgentDef
	if err := yaml.Unmarshal(b, &a); err != nil {
		t.Fatal(err)
	}
	if len(a.Tools) != 2 || a.Tools[1].Resource != "memory" || a.Tools[1].Mode != "read-write" {
		t.Errorf("tools = %+v", a.Tools)
	}
	err := InsertGrant(p, ToolGrant{Resource: "drive", Tools: []string{"x"}, Mode: "read-write"})
	if !errors.Is(err, ErrGrantExists) {
		t.Fatalf("err = %v, want ErrGrantExists", err)
	}
	after, _ := os.ReadFile(p)
	if string(b) != string(after) {
		t.Errorf("file changed on duplicate grant")
	}
}

func TestInsertGrantNoToolsKey(t *testing.T) {
	root := t.TempDir()
	p := filepath.Join(root, "a1.yaml")
	if err := os.WriteFile(p, []byte("# hi\nname: a1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := InsertGrant(p, ToolGrant{Resource: "memory", Tools: []string{"*"}, Mode: "read-only"}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	var a AgentDef
	if err := yaml.Unmarshal(b, &a); err != nil || len(a.Tools) != 1 || !strings.Contains(string(b), "# hi") {
		t.Errorf("err=%v tools=%+v\n%s", err, a.Tools, b)
	}
}

func TestEditPreservesExistingFileMode(t *testing.T) {
	p := filepath.Join(t.TempDir(), "gateway.yaml")
	if err := os.WriteFile(p, []byte(editGatewayFixture), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o600); err != nil {
		t.Fatal(err)
	}
	res := ToolResource{Kind: "mcp", URL: "unix:///run/new.sock", Runtime: "refbridge"}
	if err := InsertToolResource(p, "newres", res); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v; an existing 0600 file must stay 0600", fi.Mode().Perm())
	}
	fresh := filepath.Join(t.TempDir(), "gateway.yaml")
	if err := InsertToolResource(fresh, "newres", res); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(fresh); fi.Mode().Perm() != 0o644 {
		t.Errorf("a newly created file is %v, want 0644", fi.Mode().Perm())
	}
}

func TestInsertedResourceWritesOnlyTheKeysItUses(t *testing.T) {
	p := filepath.Join(t.TempDir(), "gateway.yaml")
	res := ToolResource{Kind: "mcp", URL: "unix:///run/new.sock", Runtime: "refbridge",
		CredentialSource: "static_env", TokenEnv: "NEW_TOKEN", Command: []string{"/usr/bin/new-mcp"}}
	if err := InsertToolResource(p, "newres", res); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	for _, unwanted := range []string{"grant_type", "client_auth", "issuer", "token_endpoint", "client_id_env", "client_secret_env", "scope", "audience"} {
		if strings.Contains(string(b), unwanted) {
			t.Errorf("unused optional key %q was written:\n%s", unwanted, b)
		}
	}
	cfg, errs := LoadDir(filepath.Dir(p))
	if len(errs) != 0 {
		t.Fatalf("LoadDir: %v", errs)
	}
	if got := cfg.Gateway.Tools["newres"]; got.TokenEnv != "NEW_TOKEN" || got.GrantType != "" {
		t.Errorf("round-trip = %+v", got)
	}
}

// --- candidate-config mutators (GrantTool / RevokeTool / SetAgentModel) ---

func parseAgent(t *testing.T, src string) *yaml.Node {
	t.Helper()
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(src), &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Content[0]
}

func decodeAgent(t *testing.T, n *yaml.Node) AgentDef {
	t.Helper()
	var a AgentDef
	if err := n.Decode(&a); err != nil {
		t.Fatal(err)
	}
	return a
}

func renderAgent(t *testing.T, n *yaml.Node) string {
	t.Helper()
	b, err := yaml.Marshal(n)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func eqChange(t *testing.T, got, want GrantChange) {
	t.Helper()
	if got.Agent != want.Agent || got.Kind != want.Kind || got.Resource != want.Resource ||
		got.Mode != want.Mode || got.From != want.From || got.To != want.To ||
		got.Widened != want.Widened || strings.Join(got.Tools, ",") != strings.Join(want.Tools, ",") ||
		(got.Tools == nil) != (want.Tools == nil) {
		t.Fatalf("change = %+v, want %+v", got, want)
	}
}

const grantAgentSrc = `name: scribe
model: chat-small
tools:
  - resource: notes
    tools: [read, list]
    mode: read-only
  # the wiki grant
  - resource: wiki
    tools: ["*"]
    mode: read-write
`

func TestGrantToolNewReadOnlyWildcard(t *testing.T) {
	n := parseAgent(t, grantAgentSrc)
	ch, err := GrantTool(n, "mail", []string{"*"}, "read-only")
	if err != nil {
		t.Fatal(err)
	}
	eqChange(t, ch, GrantChange{Agent: "scribe", Kind: "tool", Resource: "mail", Mode: "read-only", Widened: true})
	a := decodeAgent(t, n)
	g := a.Tools[len(a.Tools)-1]
	if g.Resource != "mail" || !g.AllTools() || !g.ReadOnly() {
		t.Fatalf("appended grant = %+v", g)
	}
	if !strings.Contains(renderAgent(t, n), "# the wiki grant") {
		t.Fatal("comment lost")
	}
}

func TestGrantToolNewNamedTools(t *testing.T) {
	n := parseAgent(t, grantAgentSrc)
	ch, err := GrantTool(n, "mail", []string{"send", "send", "list"}, "read-write")
	if err != nil {
		t.Fatal(err)
	}
	eqChange(t, ch, GrantChange{Agent: "scribe", Kind: "tool", Resource: "mail", Tools: []string{"send", "list"}, Mode: "read-write", Widened: true})
	g := decodeAgent(t, n).Tools[2]
	if strings.Join(g.Tools, ",") != "send,list" || g.Mode != "read-write" {
		t.Fatalf("grant = %+v", g)
	}
}

func TestGrantToolNoToolsKey(t *testing.T) {
	n := parseAgent(t, "name: x\n")
	if _, err := GrantTool(n, "mail", []string{"*"}, "read-only"); err != nil {
		t.Fatal(err)
	}
	if got := decodeAgent(t, n).Tools; len(got) != 1 || got[0].Resource != "mail" {
		t.Fatalf("tools = %+v", got)
	}
}

func TestGrantToolAddsToolsToExisting(t *testing.T) {
	n := parseAgent(t, grantAgentSrc)
	ch, err := GrantTool(n, "notes", []string{"write"}, "read-only")
	if err != nil {
		t.Fatal(err)
	}
	eqChange(t, ch, GrantChange{Agent: "scribe", Kind: "tool", Resource: "notes", Tools: []string{"write"}, Mode: "read-only", Widened: true})
	g := decodeAgent(t, n).Tools[0]
	if strings.Join(g.Tools, ",") != "read,list,write" || g.Mode != "read-only" {
		t.Fatalf("grant = %+v", g)
	}
}

func TestGrantToolWildcardSubsumesNamed(t *testing.T) {
	n := parseAgent(t, grantAgentSrc)
	ch, err := GrantTool(n, "notes", []string{"*"}, "read-only")
	if err != nil {
		t.Fatal(err)
	}
	eqChange(t, ch, GrantChange{Agent: "scribe", Kind: "tool", Resource: "notes", Mode: "read-only", Widened: true})
	if g := decodeAgent(t, n).Tools[0]; !g.AllTools() {
		t.Fatalf("grant = %+v", g)
	}
}

func TestGrantToolWidensMode(t *testing.T) {
	n := parseAgent(t, grantAgentSrc)
	ch, err := GrantTool(n, "notes", []string{"read"}, "read-write")
	if err != nil {
		t.Fatal(err)
	}
	eqChange(t, ch, GrantChange{Agent: "scribe", Kind: "tool", Resource: "notes", Tools: []string{"read"}, Mode: "read-write", Widened: true})
	g := decodeAgent(t, n).Tools[0]
	if g.Mode != "read-write" || strings.Join(g.Tools, ",") != "read,list" {
		t.Fatalf("grant = %+v", g)
	}
}

func TestGrantToolIdempotent(t *testing.T) {
	n := parseAgent(t, grantAgentSrc)
	before := renderAgent(t, n)
	for _, c := range []struct {
		res   string
		tools []string
		mode  string
	}{
		{"notes", []string{"read"}, "read-only"},
		{"notes", []string{"list", "read"}, "read-only"},
		{"wiki", []string{"anything"}, "read-write"},
		{"wiki", []string{"*"}, "read-only"}, // a grant never narrows the mode
	} {
		ch, err := GrantTool(n, c.res, c.tools, c.mode)
		if err != nil {
			t.Fatal(err)
		}
		if !ch.NoOp() {
			t.Fatalf("%+v: not a no-op: %+v", c, ch)
		}
	}
	if renderAgent(t, n) != before {
		t.Fatal("no-op grant modified the node")
	}
}

func TestGrantToolDuplicateResourceAppliesToAll(t *testing.T) {
	n := parseAgent(t, `name: d
tools:
  - {resource: r, tools: [a], mode: read-only}
  - {resource: r, tools: [b], mode: read-only}
`)
	ch, err := GrantTool(n, "r", []string{"c"}, "read-write")
	if err != nil {
		t.Fatal(err)
	}
	if ch.NoOp() || !ch.Widened {
		t.Fatalf("change = %+v", ch)
	}
	for _, g := range decodeAgent(t, n).Tools {
		if g.Mode != "read-write" || g.Tools[len(g.Tools)-1] != "c" {
			t.Fatalf("grant = %+v", g)
		}
	}
}

func TestGrantToolInvalidInput(t *testing.T) {
	n := parseAgent(t, grantAgentSrc)
	for name, c := range map[string]struct {
		res   string
		tools []string
		mode  string
	}{
		"empty resource": {"", []string{"*"}, "read-only"},
		"no tools":       {"x", nil, "read-only"},
		"bad mode":       {"x", []string{"*"}, "rw"},
		"empty mode":     {"x", []string{"*"}, ""},
		"mixed wildcard": {"x", []string{"*", "a"}, "read-only"},
		"empty tool":     {"x", []string{""}, "read-only"},
	} {
		if _, err := GrantTool(n, c.res, c.tools, c.mode); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
	if renderAgent(t, n) != renderAgent(t, parseAgent(t, grantAgentSrc)) {
		t.Fatal("invalid input modified the node")
	}
}

func TestRevokeToolRemovesGrant(t *testing.T) {
	n := parseAgent(t, grantAgentSrc)
	ch, err := RevokeTool(n, "wiki", nil, "")
	if err != nil {
		t.Fatal(err)
	}
	eqChange(t, ch, GrantChange{Agent: "scribe", Kind: "tool", Resource: "wiki"})
	got := decodeAgent(t, n).Tools
	if len(got) != 1 || got[0].Resource != "notes" {
		t.Fatalf("tools = %+v", got)
	}
}

func TestRevokeToolWildcardRemovesGrant(t *testing.T) {
	n := parseAgent(t, grantAgentSrc)
	ch, err := RevokeTool(n, "notes", []string{"*"}, "")
	if err != nil {
		t.Fatal(err)
	}
	eqChange(t, ch, GrantChange{Agent: "scribe", Kind: "tool", Resource: "notes"})
	if got := decodeAgent(t, n).Tools; len(got) != 1 {
		t.Fatalf("tools = %+v", got)
	}
}

func TestRevokeToolRemovesTools(t *testing.T) {
	n := parseAgent(t, grantAgentSrc)
	ch, err := RevokeTool(n, "notes", []string{"list", "absent"}, "")
	if err != nil {
		t.Fatal(err)
	}
	eqChange(t, ch, GrantChange{Agent: "scribe", Kind: "tool", Resource: "notes", Tools: []string{"list"}})
	if g := decodeAgent(t, n).Tools[0]; strings.Join(g.Tools, ",") != "read" {
		t.Fatalf("grant = %+v", g)
	}
}

func TestRevokeToolLastToolRemovesGrant(t *testing.T) {
	n := parseAgent(t, grantAgentSrc)
	ch, err := RevokeTool(n, "notes", []string{"read", "list"}, "")
	if err != nil {
		t.Fatal(err)
	}
	eqChange(t, ch, GrantChange{Agent: "scribe", Kind: "tool", Resource: "notes", Tools: []string{"read", "list"}})
	if got := decodeAgent(t, n).Tools; len(got) != 1 || got[0].Resource != "wiki" {
		t.Fatalf("tools = %+v", got)
	}
}

func TestRevokeToolNamedFromWildcardRefused(t *testing.T) {
	n := parseAgent(t, grantAgentSrc)
	before := renderAgent(t, n)
	if _, err := RevokeTool(n, "wiki", []string{"x"}, ""); err == nil {
		t.Fatal("want error: cannot subtract from a wildcard grant")
	}
	if renderAgent(t, n) != before {
		t.Fatal("refused revoke modified the node")
	}
}

func TestRevokeToolNarrowsMode(t *testing.T) {
	n := parseAgent(t, grantAgentSrc)
	ch, err := RevokeTool(n, "wiki", nil, "read-only")
	if err != nil {
		t.Fatal(err)
	}
	eqChange(t, ch, GrantChange{Agent: "scribe", Kind: "tool", Resource: "wiki", Mode: "read-only"})
	g := decodeAgent(t, n).Tools[1]
	if g.Mode != "read-only" || !g.AllTools() {
		t.Fatalf("grant = %+v", g)
	}
}

func TestRevokeToolIdempotent(t *testing.T) {
	n := parseAgent(t, grantAgentSrc)
	before := renderAgent(t, n)
	for name, c := range map[string]struct {
		res   string
		tools []string
		mode  string
	}{
		"absent grant":   {"ghost", nil, ""},
		"absent tools":   {"notes", []string{"zzz"}, ""},
		"already narrow": {"notes", nil, "read-only"},
		"absent mode":    {"ghost", nil, "read-only"},
	} {
		ch, err := RevokeTool(n, c.res, c.tools, c.mode)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !ch.NoOp() || ch.Widened {
			t.Fatalf("%s: not a no-op: %+v", name, ch)
		}
	}
	if renderAgent(t, n) != before {
		t.Fatal("no-op revoke modified the node")
	}
}

func TestRevokeToolNoToolsKeyCreatesNothing(t *testing.T) {
	n := parseAgent(t, "name: x\n")
	ch, err := RevokeTool(n, "r", nil, "")
	if err != nil || !ch.NoOp() {
		t.Fatalf("ch=%+v err=%v", ch, err)
	}
	if strings.Contains(renderAgent(t, n), "tools") {
		t.Fatal("revoke created a tools key")
	}
}

func TestRevokeToolInvalidInput(t *testing.T) {
	n := parseAgent(t, grantAgentSrc)
	if _, err := RevokeTool(n, "notes", []string{"read"}, "read-only"); err == nil {
		t.Error("tools and mode together: want error")
	}
	if _, err := RevokeTool(n, "notes", nil, "read-write"); err == nil {
		t.Error("revoking to read-write: want error")
	}
	if _, err := RevokeTool(n, "", nil, ""); err == nil {
		t.Error("empty resource: want error")
	}
}

func TestRevokeToolDuplicateResourceRemovesAll(t *testing.T) {
	n := parseAgent(t, `name: d
tools:
  - {resource: r, tools: [a], mode: read-only}
  - {resource: keep, tools: ["*"], mode: read-only}
  - {resource: r, tools: [b], mode: read-write}
`)
	ch, err := RevokeTool(n, "r", nil, "")
	if err != nil {
		t.Fatal(err)
	}
	eqChange(t, ch, GrantChange{Agent: "d", Kind: "tool", Resource: "r"})
	if got := decodeAgent(t, n).Tools; len(got) != 1 || got[0].Resource != "keep" {
		t.Fatalf("tools = %+v", got)
	}
}

func TestRevokeToolDuplicateResourceNarrowsAll(t *testing.T) {
	n := parseAgent(t, `name: d
tools:
  - {resource: r, tools: [a], mode: read-write}
  - {resource: r, tools: [b], mode: read-write}
`)
	if _, err := RevokeTool(n, "r", nil, "read-only"); err != nil {
		t.Fatal(err)
	}
	for _, g := range decodeAgent(t, n).Tools {
		if g.Mode != "read-only" {
			t.Fatalf("grant = %+v", g)
		}
	}
}

// yaml.Node pitfall: an alias item is skipped by the plain mapping walk, so a
// mutation targeting its resource must be refused, not silently missed.
func TestToolMutatorsRefuseAliasGrant(t *testing.T) {
	src := `name: a
x-shared: &shared {resource: shared, tools: ["*"], mode: read-write}
tools:
  - *shared
`
	for name, f := range map[string]func(n *yaml.Node) error{
		"revoke": func(n *yaml.Node) error { _, err := RevokeTool(n, "shared", nil, ""); return err },
		"narrow": func(n *yaml.Node) error { _, err := RevokeTool(n, "shared", nil, "read-only"); return err },
		"grant":  func(n *yaml.Node) error { _, err := GrantTool(n, "shared", []string{"x"}, "read-only"); return err },
	} {
		n := parseAgent(t, src)
		before := renderAgent(t, n)
		err := f(n)
		if err == nil || !strings.Contains(err.Error(), "alias") {
			t.Errorf("%s: err = %v, want alias refusal", name, err)
		}
		if renderAgent(t, n) != before {
			t.Errorf("%s: modified the node", name)
		}
	}
	// A different resource is unaffected by the alias item.
	n := parseAgent(t, src)
	if _, err := GrantTool(n, "other", []string{"*"}, "read-only"); err != nil {
		t.Fatal(err)
	}
}

func TestToolMutatorsRefuseMergeKeyGrant(t *testing.T) {
	src := `name: a
x-base: &base {tools: ["*"], mode: read-write}
tools:
  - resource: m
    <<: *base
`
	n := parseAgent(t, src)
	if _, err := RevokeTool(n, "m", nil, "read-only"); err == nil || !strings.Contains(err.Error(), "merge") {
		t.Fatalf("err = %v, want merge-key refusal", err)
	}
}

func TestSetAgentModelSetChangeClear(t *testing.T) {
	for _, tc := range []struct {
		embedding bool
		key, kind string
	}{
		{false, "model", "model"},
		{true, "embedding_model", "embedding"},
	} {
		n := parseAgent(t, "name: m\n")
		ch, err := SetAgentModel(n, tc.embedding, "alpha")
		if err != nil {
			t.Fatal(err)
		}
		eqChange(t, ch, GrantChange{Agent: "m", Kind: tc.kind, From: "", To: "alpha", Widened: true})
		if !strings.Contains(renderAgent(t, n), tc.key+": alpha") {
			t.Fatalf("%s not set:\n%s", tc.key, renderAgent(t, n))
		}
		ch, err = SetAgentModel(n, tc.embedding, "beta")
		if err != nil {
			t.Fatal(err)
		}
		eqChange(t, ch, GrantChange{Agent: "m", Kind: tc.kind, From: "alpha", To: "beta", Widened: true})
		ch, err = SetAgentModel(n, tc.embedding, "beta")
		if err != nil || !ch.NoOp() {
			t.Fatalf("same value: ch=%+v err=%v", ch, err)
		}
		ch, err = SetAgentModel(n, tc.embedding, "")
		if err != nil {
			t.Fatal(err)
		}
		eqChange(t, ch, GrantChange{Agent: "m", Kind: tc.kind, From: "beta", To: ""})
		out := renderAgent(t, n)
		if strings.Contains(out, tc.key) {
			t.Fatalf("clear left the key behind:\n%s", out)
		}
		ch, err = SetAgentModel(n, tc.embedding, "")
		if err != nil || !ch.NoOp() {
			t.Fatalf("clear when absent: ch=%+v err=%v", ch, err)
		}
	}
}

func TestSetAgentModelClearLeavesOtherKeys(t *testing.T) {
	n := parseAgent(t, "name: m\nmodel: a\nembedding_model: e\ninstruction: hi\n")
	if _, err := SetAgentModel(n, false, ""); err != nil {
		t.Fatal(err)
	}
	a := decodeAgent(t, n)
	if a.Model != "" || a.EmbeddingModel != "e" || a.Instruction != "hi" || a.Name != "m" {
		t.Fatalf("agent = %+v", a)
	}
}

func TestSetAgentModelRefusesMergeSuppliedModel(t *testing.T) {
	src := `name: m
x-base: &base {model: shared-model}
<<: *base
`
	n := parseAgent(t, src)
	before := renderAgent(t, n)
	_, err := SetAgentModel(n, false, "")
	if err == nil || !strings.Contains(err.Error(), "merge") {
		t.Fatalf("err = %v, want merge-key refusal", err)
	}
	if renderAgent(t, n) != before {
		t.Fatal("refused clear modified the node")
	}
	// A direct key shadowing a merged one cannot be cleared either: removing
	// it would expose the merged value.
	n = parseAgent(t, "name: m\nx-base: &base {model: shared-model}\n<<: *base\nmodel: own\n")
	if _, err := SetAgentModel(n, false, ""); err == nil {
		t.Fatal("shadowing clear: want error")
	}
	// Setting is fine: an explicit key overrides the merge.
	n = parseAgent(t, src)
	if _, err := SetAgentModel(n, false, "mine"); err != nil {
		t.Fatal(err)
	}
	if decodeAgent(t, n).Model != "mine" {
		t.Fatal("set did not override the merged value")
	}
}

func TestNoOpZeroValue(t *testing.T) {
	if !(GrantChange{Agent: "a"}).NoOp() {
		t.Fatal("zero-kind change must be a no-op")
	}
	if (GrantChange{Kind: "tool"}).NoOp() {
		t.Fatal("a tool change is not a no-op")
	}
}

// SetAgentModel must report From as the effective model the config loader sees
// — a direct key (even empty or null) overrides a merged one, in either order —
// so the disclosed before-value matches what `apply` would load. The wanted
// values are stated outright (not read back from the same decode) to pin the
// contract.
func TestSetAgentModelEffectiveFromAcrossMergeShapes(t *testing.T) {
	for _, tc := range []struct {
		name, src, want string
		embedding       bool
	}{
		{name: "absent, merge supplies", src: "name: m\nx-base: &base {model: shared}\n<<: *base\n", want: "shared"},
		{name: "explicit empty after merge", src: "name: m\nx-base: &base {model: shared}\n<<: *base\nmodel: \"\"\n", want: ""},
		{name: "explicit null after merge", src: "name: m\nx-base: &base {model: shared}\n<<: *base\nmodel:\n", want: ""},
		{name: "value after merge", src: "name: m\nx-base: &base {model: shared}\n<<: *base\nmodel: own\n", want: "own"},
		{name: "value before merge", src: "name: m\nmodel: own\nx-base: &base {model: shared}\n<<: *base\n", want: "own"},
		{name: "embedding absent, merge supplies", src: "name: m\nx-base: &base {embedding_model: e}\n<<: *base\n", want: "e", embedding: true},
		{name: "embedding explicit empty after merge", src: "name: m\nx-base: &base {embedding_model: e}\n<<: *base\nembedding_model: \"\"\n", want: "", embedding: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ch, err := SetAgentModel(parseAgent(t, tc.src), tc.embedding, "newmodel")
			if err != nil {
				t.Fatal(err)
			}
			if ch.From != tc.want {
				t.Fatalf("From = %q, want %q", ch.From, tc.want)
			}
			if ch.To != "newmodel" || !ch.Widened {
				t.Fatalf("change = %+v, want widen to newmodel", ch)
			}
		})
	}
}

// An agent whose YAML cannot be decoded is refused with a clear error, never
// silently treated as holding no model (the shared core fails clearly rather
// than recovering).
func TestSetAgentModelRefusesUndecodableAgent(t *testing.T) {
	n := parseAgent(t, "name: m\nmodel: own\ntools: [bareid]\n") // a bare tool entry is not a grant object
	if _, err := SetAgentModel(n, false, ""); err == nil {
		t.Fatal("clearing a model on an undecodable agent must error, not no-op")
	}
	if _, err := SetAgentModel(n, false, "new"); err == nil {
		t.Fatal("setting a model on an undecodable agent must error")
	}
}

// An explicit empty model shadows a merged one, so the effective value is empty:
// granting the merged value is a real change (not a no-op), and clearing is a
// no-op (nothing to narrow) that never deletes the shadowing key — which would
// expose the merged value.
func TestSetAgentModelShadowedEmptyModel(t *testing.T) {
	const src = "name: m\nx-base: &base {model: shared}\n<<: *base\nmodel: \"\"\n"

	n := parseAgent(t, src)
	ch, err := SetAgentModel(n, false, "shared")
	if err != nil {
		t.Fatal(err)
	}
	if ch.NoOp() {
		t.Fatal("granting the merged value over an explicit empty must not be a no-op")
	}
	if got := decodeAgent(t, n).Model; got != "shared" {
		t.Fatalf("model = %q, want shared written explicitly", got)
	}

	n = parseAgent(t, src)
	before := renderAgent(t, n)
	ch, err = SetAgentModel(n, false, "")
	if err != nil {
		t.Fatalf("clearing an already-empty model: %v", err)
	}
	if !ch.NoOp() {
		t.Fatalf("clear = %+v, want no-op", ch)
	}
	if renderAgent(t, n) != before {
		t.Fatal("no-op clear modified the node")
	}
}

// Revoking the only grant empties the tools sequence; the result must still
// decode as a valid agent holding no grants.
func TestRevokeToolLeavesDecodableEmptyTools(t *testing.T) {
	n := parseAgent(t, "name: m\ntools:\n  - {resource: db, tools: [query], mode: read-write}\n")
	if _, err := RevokeTool(n, "db", []string{"query"}, ""); err != nil {
		t.Fatal(err)
	}
	if a := decodeAgent(t, n); len(a.Tools) != 0 {
		t.Fatalf("tools = %+v, want empty after revoking the only grant", a.Tools)
	}
}

const mergedToolsSrc = `x-base: &base
  tools:
    - {resource: inherited, tools: ["*"], mode: read-write}
<<: *base
name: foo
`

func TestGrantToolRefusesToolsViaMergeKey(t *testing.T) {
	n := parseAgent(t, mergedToolsSrc)
	before := renderAgent(t, n)
	_, err := GrantTool(n, "mail", []string{"*"}, "read-only")
	if err == nil || !strings.Contains(err.Error(), "merge key") {
		t.Fatalf("err = %v, want merge-key refusal", err)
	}
	if renderAgent(t, n) != before {
		t.Fatal("refused grant modified the node (shadowing tools: appended?)")
	}
}

func TestRevokeToolRefusesToolsViaMergeKey(t *testing.T) {
	n := parseAgent(t, mergedToolsSrc)
	before := renderAgent(t, n)
	ch, err := RevokeTool(n, "inherited", nil, "")
	if err == nil || !strings.Contains(err.Error(), "merge key") {
		t.Fatalf("ch=%+v err=%v, want merge-key refusal (not a no-op)", ch, err)
	}
	if renderAgent(t, n) != before {
		t.Fatal("refused revoke modified the node")
	}
}

func TestSetAgentModelReportsMergeSuppliedValueAsFrom(t *testing.T) {
	for _, key := range []string{"model", "embedding_model"} {
		n := parseAgent(t, "name: m\n<<: {"+key+": fast}\n")
		ch, err := SetAgentModel(n, key == "embedding_model", "slow")
		if err != nil {
			t.Fatal(err)
		}
		if ch.From != "fast" || ch.To != "slow" || !ch.Widened {
			t.Fatalf("%s: change must report the merged value as From: %+v", key, ch)
		}
		// re-setting the effective merged value is a no-op, not a spurious widen
		n = parseAgent(t, "name: m\n<<: {"+key+": fast}\n")
		if ch, err := SetAgentModel(n, key == "embedding_model", "fast"); err != nil || !ch.NoOp() {
			t.Fatalf("%s: setting the merged value must be a no-op: %+v %v", key, ch, err)
		}
	}
}

func TestCheckPlainKeysRejects(t *testing.T) {
	for name, in := range map[string]string{
		"alias key top":      "a: &a x\n*a : v\n",
		"binary key":         "!!binary aGk=: v\n",
		"merge-tagged key":   "!!merge model: v\n",
		"complex key":        "? [a, b]\n: v\n",
		"nested exec.allow":  "x: &a y\nexec:\n  allow:\n    - exe: ls\n      *a : v\n",
		"nested complex":     "exec:\n  allow:\n    - ? [a]\n      : v\n",
		"tool grant object":  "tools:\n  - resource: x\n    !!binary aGk=: v\n",
		"gateway resource":   "tools:\n  drive:\n    kind: mcp\n    !!merge url: u\n",
		"seq of mappings":    "steps:\n  - name: a\n  - !!binary aGk=: v\n",
		"flow style":         "{resource: x, !!merge tools: [a]}\n",
		"flow alias key":     "x: &k y\nz: {*k : v}\n",
		"under merge value":  "base: &b {a: 1}\nz:\n  <<: *b\n  !!binary aGk=: v\n",
		"in a sequence flow": "z: [{!!binary aGk=: v}]\n",
		"binary value":       "model: !!binary ZmFzdA==\n",
		"binary grant value": "tools:\n  - resource: !!binary ZHJpdmU=\n    tools: ['*']\n    mode: read-write\n",
		"long-form binary":   "model: !<tag:yaml.org,2002:binary> ZmFzdA==\n",
		"handle binary":      "%TAG !e! tag:yaml.org,2002:\n---\nmodel: !e!binary ZmFzdA==\n",
		"binary in seq":      "z: [a, !!binary ZmFzdA==]\n",
	} {
		t.Run(name, func(t *testing.T) {
			err := CheckPlainKeys([]byte(in))
			if err == nil {
				t.Fatalf("expected rejection of %q", in)
			}
			if !strings.Contains(err.Error(), "line ") || !strings.Contains(err.Error(), "plain scalar") && !strings.Contains(err.Error(), "binary scalars") {
				t.Fatalf("error should be line-numbered and name the rule: %v", err)
			}
		})
	}
}

func TestCheckPlainKeysAccepts(t *testing.T) {
	for name, in := range map[string]string{
		"merge key":       "base: &b {a: 1}\nz:\n  <<: *b\n  c: 2\n",
		"merge seq":       "a: &a {x: 1}\nb: &b {y: 2}\nz:\n  <<: [*a, *b]\n",
		"anchored key":    "&k model: fast\n",
		"value alias":     "a: &a {x: 1}\nb: *a\nc: [*a]\n",
		"numeric key":     "m:\n  1: a\n  2: b\n",
		"bool key":        "m:\n  true: a\n  false: b\n",
		"date key":        "m:\n  2026-01-01: a\n",
		"null key":        "m:\n  null: a\n",
		"quoted merge":    "m:\n  \"<<\": a\n",
		"empty":           "",
		"scalar document": "x\n",
	} {
		t.Run(name, func(t *testing.T) {
			if err := CheckPlainKeys([]byte(in)); err != nil {
				t.Fatalf("unexpected rejection of %q: %v", in, err)
			}
		})
	}
}

// A null sequence element reads as "" through the node view but is dropped by
// the decoder, so a list with one shifts between the two; it is rejected at
// load, resolving aliases so an alias to a null anchor cannot smuggle one in.
func TestCheckPlainKeysRejectsNullElement(t *testing.T) {
	for name, in := range map[string]string{
		"tilde element":         "tools:\n  - ~\n  - a\n",
		"bare dash element":     "x:\n  -\n  - a\n",
		"null word element":     "x: [null, a]\n",
		"flow tilde element":    "tools:\n  - {resource: docs, tools: [~, \"*\"], mode: read-write}\n",
		"alias to null element": "n: &n ~\nx:\n  - *n\n  - a\n",
	} {
		t.Run(name, func(t *testing.T) {
			err := CheckPlainKeys([]byte(in))
			if err == nil {
				t.Fatalf("expected rejection of %q", in)
			}
			if !strings.Contains(err.Error(), "line ") || !strings.Contains(err.Error(), "null list element") {
				t.Fatalf("error should be line-numbered and name the rule: %v", err)
			}
		})
	}
}

// A configuration file holds exactly one YAML document: the loader reads only
// the first, so later documents would be silently ignored on load and dropped
// on rewrite. A second document of any kind is refused; a single leading "---"
// or a tag directive is one document and is accepted.
func TestCheckPlainKeysMultiDocument(t *testing.T) {
	for name, in := range map[string]string{
		"two mappings":  "a: 1\n---\nb: 2\n",
		"trailing bare": "a: 1\n---\n",
		"three docs":    "a: 1\n---\nb: 2\n---\nc: 3\n",
	} {
		t.Run(name, func(t *testing.T) {
			err := CheckPlainKeys([]byte(in))
			if err == nil || !strings.Contains(err.Error(), "one YAML document") {
				t.Fatalf("expected multi-document rejection of %q, got %v", in, err)
			}
		})
	}
	for name, in := range map[string]string{
		"leading marker": "---\na: 1\n",
		"tag directive":  "%TAG !e! tag:yaml.org,2002:\n---\na: 1\n",
		"single mapping": "a: 1\n",
	} {
		t.Run("accepts/"+name, func(t *testing.T) {
			if err := CheckPlainKeys([]byte(in)); err != nil {
				t.Fatalf("unexpected rejection of single-document %q: %v", in, err)
			}
		})
	}
}

// TestCheckPlainKeysCommittedConfigs: backward compatibility as a test —
// every committed example/deploy/fixture config file passes the rule.
func TestCheckPlainKeysCommittedConfigs(t *testing.T) {
	n := 0
	for _, root := range []string{"../../examples", "../../deploy"} {
		before := n
		err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			if ext := filepath.Ext(p); ext != ".yaml" && ext != ".yml" {
				return nil
			}
			data, rerr := os.ReadFile(p)
			if rerr != nil {
				return rerr
			}
			n++
			if cerr := CheckPlainKeys(data); cerr != nil {
				t.Errorf("%s: %v", p, cerr)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if n == before {
			t.Fatalf("no yaml files under %s; the root moved", root)
		}
	}
	if n < 10 {
		t.Fatalf("walked only %d yaml files; the roots moved", n)
	}
}

func TestIsMergeKey(t *testing.T) {
	for _, c := range []struct {
		n    yaml.Node
		want bool
	}{
		{yaml.Node{Kind: yaml.ScalarNode, Tag: "!!merge", Value: "<<"}, true},
		{yaml.Node{Kind: yaml.ScalarNode, Tag: "", Value: "<<"}, true},
		{yaml.Node{Kind: yaml.ScalarNode, Tag: "!", Value: "<<"}, true},
		{yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "<<"}, false},
		{yaml.Node{Kind: yaml.ScalarNode, Tag: "!!merge", Value: "x"}, false},
		{yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "x"}, false},
	} {
		if got := isMergeKey(&c.n); got != c.want {
			t.Errorf("isMergeKey(%q,%q)=%v want %v", c.n.Tag, c.n.Value, got, c.want)
		}
	}
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte("a: &a {x: 1}\nz:\n  <<: *a\n  y: 2\n"), &doc); err != nil {
		t.Fatal(err)
	}
	z := mapValue(doc.Content[0], "z")
	if !hasMerge(z) || len(mergeSources(z)) != 1 || mapValue(z, "<<") != nil {
		t.Fatalf("<< must still be a merge key: hasMerge=%v sources=%d", hasMerge(z), len(mergeSources(z)))
	}
}

func TestEditYAMLRefusesBinaryValue(t *testing.T) {
	p := filepath.Join(t.TempDir(), "agent.yaml")
	orig := "model: !!binary ZmFzdA==\n"
	if err := os.WriteFile(p, []byte(orig), 0o644); err != nil {
		t.Fatal(err)
	}
	called := false
	err := editYAML(p, false, func(*yaml.Node) error { called = true; return nil })
	if err == nil || called || !strings.Contains(err.Error(), "binary scalars") {
		t.Fatalf("err=%v called=%v", err, called)
	}
}

func TestEditYAMLRefusesNonPlainKey(t *testing.T) {
	p := filepath.Join(t.TempDir(), "gateway.yaml")
	orig := "models:\n  m1: &a {url: x}\n*a : v\n"
	if err := os.WriteFile(p, []byte(orig), 0o644); err != nil {
		t.Fatal(err)
	}
	called := false
	err := editYAML(p, false, func(*yaml.Node) error { called = true; return nil })
	if err == nil || called || !strings.Contains(err.Error(), "plain scalar") {
		t.Fatalf("err=%v called=%v", err, called)
	}
	if b, _ := os.ReadFile(p); string(b) != orig {
		t.Fatalf("file modified: %q", b)
	}
}

// A tools: list supplied only through a merge key must be refused, not
// shadowed by a new direct key that would hide the merged grants.
func TestInsertGrantRefusesMergeSuppliedTools(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a1.yaml")
	src := "base: &b\n  tools:\n    - {resource: drive, tools: [\"*\"], mode: read-only}\n<<: *b\nname: a1\n"
	if err := os.WriteFile(p, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	err := InsertGrant(p, ToolGrant{Resource: "memory", Tools: []string{"*"}, Mode: "read-write"})
	if err == nil || !strings.Contains(err.Error(), "merge key") {
		t.Fatalf("err = %v, want a merge-key refusal", err)
	}
	if b, _ := os.ReadFile(p); string(b) != src {
		t.Errorf("file changed on refusal:\n%s", b)
	}
}

func TestInsertToolResourceRefusesMergeSuppliedTools(t *testing.T) {
	p := filepath.Join(t.TempDir(), "gateway.yaml")
	src := "base: &b\n  tools:\n    docs: {kind: mcp, url: https://x.test/m}\n<<: *b\n"
	if err := os.WriteFile(p, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	err := InsertToolResource(p, "wiki", ToolResource{Kind: "mcp", URL: "https://y.test/m"})
	if err == nil || !strings.Contains(err.Error(), "merge key") {
		t.Fatalf("err = %v, want a merge-key refusal", err)
	}
	if b, _ := os.ReadFile(p); string(b) != src {
		t.Errorf("file changed on refusal:\n%s", b)
	}
}

const execAgentSrc = `name: runner
model: chat-small
exec:
  runtime: refexec
  url: unix:///run/exec.sock
  timeout: 5m
  allow:
    - exe: git
      args_prefix: [status]
    # the ls entry
    - exe: ls
`

func execAllow(t *testing.T, n *yaml.Node) []ExecEntry {
	t.Helper()
	return decodeAgent(t, n).Exec.Allow
}

func TestGrantExecAddsEntry(t *testing.T) {
	n := parseAgent(t, execAgentSrc)
	c, err := GrantExec(n, "git", []string{"log"})
	if err != nil {
		t.Fatal(err)
	}
	if c.Kind != "exec" || c.Exe != "git" || strings.Join(c.Args, ",") != "log" || !c.Widened || c.Agent != "runner" {
		t.Fatalf("change = %+v", c)
	}
	al := execAllow(t, n)
	if len(al) != 3 || al[2].Exe != "git" || strings.Join(al[2].ArgsPrefix, ",") != "log" {
		t.Fatalf("allow = %+v", al)
	}
	if d := decodeAgent(t, n).Exec; d.Runtime != "refexec" || d.Timeout == 0 {
		t.Fatalf("infra changed: %+v", d)
	}
}

func TestGrantExecEmptyAllowFlowAndNull(t *testing.T) {
	for _, allow := range []string{"allow: []", "allow:"} {
		n := parseAgent(t, "name: r\nexec:\n  runtime: refexec\n  url: unix:///x\n  timeout: 1m\n  "+allow+"\n")
		if _, err := GrantExec(n, "ls", nil); err != nil {
			t.Fatalf("%s: %v", allow, err)
		}
		if al := execAllow(t, n); len(al) != 1 || al[0].Exe != "ls" {
			t.Fatalf("%s: allow = %+v", allow, al)
		}
	}
}

func TestGrantExecSubsumedIsNoOp(t *testing.T) {
	n := parseAgent(t, "name: r\nexec:\n  runtime: refexec\n  url: unix:///x\n  timeout: 1m\n  allow:\n    - exe: git\n")
	before := renderAgent(t, n)
	c, err := GrantExec(n, "git", []string{"status"})
	if err != nil || !c.NoOp() {
		t.Fatalf("change = %+v err = %v, want no-op", c, err)
	}
	if renderAgent(t, n) != before {
		t.Fatal("node changed on no-op")
	}
	// A narrower existing entry does not cover a broader request.
	n = parseAgent(t, execAgentSrc)
	if c, err := GrantExec(n, "git", nil); err != nil || c.NoOp() {
		t.Fatalf("broader grant: %+v %v", c, err)
	}
}

func TestGrantExecRequiresDeclaredRuntime(t *testing.T) {
	n := parseAgent(t, "name: r\nmodel: m\n")
	before := renderAgent(t, n)
	_, err := GrantExec(n, "git", nil)
	if err == nil || !strings.Contains(err.Error(), "runtime") {
		t.Fatalf("err = %v", err)
	}
	if renderAgent(t, n) != before {
		t.Fatal("node changed on error")
	}
}

func TestExecMutatorsRefuseMergeAndAlias(t *testing.T) {
	infra := "runtime: refexec\n  url: unix:///x\n  timeout: 1m\n"
	cases := map[string]string{
		"merge supplies exec":    "name: r\nx-base: &base {exec: {runtime: refexec, url: unix:///x, timeout: 1m, allow: [{exe: ls}, {exe: cat}]}}\n<<: *base\n",
		"aliased exec":           "name: r\nx-e: &e {runtime: refexec, url: unix:///x, timeout: 1m, allow: [{exe: ls}, {exe: cat}]}\nexec: *e\n",
		"merged exec block":      "name: r\nx-e: &e {runtime: refexec}\nexec:\n  <<: *e\n  url: unix:///x\n  timeout: 1m\n  allow: [{exe: ls}, {exe: cat}]\n",
		"aliased allow":          "name: r\nx-a: &a [{exe: ls}, {exe: cat}]\nexec:\n  " + infra + "  allow: *a\n",
		"aliased entry":          "name: r\nx-i: &i {exe: ls}\nexec:\n  " + infra + "  allow:\n    - *i\n    - exe: cat\n",
		"alias-valued exec key":  "name: r\nx-k: &k exec\n*k : {runtime: refexec, url: unix:///x, timeout: 1m, allow: [{exe: git}, {exe: ls}]}\n",
		"alias-valued allow key": "name: r\nx-k: &k allow\nexec:\n  " + infra + "  *k : [{exe: git}, {exe: ls}]\n",
		"merged entry":           "name: r\nx-i: &i {exe: ls}\nexec:\n  " + infra + "  allow:\n    - <<: *i\n    - exe: cat\n",
	}
	for name, src := range cases {
		n := parseAgent(t, src)
		before := renderAgent(t, n)
		for _, e := range []error{
			func() error { _, err := GrantExec(n, "git", nil); return err }(),
			func() error { _, err := RevokeExec(n, "ls", nil); return err }(),
			func() error { _, err := RevokeExec(n, "cat", nil); return err }(), // unrelated target
		} {
			if e == nil || (!strings.Contains(e.Error(), "alias") && !strings.Contains(e.Error(), "merge")) || !strings.Contains(e.Error(), "by hand") {
				t.Errorf("%s: err = %v", name, e)
			}
		}
		if renderAgent(t, n) != before {
			t.Errorf("%s: node changed", name)
		}
	}
}

func TestGrantExecSeesMergeSuppliedExec(t *testing.T) {
	n := parseAgent(t, "name: r\nx-base: &base {exec: {runtime: refexec, url: unix:///x, timeout: 1m, allow: [{exe: ls}]}}\n<<: *base\n")
	if !decodeAgent(t, n).Exec.Declared() {
		t.Fatal("fixture: merge should supply exec")
	}
	before := renderAgent(t, n)
	_, err := GrantExec(n, "git", nil)
	if err == nil || !strings.Contains(err.Error(), "by hand") || strings.Contains(err.Error(), "no exec block") {
		t.Fatalf("err = %v, want merge refusal (not a false 'undeclared')", err)
	}
	if renderAgent(t, n) != before {
		t.Fatal("node changed")
	}
}

func TestRevokeExecRemovesExactEntry(t *testing.T) {
	n := parseAgent(t, execAgentSrc)
	c, err := RevokeExec(n, "git", []string{"status"})
	if err != nil {
		t.Fatal(err)
	}
	if c.Kind != "exec" || c.Exe != "git" || c.Widened || strings.Join(c.Args, ",") != "status" {
		t.Fatalf("change = %+v", c)
	}
	al := execAllow(t, n)
	if len(al) != 1 || al[0].Exe != "ls" {
		t.Fatalf("allow = %+v", al)
	}
	if !strings.Contains(renderAgent(t, n), "# the ls entry") {
		t.Fatalf("neighbour comment lost:\n%s", renderAgent(t, n))
	}
}

func TestRevokeExecNoMatchNoOp(t *testing.T) {
	n := parseAgent(t, execAgentSrc)
	before := renderAgent(t, n)
	for _, a := range [][]string{{"git", "log"}, {"git"}, {"cat"}} {
		c, err := RevokeExec(n, a[0], a[1:])
		if err != nil || !c.NoOp() {
			t.Fatalf("%v: %+v %v", a, c, err)
		}
	}
	if renderAgent(t, n) != before {
		t.Fatal("node changed")
	}
	// An agent with no exec at all is also a no-op.
	if c, err := RevokeExec(parseAgent(t, "name: r\n"), "ls", nil); err != nil || !c.NoOp() {
		t.Fatalf("no exec: %+v %v", c, err)
	}
}

func TestRevokeExecLastEntryRefused(t *testing.T) {
	n := parseAgent(t, "name: r\nexec:\n  runtime: refexec\n  url: unix:///x\n  timeout: 1m\n  allow:\n    - exe: ls\n")
	before := renderAgent(t, n)
	_, err := RevokeExec(n, "ls", nil)
	if err == nil || !strings.Contains(err.Error(), "last") || !strings.Contains(err.Error(), "by hand") {
		t.Fatalf("err = %v", err)
	}
	if renderAgent(t, n) != before {
		t.Fatal("node changed")
	}
	if len(execAllow(t, n)) != 1 {
		t.Fatal("no longer decodes with the entry")
	}
}

func TestRevokeExecResidualSubsumptionDetectable(t *testing.T) {
	n := parseAgent(t, "name: r\nexec:\n  runtime: refexec\n  url: unix:///x\n  timeout: 1m\n  allow:\n    - exe: git\n    - exe: git\n      args_prefix: [status]\n")
	c, err := RevokeExec(n, "git", []string{"status"})
	if err != nil || c.NoOp() {
		t.Fatalf("%+v %v", c, err)
	}
	al := execAllow(t, n)
	if len(al) != 1 || len(al[0].ArgsPrefix) != 0 {
		t.Fatalf("allow = %+v", al)
	}
	if !ExecAllowCovers(al, c.Exe, c.Args) {
		t.Fatal("residual coverage by the broader entry not detected")
	}
	if ExecAllowCovers(al, "ls", nil) || ExecAllowCovers([]ExecEntry{{Exe: "git", ArgsPrefix: []string{"log"}}}, "git", []string{"status"}) {
		t.Fatal("ExecAllowCovers false positive")
	}
}

func TestExecMutatorsRefuseAnchoredNodes(t *testing.T) {
	infra := "runtime: refexec\n  url: unix:///x\n  timeout: 1m\n"
	cases := map[string]string{
		"anchored entry": "name: r\nexec:\n  " + infra + "  allow:\n    - &i {exe: ls}\n    - exe: cat\n",
		"anchored allow": "name: r\nexec:\n  " + infra + "  allow: &a [{exe: ls}, {exe: cat}]\n",
		"anchored exec":  "name: r\nexec: &e\n  " + infra + "  allow: [{exe: ls}, {exe: cat}]\n",
	}
	for name, src := range cases {
		n := parseAgent(t, src)
		before := renderAgent(t, n)
		for _, e := range []error{
			func() error { _, err := GrantExec(n, "git", nil); return err }(),
			func() error { _, err := RevokeExec(n, "ls", nil); return err }(),
			func() error { _, err := RevokeExec(n, "cat", nil); return err }(),
		} {
			if e == nil || !strings.Contains(e.Error(), "anchor") || !strings.Contains(e.Error(), "by hand") {
				t.Errorf("%s: err = %v", name, e)
			}
		}
		if renderAgent(t, n) != before {
			t.Errorf("%s: node changed", name)
		}
	}
}

func TestRevokeExecRefusesNullAllowItems(t *testing.T) {
	for _, allow := range []string{
		"[~, {exe: a, args_prefix: []}, {exe: b, args_prefix: []}]",
		"[{exe: a}, ~, {exe: b}]",
	} {
		n := parseAgent(t, "name: r\nexec:\n  runtime: refexec\n  url: unix:///x\n  timeout: 1m\n  allow: "+allow+"\n")
		before := renderAgent(t, n)
		for _, exe := range []string{"a", "b"} {
			if _, err := RevokeExec(n, exe, nil); err == nil || !strings.Contains(err.Error(), "by hand") {
				t.Errorf("%s revoke %s: err = %v", allow, exe, err)
			}
		}
		if renderAgent(t, n) != before {
			t.Errorf("%s: node changed", allow)
		}
	}
}

func TestExecMutatorsRequireExe(t *testing.T) {
	n := parseAgent(t, execAgentSrc)
	before := renderAgent(t, n)
	if _, err := GrantExec(n, "", nil); err == nil || !strings.Contains(err.Error(), "exe is required") {
		t.Fatalf("grant err = %v", err)
	}
	if _, err := RevokeExec(n, "", nil); err == nil || !strings.Contains(err.Error(), "exe is required") {
		t.Fatalf("revoke err = %v", err)
	}
	if renderAgent(t, n) != before {
		t.Fatal("node changed")
	}
}

func TestGrantExecBareEntryOmitsArgsPrefix(t *testing.T) {
	n := parseAgent(t, execAgentSrc)
	if _, err := GrantExec(n, "cat", nil); err != nil {
		t.Fatal(err)
	}
	if out := renderAgent(t, n); strings.Contains(out, "args_prefix: []") {
		t.Fatalf("empty args_prefix written:\n%s", out)
	}
}

// A merge key in an unrelated part of an edited file keeps its short `<<`
// spelling; the encoder's default long form (!!merge <<:) is cosmetic churn an
// edit should not introduce.
func TestEditYAMLKeepsShortMergeKey(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.yaml")
	src := "base: &b {model: shared}\nname: m\nextra:\n  <<: *b\n  y: 2\n"
	if err := os.WriteFile(p, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := editYAML(p, false, func(root *yaml.Node) error { setScalar(root, "name", "m2"); return nil }); err != nil {
		t.Fatal(err)
	}
	out, _ := os.ReadFile(p)
	if strings.Contains(string(out), "!!merge") {
		t.Errorf("merge key re-encoded as the long form:\n%s", out)
	}
	if !strings.Contains(string(out), "<<: *b") {
		t.Errorf("short merge key not preserved:\n%s", out)
	}
}

// InsertGrant on a file with no agent name refuses with a clear message rather
// than writing a nameless agent that only a later reload rejects.
func TestInsertGrantRefusesFileWithoutName(t *testing.T) {
	p := filepath.Join(t.TempDir(), "e.yaml")
	if err := os.WriteFile(p, []byte("# just a comment\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	err := InsertGrant(p, ToolGrant{Resource: "docs", Tools: []string{"*"}, Mode: "read-only"})
	if err == nil || !strings.Contains(err.Error(), "name") {
		t.Fatalf("want a name-related refusal, got %v", err)
	}
	if b, _ := os.ReadFile(p); strings.Contains(string(b), "tools") {
		t.Errorf("a refused grant wrote a nameless agent:\n%s", b)
	}
}

const spawnAgentSrc = `name: router
model: chat-small
may_spawn:
  - {role: reviewer, workflow: review-pr}
  # the summarizer entry
  - role: summarizer
    workflow: summarize
`

func spawnList(t *testing.T, n *yaml.Node) []SpawnTarget {
	t.Helper()
	return decodeAgent(t, n).MaySpawn
}

func TestGrantSpawnAddsTarget(t *testing.T) {
	n := parseAgent(t, spawnAgentSrc)
	c, err := GrantSpawn(n, "builder", "build")
	if err != nil {
		t.Fatal(err)
	}
	if c.Kind != "spawn" || c.SpawnRole != "builder" || c.SpawnWorkflow != "build" || !c.Widened || c.Agent != "router" {
		t.Fatalf("change = %+v", c)
	}
	ms := spawnList(t, n)
	if len(ms) != 3 || ms[2].Role != "builder" || ms[2].Workflow != "build" {
		t.Fatalf("may_spawn = %+v", ms)
	}
	if !strings.Contains(renderAgent(t, n), "# the summarizer entry") {
		t.Fatalf("neighbour comment lost:\n%s", renderAgent(t, n))
	}
}

func TestGrantSpawnAlreadyPresentIsNoOp(t *testing.T) {
	n := parseAgent(t, spawnAgentSrc)
	c, err := GrantSpawn(n, "reviewer", "review-pr")
	if err != nil || !c.NoOp() {
		t.Fatalf("expected no-op, got %+v err=%v", c, err)
	}
}

func TestRevokeSpawnRemovesTarget(t *testing.T) {
	n := parseAgent(t, spawnAgentSrc)
	c, err := RevokeSpawn(n, "reviewer", "review-pr")
	if err != nil {
		t.Fatal(err)
	}
	if c.Kind != "spawn" || c.SpawnRole != "reviewer" || c.Widened {
		t.Fatalf("change = %+v", c)
	}
	ms := spawnList(t, n)
	if len(ms) != 1 || ms[0].Role != "summarizer" {
		t.Fatalf("may_spawn = %+v", ms)
	}
}

func TestRevokeSpawnLastTargetAllowedDropsKey(t *testing.T) {
	n := parseAgent(t, "name: router\nmodel: chat-small\nmay_spawn:\n  - {role: reviewer, workflow: review-pr}\n")
	if _, err := RevokeSpawn(n, "reviewer", "review-pr"); err != nil {
		t.Fatalf("last-entry revoke must be allowed for may_spawn: %v", err)
	}
	if ms := spawnList(t, n); len(ms) != 0 {
		t.Fatalf("may_spawn should be empty: %+v", ms)
	}
	if strings.Contains(renderAgent(t, n), "may_spawn") {
		t.Fatalf("emptied may_spawn key should be removed:\n%s", renderAgent(t, n))
	}
}

func TestRevokeSpawnNoMatchNoOp(t *testing.T) {
	n := parseAgent(t, spawnAgentSrc)
	c, err := RevokeSpawn(n, "reviewer", "other")
	if err != nil || !c.NoOp() {
		t.Fatalf("expected no-op for an unheld target, got %+v err=%v", c, err)
	}
}

func TestSpawnMutatorsRefuseMergeAndAlias(t *testing.T) {
	cases := map[string]string{
		"merge supplies may_spawn": "name: r\nx-base: &base {may_spawn: [{role: reviewer, workflow: review-pr}]}\n<<: *base\n",
		"nested merge supplies":    "name: r\nx-a: &a {may_spawn: [{role: reviewer, workflow: review-pr}]}\nx-b: &b {<<: *a}\n<<: *b\n",
		"aliased may_spawn":        "name: r\nx-m: &m [{role: reviewer, workflow: review-pr}]\nmay_spawn: *m\n",
		"anchored may_spawn":       "name: r\nmay_spawn: &m\n  - {role: reviewer, workflow: review-pr}\n  - {role: summarizer, workflow: summarize}\n",
		"aliased entry":            "name: r\nx-i: &i {role: reviewer, workflow: review-pr}\nmay_spawn:\n  - *i\n  - {role: summarizer, workflow: summarize}\n",
		"anchored entry":           "name: r\nmay_spawn:\n  - &i {role: reviewer, workflow: review-pr}\n  - {role: summarizer, workflow: summarize}\n",
		"merged entry":             "name: r\nx-i: &i {role: reviewer, workflow: review-pr}\nmay_spawn:\n  - <<: *i\n  - {role: summarizer, workflow: summarize}\n",
		"alias-valued key":         "name: r\nx-k: &k may_spawn\n*k : [{role: reviewer, workflow: review-pr}]\n",
	}
	for name, src := range cases {
		n := parseAgent(t, src)
		before := renderAgent(t, n)
		for _, e := range []error{
			func() error { _, err := GrantSpawn(n, "builder", "build"); return err }(),
			func() error { _, err := RevokeSpawn(n, "reviewer", "review-pr"); return err }(),
			func() error { _, err := RevokeSpawn(n, "summarizer", "summarize"); return err }(),
		} {
			if e == nil || (!strings.Contains(e.Error(), "alias") && !strings.Contains(e.Error(), "merge")) || !strings.Contains(e.Error(), "by hand") {
				t.Errorf("%s: err = %v", name, e)
			}
		}
		if renderAgent(t, n) != before {
			t.Errorf("%s: node changed", name)
		}
	}
}

// The I2 hazard: a direct may_spawn key shadows a merge that also supplies
// may_spawn. Revoking the only direct target would drop the key and expose the
// merged list — a widening disguised as a revoke. It must refuse.
func TestRevokeSpawnLastTargetRefusesWhenMergeSupplies(t *testing.T) {
	src := "name: r\nx-a: &a {may_spawn: [{role: a, workflow: b}]}\n<<: *a\nmay_spawn:\n  - {role: c, workflow: d}\n"
	n := parseAgent(t, src)
	before := renderAgent(t, n)
	if _, err := RevokeSpawn(n, "c", "d"); err == nil || !strings.Contains(err.Error(), "merge") || !strings.Contains(err.Error(), "by hand") {
		t.Fatalf("merge-shadow last-target revoke must refuse: %v", err)
	}
	if renderAgent(t, n) != before {
		t.Fatal("refused revoke modified the node")
	}
}

func TestRevokeSpawnNullIsNoOp(t *testing.T) {
	n := parseAgent(t, "name: r\nmay_spawn:\n")
	c, err := RevokeSpawn(n, "reviewer", "review-pr")
	if err != nil || !c.NoOp() {
		t.Fatalf("revoke on a null may_spawn must be a no-op: %+v %v", c, err)
	}
}
