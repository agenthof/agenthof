package registry

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/agenthof/agenthof/internal/config"
)

func TestBuildAndLookups(t *testing.T) {
	reg, errs := Build(baseCfg())
	if len(errs) != 0 || reg == nil {
		t.Fatalf("build: %v", errs)
	}
	if _, ok := reg.Agent("planner"); !ok {
		t.Fatal("planner missing")
	}
	if _, ok := reg.Agent("ghost"); ok {
		t.Fatal("ghost must not resolve")
	}
	if !reg.RoleOwnsWorkflow("se", "fix-bug") {
		t.Fatal("se owns fix-bug")
	}
	if reg.RoleOwnsWorkflow("se", "other") {
		t.Fatal("se must not own other")
	}
	lines := strings.Join(reg.List(), "\n")
	for _, want := range []string{"agent coder (enabled)", "workflow fix-bug (2 steps)", "role se (1 workflows)"} {
		if !strings.Contains(lines, want) {
			t.Fatalf("List missing %q in:\n%s", want, lines)
		}
	}
}

func TestBuildRefusesInvalidConfig(t *testing.T) {
	cfg := baseCfg()
	cfg.Agents[0].Endpoint = ""
	reg, errs := Build(cfg)
	if reg != nil || len(errs) == 0 {
		t.Fatal("invalid config must not produce a registry")
	}
}

// A config whose workflow references a disabled agent is valid, so Build
// returns a usable registry (not nil): the kill switch pauses the dependent
// workflow at admission, it does not null the whole registry.
func TestBuild_DisabledRef_NonNil(t *testing.T) {
	cfg := baseCfg()
	f := false
	cfg.Agents[1].Enabled = &f // disable coder, which fix-bug's "code" step references
	reg, errs := Build(cfg)
	if reg == nil || len(errs) != 0 {
		t.Fatalf("a disabled-but-referenced config must still build a usable registry: reg=%v errs=%v", reg, errs)
	}
	if got := reg.WorkflowDisabledAgents("fix-bug"); len(got) != 1 || got[0] != "coder" {
		t.Fatalf("the built registry must report the disabled dependent agent: %v", got)
	}
}

func TestSetEnabledRewritesYAML(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "agents")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "planner.yaml")
	if err := os.WriteFile(p, []byte("name: planner\nmodel: fast\ninstruction: x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := SetEnabled(root, "planner", false); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(p)
	if !strings.Contains(string(data), "enabled: false") {
		t.Fatalf("yaml not rewritten:\n%s", data)
	}
	if err := SetEnabled(root, "planner", true); err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(p)
	if !strings.Contains(string(data), "enabled: true") {
		t.Fatalf("yaml not re-enabled:\n%s", data)
	}
	if err := SetEnabled(root, "ghost", false); err == nil {
		t.Fatal("unknown agent must error")
	}
}

// The kill switch must refuse a file whose node view and decoded value can
// diverge (a null list element) or that holds a second YAML document the
// rewrite would drop, checking the same rule the admission path applies,
// rather than rewrite it into a quietly different configuration.
func TestSetEnabledRefusesLossyRewrite(t *testing.T) {
	for name, body := range map[string]string{
		"multi document": "name: planner\nmodel: fast\ninstruction: x\n---\nname: shadow\n",
		"null element":   "name: planner\nmodel: fast\ninstruction: x\ntools:\n  - ~\n  - {resource: docs, tools: [search], mode: read-only}\n",
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, "agents")
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			p := filepath.Join(dir, "planner.yaml")
			if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := SetEnabled(root, "planner", false); err == nil {
				t.Fatal("want refusal, got nil")
			}
			if data, _ := os.ReadFile(p); string(data) != body {
				t.Errorf("file was rewritten despite refusal:\n%s", data)
			}
		})
	}
}

func TestSetEnabledAtomic(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "agents")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "planner.yaml")
	if err := os.WriteFile(p, []byte("name: planner\nmodel: fast\ninstruction: x\nenabled: true\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Get inode before SetEnabled
	statBefore, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	stBefore := statBefore.Sys().(*syscall.Stat_t)
	inodeBefore := stBefore.Ino

	// Call SetEnabled
	if err := SetEnabled(root, "planner", false); err != nil {
		t.Fatal(err)
	}

	// (a) Content updated
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "enabled: false") {
		t.Fatalf("content not updated:\n%s", data)
	}

	// (b) File mode still 0644
	stat, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if stat.Mode().Perm() != 0o644 {
		t.Fatalf("file mode changed: got %o, want 0644", stat.Mode().Perm())
	}

	// (c) No leftover temp files
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".enabled-") {
			t.Fatalf("leftover temp file: %s", e.Name())
		}
	}

	// (d) Inode changed (proves rename, not truncate-write)
	statAfter, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	stAfter := statAfter.Sys().(*syscall.Stat_t)
	inodeAfter := stAfter.Ino

	if inodeBefore == inodeAfter {
		t.Fatalf("inode unchanged: %d == %d (expected rename to change inode, but got truncate-write)", inodeBefore, inodeAfter)
	}
}

// TestSetEnabledPreservesToolGrantShape pins that the kill switch leaves
// both grant forms parsing identically afterwards.
func TestSetEnabledPreservesToolGrantShape(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "agents")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	src := "name: planner\nendpoint: https://x\ntools:\n  - resource: code-search\n    tools: [\"*\"]\n    mode: read-write\n  - resource: github\n    tools: [list_issues, get_issue]\n    mode: read-write\n"
	if err := os.WriteFile(filepath.Join(dir, "planner.yaml"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	want := []config.ToolGrant{
		{Resource: "code-search", Tools: []string{"*"}, Mode: "read-write"},
		{Resource: "github", Tools: []string{"list_issues", "get_issue"}, Mode: "read-write"},
	}

	before, errs := config.LoadDir(root)
	if len(errs) != 0 {
		t.Fatalf("load before: %v", errs)
	}
	if !reflect.DeepEqual(before.Agents[0].Tools, want) {
		t.Fatalf("before flip: %+v, want %+v", before.Agents[0].Tools, want)
	}

	if err := SetEnabled(root, "planner", false); err != nil {
		t.Fatal(err)
	}

	after, errs := config.LoadDir(root)
	if len(errs) != 0 {
		t.Fatalf("load after: %v", errs)
	}
	if after.Agents[0].IsEnabled() {
		t.Fatal("flip did not land")
	}
	if !reflect.DeepEqual(after.Agents[0].Tools, want) {
		t.Fatalf("after flip: %+v, want %+v", after.Agents[0].Tools, want)
	}
}

func TestRegistryWorkflowDisabledAgents(t *testing.T) {
	f := false
	cfg := config.Config{
		Agents: []config.AgentDef{{Name: "a", Enabled: &f}, {Name: "b"}},
		Workflows: []config.WorkflowDef{{Name: "w", Steps: []config.Step{
			{Name: "s1", Agent: "b"}, {Name: "s2", Agent: "a"}, {Name: "s3", Agent: "a"}, {Name: "s4", Agent: "ghost"},
		}}},
	}
	reg := &Registry{
		agents:    map[string]config.AgentDef{"a": cfg.Agents[0], "b": cfg.Agents[1]},
		workflows: map[string]config.WorkflowDef{"w": cfg.Workflows[0]},
	}
	want := config.WorkflowDisabledAgents(cfg, "w")
	if len(want) != 1 || want[0] != "a" {
		t.Fatalf("config adapter: %v", want)
	}
	got := reg.WorkflowDisabledAgents("w")
	if len(got) != 1 || got[0] != "a" {
		t.Fatalf("registry adapter %v != %v", got, want)
	}
	if reg.WorkflowDisabledAgents("nope") != nil {
		t.Fatal("unknown workflow must be nil")
	}
}

func writeAgent(t *testing.T, body string) (root, p string) {
	t.Helper()
	root = t.TempDir()
	dir := filepath.Join(root, "agents")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	p = filepath.Join(dir, "planner.yaml")
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return root, p
}

func decodedEnabled(t *testing.T, p string) bool {
	t.Helper()
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var def config.AgentDef
	if err := yaml.Unmarshal(data, &def); err != nil {
		t.Fatalf("file does not decode: %v\n%s", err, data)
	}
	return def.IsEnabled()
}

// The kill switch must set only the enabled value: scalars a map round-trip
// would coerce (1.10, 0644, 0x1F), in fields the schema keeps, and comments
// must survive.
func TestSetEnabledPreservesOtherValues(t *testing.T) {
	body := "# planner agent, edited by hand\n" +
		"name: planner\n" +
		"model: 1.10\n" +
		"instruction: x\n" +
		"exec:\n" +
		"  allow:\n" +
		"    - exe: /bin/tool\n" +
		"      args_prefix: [0644, 1.10, 0x1F, \"1.10\"]\n" +
		"nested:\n" +
		"  # keep me\n" +
		"  ver: 1.10\n"
	root, p := writeAgent(t, body)
	keep := []string{"model: 1.10", "args_prefix: [0644, 1.10, 0x1F, \"1.10\"]", "  ver: 1.10",
		"# planner agent, edited by hand", "# keep me"}
	for _, want := range []bool{false, true} {
		if err := SetEnabled(root, "planner", want); err != nil {
			t.Fatal(err)
		}
		data, _ := os.ReadFile(p)
		for _, k := range keep {
			if !strings.Contains(string(data), k) {
				t.Fatalf("enabled=%t: %q lost:\n%s", want, k, data)
			}
		}
		if got := decodedEnabled(t, p); got != want {
			t.Fatalf("enabled = %t, want %t:\n%s", got, want, data)
		}
	}
}

// On a file already in the encoder's layout, a disable then an enable changes
// nothing but the enabled line.
func TestSetEnabledOnlyEnabledLineDiffers(t *testing.T) {
	body := "# c\nname: planner\nenabled: true\nmodel: 1.10\nexec:\n  allow:\n    - exe: /bin/tool\n      args_prefix: [0644]\n"
	root, p := writeAgent(t, body)
	if err := SetEnabled(root, "planner", false); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(p)
	if want := strings.Replace(body, "enabled: true", "enabled: false", 1); string(data) != want {
		t.Fatalf("more than the enabled line changed:\n%s", data)
	}
	if err := SetEnabled(root, "planner", true); err != nil {
		t.Fatal(err)
	}
	if data, _ = os.ReadFile(p); string(data) != body {
		t.Fatalf("enable did not restore the original:\n%s", data)
	}
}

func TestSetEnabledAbsentKeyAdded(t *testing.T) {
	body := "name: planner\nmodel: fast\ninstruction: x\n"
	root, p := writeAgent(t, body)
	if err := SetEnabled(root, "planner", false); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(p)
	if string(data) != body+"enabled: false\n" {
		t.Fatalf("got:\n%s", data)
	}
}

func TestSetEnabledPresentFlipped(t *testing.T) {
	root, p := writeAgent(t, "name: planner\nenabled: true # on\nmodel: fast\n")
	for _, want := range []bool{false, true} {
		if err := SetEnabled(root, "planner", want); err != nil {
			t.Fatal(err)
		}
		if got := decodedEnabled(t, p); got != want {
			t.Fatalf("enabled = %t, want %t", got, want)
		}
	}
	data, _ := os.ReadFile(p)
	if !strings.Contains(string(data), "# on") {
		t.Fatalf("line comment lost:\n%s", data)
	}
}

// enabled supplied through a merge: the direct key overrides it and the
// anchor's target is untouched.
func TestSetEnabledOverridesMerge(t *testing.T) {
	body := "base: &base\n  enabled: false\n  model: fast\nname: planner\n<<: *base\ninstruction: x\n"
	root, p := writeAgent(t, body)
	if got := decodedEnabled(t, p); got {
		t.Fatal("fixture: merge should disable")
	}
	if err := SetEnabled(root, "planner", true); err != nil {
		t.Fatal(err)
	}
	if !decodedEnabled(t, p) {
		t.Fatal("direct key did not override the merged enabled")
	}
	data, _ := os.ReadFile(p)
	if !strings.Contains(string(data), "base: &base\n  enabled: false\n") {
		t.Fatalf("anchor target changed:\n%s", data)
	}
}

// enabled aliasing an anchored value elsewhere: the alias node is replaced and
// the anchor's target (also used by another key) is left alone.
func TestSetEnabledAliasValue(t *testing.T) {
	body := "flag: &f false\nname: planner\nenabled: *f\nother: *f\n"
	root, p := writeAgent(t, body)
	if err := SetEnabled(root, "planner", true); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(p)
	if !decodedEnabled(t, p) || !strings.Contains(string(data), "flag: &f false") || !strings.Contains(string(data), "other: *f") {
		t.Fatalf("alias edit corrupted other nodes:\n%s", data)
	}
}

// Fail closed: an anchored enabled whose aliases would be orphaned is refused
// before any write, never silently left unflipped or half-written.
func TestSetEnabledFailClosed(t *testing.T) {
	body := "name: planner\nenabled: &e true\nother: *e\n"
	root, p := writeAgent(t, body)
	if err := SetEnabled(root, "planner", false); err == nil {
		t.Fatal("want refusal for an anchored enabled value")
	}
	if data, _ := os.ReadFile(p); string(data) != body {
		t.Fatalf("file changed despite refusal:\n%s", data)
	}
}
