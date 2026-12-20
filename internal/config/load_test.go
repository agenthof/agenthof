package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeCfg(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestLoadDirHappyPath(t *testing.T) {
	root := t.TempDir()
	writeCfg(t, root, "agents/planner.yaml", "name: planner\nmodel: fast\ninstruction: plan\noutput: plan\n")
	writeCfg(t, root, "agents/coder.yaml", "name: coder\nmodel: fast\ninstruction: code\noutput: patch\n")
	writeCfg(t, root, "workflows/fix-bug.yaml", "name: fix-bug\nsteps:\n  - name: plan\n    agent: planner\n  - name: code\n    agent: coder\n")
	writeCfg(t, root, "roles/se.yaml", "name: software-engineer\nworkflows: [fix-bug]\n")
	writeCfg(t, root, "gateway.yaml", "models:\n  fast:\n    endpoint: https://example.test/v1\n    model: m1\n    api_key_env: KEY\n")
	cfg, errs := LoadDir(root)
	if len(errs) != 0 {
		t.Fatalf("errs: %v", errs)
	}
	if len(cfg.Agents) != 2 || len(cfg.Workflows) != 1 || len(cfg.Roles) != 1 {
		t.Fatalf("counts: %+v", cfg)
	}
	if cfg.Agents[0].SourceFile == "" || !strings.HasPrefix(cfg.Agents[0].SourceFile, "agents/") {
		t.Fatalf("SourceFile not set: %q", cfg.Agents[0].SourceFile)
	}
	if cfg.Gateway.Models["fast"].APIKeyEnv != "KEY" {
		t.Fatalf("gateway: %+v", cfg.Gateway)
	}
}

func TestLoadDirCollectsAllErrors(t *testing.T) {
	root := t.TempDir()
	writeCfg(t, root, "agents/bad1.yaml", "name: [broken\n")
	writeCfg(t, root, "workflows/bad2.yaml", ":\n  - also broken: [\n")
	writeCfg(t, root, "agents/good.yaml", "name: ok\nmodel: fast\ninstruction: x\n")
	cfg, errs := LoadDir(root)
	if len(errs) != 2 {
		t.Fatalf("want 2 errors, got %d: %v", len(errs), errs)
	}
	for _, e := range errs {
		if !strings.Contains(e.Error(), ".yaml") {
			t.Fatalf("error must name the file: %v", e)
		}
	}
	if len(cfg.Agents) != 1 {
		t.Fatal("good files must still load")
	}
}

func TestLoadDirMissingRoot(t *testing.T) {
	_, errs := LoadDir(filepath.Join(t.TempDir(), "nope"))
	if len(errs) == 0 {
		t.Fatal("missing root must error")
	}
}

// LoadInstalledDir is LoadDir's lenient sibling: a second YAML document (a
// stray an older binary admitted) fails the strict admission loader but must
// load cleanly here, so re-reading an already-verified snapshot under a
// stricter binary never locks out operations the kill switch relies on.
func TestLoadInstalledDirAcceptsStrayStrictRejects(t *testing.T) {
	root := t.TempDir()
	writeCfg(t, root, "agents/planner.yaml", "name: planner\nmodel: fast\ninstruction: plan\noutput: plan\n---\nstray: true\n")
	writeCfg(t, root, "roles/se.yaml", "name: software-engineer\nworkflows: [fix-bug]\n")

	if _, errs := LoadDir(root); len(errs) == 0 {
		t.Fatal("premise: strict LoadDir must reject the second document")
	}
	cfg, errs := LoadInstalledDir(root)
	if len(errs) != 0 {
		t.Fatalf("lenient load must accept the verified stray: %v", errs)
	}
	if len(cfg.Agents) != 1 || cfg.Agents[0].Name != "planner" {
		t.Fatalf("first document must still parse: %+v", cfg.Agents)
	}
	if len(cfg.Roles) != 1 {
		t.Fatalf("roles must load: %+v", cfg.Roles)
	}
}

// Genuine damage — bytes that do not parse at all — must still error under the
// lenient read; leniency is about admission rules, not broken YAML.
func TestLoadInstalledDirStillReportsBrokenYAML(t *testing.T) {
	root := t.TempDir()
	writeCfg(t, root, "agents/bad.yaml", "name: [broken\n")
	if _, errs := LoadInstalledDir(root); len(errs) == 0 {
		t.Fatal("unparseable YAML must error even under the lenient read")
	}
}

func TestLoadAgentEmbeddingModel(t *testing.T) {
	for _, tc := range []struct{ name, yaml, want string }{
		{"set", "name: a\nmodel: fast\nembedding_model: embed\n", "embed"},
		{"absent", "name: a\nmodel: fast\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeCfg(t, root, "agents/a.yaml", tc.yaml)
			cfg, errs := LoadDir(root)
			if len(errs) != 0 {
				t.Fatalf("errs: %v", errs)
			}
			if len(cfg.Agents) != 1 || cfg.Agents[0].EmbeddingModel != tc.want {
				t.Fatalf("EmbeddingModel = %+v, want %q", cfg.Agents, tc.want)
			}
		})
	}
}

func TestLoadDirRejectsNonPlainKeyFile(t *testing.T) {
	root := t.TempDir()
	writeCfg(t, root, "agents/good.yaml", "name: good\nmodel: fast\ninstruction: i\noutput: o\n")
	writeCfg(t, root, "agents/decoy.yaml", "name: decoy\nx: &a y\n*a : model\nmodel: fast\ninstruction: i\noutput: o\n")
	cfg, errs := LoadDir(root)
	if len(errs) != 1 || !strings.Contains(errs[0].Error(), "agents/decoy.yaml") || !strings.Contains(errs[0].Error(), "plain scalar") {
		t.Fatalf("errs: %v", errs)
	}
	if len(cfg.Agents) != 1 || cfg.Agents[0].Name != "good" {
		t.Fatalf("rejected file must be absent, others kept: %+v", cfg.Agents)
	}
}

func TestLoadDirCleanWithPlainNumericKeys(t *testing.T) {
	root := t.TempDir()
	writeCfg(t, root, "agents/a.yaml", "name: a\nmodel: fast\ninstruction: i\noutput: o\n")
	writeCfg(t, root, "gateway.yaml", "models:\n  1:\n    endpoint: https://example.test/v1\n    model: m1\n    api_key_env: KEY\n  true:\n    endpoint: https://example.test/v1\n    model: m2\n    api_key_env: KEY\n")
	cfg, errs := LoadDir(root)
	if len(errs) != 0 {
		t.Fatalf("errs: %v", errs)
	}
	if _, ok := cfg.Gateway.Models["1"]; !ok {
		t.Fatalf("numeric key not loaded: %+v", cfg.Gateway.Models)
	}
}

func TestInstalledRolesFailsClosedOnNonPlainKeyRole(t *testing.T) {
	store := filepath.Join(t.TempDir(), "installed")
	src := sampleConfig(t)
	writeCfg(t, src, "roles/decoy.yaml", "name: decoy\nx: &a y\n*a : workflows\n")
	installByHand(t, store, src)
	if _, _, _, err := InstalledRoles(store); err == nil || !strings.Contains(err.Error(), "roles/decoy.yaml") || !strings.Contains(err.Error(), "plain scalar") {
		t.Fatalf("err=%v", err)
	}
}

func TestLoadDirRejectsBinaryValueFile(t *testing.T) {
	root := t.TempDir()
	writeCfg(t, root, "agents/good.yaml", "name: good\nmodel: fast\ninstruction: i\noutput: o\n")
	writeCfg(t, root, "agents/decoy.yaml", "name: decoy\nmodel: !!binary ZmFzdA==\ninstruction: i\noutput: o\n")
	cfg, errs := LoadDir(root)
	if len(errs) != 1 || !strings.Contains(errs[0].Error(), "agents/decoy.yaml") || !strings.Contains(errs[0].Error(), "binary scalars") {
		t.Fatalf("errs: %v", errs)
	}
	if len(cfg.Agents) != 1 {
		t.Fatalf("agents: %+v", cfg.Agents)
	}
}
