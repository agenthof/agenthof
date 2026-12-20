package main

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

var (
	goldenDigestRe = regexp.MustCompile(`sha256:[0-9a-f]{64}`)
	goldenHeadRe   = regexp.MustCompile(`sha256=[0-9a-f]{64}`)
)

// normalizeGolden masks the run-specific parts of captured stdout: accept
// digests, the control-head hash, and the temp config directory.
func normalizeGolden(out, cfg string) string {
	out = strings.ReplaceAll(out, cfg, "<CFG>")
	out = goldenDigestRe.ReplaceAllString(out, "sha256:<DIGEST>")
	return goldenHeadRe.ReplaceAllString(out, "sha256=<HEAD>")
}

// TestRegistryGrantGolden pins the exact exit code and full stdout of
// `registry grant|revoke`, so a refactor of the editing core cannot drift the
// native contract. A row with accept set runs the disclosure first (asserting
// wantDisclose), then re-runs with the disclosed digest as --accept (asserting
// want). Set GOLDEN_DUMP=1 to print the observed values as Go literals.
func TestRegistryGrantGolden(t *testing.T) {
	const (
		docsWiki = "name: orch\nendpoint: http://localhost:9\nmodel: fast\ntools:\n  - {resource: docs, tools: [search, read], mode: read-write}\n  - {resource: wiki, tools: [find], mode: read-only}\n"
		docsRW   = "name: orch\nendpoint: http://localhost:9\nmodel: fast\ntools:\n  - {resource: docs, tools: [search], mode: read-write}\n"
		decoy    = "name: orch\nendpoint: http://localhost:9\ndescription: &k model\n*k : fast\ntools:\n  - {resource: docs, tools: [search], mode: read-only}\n"
	)
	std := func(t *testing.T) (string, string) { return grantEnv(t, "", "") }
	withAgent := func(y string) func(t *testing.T) (string, string) {
		return func(t *testing.T) (string, string) { return grantEnv(t, "", y) }
	}
	type row struct {
		name         string
		env          func(t *testing.T) (string, string)
		overwrite    map[string]string
		argv         []string
		accept       bool
		wantDisclose string
		wantCode     int
		want         string
	}
	zero := "sha256:" + strings.Repeat("0", 64)
	rows := []row{
		{name: "tool grant disclose+accept", env: std, argv: []string{"grant", "orch", "--tool", "wiki", "--tools", "find"}, accept: true, wantDisclose: "registry grant: proposed widening for agent \"orch\"\ntool access on \"wiki\":\n  before: none\n  after:  tools: find, mode: read-only\naccept-digest: sha256:<DIGEST>\nnothing written. To grant this, run again with: --accept sha256:<DIGEST>\n(the digest binds the edited agent file, not the --config directory; check that too)\n", wantCode: 0, want: "registry grant: proposed widening for agent \"orch\"\ntool access on \"wiki\":\n  before: none\n  after:  tools: find, mode: read-only\naccept-digest: sha256:<DIGEST>\ngrant: agent \"orch\", 1 file edited under <CFG>\ntool access on \"wiki\":\n  before: none\n  after:  tools: find, mode: read-only\ncontrol head: seq=2 sha256=<HEAD>\nnext: agenthof apply --config <CFG>\n"},
		{name: "tool revoke", env: withAgent(docsWiki), argv: []string{"revoke", "orch", "--tool", "wiki"}, wantCode: 0, want: "revoke: agent \"orch\", 1 file edited under <CFG>\nchange revokes tool access: resource \"wiki\", tools: all tools (\"*\"), mode: (unchanged)\ncontrol head: seq=2 sha256=<HEAD>\nnext: agenthof apply --config <CFG>\n"},
		{name: "model grant disclose+accept", env: std, argv: []string{"grant", "orch", "--model", "slow"}, accept: true, wantDisclose: "registry grant: proposed widening for agent \"orch\"\nchange: model model: \"fast\" -> \"slow\"\naccept-digest: sha256:<DIGEST>\nnothing written. To grant this, run again with: --accept sha256:<DIGEST>\n(the digest binds the edited agent file, not the --config directory; check that too)\n", wantCode: 0, want: "registry grant: proposed widening for agent \"orch\"\nchange: model model: \"fast\" -> \"slow\"\naccept-digest: sha256:<DIGEST>\ngrant: agent \"orch\", 1 file edited under <CFG>\nchange: model model: \"fast\" -> \"slow\"\ncontrol head: seq=2 sha256=<HEAD>\nnext: agenthof apply --config <CFG>\n"},
		{name: "model revoke", env: std, argv: []string{"revoke", "orch", "--model"}, wantCode: 0, want: "revoke: agent \"orch\", 1 file edited under <CFG>\nchange: model model: \"fast\" -> (none)\ncontrol head: seq=2 sha256=<HEAD>\nnext: agenthof apply --config <CFG>\n"},
		{name: "exec grant disclose+accept", env: withAgent(execAgentYAML), argv: []string{"grant", "orch", "--exec", "git", "--exec-arg", "log"}, accept: true, wantDisclose: "registry grant: proposed widening for agent \"orch\": exec\nexec allowlist entry: \"git\" with arguments beginning [\"log\"]\n  this lets the agent have its declared exec runtime run that command on its own initiative; the runtime, not Agenthof, runs and confines it, and allowlisting an executable trusts that program's full capability surface\n  before:\n    \"git\" with arguments beginning [\"status\"]\n  after:\n    \"git\" with arguments beginning [\"status\"]\n    \"git\" with arguments beginning [\"log\"]\naccept-digest: sha256:<DIGEST>\nnothing written. To grant this, run again with: --accept sha256:<DIGEST>\n(the digest binds the edited agent file, not the --config directory; check that too)\n", wantCode: 0, want: "registry grant: proposed widening for agent \"orch\": exec\nexec allowlist entry: \"git\" with arguments beginning [\"log\"]\n  this lets the agent have its declared exec runtime run that command on its own initiative; the runtime, not Agenthof, runs and confines it, and allowlisting an executable trusts that program's full capability surface\n  before:\n    \"git\" with arguments beginning [\"status\"]\n  after:\n    \"git\" with arguments beginning [\"status\"]\n    \"git\" with arguments beginning [\"log\"]\naccept-digest: sha256:<DIGEST>\ngrant: agent \"orch\", 1 file edited under <CFG>\nexec allowlist entry: \"git\" with arguments beginning [\"log\"]\n  this lets the agent have its declared exec runtime run that command on its own initiative; the runtime, not Agenthof, runs and confines it, and allowlisting an executable trusts that program's full capability surface\n  before:\n    \"git\" with arguments beginning [\"status\"]\n  after:\n    \"git\" with arguments beginning [\"status\"]\n    \"git\" with arguments beginning [\"log\"]\ncontrol head: seq=2 sha256=<HEAD>\nnext: agenthof apply --config <CFG>\n"},
		{name: "exec revoke", env: withAgent(execAgentTwoYAML), argv: []string{"revoke", "orch", "--exec", "git", "--exec-arg", "status"}, wantCode: 0, want: "revoke: agent \"orch\", 1 file edited under <CFG>\nchange revokes exec allowlist entry: \"git\" with arguments beginning [\"status\"]\n  before:\n    \"git\" with arguments beginning [\"status\"]\n    \"ls\" with any arguments\n  after:\n    \"ls\" with any arguments\ncontrol head: seq=2 sha256=<HEAD>\nnext: agenthof apply --config <CFG>\n"},
		{name: "refuse exec revoke of the last entry", env: withAgent(execAgentYAML), argv: []string{"revoke", "orch", "--exec", "git", "--exec-arg", "status"}, wantCode: 1, want: "registry revoke: revoke: that is the last exec.allow entry; removing it would leave an empty allowlist; edit by hand; nothing written\n"},
		{name: "may_spawn grant disclose+accept", env: spawnEnv, argv: []string{"grant", "orch", "--may-spawn", "reviewer/review"}, accept: true, wantDisclose: "registry grant: proposed widening for agent \"orch\"\nmay_spawn target: reviewer/review\n  this lets the agent start that child run (role/workflow) through the spawn door\n  before: builder/build\n  after:  builder/build, reviewer/review\naccept-digest: sha256:<DIGEST>\nnothing written. To grant this, run again with: --accept sha256:<DIGEST>\n(the digest binds the edited agent file, not the --config directory; check that too)\n", wantCode: 0, want: "registry grant: proposed widening for agent \"orch\"\nmay_spawn target: reviewer/review\n  this lets the agent start that child run (role/workflow) through the spawn door\n  before: builder/build\n  after:  builder/build, reviewer/review\naccept-digest: sha256:<DIGEST>\ngrant: agent \"orch\", 1 file edited under <CFG>\nmay_spawn target: reviewer/review\n  this lets the agent start that child run (role/workflow) through the spawn door\n  before: builder/build\n  after:  builder/build, reviewer/review\ncontrol head: seq=2 sha256=<HEAD>\nnext: agenthof apply --config <CFG>\n"},
		{name: "may_spawn revoke", env: spawnEnv, argv: []string{"revoke", "orch", "--may-spawn", "builder/build"}, wantCode: 0, want: "revoke: agent \"orch\", 1 file edited under <CFG>\nchange revokes may_spawn target: builder/build\n  before: builder/build\n  after:  none\ncontrol head: seq=2 sha256=<HEAD>\nnext: agenthof apply --config <CFG>\n"},
		{name: "no-op grant", env: std, argv: []string{"grant", "orch", "--tool", "docs", "--tools", "search"}, wantCode: 0, want: "registry grant: nothing to grant for agent \"orch\" (tool \"docs\": the agent already holds this); nothing written\n"},
		{name: "no-op revoke", env: std, argv: []string{"revoke", "orch", "--tool", "wiki"}, wantCode: 0, want: "registry revoke: nothing to revoke for agent \"orch\" (tool \"wiki\": the agent does not hold this); nothing written\n"},
		{name: "refuse unknown agent", env: std, argv: []string{"grant", "ghost", "--tool", "wiki"}, wantCode: 1, want: "registry grant: \"ghost\" is not an agent in <CFG>; nothing written\n"},
		{name: "refuse grant that narrows", env: withAgent(docsRW), argv: []string{"grant", "orch", "--tool", "docs", "--tools", "search", "--mode", "read-only"}, wantCode: 1, want: "registry grant: grant only widens; \"orch\" holds \"docs\" read-write, to narrow it use `registry revoke orch --tool docs --mode read-only`; nothing written\n"},
		{name: "refuse unresolvable may_spawn target", env: spawnEnv, argv: []string{"grant", "orch", "--may-spawn", "ghost/nowhere"}, wantCode: 1, want: "agents/orch.yaml: orch: may_spawn names role \"ghost\", which does not exist\nregistry grant: the edited agent would not pass validation in <CFG>; nothing was written\n"},
		{name: "refuse decoy agent file", env: std, overwrite: map[string]string{"agents/orch.yaml": decoy}, argv: []string{"revoke", "orch", "--model"}, wantCode: 1, want: "agents/orch.yaml: line 4: key must be a plain scalar (an alias or complex key has no literal name)\nregistry revoke: the configuration in <CFG> does not load; fix it before editing\n"},
		{name: "refuse mismatched accept", env: std, argv: []string{"grant", "orch", "--tool", "wiki", "--accept", zero}, wantCode: 1, want: "registry grant: proposed widening for agent \"orch\"\ntool access on \"wiki\":\n  before: none\n  after:  tools: all tools (\"*\"), mode: read-only\naccept-digest: sha256:<DIGEST>\nregistry grant: the accepted digest does not match the proposed agent file; nothing written\ncontrol head: seq=2 sha256=<HEAD>\n"},
	}
	dump := os.Getenv("GOLDEN_DUMP") != ""
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			cfg, ctl := r.env(t)
			if r.overwrite != nil {
				writeTree(t, cfg, r.overwrite)
			}
			code, out := runRegistry(t, cfg, ctl, r.argv...)
			got := normalizeGolden(out, cfg)
			if r.accept {
				if dump {
					t.Logf("DISCLOSE %q", got)
				} else if code != 0 || got != r.wantDisclose {
					t.Errorf("disclose: exit %d\n got: %q\nwant: %q", code, got, r.wantDisclose)
				}
				d := digestLine(t, out)
				code, out = runRegistry(t, cfg, ctl, append(append([]string{}, r.argv...), "--accept", d)...)
				got = normalizeGolden(out, cfg)
			}
			if dump {
				t.Logf("EXIT %d FINAL %q", code, got)
				return
			}
			if code != r.wantCode || got != r.want {
				t.Errorf("exit %d want %d\n got: %q\nwant: %q", code, r.wantCode, got, r.want)
			}
		})
	}
}
