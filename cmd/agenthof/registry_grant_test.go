package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/agenthof/agenthof/internal/config"
	"github.com/agenthof/agenthof/internal/control"
	"github.com/agenthof/agenthof/internal/ledger"
	"gopkg.in/yaml.v3"
)

const grantGateway = `models:
  fast: {endpoint: https://example.test/v1, model: m, api_key_env: K}
  slow: {endpoint: https://example.test/v1, model: m2, api_key_env: K}
tools:
  docs: {kind: mcp, url: https://mcp.example.test/x, credential_source: static_env, token_env: T, read_only_tools: [search, read]}
  wiki: {kind: mcp, url: https://mcp.example.test/w, credential_source: static_env, token_env: T, read_only_tools: [find]}
  bare: {kind: mcp, url: https://mcp.example.test/b, credential_source: static_env, token_env: T}
`

// grantEnv installs a configuration with an admin role holding grant and
// revoke, and returns the working dir (which the commands edit) and the
// control log.
func grantEnv(t *testing.T, role string, agentYAML string) (cfgDir, controlLog string) {
	t.Helper()
	t.Setenv("AGENTHOF_TOKEN", "")
	// grant/revoke now honour AGENTHOF_SERVER (as apply/run/ask do), so a
	// developer's exported variable would reroute a local case to a server.
	// Clear it; tests that exercise the env set it themselves.
	t.Setenv("AGENTHOF_SERVER", "")
	t.Setenv("AGENTHOF_CONTROL_PLANE", "")
	if role == "" {
		role = "control: [apply, grant, revoke]"
	}
	if agentYAML == "" {
		agentYAML = "name: orch\nendpoint: http://localhost:9\nmodel: fast\ntools:\n  - {resource: docs, tools: [search], mode: read-only}\n"
	}
	cfgDir = t.TempDir()
	writeTree(t, cfgDir, map[string]string{
		"agents/orch.yaml":    agentYAML,
		"workflows/main.yaml": "name: main\nsteps:\n  - {name: s, agent: orch}\n",
		"roles/admin.yaml":    "name: admin\nworkflows: [main]\nallowed_groups: [ops]\n" + role + "\n",
		"gateway.yaml":        grantGateway,
	})
	controlLog = filepath.Join(t.TempDir(), "control.jsonl")
	var out bytes.Buffer
	if code := cmdApply([]string{"--config", cfgDir, "--control-log", controlLog, "--as", "ops-user", "--groups", "ops"}, &out); code != 0 {
		t.Fatalf("apply: %d\n%s", code, out.String())
	}
	return cfgDir, controlLog
}

func runRegistry(t *testing.T, cfgDir, controlLog string, argv ...string) (int, string) {
	t.Helper()
	// verb, then the agent, lead; flags follow.
	args := append([]string{}, argv[:2]...)
	args = append(args, "--config", cfgDir, "--control-log", controlLog, "--as", "ops-user", "--groups", "ops")
	args = append(args, argv[2:]...)
	var out bytes.Buffer
	code := cmdRegistry(args, &out)
	return code, out.String()
}

func fileDigest(t *testing.T, p string) string {
	t.Helper()
	sum := sha256.Sum256([]byte(readFile(t, p)))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func digestLine(t *testing.T, out string) string {
	t.Helper()
	for _, l := range strings.Split(out, "\n") {
		if d, ok := strings.CutPrefix(l, "accept-digest: "); ok {
			return strings.TrimSpace(d)
		}
	}
	t.Fatalf("no accept-digest in:\n%s", out)
	return ""
}

func TestGrantDisclosesAndWritesNothingWithoutAccept(t *testing.T) {
	cfg, ctl := grantEnv(t, "", "")
	ag := filepath.Join(cfg, "agents/orch.yaml")
	beforeAg, beforeLog := readFile(t, ag), readFile(t, ctl)
	code, out := runRegistry(t, cfg, ctl, "grant", "orch", "--tool", "wiki")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	for _, want := range []string{"wiki", "read-only", "accept-digest: sha256:", "nothing written"} {
		if !strings.Contains(out, want) {
			t.Errorf("disclosure missing %q:\n%s", want, out)
		}
	}
	if readFile(t, ag) != beforeAg || readFile(t, ctl) != beforeLog {
		t.Fatal("disclosure wrote config or ledger")
	}
}

func TestGrantAcceptWritesAndRecords(t *testing.T) {
	cfg, ctl := grantEnv(t, "", "")
	ag := filepath.Join(cfg, "agents/orch.yaml")
	_, out := runRegistry(t, cfg, ctl, "grant", "orch", "--tool", "wiki", "--tools", "find")
	d := digestLine(t, out)
	code, out := runRegistry(t, cfg, ctl, "grant", "orch", "--tool", "wiki", "--tools", "find", "--accept", d)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	if !strings.Contains(out, "control head: seq=") {
		t.Errorf("no control head:\n%s", out)
	}
	if got := fileDigest(t, ag); got != d {
		t.Errorf("accept digest %s is not the post-edit agent file digest %s", d, got)
	}
	if !strings.Contains(readFile(t, ag), "wiki") {
		t.Fatalf("grant not written:\n%s", readFile(t, ag))
	}
	e := lastControlEvent(t, ctl)
	if e.Action != "grant" || e.Outcome != "success" || e.Agent != "orch" || e.ConfigHash != "" {
		t.Fatalf("bad event: %+v", e)
	}
	g := e.Grant
	if g == nil || g.Kind != "tool" || g.Resource != "wiki" || !g.Widened || g.Mode != "read-only" || len(g.Tools) != 1 || g.Tools[0] != "find" {
		t.Fatalf("bad grant payload: %+v", g)
	}
	// Same request again is now an idempotent no-op: no new event.
	before := readFile(t, ctl)
	code, out = runRegistry(t, cfg, ctl, "grant", "orch", "--tool", "wiki", "--tools", "find")
	if code != 0 || !strings.Contains(out, "nothing to grant") || readFile(t, ctl) != before {
		t.Fatalf("not an idempotent no-op: %d %s", code, out)
	}
}

func TestGrantMismatchedAcceptRefused(t *testing.T) {
	cfg, ctl := grantEnv(t, "", "")
	ag := filepath.Join(cfg, "agents/orch.yaml")
	before := readFile(t, ag)
	code, out := runRegistry(t, cfg, ctl, "grant", "orch", "--tool", "wiki", "--accept", "sha256:"+strings.Repeat("0", 64))
	if code == 0 || !strings.Contains(out, "does not match") {
		t.Fatalf("want declined, got %d %s", code, out)
	}
	if readFile(t, ag) != before {
		t.Fatal("agent changed")
	}
	e := lastControlEvent(t, ctl)
	if e.Action != "grant" || e.Outcome != "refused" || e.Reason == nil || e.Reason.Code != control.CodeConsentDeclined {
		t.Fatalf("bad event: %+v", e)
	}
}

func TestGrantModeWideningAndDefaultsViaToolsList(t *testing.T) {
	cfg, ctl := grantEnv(t, "", "")
	ag := filepath.Join(cfg, "agents/orch.yaml")
	_, out := runRegistry(t, cfg, ctl, "grant", "orch", "--tool", "docs", "--mode", "read-write")
	d := digestLine(t, out)
	code, out := runRegistry(t, cfg, ctl, "grant", "orch", "--tool", "docs", "--mode", "read-write", "--accept", d)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	if !strings.Contains(readFile(t, ag), "read-write") {
		t.Fatalf("mode not widened:\n%s", readFile(t, ag))
	}
}

func TestGrantAndRevokeModel(t *testing.T) {
	cfg, ctl := grantEnv(t, "", "")
	ag := filepath.Join(cfg, "agents/orch.yaml")
	_, out := runRegistry(t, cfg, ctl, "grant", "orch", "--model", "slow")
	if !strings.Contains(out, "slow") || !strings.Contains(out, "fast") {
		t.Errorf("disclosure should show from/to:\n%s", out)
	}
	d := digestLine(t, out)
	if code, out := runRegistry(t, cfg, ctl, "grant", "orch", "--model", "slow", "--accept", d); code != 0 {
		t.Fatalf("grant: %d %s", code, out)
	}
	e := lastControlEvent(t, ctl)
	if e.Grant == nil || e.Grant.Kind != "model" || e.Grant.From != "fast" || e.Grant.To != "slow" || !e.Grant.Widened {
		t.Fatalf("bad payload: %+v", e.Grant)
	}
	// embedding: set then clear.
	_, out = runRegistry(t, cfg, ctl, "grant", "orch", "--embedding", "fast")
	d = digestLine(t, out)
	if code, out := runRegistry(t, cfg, ctl, "grant", "orch", "--embedding", "fast", "--accept", d); code != 0 {
		t.Fatalf("grant embedding: %d %s", code, out)
	}
	if code, out := runRegistry(t, cfg, ctl, "revoke", "orch", "--embedding"); code != 0 {
		t.Fatalf("revoke embedding: %d %s", code, out)
	}
	if strings.Contains(readFile(t, ag), "embedding_model") {
		t.Fatalf("embedding not cleared:\n%s", readFile(t, ag))
	}
	e = lastControlEvent(t, ctl)
	if e.Action != "revoke" || e.Grant == nil || e.Grant.Kind != "embedding" || e.Grant.Widened || e.Grant.From != "fast" {
		t.Fatalf("bad revoke payload: %+v", e)
	}
}

func TestRevokeNarrowsWithoutPrompt(t *testing.T) {
	cfg, ctl := grantEnv(t, "", "name: orch\nendpoint: http://localhost:9\nmodel: fast\ntools:\n  - {resource: docs, tools: [search, read], mode: read-write}\n  - {resource: wiki, tools: [find], mode: read-only}\n")
	ag := filepath.Join(cfg, "agents/orch.yaml")
	// narrow the mode
	if code, out := runRegistry(t, cfg, ctl, "revoke", "orch", "--tool", "docs", "--mode", "read-only"); code != 0 || !strings.Contains(out, "control head: seq=") {
		t.Fatalf("narrow mode: %d %s", code, out)
	}
	if strings.Contains(readFile(t, ag), "read-write") {
		t.Fatalf("mode not narrowed:\n%s", readFile(t, ag))
	}
	// drop one tool
	if code, out := runRegistry(t, cfg, ctl, "revoke", "orch", "--tool", "docs", "--tools", "read"); code != 0 {
		t.Fatalf("drop tool: %d %s", code, out)
	}
	e := lastControlEvent(t, ctl)
	if e.Action != "revoke" || e.Outcome != "success" || e.Grant == nil || e.Grant.Widened || len(e.Grant.Tools) != 1 || e.Grant.Tools[0] != "read" {
		t.Fatalf("bad event: %+v", e)
	}
	// remove the whole grant
	if code, out := runRegistry(t, cfg, ctl, "revoke", "orch", "--tool", "wiki"); code != 0 {
		t.Fatalf("remove grant: %d %s", code, out)
	}
	if strings.Contains(readFile(t, ag), "wiki") {
		t.Fatalf("grant not removed:\n%s", readFile(t, ag))
	}
	// revoking an absent grant is a no-op, exit 0, no event.
	before := readFile(t, ctl)
	code, out := runRegistry(t, cfg, ctl, "revoke", "orch", "--tool", "wiki")
	if code != 0 || !strings.Contains(out, "nothing to revoke") || readFile(t, ctl) != before {
		t.Fatalf("not an idempotent no-op: %d %s", code, out)
	}
}

func TestDirectionMismatchRejected(t *testing.T) {
	cfg, ctl := grantEnv(t, "", "name: orch\nendpoint: http://localhost:9\nmodel: fast\ntools:\n  - {resource: docs, tools: [search], mode: read-write}\n")
	ag := filepath.Join(cfg, "agents/orch.yaml")
	beforeAg, beforeLog := readFile(t, ag), readFile(t, ctl)
	// A change whose effect runs the wrong way is refused at exit 1; a flag that
	// names the wrong direction is a usage error at exit 2 (the documented split).
	cases := []struct {
		argv []string
		code int
	}{
		{[]string{"grant", "orch", "--tool", "docs", "--tools", "search", "--mode", "read-only"}, 1}, // narrows by effect
		{[]string{"grant", "orch", "--model", ""}, 2},                                                // empty model flag
		{[]string{"revoke", "orch", "--tool", "docs", "--mode", "read-write"}, 2},                    // wrong-direction flag
	}
	for _, c := range cases {
		code, out := runRegistry(t, cfg, ctl, c.argv...)
		if code != c.code || !strings.Contains(out, "use `registry ") {
			t.Errorf("%v: want exit %d with a direction pointer, got %d %s", c.argv, c.code, code, out)
		}
	}
	if readFile(t, ag) != beforeAg || readFile(t, ctl) != beforeLog {
		t.Fatal("a rejected direction wrote something")
	}
}

func TestGrantOnlyRoleCannotRevokeAndViceVersa(t *testing.T) {
	cfg, ctl := grantEnv(t, "control: [apply, grant]", "")
	code, out := runRegistry(t, cfg, ctl, "revoke", "orch", "--tool", "docs")
	if code == 0 || !strings.Contains(out, "not authorized") {
		t.Fatalf("revoke allowed by a grant-only role: %d %s", code, out)
	}
	if e := lastControlEvent(t, ctl); e.Action != "revoke" || e.Outcome != "refused" || e.Reason == nil || e.Reason.Code != control.CodeNotAuthorized {
		t.Fatalf("bad event: %+v", e)
	}
	cfg, ctl = grantEnv(t, "control: [apply, revoke]", "")
	code, out = runRegistry(t, cfg, ctl, "grant", "orch", "--tool", "wiki")
	if code == 0 || !strings.Contains(out, "not authorized") || strings.Contains(out, "accept-digest") {
		t.Fatalf("grant allowed by a revoke-only role: %d %s", code, out)
	}
	if e := lastControlEvent(t, ctl); e.Action != "grant" || e.Outcome != "refused" {
		t.Fatalf("bad event: %+v", e)
	}
}

func TestGrantRefusedWhenNothingInstalled(t *testing.T) {
	cfg, _ := grantEnv(t, "", "")
	fresh := filepath.Join(t.TempDir(), "control.jsonl")
	code, out := runRegistry(t, cfg, fresh, "grant", "orch", "--tool", "wiki")
	if code == 0 || !strings.Contains(out, msgNothingInstalled) {
		t.Fatalf("want nothing-installed refusal: %d %s", code, out)
	}
	if e := lastControlEvent(t, fresh); e.Action != "grant" || e.Outcome != "refused" {
		t.Fatalf("bad event: %+v", e)
	}
}

func TestGrantInvalidRequestsWriteNothing(t *testing.T) {
	cfg, ctl := grantEnv(t, "", "")
	ag := filepath.Join(cfg, "agents/orch.yaml")
	beforeAg, beforeLog := readFile(t, ag), readFile(t, ctl)
	cases := map[string][]string{
		"unknown agent":    {"grant", "ghost", "--tool", "wiki"},
		"unknown resource": {"grant", "orch", "--tool", "nope"},
		"unknown model":    {"grant", "orch", "--model", "huge"},
		"bad mode":         {"grant", "orch", "--tool", "wiki", "--mode", "rw"},
		"no target":        {"grant", "orch"},
		"two targets":      {"grant", "orch", "--tool", "wiki", "--model", "slow"},
		"tool outside the resource read_only_tools":             {"grant", "orch", "--tool", "wiki", "--tools", "other"},
		"read-only grant on a resource with no read_only_tools": {"grant", "orch", "--tool", "bare", "--mode", "read-only"},
	}
	wantMsg := map[string]string{
		"unknown agent":    "is not an agent",
		"unknown resource": "would not pass validation",
		"unknown model":    "not defined in the installed configuration",
		"bad mode":         "--mode must be",
		"no target":        "exactly one of",
		"two targets":      "exactly one of",
		"tool outside the resource read_only_tools":             "would not pass validation",
		"read-only grant on a resource with no read_only_tools": "would not pass validation",
	}
	for name, c := range cases {
		code, out := runRegistry(t, cfg, ctl, c...)
		if code == 0 || !strings.Contains(out, wantMsg[name]) {
			t.Errorf("%s: want refusal %q, got %d: %s", name, wantMsg[name], code, out)
		}
	}
	// the same with --accept of a plausible digest must still write nothing
	for name, c := range cases {
		code, _ := runRegistry(t, cfg, ctl, append(c, "--accept", "sha256:"+strings.Repeat("a", 64))...)
		if code == 0 {
			t.Errorf("%s with --accept: accepted", name)
		}
	}
	if readFile(t, ag) != beforeAg {
		t.Fatalf("agent changed:\n%s", readFile(t, ag))
	}
	// refusals of the request itself are not recorded; the ledger is as it was
	// except for consent-declined records, of which there are none here.
	if got := readFile(t, ctl); got != beforeLog {
		t.Fatalf("invalid requests recorded:\n%s", got)
	}
}

func TestGrantDisclosesBeyondCardVersion(t *testing.T) {
	prov := "name: orch\nmodel: fast\nprovenance:\n  image: example.test/orch@sha256:" + strings.Repeat("a", 64) + "\n  card_sha256: " + strings.Repeat("b", 64) + "\n  card_version: 1.2.3\n"
	cfg, ctl := grantEnv(t, "", prov)
	code, out := runRegistry(t, cfg, ctl, "grant", "orch", "--tool", "wiki")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	if !strings.Contains(out, "may go beyond what card version 1.2.3 requested") {
		t.Fatalf("no provenance disclosure:\n%s", out)
	}
}

func TestGrantWarnsWhenConfigDiffersFromInstalled(t *testing.T) {
	cfg, ctl := grantEnv(t, "", "")
	_, out := runRegistry(t, cfg, ctl, "grant", "orch", "--tool", "wiki")
	if strings.Contains(out, "differs from the installed") {
		t.Fatalf("spurious warning:\n%s", out)
	}
	writeTree(t, cfg, map[string]string{"workflows/main.yaml": "name: main\nsteps:\n  - {name: s2, agent: orch}\n"})
	_, out = runRegistry(t, cfg, ctl, "grant", "orch", "--tool", "wiki")
	if !strings.Contains(out, "differs from the installed") {
		t.Fatalf("no warning:\n%s", out)
	}
}

func TestGrantAppendFailureRevertsFile(t *testing.T) {
	cfg, ctl := grantEnv(t, "", "")
	ag := filepath.Join(cfg, "agents/orch.yaml")
	before := readFile(t, ag)
	_, out := runRegistry(t, cfg, ctl, "grant", "orch", "--tool", "wiki")
	d := digestLine(t, out)
	old := registryGrantAppend
	t.Cleanup(func() { registryGrantAppend = old })
	registryGrantAppend = func(string, control.Event) (ledger.Head, error) { return ledger.Head{}, errors.New("boom") }
	code, out := runRegistry(t, cfg, ctl, "grant", "orch", "--tool", "wiki", "--accept", d)
	if code == 0 || readFile(t, ag) != before || !strings.Contains(out, "reverted") {
		t.Fatalf("not reverted: %d %s", code, out)
	}
}

func TestGrantRefusesWhenAgentFileChangedAfterConsent(t *testing.T) {
	cfg, ctl := grantEnv(t, "", "")
	ag := filepath.Join(cfg, "agents/orch.yaml")
	_, out := runRegistry(t, cfg, ctl, "grant", "orch", "--tool", "wiki")
	d := digestLine(t, out)
	// The agent file changes after the operator read the disclosure.
	writeTree(t, cfg, map[string]string{"agents/orch.yaml": "name: orch\nendpoint: http://localhost:9\nmodel: fast\ndescription: changed\ntools:\n  - {resource: docs, tools: [search], mode: read-only}\n"})
	changed := readFile(t, ag)
	code, out := runRegistry(t, cfg, ctl, "grant", "orch", "--tool", "wiki", "--accept", d)
	if code == 0 || readFile(t, ag) != changed {
		t.Fatalf("consent applied to a different file: %d %s", code, out)
	}
}

// grantAndRead runs a disclose-only grant then the accepted one, returning the
// disclosure text and the recorded event.
func grantAndRead(t *testing.T, cfg, ctl string, args ...string) (string, control.DecodedEvent) {
	t.Helper()
	argv := append([]string{"grant", "orch"}, args...)
	code, disclosed := runRegistry(t, cfg, ctl, argv...)
	if code != 0 {
		t.Fatalf("disclose: %d %s", code, disclosed)
	}
	d := digestLine(t, disclosed)
	code, out := runRegistry(t, cfg, ctl, append(argv, "--accept", d)...)
	if code != 0 {
		t.Fatalf("accept: %d %s", code, out)
	}
	return disclosed, lastControlEvent(t, ctl)
}

func TestGrantDisclosesAndRecordsEffectiveGrant(t *testing.T) {
	rw := "name: orch\nendpoint: http://localhost:9\nmodel: fast\ntools:\n  - {resource: docs, tools: [search], mode: read-write}\n"
	ro := "name: orch\nendpoint: http://localhost:9\nmodel: fast\ntools:\n  - {resource: docs, tools: [search], mode: read-only}\n"
	cases := []struct {
		name      string
		agent     string
		args      []string
		wantAfter string
		wantMode  string
		wantTools []string
	}{
		{"add a tool to a read-write grant", rw, []string{"--tool", "docs", "--tools", "read"}, "tools: search, read, mode: read-write", "read-write", []string{"search", "read"}},
		{"add a tool, explicit read-write, to a read-only grant", ro, []string{"--tool", "docs", "--tools", "read", "--mode", "read-write"}, "tools: search, read, mode: read-write", "read-write", []string{"search", "read"}},
		{"add a tool to a read-only grant keeps it read-only", ro, []string{"--tool", "docs", "--tools", "read"}, "tools: search, read, mode: read-only", "read-only", []string{"search", "read"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg, ctl := grantEnv(t, "", c.agent)
			disclosed, e := grantAndRead(t, cfg, ctl, c.args...)
			if !strings.Contains(disclosed, "after:  "+c.wantAfter) || !strings.Contains(disclosed, "before: tools: search, mode:") {
				t.Errorf("disclosure does not state the effective grant:\n%s", disclosed)
			}
			written := readFile(t, filepath.Join(cfg, "agents/orch.yaml"))
			if !strings.Contains(written, "mode: "+c.wantMode) {
				t.Fatalf("written file mode differs from expectation:\n%s", written)
			}
			g := e.Grant
			if g == nil || g.Mode != c.wantMode || strings.Join(g.Tools, ",") != strings.Join(c.wantTools, ",") {
				t.Fatalf("recorded payload is not the effective grant: %+v", g)
			}
			if g.AcceptSHA256 != strings.TrimPrefix(fileDigest(t, filepath.Join(cfg, "agents/orch.yaml")), "sha256:") {
				t.Fatalf("recorded digest %q is not the written file's", g.AcceptSHA256)
			}
		})
	}
}

func TestGrantExplicitReadOnlyOnReadWriteGrantRejected(t *testing.T) {
	cfg, ctl := grantEnv(t, "", "name: orch\nendpoint: http://localhost:9\nmodel: fast\ntools:\n  - {resource: docs, tools: [search], mode: read-write}\n")
	ag := filepath.Join(cfg, "agents/orch.yaml")
	beforeAg, beforeLog := readFile(t, ag), readFile(t, ctl)
	code, out := runRegistry(t, cfg, ctl, "grant", "orch", "--tool", "docs", "--tools", "read", "--mode", "read-only")
	if code == 0 || !strings.Contains(out, "use `registry revoke") {
		t.Fatalf("want direction rejection: %d %s", code, out)
	}
	if readFile(t, ag) != beforeAg || readFile(t, ctl) != beforeLog {
		t.Fatal("rejected request wrote something")
	}
}

func TestGrantAuthorizesAgainstInstalledRolesNotWorkingRoles(t *testing.T) {
	cfg, ctl := grantEnv(t, "control: [apply, revoke]", "")
	// The working copy now claims grant; the installed configuration does not.
	writeTree(t, cfg, map[string]string{"roles/admin.yaml": "name: admin\nworkflows: [main]\nallowed_groups: [ops]\ncontrol: [apply, grant, revoke]\n"})
	ag := filepath.Join(cfg, "agents/orch.yaml")
	before := readFile(t, ag)
	code, out := runRegistry(t, cfg, ctl, "grant", "orch", "--tool", "wiki")
	if code == 0 || strings.Contains(out, "accept-digest") || readFile(t, ag) != before {
		t.Fatalf("working-copy roles authorized a grant: %d %s", code, out)
	}
	if e := lastControlEvent(t, ctl); e.Action != "grant" || e.Outcome != "refused" || e.Reason == nil || e.Reason.Code != control.CodeNotAuthorized {
		t.Fatalf("bad event: %+v", e)
	}
}

func TestGrantRecheckUnderLockRefusesChangedAgentFile(t *testing.T) {
	cfg, ctl := grantEnv(t, "", "")
	ag := filepath.Join(cfg, "agents/orch.yaml")
	_, out := runRegistry(t, cfg, ctl, "grant", "orch", "--tool", "wiki")
	d := digestLine(t, out)
	var changed string
	grantBeforeExclusiveLock = func() {
		writeTree(t, cfg, map[string]string{"agents/orch.yaml": "name: orch\nendpoint: http://localhost:9\nmodel: fast\ndescription: raced\ntools:\n  - {resource: docs, tools: [search], mode: read-only}\n"})
		changed = readFile(t, ag)
	}
	t.Cleanup(func() { grantBeforeExclusiveLock = nil })
	logBefore := readFile(t, ctl)
	code, out := runRegistry(t, cfg, ctl, "grant", "orch", "--tool", "wiki", "--accept", d)
	if code == 0 || !strings.Contains(out, "changed since the digest was disclosed") {
		t.Fatalf("want under-lock refusal: %d %s", code, out)
	}
	if changed == "" || readFile(t, ag) != changed || readFile(t, ctl) != logBefore {
		t.Fatal("the raced file was overwritten or a record was written")
	}
}

func TestGrantRecheckUnderLockRefusesChangedInstalledConfig(t *testing.T) {
	cfg, ctl := grantEnv(t, "", "")
	ag := filepath.Join(cfg, "agents/orch.yaml")
	_, out := runRegistry(t, cfg, ctl, "grant", "orch", "--tool", "wiki")
	d := digestLine(t, out)
	before := readFile(t, ag)
	grantBeforeExclusiveLock = func() {
		// Another operator installs a different configuration in the window.
		writeTree(t, cfg, map[string]string{"workflows/main.yaml": "name: main\nsteps:\n  - {name: s2, agent: orch}\n"})
		var ob bytes.Buffer
		if c := cmdApply([]string{"--config", cfg, "--control-log", ctl, "--as", "ops-user", "--groups", "ops"}, &ob); c != 0 {
			t.Errorf("racing apply: %d %s", c, ob.String())
		}
	}
	t.Cleanup(func() { grantBeforeExclusiveLock = nil })
	code, out := runRegistry(t, cfg, ctl, "grant", "orch", "--tool", "wiki", "--accept", d)
	if code == 0 || !strings.Contains(out, "installed configuration changed") {
		t.Fatalf("want installed-changed refusal: %d %s", code, out)
	}
	if readFile(t, ag) != before {
		t.Fatal("agent file written despite the changed installed configuration")
	}
	if e := lastControlEvent(t, ctl); e.Action == "grant" {
		t.Fatalf("a grant record was written: %+v", e)
	}
}

func TestRevokeModeNarrowingThatStrandsAWriteOnlyToolRefused(t *testing.T) {
	cfg, ctl := grantEnv(t, "", "name: orch\nendpoint: http://localhost:9\nmodel: fast\ntools:\n  - {resource: docs, tools: [search, publish], mode: read-write}\n")
	ag := filepath.Join(cfg, "agents/orch.yaml")
	beforeAg, beforeLog := readFile(t, ag), readFile(t, ctl)
	code, out := runRegistry(t, cfg, ctl, "revoke", "orch", "--tool", "docs", "--mode", "read-only")
	if code == 0 || !strings.Contains(out, "would not pass validation") {
		t.Fatalf("want validation refusal, got %d: %s", code, out)
	}
	if readFile(t, ag) != beforeAg || readFile(t, ctl) != beforeLog {
		t.Fatal("a refused narrowing wrote something")
	}
}

func TestGrantRefusesEditThroughYAMLAnchor(t *testing.T) {
	cases := map[string]struct {
		agent string
		args  []string
	}{
		"anchored mode aliased on another grant": {
			"name: orch\nendpoint: http://localhost:9\nmodel: fast\ntools:\n  - {resource: docs, tools: [search], mode: &m read-only}\n  - {resource: wiki, tools: [find], mode: *m}\n",
			[]string{"grant", "orch", "--tool", "docs", "--mode", "read-write"},
		},
		"anchored model aliased as embedding_model": {
			"name: orch\nendpoint: http://localhost:9\nmodel: &x fast\nembedding_model: *x\n",
			[]string{"grant", "orch", "--model", "slow"},
		},
		"anchored tools list aliased on another grant": {
			"name: orch\nendpoint: http://localhost:9\nmodel: fast\ntools:\n  - {resource: docs, tools: &t [search], mode: read-only}\n  - {resource: wiki, tools: *t, mode: read-write}\n",
			[]string{"grant", "orch", "--tool", "docs", "--tools", "read"},
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			cfg, ctl := grantEnv(t, "", c.agent)
			ag := filepath.Join(cfg, "agents/orch.yaml")
			beforeAg, beforeLog := readFile(t, ag), readFile(t, ctl)
			code, out := runRegistry(t, cfg, ctl, c.args...)
			if code == 0 || !strings.Contains(out, "YAML anchor") || strings.Contains(out, "accept-digest") {
				t.Fatalf("want anchor refusal, got %d: %s", code, out)
			}
			if readFile(t, ag) != beforeAg || readFile(t, ctl) != beforeLog {
				t.Fatal("a refused edit wrote something")
			}
		})
	}
}

func TestGrantRefusesOverCapPayloadBeforeWriting(t *testing.T) {
	cfg, ctl := grantEnv(t, "", "")
	ag := filepath.Join(cfg, "agents/orch.yaml")
	beforeAg, beforeLog := readFile(t, ag), readFile(t, ctl)
	// More tools than the ledger allows, each a valid (short) name so the
	// CLI's tool-name grammar passes and the ledger count cap is what refuses.
	// read-write avoids the read-only-tools check, isolating the cap.
	names := make([]string, control.MaxEnrollRequested+1)
	for i := range names {
		names[i] = fmt.Sprintf("t%d", i)
	}
	code, out := runRegistry(t, cfg, ctl, "grant", "orch", "--tool", "docs", "--mode", "read-write", "--tools", strings.Join(names, ","))
	if code == 0 || strings.Contains(out, "accept-digest") {
		t.Fatalf("an over-cap grant must be refused before disclosure: %d %s", code, out)
	}
	// Assert the ledger count cap is what refused — not some other validation —
	// so this exercises the pre-write ValidateGrant bound, not a name check.
	if !strings.Contains(out, "the cap is") {
		t.Fatalf("want the over-cap refusal message, got: %s", out)
	}
	if readFile(t, ag) != beforeAg || readFile(t, ctl) != beforeLog {
		t.Fatal("an over-cap grant wrote something")
	}
}

func TestRevokeModelAnchoredAliasedRefusedWithAnchorMessage(t *testing.T) {
	// `model: &m fast` is aliased by `instruction: *m` in the same file.
	// Clearing the model deletes the anchor-bearing node, which would leave
	// `*m` dangling; the edit must be refused with a specific anchor message
	// (not the generic parse error), and nothing written or recorded.
	agentYAML := "name: orch\nendpoint: http://localhost:9\nmodel: &m fast\ninstruction: *m\ntools:\n  - {resource: docs, tools: [search], mode: read-only}\n"
	cfg, ctl := grantEnv(t, "", agentYAML)
	ag := filepath.Join(cfg, "agents/orch.yaml")
	beforeAg, beforeLog := readFile(t, ag), readFile(t, ctl)
	code, out := runRegistry(t, cfg, ctl, "revoke", "orch", "--model")
	if code == 0 {
		t.Fatalf("revoke of an anchored, aliased model must be refused: %d %s", code, out)
	}
	if code != 1 {
		t.Fatalf("an anchor-stranding refusal is exit 1, got %d: %s", code, out)
	}
	if !strings.Contains(out, "still points to") || !strings.Contains(out, "by hand") {
		t.Fatalf("want the specific alias-stranding refusal, got: %s", out)
	}
	if strings.Contains(out, "does not parse") {
		t.Fatalf("want the anchor-specific message, not the generic parse error: %s", out)
	}
	if readFile(t, ag) != beforeAg || readFile(t, ctl) != beforeLog {
		t.Fatal("a refused revoke wrote or recorded something")
	}
}

// danglingAlias flags an alias whose target node is gone, by node identity, so
// a reused anchor name cannot mask it; it never flags an intact anchor/alias.
func TestDanglingAlias(t *testing.T) {
	parse := func(src string) *yaml.Node {
		var doc yaml.Node
		if err := yaml.Unmarshal([]byte(src), &doc); err != nil {
			t.Fatalf("parse %q: %v", src, err)
		}
		return &doc
	}
	removeKey := func(doc *yaml.Node, key string) {
		m := doc.Content[0]
		for i := 0; i+1 < len(m.Content); i += 2 {
			if m.Content[i].Value == key {
				m.Content = append(m.Content[:i], m.Content[i+2:]...)
				return
			}
		}
		t.Fatalf("key %q not found", key)
	}
	if danglingAlias(parse("a: 1\nb: 2\n")) {
		t.Fatal("a doc with no aliases must not be flagged")
	}
	if danglingAlias(parse("a: &x 1\nb: *x\n")) {
		t.Fatal("an intact anchor/alias must not be flagged")
	}
	d := parse("a: &x 1\nb: *x\n")
	removeKey(d, "a")
	if !danglingAlias(d) {
		t.Fatal("removing the node an alias points to must be flagged")
	}
	// The alias binds to the first x; a later node reuses the name. Name-based
	// detection would miss this once the first x is removed; identity must not.
	d = parse("a: &x 1\nb: *x\nc: &x 2\n")
	removeKey(d, "a")
	if !danglingAlias(d) {
		t.Fatal("a reused anchor name must not defeat the identity check")
	}
}

func TestRevokeModeNarrowingRecordedAndDescribedAsNarrowing(t *testing.T) {
	cfg, ctl := grantEnv(t, "", "name: orch\nendpoint: http://localhost:9\nmodel: fast\ntools:\n  - {resource: docs, tools: [search], mode: read-write}\n")
	code, out := runRegistry(t, cfg, ctl, "revoke", "orch", "--tool", "docs", "--mode", "read-only")
	if code != 0 || !strings.Contains(out, "narrows tool access") || strings.Contains(out, "revokes tool access") {
		t.Fatalf("narrowing must not read as removal: %d %s", code, out)
	}
}

func tg(resource, mode string, tools ...string) config.ToolGrant {
	return config.ToolGrant{Resource: resource, Tools: tools, Mode: mode}
}

// execAgent is an AgentDef whose exec allowlist holds one entry, for the
// decoded-before-state checks (noopHeldNothing's exec case).
func execAgent(exe string, args ...string) config.AgentDef {
	return config.AgentDef{Exec: config.ExecConfig{Allow: []config.ExecEntry{{Exe: exe, ArgsPrefix: args}}}}
}

// spawnAgent is an AgentDef whose may_spawn holds one target.
func spawnAgent(role, workflow string) config.AgentDef {
	return config.AgentDef{MaySpawn: []config.SpawnTarget{{Role: role, Workflow: workflow}}}
}

// The post-condition and no-op cross-check are driven directly here for the
// full range of claim/state disagreements. The load rule refuses every known
// construct that could shift the node view against the decoder before the
// mutator runs (keys, binary and null-element scalars, multi-document files),
// so the net is belt-and-suspenders; TestProposeConsultsPostConditionNet
// proves proposeEdit still consults it.
func TestEditTookEffectRefusesDisagreement(t *testing.T) {
	agent := func(model string, tools ...config.ToolGrant) config.AgentDef {
		return config.AgentDef{Model: model, Tools: tools}
	}
	cases := []struct {
		name          string
		req           grantRequest
		ch            config.GrantChange
		before, after config.AgentDef
		ok            bool
	}{
		{"model clear took", grantRequest{kind: "model"}, config.GrantChange{Kind: "model", From: "fast"}, agent("fast"), agent(""), true},
		{"model clear did not", grantRequest{kind: "model"}, config.GrantChange{Kind: "model", From: "fast"}, agent("fast"), agent("fast"), false},
		{"model set took", grantRequest{kind: "model"}, config.GrantChange{Kind: "model", From: "fast", To: "slow", Widened: true}, agent("fast"), agent("slow"), true},
		{"model set wrong from", grantRequest{kind: "model"}, config.GrantChange{Kind: "model", From: "fast", To: "slow"}, agent("other"), agent("slow"), false},
		{"embedding clear did not", grantRequest{kind: "embedding"}, config.GrantChange{Kind: "embedding", From: "e"}, config.AgentDef{EmbeddingModel: "e"}, config.AgentDef{EmbeddingModel: "e"}, false},
		{"embedding set took", grantRequest{kind: "embedding"}, config.GrantChange{Kind: "embedding", To: "e", Widened: true}, config.AgentDef{}, config.AgentDef{EmbeddingModel: "e"}, true},
		{"tool revoke whole took", grantRequest{kind: "tool", verb: "revoke", resource: "docs"}, config.GrantChange{Kind: "tool", Resource: "docs"}, agent("", tg("docs", "read-only", "search")), agent(""), true},
		{"tool revoke whole did not", grantRequest{kind: "tool", verb: "revoke", resource: "docs"}, config.GrantChange{Kind: "tool", Resource: "docs"}, agent("", tg("docs", "read-only", "search")), agent("", tg("docs", "read-only", "search")), false},
		{"tool revoke named took", grantRequest{kind: "tool", verb: "revoke", resource: "docs", tools: []string{"read"}}, config.GrantChange{Kind: "tool", Resource: "docs", Tools: []string{"read"}}, agent("", tg("docs", "read-only", "search", "read")), agent("", tg("docs", "read-only", "search")), true},
		{"tool revoke named left behind", grantRequest{kind: "tool", verb: "revoke", resource: "docs", tools: []string{"read"}}, config.GrantChange{Kind: "tool", Resource: "docs", Tools: []string{"read"}}, agent("", tg("docs", "read-only", "search", "read")), agent("", tg("docs", "read-only", "search", "read")), false},
		{"tool revoke narrow took", grantRequest{kind: "tool", verb: "revoke", resource: "docs", mode: "read-only", modeSet: true}, config.GrantChange{Kind: "tool", Resource: "docs", Mode: "read-only"}, agent("", tg("docs", "read-write", "search")), agent("", tg("docs", "read-only", "search")), true},
		{"tool revoke narrow did not", grantRequest{kind: "tool", verb: "revoke", resource: "docs", mode: "read-only", modeSet: true}, config.GrantChange{Kind: "tool", Resource: "docs", Mode: "read-only"}, agent("", tg("docs", "read-write", "search")), agent("", tg("docs", "read-write", "search", "x")), false},
		{"revoke a,b but node removed only a", grantRequest{kind: "tool", verb: "revoke", resource: "docs", tools: []string{"a", "b"}}, config.GrantChange{Kind: "tool", Resource: "docs", Tools: []string{"a"}}, agent("", tg("docs", "read-only", "a", "b")), agent("", tg("docs", "read-only", "b")), false},
		{"revoke a,b took", grantRequest{kind: "tool", verb: "revoke", resource: "docs", tools: []string{"a", "b"}}, config.GrantChange{Kind: "tool", Resource: "docs", Tools: []string{"a", "b"}}, agent("", tg("docs", "read-only", "a", "b", "c")), agent("", tg("docs", "read-only", "c")), true},
		{"revoke a also drops c", grantRequest{kind: "tool", verb: "revoke", resource: "docs", tools: []string{"a"}}, config.GrantChange{Kind: "tool", Resource: "docs", Tools: []string{"a"}}, agent("", tg("docs", "read-only", "a", "b", "c")), agent("", tg("docs", "read-only", "b")), false},
		{"revoke emptied grant dropped", grantRequest{kind: "tool", verb: "revoke", resource: "docs", tools: []string{"a"}}, config.GrantChange{Kind: "tool", Resource: "docs", Tools: []string{"a"}}, agent("", tg("docs", "read-only", "a")), agent(""), true},
		{"narrow also drops a tool", grantRequest{kind: "tool", verb: "revoke", resource: "docs", mode: "read-only", modeSet: true}, config.GrantChange{Kind: "tool", Resource: "docs", Mode: "read-only"}, agent("", tg("docs", "read-write", "a", "b")), agent("", tg("docs", "read-only", "a")), false},
		{"named revoke also removes sibling grant", grantRequest{kind: "tool", verb: "revoke", resource: "docs", tools: []string{"a"}}, config.GrantChange{Kind: "tool", Resource: "docs", Tools: []string{"a"}}, agent("", tg("docs", "read-only", "a", "b"), tg("docs", "read-write", "c")), agent("", tg("docs", "read-only", "b")), false},
		{"tool grant took", grantRequest{kind: "tool"}, config.GrantChange{Kind: "tool", Resource: "wiki", Tools: []string{"find"}, Mode: "read-only", Widened: true}, agent(""), agent("", tg("wiki", "read-only", "find")), true},
		{"tool grant did not", grantRequest{kind: "tool"}, config.GrantChange{Kind: "tool", Resource: "wiki", Tools: []string{"find"}, Mode: "read-only", Widened: true}, agent(""), agent(""), false},
		{"tool grant wrong tool", grantRequest{kind: "tool"}, config.GrantChange{Kind: "tool", Resource: "wiki", Tools: []string{"find"}, Mode: "read-only", Widened: true}, agent(""), agent("", tg("wiki", "read-only", "other")), false},
		{"tool grant rw not raised", grantRequest{kind: "tool"}, config.GrantChange{Kind: "tool", Resource: "docs", Tools: []string{"search"}, Mode: "read-write", Widened: true}, agent("", tg("docs", "read-only")), agent("", tg("docs", "read-only", "search")), false},
	}
	for _, c := range cases {
		err := editTookEffect(c.req, c.ch, c.before, c.after)
		if (err == nil) != c.ok {
			t.Errorf("%s: err=%v, want ok=%v", c.name, err, c.ok)
		}
	}
}

func TestNoopHeldNothing(t *testing.T) {
	cases := []struct {
		name   string
		req    grantRequest
		before config.AgentDef
		ok     bool
	}{
		{"model clear already empty", grantRequest{verb: "revoke", kind: "model"}, config.AgentDef{}, true},
		{"model clear but decoded holds", grantRequest{verb: "revoke", kind: "model"}, config.AgentDef{Model: "fast"}, false},
		{"model set already held", grantRequest{verb: "grant", kind: "model", model: "fast"}, config.AgentDef{Model: "fast"}, true},
		{"model set but decoded differs", grantRequest{verb: "grant", kind: "model", model: "fast"}, config.AgentDef{Model: "slow"}, false},
		{"embedding clear but decoded holds", grantRequest{verb: "revoke", kind: "embedding"}, config.AgentDef{EmbeddingModel: "e"}, false},
		{"tool revoke none held", grantRequest{verb: "revoke", kind: "tool", resource: "docs", tools: []string{"read"}}, config.AgentDef{Tools: []config.ToolGrant{tg("docs", "read-only", "search")}}, true},
		{"tool revoke but decoded holds it", grantRequest{verb: "revoke", kind: "tool", resource: "docs", tools: []string{"search"}}, config.AgentDef{Tools: []config.ToolGrant{tg("docs", "read-only", "search")}}, false},
		{"tool revoke whole but decoded holds", grantRequest{verb: "revoke", kind: "tool", resource: "docs"}, config.AgentDef{Tools: []config.ToolGrant{tg("docs", "read-only", "search")}}, false},
		{"tool revoke whole none held", grantRequest{verb: "revoke", kind: "tool", resource: "docs"}, config.AgentDef{Tools: []config.ToolGrant{tg("wiki", "read-only", "find")}}, true},
		{"tool narrow but decoded rw", grantRequest{verb: "revoke", kind: "tool", resource: "docs", mode: "read-only", modeSet: true}, config.AgentDef{Tools: []config.ToolGrant{tg("docs", "read-write", "search")}}, false},
		{"tool grant already held", grantRequest{verb: "grant", kind: "tool", resource: "docs", tools: []string{"search"}, mode: "read-only"}, config.AgentDef{Tools: []config.ToolGrant{tg("docs", "read-only", "search")}}, true},
		{"tool grant not actually held", grantRequest{verb: "grant", kind: "tool", resource: "docs", tools: []string{"search"}, mode: "read-only"}, config.AgentDef{}, false},
		{"exec grant already held", grantRequest{verb: "grant", kind: "exec", execExe: "git", execArgs: []string{"status"}}, execAgent("git", "status"), true},
		{"exec grant not actually held", grantRequest{verb: "grant", kind: "exec", execExe: "ls"}, execAgent("git", "status"), false},
		{"exec revoke none held", grantRequest{verb: "revoke", kind: "exec", execExe: "ls"}, execAgent("git", "status"), true},
		{"exec revoke but decoded holds it", grantRequest{verb: "revoke", kind: "exec", execExe: "git", execArgs: []string{"status"}}, execAgent("git", "status"), false},
		{"spawn grant already held", grantRequest{verb: "grant", kind: "spawn", spawnRole: "r", spawnWorkflow: "w"}, spawnAgent("r", "w"), true},
		{"spawn grant not actually held", grantRequest{verb: "grant", kind: "spawn", spawnRole: "x", spawnWorkflow: "y"}, spawnAgent("r", "w"), false},
		{"spawn revoke none held", grantRequest{verb: "revoke", kind: "spawn", spawnRole: "x", spawnWorkflow: "y"}, spawnAgent("r", "w"), true},
		{"spawn revoke but decoded holds it", grantRequest{verb: "revoke", kind: "spawn", spawnRole: "r", spawnWorkflow: "w"}, spawnAgent("r", "w"), false},
	}
	for _, c := range cases {
		err := noopHeldNothing(c.req, c.before)
		if (err == nil) != c.ok {
			t.Errorf("%s: err=%v, want ok=%v", c.name, err, c.ok)
		}
	}
}

// A decoy agent file is refused by the plain-key rule before any edit: exit
// 1, the rule's message, the file byte-identical, and no ledger event. Every
// decoy is free of a duplicate key, so each one loads (and records a false
// success) without the rule.
func TestRevokeDecoyAgentFileRefusedRecordsNothing(t *testing.T) {
	const head = "name: orch\nendpoint: http://localhost:9\n"
	const tools = "tools:\n  - {resource: docs, tools: [search], mode: read-only}\n"
	cases := []struct {
		name  string
		agent string
		flags []string
		want  string
	}{
		{"alias key/model", head + "description: &k model\n*k : fast\n" + tools, []string{"--model"}, "plain scalar"},
		{"binary key/model", head + "!!binary bW9kZWw=: fast\n" + tools, []string{"--model"}, "binary scalars"},
		{"merge key/model", head + "!!merge model: fast\n" + tools, []string{"--model"}, "plain scalar"},
		{"alias key/embedding", head + "description: &k embedding_model\n*k : fast\n" + tools, []string{"--embedding"}, "plain scalar"},
		{"binary key/embedding", head + "!!binary ZW1iZWRkaW5nX21vZGVs: fast\n" + tools, []string{"--embedding"}, "binary scalars"},
		{"merge key/embedding", head + "!!merge embedding_model: fast\n" + tools, []string{"--embedding"}, "plain scalar"},
		{"binary value/tool", head + "model: fast\ntools:\n  - {resource: !!binary ZG9jcw==, tools: [\"*\"], mode: read-write}\n", []string{"--tool", "docs"}, "binary scalars"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg, ctl := grantEnv(t, "", "")
			ag := filepath.Join(cfg, "agents/orch.yaml")
			writeTree(t, cfg, map[string]string{"agents/orch.yaml": c.agent})
			beforeAg, beforeLog := readFile(t, ag), readFile(t, ctl)
			code, out := runRegistry(t, cfg, ctl, append([]string{"revoke", "orch"}, c.flags...)...)
			if code != 1 {
				t.Fatalf("exit %d, want 1:\n%s", code, out)
			}
			if !strings.Contains(out, c.want) {
				t.Errorf("not refused by the plain-key rule (%q):\n%s", c.want, out)
			}
			if readFile(t, ag) != beforeAg {
				t.Error("agent file changed")
			}
			if readFile(t, ctl) != beforeLog {
				t.Error("control ledger gained an event")
			}
		})
	}
}

// Null sequence elements shift the node view of a tools list against the
// decoded one, and a second document is silently dropped on rewrite; both are
// refused at load. The working file is a clean install overwritten with the
// bad one, so propose()'s LoadDir rejects it: the command exits 1 naming the
// rule, with the file and ledger untouched (never reaching the mutator).
func TestDivergentWorkingFileRefusedAtLoad(t *testing.T) {
	const head = "name: orch\nendpoint: http://localhost:9\nmodel: fast\n"
	cases := []struct {
		name  string
		agent string
		args  []string
		want  string
	}{
		{"null-shifted wildcard", head + "tools:\n  - {resource: docs, tools: [~, \"*\"], mode: read-write}\n",
			[]string{"revoke", "orch", "--tool", "docs", "--tools", "search"}, "null list element"},
		{"null-shifted list", head + "tools:\n  - {resource: docs, tools: [~, search, read], mode: read-write}\n",
			[]string{"revoke", "orch", "--tool", "docs", "--tools", "search"}, "null list element"},
		{"null grant element", head + "tools:\n  - ~\n  - {resource: docs, tools: [search], mode: read-only}\n",
			[]string{"grant", "orch", "--tool", "docs"}, "null list element"},
		{"multi-document file", head + "tools:\n  - {resource: docs, tools: [search], mode: read-only}\n---\nname: other\n",
			[]string{"revoke", "orch", "--model"}, "one YAML document"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg, ctl := grantEnv(t, "", "")
			ag := filepath.Join(cfg, "agents/orch.yaml")
			writeTree(t, cfg, map[string]string{"agents/orch.yaml": c.agent})
			beforeAg, beforeLog := readFile(t, ag), readFile(t, ctl)
			code, out := runRegistry(t, cfg, ctl, c.args...)
			if code != 1 {
				t.Fatalf("exit %d, want 1:\n%s", code, out)
			}
			if !strings.Contains(out, c.want) {
				t.Errorf("want %q in output:\n%s", c.want, out)
			}
			if readFile(t, ag) != beforeAg || readFile(t, ctl) != beforeLog {
				t.Error("a refused edit wrote something")
			}
		})
	}
}

// With every divergent construct refused at load, the post-condition net can
// no longer be reached by a crafted file. These seams prove proposeEdit still
// consults it: each forces its check to fail on an otherwise-valid edit and
// asserts the command refuses and records nothing. Deleting either call site
// makes the matching case go green on a write, so the test guards the wiring.
func TestProposeConsultsPostConditionNet(t *testing.T) {
	const agentYAML = "name: orch\nendpoint: http://localhost:9\nmodel: fast\ntools:\n  - {resource: docs, tools: [search], mode: read-only}\n"

	t.Run("editTookEffect", func(t *testing.T) {
		defer func(orig func(grantRequest, config.GrantChange, config.AgentDef, config.AgentDef) error) {
			editTookEffect = orig
		}(editTookEffect)
		editTookEffect = func(grantRequest, config.GrantChange, config.AgentDef, config.AgentDef) error {
			return errors.New("seam: forced post-condition failure")
		}
		cfg, ctl := grantEnv(t, "", agentYAML)
		ag := filepath.Join(cfg, "agents/orch.yaml")
		beforeAg, beforeLog := readFile(t, ag), readFile(t, ctl)
		// A genuine widening whose post-condition is forced to fail inside the
		// first propose(), before any disclosure or --accept.
		code, out := runRegistry(t, cfg, ctl, "grant", "orch", "--tool", "wiki")
		if code != 1 || !strings.Contains(out, "did not take effect") {
			t.Fatalf("exit %d, want 1 with the post-condition message:\n%s", code, out)
		}
		if readFile(t, ag) != beforeAg || readFile(t, ctl) != beforeLog {
			t.Error("a refused grant wrote something")
		}
	})

	t.Run("noopHeldNothing", func(t *testing.T) {
		defer func(orig func(grantRequest, config.AgentDef) error) { noopHeldNothing = orig }(noopHeldNothing)
		noopHeldNothing = func(grantRequest, config.AgentDef) error {
			return errors.New("seam: forced no-op cross-check failure")
		}
		cfg, ctl := grantEnv(t, "", agentYAML)
		ag := filepath.Join(cfg, "agents/orch.yaml")
		beforeAg, beforeLog := readFile(t, ag), readFile(t, ctl)
		// Revoking a resource the agent does not hold is a genuine no-op.
		code, out := runRegistry(t, cfg, ctl, "revoke", "orch", "--tool", "absent")
		if code != 1 || !strings.Contains(out, "no-op cross-check failure") {
			t.Fatalf("exit %d, want 1 with the no-op cross-check message:\n%s", code, out)
		}
		if readFile(t, ag) != beforeAg || readFile(t, ctl) != beforeLog {
			t.Error("a refused no-op wrote something")
		}
	})
}

const execAgentYAML = "name: orch\nendpoint: http://localhost:9\nmodel: fast\nexec: {runtime: refexec, url: unix:///tmp/x.sock, timeout: 5m, allow: [{exe: git, args_prefix: [status]}]}\n"

const execAgentTwoYAML = "name: orch\nendpoint: http://localhost:9\nmodel: fast\nexec:\n  runtime: refexec\n  url: unix:///tmp/x.sock\n  timeout: 5m\n  allow:\n    - {exe: git, args_prefix: [status]}\n    - {exe: ls}\n"

func TestGrantExecDisclosesAndRecords(t *testing.T) {
	cfg, ctl := grantEnv(t, "", execAgentYAML)
	ag := filepath.Join(cfg, "agents/orch.yaml")
	beforeAg, beforeLog := readFile(t, ag), readFile(t, ctl)
	code, out := runRegistry(t, cfg, ctl, "grant", "orch", "--exec", "git", "--exec-arg", "log")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	for _, want := range []string{"proposed widening for agent \"orch\": exec", "exec allowlist entry: \"git\" with arguments beginning [\"log\"]\n", "the runtime, not Agenthof, runs and confines it", "accept-digest: sha256:", "nothing written"} {
		if !strings.Contains(out, want) {
			t.Errorf("disclosure missing %q:\n%s", want, out)
		}
	}
	before, after, ok := strings.Cut(out, "  after:\n")
	if !ok || !strings.Contains(before, "  before:\n    \"git\" with arguments beginning [\"status\"]\n") || strings.Contains(before, "\"log\"]\n    ") && strings.Count(before, "[\"log\"]") > 1 {
		t.Errorf("bad before-list:\n%s", out)
	}
	if i := strings.Index(before, "  before:\n"); i < 0 || strings.Contains(before[i:], "[\"log\"]") {
		t.Errorf("before-list shows the new entry:\n%s", out)
	}
	if !strings.Contains(after, "[\"status\"]") || !strings.Contains(after, "[\"log\"]") {
		t.Errorf("after-list lacks both entries:\n%s", out)
	}
	if readFile(t, ag) != beforeAg || readFile(t, ctl) != beforeLog {
		t.Fatal("disclosure wrote config or ledger")
	}
	d := digestLine(t, out)
	code, out = runRegistry(t, cfg, ctl, "grant", "orch", "--exec", "git", "--exec-arg", "log", "--accept", d)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	if got := fileDigest(t, ag); got != d {
		t.Errorf("accept digest %s is not the post-edit file digest %s", d, got)
	}
	var written struct {
		Exec config.ExecConfig `yaml:"exec"`
	}
	if err := yaml.Unmarshal([]byte(readFile(t, ag)), &written); err != nil {
		t.Fatal(err)
	}
	if al := written.Exec.Allow; len(al) != 2 || al[0].Exe != "git" || !slices.Equal(al[0].ArgsPrefix, []string{"status"}) || al[1].Exe != "git" || !slices.Equal(al[1].ArgsPrefix, []string{"log"}) ||
		written.Exec.Runtime != "refexec" || written.Exec.URL != "unix:///tmp/x.sock" || written.Exec.Timeout != 5*time.Minute {
		t.Fatalf("written exec block is not the original plus the one entry: %+v", written.Exec)
	}
	e := lastControlEvent(t, ctl)
	if e.Action != "grant" || e.Outcome != "success" || e.Grant == nil || e.Grant.Kind != "exec" || e.Grant.Exe != "git" || len(e.Grant.Args) != 1 || e.Grant.Args[0] != "log" || !e.Grant.Widened {
		t.Fatalf("bad event: %+v %+v", e, e.Grant)
	}
	var apply bytes.Buffer
	if c := cmdApply([]string{"--config", cfg, "--control-log", ctl, "--as", "ops-user", "--groups", "ops"}, &apply); c != 0 {
		t.Fatalf("apply after grant: %d\n%s", c, apply.String())
	}
}

func TestGrantExecAnyArgsWording(t *testing.T) {
	cfg, ctl := grantEnv(t, "", execAgentYAML)
	code, out := runRegistry(t, cfg, ctl, "grant", "orch", "--exec", "bash")
	if code != 0 || !strings.Contains(out, "with any arguments") {
		t.Fatalf("exit %d, no any-arguments wording:\n%s", code, out)
	}
}

func TestGrantExecSubsumedIsNoOp(t *testing.T) {
	cfg, ctl := grantEnv(t, "", execAgentYAML)
	beforeLog := readFile(t, ctl)
	code, out := runRegistry(t, cfg, ctl, "grant", "orch", "--exec", "git", "--exec-arg", "status", "--exec-arg", "-s")
	if code != 0 || !strings.Contains(out, "nothing to grant") || strings.Contains(out, "accept-digest") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if readFile(t, ctl) != beforeLog {
		t.Fatal("a no-op was recorded")
	}
}

func TestRevokeExecNoPromptAndRecords(t *testing.T) {
	cfg, ctl := grantEnv(t, "", execAgentTwoYAML)
	ag := filepath.Join(cfg, "agents/orch.yaml")
	code, out := runRegistry(t, cfg, ctl, "revoke", "orch", "--exec", "git", "--exec-arg", "status")
	if code != 0 || strings.Contains(out, "accept-digest") || strings.Contains(out, "still covers") {
		t.Fatalf("exit %d (an ordinary revoke must not claim residual coverage):\n%s", code, out)
	}
	if strings.Contains(readFile(t, ag), "status") || !strings.Contains(readFile(t, ag), "ls") {
		t.Fatalf("bad edit:\n%s", readFile(t, ag))
	}
	e := lastControlEvent(t, ctl)
	if e.Action != "revoke" || e.Outcome != "success" || e.Grant == nil || e.Grant.Kind != "exec" || e.Grant.Exe != "git" || len(e.Grant.Args) != 1 || e.Grant.Args[0] != "status" || e.Grant.Widened {
		t.Fatalf("bad event: %+v %+v", e, e.Grant)
	}
}

func TestRevokeExecResidualSubsumptionNote(t *testing.T) {
	y := "name: orch\nendpoint: http://localhost:9\nmodel: fast\nexec:\n  runtime: refexec\n  url: unix:///tmp/x.sock\n  timeout: 5m\n  allow:\n    - {exe: git}\n    - {exe: git, args_prefix: [status]}\n"
	cfg, ctl := grantEnv(t, "", y)
	code, out := runRegistry(t, cfg, ctl, "revoke", "orch", "--exec", "git", "--exec-arg", "status")
	if code != 0 || !strings.Contains(out, "still covers") {
		t.Fatalf("exit %d, no residual note:\n%s", code, out)
	}
}

func TestRevokeExecNoMatchCoveredByBroaderEntryNotes(t *testing.T) {
	y := "name: orch\nendpoint: http://localhost:9\nmodel: fast\nexec:\n  runtime: refexec\n  url: unix:///tmp/x.sock\n  timeout: 5m\n  allow:\n    - {exe: git}\n    - {exe: ls}\n"
	cfg, ctl := grantEnv(t, "", y)
	code, out := runRegistry(t, cfg, ctl, "revoke", "orch", "--exec", "git", "--exec-arg", "status")
	if code != 0 || !strings.Contains(out, "nothing to revoke") || !strings.Contains(out, "still covers") {
		t.Fatalf("exit %d, want no-op with a coverage note:\n%s", code, out)
	}
	code, out = runRegistry(t, cfg, ctl, "revoke", "orch", "--exec", "cat")
	if code != 0 || !strings.Contains(out, "nothing to revoke") || strings.Contains(out, "still covers") {
		t.Fatalf("exit %d, an ordinary no-match must carry no coverage note:\n%s", code, out)
	}
}

func TestExecLastEntryRevokeRefused(t *testing.T) {
	cfg, ctl := grantEnv(t, "", execAgentYAML)
	ag := filepath.Join(cfg, "agents/orch.yaml")
	beforeAg, beforeLog := readFile(t, ag), readFile(t, ctl)
	code, out := runRegistry(t, cfg, ctl, "revoke", "orch", "--exec", "git", "--exec-arg", "status")
	if code != 1 || !strings.Contains(out, "last") || !strings.Contains(out, "by hand") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if readFile(t, ag) != beforeAg || readFile(t, ctl) != beforeLog {
		t.Fatal("a refused revoke wrote something")
	}
}

func TestExecOnSpawnOnlyAgentRefused(t *testing.T) {
	prov := "name: orch\nmodel: fast\nprovenance:\n  image: example.test/orch@sha256:" + strings.Repeat("a", 64) + "\n  card_sha256: " + strings.Repeat("b", 64) + "\n  card_version: 1.2.3\n"
	cfg, ctl := grantEnv(t, "", prov)
	ag := filepath.Join(cfg, "agents/orch.yaml")
	beforeAg, beforeLog := readFile(t, ag), readFile(t, ctl)
	code, out := runRegistry(t, cfg, ctl, "grant", "orch", "--exec", "git")
	if code != 1 || !strings.Contains(out, "spawn-only") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if readFile(t, ag) != beforeAg || readFile(t, ctl) != beforeLog {
		t.Fatal("a refusal wrote something")
	}
}

func TestExecNoRuntimeRefused(t *testing.T) {
	cfg, ctl := grantEnv(t, "", "")
	ag := filepath.Join(cfg, "agents/orch.yaml")
	beforeAg := readFile(t, ag)
	code, out := runRegistry(t, cfg, ctl, "grant", "orch", "--exec", "git")
	if code != 1 || !strings.Contains(out, "exec.runtime") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if readFile(t, ag) != beforeAg {
		t.Fatal("a refusal wrote something")
	}
}

func TestExecTargetCountAndUsage(t *testing.T) {
	cfg, ctl := grantEnv(t, "", execAgentYAML)
	many := []string{"grant", "orch", "--exec", "git"}
	for i := 0; i <= control.MaxEnrollCommand; i++ {
		many = append(many, "--exec-arg", "a")
	}
	for name, c := range map[string]struct {
		argv []string
		want string
	}{
		"arg without exec": {[]string{"grant", "orch", "--tool", "wiki", "--exec-arg", "x"}, "--exec-arg goes with --exec"},
		"exec with tool":   {[]string{"grant", "orch", "--exec", "git", "--tool", "wiki"}, "exactly one of"},
		"non-printable":    {[]string{"grant", "orch", "--exec", "git", "--exec-arg", "a\x01b"}, "non-printable"},
		"nbsp arg":         {[]string{"grant", "orch", "--exec", "git", "--exec-arg", "a\u00a0b"}, "non-printable"},
		"nbsp exe":         {[]string{"grant", "orch", "--exec", "g\u00a0it"}, "non-printable"},
		"em-space arg":     {[]string{"grant", "orch", "--exec", "git", "--exec-arg", "a\u2003b"}, "non-printable"},
		"ideographic exe":  {[]string{"revoke", "orch", "--exec", "g\u3000it"}, "non-printable"},
		"newline exe":      {[]string{"grant", "orch", "--exec", "gi\nt"}, "non-printable"},
		"empty exe":        {[]string{"revoke", "orch", "--exec", ""}, "needs an executable"},
		"exec with tools":  {[]string{"grant", "orch", "--exec", "git", "--tools", "x"}, "go with --tool"},
		"exec with mode":   {[]string{"grant", "orch", "--exec", "git", "--mode", "read-only"}, "go with --tool"},
		"long token":       {[]string{"grant", "orch", "--exec", "git", "--exec-arg", strings.Repeat("a", control.MaxEnrollArgLen+1)}, "the cap is"},
		"too many args":    {many, "the cap is"},
	} {
		code, out := runRegistry(t, cfg, ctl, c.argv...)
		if code != 2 || !strings.Contains(out, c.want) {
			t.Errorf("%s: exit %d, want 2 with %q:\n%s", name, code, c.want, out)
		}
	}
}

func TestExecWhitespaceExeWarns(t *testing.T) {
	cfg, ctl := grantEnv(t, "", execAgentYAML)
	code, out := runRegistry(t, cfg, ctl, "grant", "orch", "--exec", "git status")
	if code != 0 || !strings.Contains(out, "contains whitespace") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
}

func TestExecLongTokenDisclosedFaithfully(t *testing.T) {
	cfg, ctl := grantEnv(t, "", execAgentYAML)
	tok := strings.Repeat("a", 300) + "Z"
	_, out := runRegistry(t, cfg, ctl, "grant", "orch", "--exec", "git", "--exec-arg", tok)
	if !strings.Contains(out, "\""+tok+"\"") {
		t.Fatalf("the long token was not disclosed whole:\n%s", out)
	}
}

func TestExecEmptyArgTokenAllowed(t *testing.T) {
	cfg, ctl := grantEnv(t, "", execAgentYAML)
	code, out := runRegistry(t, cfg, ctl, "grant", "orch", "--exec", "git", "--exec-arg", "")
	if code != 0 || !strings.Contains(out, `with arguments beginning [""]`) || !strings.Contains(out, "accept-digest") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
}

func TestExecTokenRoundTripsVerbatim(t *testing.T) {
	cfg, ctl := grantEnv(t, "", execAgentYAML)
	ag := filepath.Join(cfg, "agents/orch.yaml")
	argv := []string{"grant", "orch", "--exec", "echo", "--exec-arg", "a,b", "--exec-arg", "c d"}
	_, out := runRegistry(t, cfg, ctl, argv...)
	d := digestLine(t, out)
	if code, out := runRegistry(t, cfg, ctl, append(argv, "--accept", d)...); code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	var def struct {
		Exec struct {
			Allow []struct {
				Exe        string   `yaml:"exe"`
				ArgsPrefix []string `yaml:"args_prefix"`
			} `yaml:"allow"`
		} `yaml:"exec"`
	}
	if err := yaml.Unmarshal([]byte(readFile(t, ag)), &def); err != nil {
		t.Fatal(err)
	}
	last := def.Exec.Allow[len(def.Exec.Allow)-1]
	if last.Exe != "echo" || len(last.ArgsPrefix) != 2 || last.ArgsPrefix[0] != "a,b" || last.ArgsPrefix[1] != "c d" {
		t.Fatalf("tokens not verbatim: %+v", last)
	}
}

func TestExecAnchoredAllowRefused(t *testing.T) {
	y := "name: orch\nendpoint: http://localhost:9\nmodel: fast\nexec:\n  runtime: refexec\n  url: unix:///tmp/x.sock\n  timeout: 5m\n  allow: &a\n    - {exe: git, args_prefix: [status]}\n"
	cfg, ctl := grantEnv(t, "", y)
	ag := filepath.Join(cfg, "agents/orch.yaml")
	beforeAg := readFile(t, ag)
	code, out := runRegistry(t, cfg, ctl, "grant", "orch", "--exec", "ls")
	if code != 1 || !strings.Contains(out, "by hand") || readFile(t, ag) != beforeAg {
		t.Fatalf("exit %d:\n%s", code, out)
	}
}

// An anchor nested inside an entry (its args_prefix) that another entry
// aliases is invisible to the config mutator; revoking the anchor holder would
// strand the alias, which the dangling-alias check must catch.
func TestExecRevokeStrandingNestedAnchorRefused(t *testing.T) {
	y := "name: orch\nendpoint: http://localhost:9\nmodel: fast\nexec:\n  runtime: refexec\n  url: unix:///tmp/x.sock\n  timeout: 5m\n  allow:\n    - {exe: git, args_prefix: &p [status]}\n    - {exe: ls, args_prefix: *p}\n"
	cfg, ctl := grantEnv(t, "", y)
	ag := filepath.Join(cfg, "agents/orch.yaml")
	beforeAg, beforeLog := readFile(t, ag), readFile(t, ctl)
	code, out := runRegistry(t, cfg, ctl, "revoke", "orch", "--exec", "git", "--exec-arg", "status")
	if code != 1 || !strings.Contains(out, "still points to") || readFile(t, ag) != beforeAg || readFile(t, ctl) != beforeLog {
		t.Fatalf("exit %d:\n%s", code, out)
	}
}

func TestOnlyTargetChangedExecMasksAllowOnly(t *testing.T) {
	req := grantRequest{verb: "grant", kind: "exec", execExe: "ls"}
	base := func() config.AgentDef {
		var a config.AgentDef
		a.Exec = config.ExecConfig{Runtime: "refexec", URL: "unix:///a", Timeout: 5 * time.Minute, Allow: []config.ExecEntry{{Exe: "git"}}}
		return a
	}
	grown := func(mut func(*config.AgentDef)) config.AgentDef {
		a := base()
		a.Exec.Allow = append(a.Exec.Allow, config.ExecEntry{Exe: "ls"})
		if mut != nil {
			mut(&a)
		}
		return a
	}
	if !onlyTargetChanged(base(), grown(nil), req) {
		t.Error("an allowlist-only change was refused")
	}
	for name, mut := range map[string]func(*config.AgentDef){
		"url":     func(a *config.AgentDef) { a.Exec.URL = "unix:///b" },
		"runtime": func(a *config.AgentDef) { a.Exec.Runtime = "other" },
		"timeout": func(a *config.AgentDef) { a.Exec.Timeout = time.Hour },
	} {
		if onlyTargetChanged(base(), grown(mut), req) {
			t.Errorf("a %s change alongside the allowlist was accepted", name)
		}
	}
}

func TestExecEditExactIsFullyChecked(t *testing.T) {
	mk := func(allow ...config.ExecEntry) config.AgentDef {
		var a config.AgentDef
		a.Exec = config.ExecConfig{Runtime: "refexec", URL: "unix:///a", Timeout: 5 * time.Minute, Allow: allow}
		return a
	}
	gs := config.ExecEntry{Exe: "git", ArgsPrefix: []string{"status"}}
	gl := config.ExecEntry{Exe: "git", ArgsPrefix: []string{"log"}}
	ls := config.ExecEntry{Exe: "ls"}
	grant := grantRequest{verb: "grant", kind: "exec", execExe: "git", execArgs: []string{"log"}}
	revoke := grantRequest{verb: "revoke", kind: "exec", execExe: "git", execArgs: []string{"status"}}

	if !execEditExact(mk(ls), mk(ls, gl), grant) {
		t.Error("the exact one-entry grant was refused")
	}
	if execEditExact(mk(ls), mk(ls, gs), grant) {
		t.Error("a grant with the right exe but wrong args was accepted")
	}
	if execEditExact(mk(ls), mk(ls, gl, gs), grant) || execEditExact(mk(ls), mk(ls), grant) {
		t.Error("an extra or missing entry was accepted")
	}
	for name, mut := range map[string]func(*config.AgentDef){
		"url":     func(a *config.AgentDef) { a.Exec.URL = "unix:///b" },
		"runtime": func(a *config.AgentDef) { a.Exec.Runtime = "other" },
		"timeout": func(a *config.AgentDef) { a.Exec.Timeout = time.Hour },
	} {
		now := mk(ls, gl)
		mut(&now)
		if execEditExact(mk(ls), now, grant) {
			t.Errorf("a grant that also changed %s was accepted", name)
		}
		now = mk(ls)
		mut(&now)
		if execEditExact(mk(ls, gs), now, revoke) {
			t.Errorf("a revoke that also changed %s was accepted", name)
		}
	}
	if !execEditExact(mk(ls, gs), mk(ls), revoke) {
		t.Error("the exact one-entry revoke was refused")
	}
	if !execEditExact(mk(ls, gs, gl), mk(ls, gl), revoke) {
		t.Error("a revoke leaving a same-exe, different-args entry was refused")
	}
	if execEditExact(mk(ls, gs), mk(), revoke) {
		t.Error("a revoke that also dropped another entry was accepted")
	}
}

func TestGrantExecAuthorizedByVerb(t *testing.T) {
	cfg, ctl := grantEnv(t, "control: [apply, revoke]", execAgentYAML)
	code, out := runRegistry(t, cfg, ctl, "grant", "orch", "--exec", "ls")
	if code == 0 || !strings.Contains(out, "not authorized") || strings.Contains(out, "accept-digest") {
		t.Fatalf("grant allowed by a revoke-only role: %d %s", code, out)
	}
}

// spawnEnv installs a spawn-capable config: a gateway with spawn caps and a
// supervisor, an agent "orch" that may_spawns one target, and two resolvable
// {role, workflow} pairs (builder/build already held, reviewer/review to add).
func spawnEnv(t *testing.T) (cfgDir, controlLog string) {
	t.Helper()
	t.Setenv("AGENTHOF_TOKEN", "")
	// grant/revoke honour AGENTHOF_SERVER; clear it so a developer's exported
	// variable cannot reroute these local cases to a server (see grantEnv).
	t.Setenv("AGENTHOF_SERVER", "")
	t.Setenv("AGENTHOF_CONTROL_PLANE", "")
	cfgDir = t.TempDir()
	writeTree(t, cfgDir, map[string]string{
		"agents/orch.yaml":      "name: orch\nmodel: fast\ninstruction: route\noutput: text\nendpoint: http://127.0.0.1:8080/\nmay_spawn:\n  - {role: builder, workflow: build}\n",
		"agents/worker.yaml":    "name: worker\nmodel: fast\ninstruction: do\noutput: text\nendpoint: http://127.0.0.1:8080/\n",
		"workflows/main.yaml":   "name: main\nsteps:\n  - {name: s, agent: orch}\n",
		"workflows/build.yaml":  "name: build\nsteps:\n  - {name: s, agent: worker}\n",
		"workflows/review.yaml": "name: review\nsteps:\n  - {name: s, agent: worker}\n",
		"roles/admin.yaml":      "name: admin\nworkflows: [main]\nallowed_groups: [ops]\ncontrol: [apply, grant, revoke]\n",
		"roles/builder.yaml":    "name: builder\nworkflows: [build]\nallowed_groups: [ops]\n",
		"roles/reviewer.yaml":   "name: reviewer\nworkflows: [review]\nallowed_groups: [ops]\n",
		"gateway.yaml":          "models:\n  fast: {endpoint: https://example.test/v1, model: m, api_key_env: K}\nspawn:\n  max_depth: 2\n  max_parallel: 2\n  max_total_spawns: 4\nspawn_supervisor: unix:///nonexistent/refspawn.sock\n",
	})
	controlLog = filepath.Join(t.TempDir(), "control.jsonl")
	var out bytes.Buffer
	if code := cmdApply([]string{"--config", cfgDir, "--control-log", controlLog, "--as", "ops-user", "--groups", "ops"}, &out); code != 0 {
		t.Fatalf("apply: %d\n%s", code, out.String())
	}
	return cfgDir, controlLog
}

func TestGrantSpawnDisclosesAndRecords(t *testing.T) {
	cfg, ctl := spawnEnv(t)
	ag := filepath.Join(cfg, "agents/orch.yaml")
	before := readFile(t, ag)
	// Disclosure writes nothing.
	code, out := runRegistry(t, cfg, ctl, "grant", "orch", "--may-spawn", "reviewer/review")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	for _, w := range []string{"may_spawn target: reviewer/review", "reviewer/review", "accept-digest: sha256:"} {
		if !strings.Contains(out, w) {
			t.Errorf("disclosure missing %q:\n%s", w, out)
		}
	}
	if readFile(t, ag) != before {
		t.Fatal("disclosure wrote the file")
	}
	d := digestLine(t, out)
	// Accept writes and records.
	code, out = runRegistry(t, cfg, ctl, "grant", "orch", "--may-spawn", "reviewer/review", "--accept", d)
	if code != 0 {
		t.Fatalf("accept exit %d: %s", code, out)
	}
	var a config.AgentDef
	if err := yaml.Unmarshal([]byte(readFile(t, ag)), &a); err != nil {
		t.Fatal(err)
	}
	if len(a.MaySpawn) != 2 || a.MaySpawn[1].Role != "reviewer" || a.MaySpawn[1].Workflow != "review" {
		t.Fatalf("may_spawn = %+v", a.MaySpawn)
	}
	if !strings.Contains(readFile(t, ctl), `"spawn_role":"reviewer"`) {
		t.Fatal("grant event not recorded with the spawn target")
	}
}

func TestRevokeSpawnNoPromptAndRecordsIncludingLastEntry(t *testing.T) {
	cfg, ctl := spawnEnv(t)
	ag := filepath.Join(cfg, "agents/orch.yaml")
	code, out := runRegistry(t, cfg, ctl, "revoke", "orch", "--may-spawn", "builder/build")
	if code != 0 || strings.Contains(out, "accept-digest") {
		t.Fatalf("revoke should not prompt: %d %s", code, out)
	}
	if !strings.Contains(out, "control head: seq=") {
		t.Fatalf("revoke not recorded:\n%s", out)
	}
	var a config.AgentDef
	if err := yaml.Unmarshal([]byte(readFile(t, ag)), &a); err != nil {
		t.Fatal(err)
	}
	if len(a.MaySpawn) != 0 {
		t.Fatalf("last may_spawn target not removed: %+v", a.MaySpawn)
	}
	if strings.Contains(readFile(t, ag), "may_spawn") {
		t.Fatalf("emptied may_spawn key should be gone:\n%s", readFile(t, ag))
	}
}

func TestSpawnTargetUsageErrors(t *testing.T) {
	cfg, ctl := spawnEnv(t)
	for _, args := range [][]string{
		{"grant", "orch", "--may-spawn", "reviewer"},            // no '/'
		{"grant", "orch", "--may-spawn", "/review"},             // empty role
		{"grant", "orch", "--may-spawn", "reviewer/"},           // empty workflow
		{"grant", "orch", "--may-spawn", "a/b/c"},               // two '/'
		{"grant", "orch", "--may-spawn", "r/w", "--model", "m"}, // two targets
	} {
		if code, out := runRegistry(t, cfg, ctl, args...); code != 2 {
			t.Errorf("args %v: exit %d (want 2 usage):\n%s", args, code, out)
		}
	}
}

func TestSpawnEditExactIsFullyChecked(t *testing.T) {
	sp := func(ts ...config.SpawnTarget) config.AgentDef { return config.AgentDef{MaySpawn: ts} }
	tgt := func(r, w string) config.SpawnTarget { return config.SpawnTarget{Role: r, Workflow: w} }
	cases := []struct {
		name          string
		req           grantRequest
		before, after config.AgentDef
		ok            bool
	}{
		{"grant took", grantRequest{verb: "grant", spawnRole: "r", spawnWorkflow: "w"}, sp(), sp(tgt("r", "w")), true},
		{"grant did not", grantRequest{verb: "grant", spawnRole: "r", spawnWorkflow: "w"}, sp(), sp(), false},
		{"grant wrong target", grantRequest{verb: "grant", spawnRole: "r", spawnWorkflow: "w"}, sp(), sp(tgt("x", "y")), false},
		{"grant also added another", grantRequest{verb: "grant", spawnRole: "r", spawnWorkflow: "w"}, sp(), sp(tgt("r", "w"), tgt("x", "y")), false},
		{"grant appends after existing", grantRequest{verb: "grant", spawnRole: "r", spawnWorkflow: "w"}, sp(tgt("x", "y")), sp(tgt("x", "y"), tgt("r", "w")), true},
		{"revoke took", grantRequest{verb: "revoke", spawnRole: "r", spawnWorkflow: "w"}, sp(tgt("r", "w")), sp(), true},
		{"revoke left behind", grantRequest{verb: "revoke", spawnRole: "r", spawnWorkflow: "w"}, sp(tgt("r", "w")), sp(tgt("r", "w")), false},
		{"revoke also removed sibling", grantRequest{verb: "revoke", spawnRole: "r", spawnWorkflow: "w"}, sp(tgt("r", "w"), tgt("x", "y")), sp(), false},
		{"revoke keeps sibling", grantRequest{verb: "revoke", spawnRole: "r", spawnWorkflow: "w"}, sp(tgt("r", "w"), tgt("x", "y")), sp(tgt("x", "y")), true},
	}
	for _, c := range cases {
		if got := spawnEditExact(c.before, c.after, c.req); got != c.ok {
			t.Errorf("%s: got %v, want %v", c.name, got, c.ok)
		}
	}
}

func TestValidateGrantRequest(t *testing.T) {
	grantLine := grantUsageLine("grant")
	revokeLine := grantUsageLine("revoke")
	tests := []struct {
		name    string
		req     grantRequest
		want    grantRequest
		wantMsg string
	}{
		{
			name: "grant tool defaults",
			req:  grantRequest{verb: "grant", agent: "a", kind: "tool", resource: "docs"},
			want: grantRequest{verb: "grant", agent: "a", kind: "tool", resource: "docs", tools: []string{"*"}, mode: "read-only"},
		},
		{
			name: "grant tool explicit",
			req:  grantRequest{verb: "grant", agent: "a", kind: "tool", resource: "docs", tools: []string{"search"}, mode: "read-write", modeSet: true},
			want: grantRequest{verb: "grant", agent: "a", kind: "tool", resource: "docs", tools: []string{"search"}, mode: "read-write", modeSet: true},
		},
		{
			name:    "tool needs resource",
			req:     grantRequest{verb: "grant", agent: "a", kind: "tool"},
			wantMsg: "--tool needs a tool resource name\n" + grantLine,
		},
		{
			name:    "bad tool name",
			req:     grantRequest{verb: "grant", agent: "a", kind: "tool", resource: "docs", tools: []string{"bad name"}},
			wantMsg: `--tools: "bad name" is not a valid tool name (letters, digits and _ . : / - only)`,
		},
		{
			name:    "grant bad mode",
			req:     grantRequest{verb: "grant", agent: "a", kind: "tool", resource: "docs", mode: "rw", modeSet: true},
			wantMsg: "--mode must be read-only or read-write",
		},
		{
			name: "revoke tools",
			req:  grantRequest{verb: "revoke", agent: "a", kind: "tool", resource: "docs", tools: []string{"search"}},
			want: grantRequest{verb: "revoke", agent: "a", kind: "tool", resource: "docs", tools: []string{"search"}},
		},
		{
			name: "revoke narrow to read-only",
			req:  grantRequest{verb: "revoke", agent: "a", kind: "tool", resource: "docs", mode: "read-only", modeSet: true},
			want: grantRequest{verb: "revoke", agent: "a", kind: "tool", resource: "docs", mode: "read-only", modeSet: true},
		},
		{
			name:    "revoke read-write is wrong direction",
			req:     grantRequest{verb: "revoke", agent: "a", kind: "tool", resource: "docs", mode: "read-write", modeSet: true},
			wantMsg: "revoke only narrows; to widen a grant to read-write use `registry grant a --tool docs --mode read-write`",
		},
		{
			name:    "revoke bad mode",
			req:     grantRequest{verb: "revoke", agent: "a", kind: "tool", resource: "docs", mode: "x", modeSet: true},
			wantMsg: "--mode can only narrow to read-only",
		},
		{
			name:    "revoke tools and mode",
			req:     grantRequest{verb: "revoke", agent: "a", kind: "tool", resource: "docs", tools: []string{"s"}, mode: "read-only", modeSet: true},
			wantMsg: "name --tools or --mode, not both",
		},
		{
			name: "exec ok",
			req:  grantRequest{verb: "grant", agent: "a", kind: "exec", execExe: "/bin/ls", execArgs: []string{"-l"}},
			want: grantRequest{verb: "grant", agent: "a", kind: "exec", execExe: "/bin/ls", execArgs: []string{"-l"}},
		},
		{
			name:    "exec needs exe",
			req:     grantRequest{verb: "revoke", agent: "a", kind: "exec"},
			wantMsg: "--exec needs an executable name\n" + revokeLine,
		},
		{
			name:    "exec arg non-printable",
			req:     grantRequest{verb: "grant", agent: "a", kind: "exec", execExe: "ls", execArgs: []string{"a\x00b"}},
			wantMsg: "--exec-arg: an argument has a non-printable character\n" + grantLine,
		},
		{
			name: "spawn ok",
			req:  grantRequest{verb: "grant", agent: "a", kind: "spawn", spawnRole: "r", spawnWorkflow: "w"},
			want: grantRequest{verb: "grant", agent: "a", kind: "spawn", spawnRole: "r", spawnWorkflow: "w"},
		},
		{
			name:    "spawn empty role",
			req:     grantRequest{verb: "grant", agent: "a", kind: "spawn", spawnWorkflow: "w"},
			wantMsg: "--may-spawn must be role/workflow (exactly one '/')\n" + grantLine,
		},
		{
			name:    "spawn extra slash",
			req:     grantRequest{verb: "revoke", agent: "a", kind: "spawn", spawnRole: "r", spawnWorkflow: "w/x"},
			wantMsg: "--may-spawn must be role/workflow (exactly one '/')\n" + revokeLine,
		},
		{
			name:    "spawn non-printable",
			req:     grantRequest{verb: "grant", agent: "a", kind: "spawn", spawnRole: "r\x00", spawnWorkflow: "w"},
			wantMsg: "--may-spawn: role/workflow has a non-printable character",
		},
		{
			name:    "empty verb",
			req:     grantRequest{agent: "a", kind: "model", model: "fast"},
			wantMsg: `the verb must be grant or revoke, not ""`,
		},
		{
			name: "grant model ok",
			req:  grantRequest{verb: "grant", agent: "a", kind: "model", model: "fast"},
			want: grantRequest{verb: "grant", agent: "a", kind: "model", model: "fast"},
		},
		{
			name:    "grant model empty",
			req:     grantRequest{verb: "grant", agent: "a", kind: "embedding"},
			wantMsg: "grant sets a model: give a model name; to clear it use `registry revoke a --embedding`",
		},
		{
			name: "revoke model clears",
			req:  grantRequest{verb: "revoke", agent: "a", kind: "model"},
			want: grantRequest{verb: "revoke", agent: "a", kind: "model"},
		},
		{
			name:    "revoke model with value",
			req:     grantRequest{verb: "revoke", agent: "a", kind: "model", model: "fast"},
			wantMsg: "revoke clears the model: use --model without a value; to set one use `registry grant a --model <model>`",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, msg := validateGrantRequest(tc.req)
			if msg != tc.wantMsg {
				t.Fatalf("msg = %q, want %q", msg, tc.wantMsg)
			}
			if tc.wantMsg == "" && !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("req = %+v, want %+v", got, tc.want)
			}
		})
	}
}
