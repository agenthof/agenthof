package main

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agenthof/agenthof/internal/apiclient"
	"github.com/agenthof/agenthof/internal/config"
	"github.com/agenthof/agenthof/internal/control"
	"github.com/agenthof/agenthof/internal/identity"
	"github.com/agenthof/agenthof/internal/ledger"
	"github.com/agenthof/agenthof/internal/obs"
)

var grantOps = identity.Invoker{Subject: "ops@example.com", Issuer: "https://idp.test", Method: "oidc", Groups: []string{"ops"}}

// grantHost installs grantEnv's configuration and returns a host over its
// control root, the control log and the host's log buffer.
func grantHost(t *testing.T, role, agentYAML string) (*configHost, string, *bytes.Buffer) {
	t.Helper()
	_, ctl := grantEnv(t, role, agentYAML)
	logs := &bytes.Buffer{}
	return &configHost{controlLog: ctl, logger: obs.New(logs, slog.LevelDebug, obs.FormatText)}, ctl, logs
}

func toolReq(agent, resource string, tools ...string) apiclient.GrantRequest {
	return apiclient.GrantRequest{Kind: "tool", Agent: agent, Resource: resource, Tools: tools}
}

func installedAgentFile(t *testing.T, ctl, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(config.SnapshotDir(installedStore(ctl), readPointer(t, ctl)), "agents", name+".yaml"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestGrantDiscloseWritesAndRecordsNothing(t *testing.T) {
	h, ctl, _ := grantHost(t, "", "")
	before := len(controlEvents(t, ctl))
	hs := readPointer(t, ctl)
	res := h.Grant(grantOps, "grant", toolReq("orch", "docs", "read"), "", "", apiVia())
	if res.Outcome != apiclient.GrantDisclosure || res.InstalledHash != hs || !strings.HasPrefix(res.Digest, "sha256:") || len(res.Digest) != len("sha256:")+64 {
		t.Fatalf("%+v", res)
	}
	if res.Change == nil || res.Change.Verb != "grant" || res.Change.Kind != "tool" || res.Change.Target != "docs" || res.Change.Effect != "widened" || res.Before == "" || res.After == "" {
		t.Fatalf("change not carried: %+v", res.Change)
	}
	if len(controlEvents(t, ctl)) != before || readPointer(t, ctl) != hs {
		t.Fatal("a disclose must write and record nothing")
	}
}

func TestGrantNoopOnHeldGrant(t *testing.T) {
	h, ctl, _ := grantHost(t, "", "")
	before := len(controlEvents(t, ctl))
	res := h.Grant(grantOps, "grant", toolReq("orch", "docs", "search"), "", "", apiVia())
	if res.Outcome != apiclient.GrantNoop {
		t.Fatalf("%+v", res)
	}
	if len(controlEvents(t, ctl)) != before {
		t.Fatal("a no-op records nothing")
	}
}

func TestGrantCommitInstallsThenRecordsGrant(t *testing.T) {
	h, ctl, _ := grantHost(t, "", "")
	hs := readPointer(t, ctl)
	d := h.Grant(grantOps, "grant", toolReq("orch", "docs", "read"), "", "", apiVia())
	res := h.Grant(grantOps, "grant", toolReq("orch", "docs", "read"), d.Digest, d.InstalledHash, apiVia())
	if res.Outcome != apiclient.GrantInstalled || res.ConfigHash == "" || res.ConfigHash == hs || res.Head == nil {
		t.Fatalf("%+v", res)
	}
	if readPointer(t, ctl) != res.ConfigHash {
		t.Fatal("the pointer must name the install")
	}
	if got := installedAgentFile(t, ctl, "orch"); !strings.Contains(got, "read") {
		t.Fatalf("the installed agent file must carry the edit:\n%s", got)
	}
	ev := controlEvents(t, ctl)
	n := len(ev)
	inst, grant := ev[n-2], ev[n-1]
	if inst.Action != "apply" || inst.Outcome != "success" || inst.ConfigHash != res.ConfigHash || inst.Origin == nil || inst.Origin.Via != "api" {
		t.Fatalf("install record: %+v", inst)
	}
	if grant.Action != "grant" || grant.Outcome != "success" || grant.Agent != "orch" || grant.Origin == nil || grant.Origin.Via != "api" || grant.Grant == nil || !grant.Grant.Widened || "sha256:"+grant.Grant.AcceptSHA256 != d.Digest {
		t.Fatalf("grant record must carry the consented digest: %+v", grant)
	}
	if res.Head.Count != grant.Seq {
		t.Fatalf("the result head must be the grant record's: head %d, grant seq %d", res.Head.Count, grant.Seq)
	}
	// The committed edit again is a no-op, and the stale digest is not a way in.
	if again := h.Grant(grantOps, "grant", toolReq("orch", "docs", "read"), "", "", apiVia()); again.Outcome != apiclient.GrantNoop {
		t.Fatalf("%+v", again)
	}
}

func TestGrantRevokeCommitRecordsNoDigest(t *testing.T) {
	h, ctl, _ := grantHost(t, "", "")
	req := apiclient.GrantRequest{Kind: "tool", Agent: "orch", Resource: "docs"}
	d := h.Grant(grantOps, "revoke", req, "", "", apiVia())
	if d.Outcome != apiclient.GrantDisclosure || d.Change.Effect != "narrowed" {
		t.Fatalf("%+v", d)
	}
	res := h.Grant(grantOps, "revoke", req, d.Digest, d.InstalledHash, apiVia())
	if res.Outcome != apiclient.GrantInstalled {
		t.Fatalf("%+v", res)
	}
	ev := controlEvents(t, ctl)
	last := ev[len(ev)-1]
	if last.Action != "revoke" || last.Outcome != "success" || last.Grant == nil || last.Grant.Widened || last.Grant.AcceptSHA256 != "" {
		t.Fatalf("%+v", last)
	}
	if strings.Contains(installedAgentFile(t, ctl, "orch"), "docs") {
		t.Fatal("the revoked grant must be gone from the installed agent")
	}
}

// A role without the verb op, and a role without apply, are each refused in
// BOTH phases; only the commit phase records, and a disclose never shows such
// a caller the before/after.
func TestGrantAuthzRequiresVerbAndApplyBothPhases(t *testing.T) {
	h, ctl, _ := grantHost(t, "", "")
	// Add roles by re-applying: grant-only (no apply), apply-only (no grant).
	bundle, err := config.SnapshotBundle(installedStore(ctl), readPointer(t, ctl))
	if err != nil {
		t.Fatal(err)
	}
	bundle["roles/granter.yaml"] = []byte("name: granter\nworkflows: [main]\nallowed_groups: [granters]\ncontrol: [grant, revoke]\n")
	bundle["roles/applier.yaml"] = []byte("name: applier\nworkflows: [main]\nallowed_groups: [appliers]\ncontrol: [apply]\n")
	if r := h.Apply(grantOps, bundle, apiclient.Precondition{ExpectInstalled: readPointer(t, ctl)}, apiVia()); r.Status != apiclient.ApplyInstalled {
		t.Fatalf("%+v", r)
	}
	granter := identity.Invoker{Subject: "g@example.com", Issuer: "https://idp.test", Method: "oidc", Groups: []string{"granters"}}
	applier := identity.Invoker{Subject: "a@example.com", Issuer: "https://idp.test", Method: "oidc", Groups: []string{"appliers"}}
	for name, inv := range map[string]identity.Invoker{"grant-only": granter, "apply-only": applier} {
		hs := readPointer(t, ctl)
		before := len(controlEvents(t, ctl))
		d := h.Grant(inv, "grant", toolReq("orch", "docs", "read"), "", "", apiVia())
		if d.Outcome != apiclient.GrantRefused || d.Reason != control.CodeNotAuthorized || d.Change != nil || d.Before != "" || d.After != "" || d.Digest != "" || d.Head != nil {
			t.Fatalf("%s disclose: %+v", name, d)
		}
		if len(controlEvents(t, ctl)) != before {
			t.Fatalf("%s: a refused disclose records nothing", name)
		}
		c := h.Grant(inv, "grant", toolReq("orch", "docs", "read"), "sha256:"+strings.Repeat("a", 64), hs, apiVia())
		if c.Outcome != apiclient.GrantRefused || c.Reason != control.CodeNotAuthorized || c.Head == nil {
			t.Fatalf("%s commit: %+v", name, c)
		}
		ev := controlEvents(t, ctl)
		if len(ev) != before+1 {
			t.Fatalf("%s: exactly one record expected", name)
		}
		if r := ev[len(ev)-1]; r.Action != "grant" || r.Outcome != "refused" || r.Reason == nil || r.Reason.Code != control.CodeNotAuthorized || r.Origin == nil || r.Origin.Via != "api" || r.Grant != nil {
			t.Fatalf("%s: %+v", name, r)
		}
		if readPointer(t, ctl) != hs {
			t.Fatalf("%s: nothing installs", name)
		}
	}
}

func TestGrantIfMatchMismatchIsPreconditionFailed(t *testing.T) {
	h, ctl, _ := grantHost(t, "", "")
	hs := readPointer(t, ctl)
	d := h.Grant(grantOps, "grant", toolReq("orch", "docs", "read"), "", "", apiVia())
	before := len(controlEvents(t, ctl))
	res := h.Grant(grantOps, "grant", toolReq("orch", "docs", "read"), d.Digest, "sha256:"+strings.Repeat("0", 64), apiVia())
	if res.Outcome != apiclient.GrantPreconditionFailed || res.CurrentHash != hs || res.Head != nil {
		t.Fatalf("%+v", res)
	}
	if len(controlEvents(t, ctl)) != before || readPointer(t, ctl) != hs {
		t.Fatal("a moved hash records and installs nothing")
	}
}

// The submitted digest is the operator's consent: it must equal the digest
// just recomputed. A different one is declined, recorded, and installs nothing.
func TestGrantAcceptDigestMismatchRefusedAndRecorded(t *testing.T) {
	h, ctl, _ := grantHost(t, "", "")
	hs := readPointer(t, ctl)
	before := len(controlEvents(t, ctl))
	wrong := "sha256:" + strings.Repeat("b", 64)
	res := h.Grant(grantOps, "grant", toolReq("orch", "docs", "read"), wrong, hs, apiVia())
	if res.Outcome != apiclient.GrantRefused || res.Reason != control.CodeConsentDeclined || res.Head == nil {
		t.Fatalf("%+v", res)
	}
	ev := controlEvents(t, ctl)
	if len(ev) != before+1 || ev[len(ev)-1].Action != "grant" || ev[len(ev)-1].Outcome != "refused" || ev[len(ev)-1].Reason.Code != control.CodeConsentDeclined {
		t.Fatalf("%+v", ev[len(ev)-1])
	}
	if readPointer(t, ctl) != hs {
		t.Fatal("nothing installs")
	}
}

func TestGrantMalformedCommitSignalsAreBadRequests(t *testing.T) {
	h, ctl, _ := grantHost(t, "", "")
	hs := readPointer(t, ctl)
	good := "sha256:" + strings.Repeat("a", 64)
	for name, c := range map[string][2]string{
		"accept without if-match": {good, ""},
		"if-match without accept": {"", hs},
		"malformed accept":        {"sha256:xyz", hs},
	} {
		if res := h.Grant(grantOps, "grant", toolReq("orch", "docs", "read"), c[0], c[1], apiVia()); res.Outcome != apiclient.GrantBadRequest {
			t.Fatalf("%s: %+v", name, res)
		}
	}
	if res := h.Grant(grantOps, "grant", apiclient.GrantRequest{Kind: "tool", Agent: "orch"}, "", "", apiVia()); res.Outcome != apiclient.GrantBadRequest {
		t.Fatalf("a request that fails the core's own validation is a bad request: %+v", res)
	}
	if res := h.Grant(grantOps, "frob", toolReq("orch", "docs"), "", "", apiVia()); res.Outcome != apiclient.GrantBadRequest {
		t.Fatalf("%+v", res)
	}
}

// A refusal of the edit itself (here an agent that is not installed) is a
// reason code with path-free text, in both phases.
func TestGrantEditRefusalIsPathFree(t *testing.T) {
	h, ctl, _ := grantHost(t, "", "")
	hs := readPointer(t, ctl)
	res := h.Grant(grantOps, "grant", toolReq("ghost", "docs", "read"), "", "", apiVia())
	if res.Outcome != apiclient.GrantRefused || res.Reason != string(reasonUnknownAgent) {
		t.Fatalf("%+v", res)
	}
	// A candidate that would not validate: wiki is fine, an unknown model is not.
	res = h.Grant(grantOps, "grant", apiclient.GrantRequest{Kind: "model", Agent: "orch", Model: "nope"}, "", "", apiVia())
	if res.Outcome != apiclient.GrantRefused || res.Reason != string(reasonModelUndefined) {
		t.Fatalf("%+v", res)
	}
	for _, r := range []apiclient.GrantResult{res} {
		if strings.Contains(r.Message, os.TempDir()) || strings.Contains(r.Message, filepath.Dir(ctl)) || strings.Contains(r.Message, ".staging") {
			t.Fatalf("a refusal must name no path: %q", r.Message)
		}
	}
	// Commit phase records the refusal.
	before := len(controlEvents(t, ctl))
	c := h.Grant(grantOps, "grant", toolReq("ghost", "docs", "read"), "sha256:"+strings.Repeat("a", 64), hs, apiVia())
	if c.Outcome != apiclient.GrantRefused || c.Head == nil || len(controlEvents(t, ctl)) != before+1 {
		t.Fatalf("%+v", c)
	}
}

// A stray in an UNRELATED installed file (here an agent file the strict
// loader refuses but the lenient installed read accepts) is refused at
// DISCLOSE, path-free, with nothing installed and no apply record.
func TestGrantStrayInInstalledConfigRefusedAtDisclose(t *testing.T) {
	h, ctl, _ := grantHost(t, "", "")
	// Install a snapshot with a second YAML document in an unrelated agent
	// through the lenient path: write it straight into a new snapshot dir.
	bundle, err := config.SnapshotBundle(installedStore(ctl), readPointer(t, ctl))
	if err != nil {
		t.Fatal(err)
	}
	bundle["agents/other.yaml"] = []byte("name: other\nendpoint: http://localhost:9\nmodel: fast\n---\nname: second\n")
	if r := h.Apply(grantOps, bundle, apiclient.Precondition{ExpectInstalled: readPointer(t, ctl)}, apiVia()); r.Status == apiclient.ApplyInstalled {
		// The strict stage admits nothing of the kind; if this loader ever
		// admits it, the test premise is gone.
		t.Skip("apply admits the stray; premise gone")
	}
	// Plant it by hand as a pre-upgrade snapshot would hold it: rewrite the
	// installed snapshot and its pointer to the new content hash.
	hash, err := config.HashFiles(bundle)
	if err != nil {
		t.Fatal(err)
	}
	temp, err := config.StageFiles(installedStore(ctl), bundle)
	if err != nil {
		t.Fatal(err)
	}
	if err := config.CommitSnapshot(installedStore(ctl), temp, hash); err != nil {
		t.Fatal(err)
	}
	// The ledger must vouch for it: record it as an install.
	if _, err := control.Append(ctl, control.Event{Action: "apply", Outcome: "success", Invoker: grantOps, Witness: control.CaptureWitness(), ConfigHash: hash}); err != nil {
		t.Fatal(err)
	}
	before := len(controlEvents(t, ctl))
	res := h.Grant(grantOps, "grant", toolReq("orch", "docs", "read"), "", "", apiVia())
	if res.Outcome != apiclient.GrantRefused || res.Reason != reasonInstalledInvalid || res.Message != msgInstalledInvalid {
		t.Fatalf("%+v", res)
	}
	for _, e := range res.Errors {
		if strings.Contains(e, ".staging") || strings.Contains(e, filepath.Dir(ctl)) {
			t.Fatalf("errors must be path-free: %q", e)
		}
	}
	if len(controlEvents(t, ctl)) != before || readPointer(t, ctl) != hash {
		t.Fatal("a refused disclose records and installs nothing")
	}
}

// B1: while an agent is disabled by the kill switch the installed config
// carries a disabled-agent-ref; an edit over the door is judged on what it
// introduces, so it is disclosed AND committed, and the agent stays disabled.
func TestGrantToleratesBaselineDisabledAgentRef(t *testing.T) {
	h, ctl, _ := grantHost(t, "control: [apply, grant, revoke, disable]", "")
	cfg := t.TempDir()
	b, err := config.SnapshotBundle(installedStore(ctl), readPointer(t, ctl))
	if err != nil {
		t.Fatal(err)
	}
	if err := config.WriteBundle(filepath.Join(cfg, "c"), b); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if code := cmdRegistry([]string{"disable", "orch", "--config", filepath.Join(cfg, "c"), "--control-log", ctl, "--as", "ops-user", "--groups", "ops"}, &out); code != 0 {
		t.Fatalf("disable: %d\n%s", code, out.String())
	}
	hs := readPointer(t, ctl)
	d := h.Grant(grantOps, "grant", toolReq("orch", "docs", "read"), "", "", apiVia())
	if d.Outcome != apiclient.GrantDisclosure {
		t.Fatalf("a baseline disabled-agent-ref must not block the disclose: %+v", d)
	}
	res := h.Grant(grantOps, "grant", toolReq("orch", "docs", "read"), d.Digest, hs, apiVia())
	if res.Outcome != apiclient.GrantInstalled {
		t.Fatalf("%+v", res)
	}
	got := installedAgentFile(t, ctl, "orch")
	if !strings.Contains(got, "enabled: false") {
		t.Fatalf("the agent must stay disabled:\n%s", got)
	}
}

// A companion-append failure after the install is its own outcome, never a
// clean success, and the cause is logged, not returned.
func TestGrantCompanionFailureIsDistinct(t *testing.T) {
	h, ctl, logs := grantHost(t, "", "")
	hs := readPointer(t, ctl)
	d := h.Grant(grantOps, "grant", toolReq("orch", "docs", "read"), "", "", apiVia())
	old := applyCompanionAppend
	applyCompanionAppend = func(string, control.Event) (ledger.Head, error) { return ledger.Head{}, os.ErrPermission }
	defer func() { applyCompanionAppend = old }()
	res := h.Grant(grantOps, "grant", toolReq("orch", "docs", "read"), d.Digest, hs, apiVia())
	if res.Outcome != apiclient.GrantInstalledNotRecorded || res.ConfigHash == "" || readPointer(t, ctl) != res.ConfigHash {
		t.Fatalf("%+v", res)
	}
	if strings.Contains(res.Message, "permission") || !strings.Contains(logs.String(), "permission") {
		t.Fatalf("cause must be logged, not returned: %q / %s", res.Message, logs.String())
	}
}
