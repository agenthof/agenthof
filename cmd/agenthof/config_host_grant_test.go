package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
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
	"github.com/agenthof/agenthof/internal/origin"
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
	if grant.Invoker.Subject != grantOps.Subject || inst.Invoker.Subject != grantOps.Subject || grant.Action != "grant" || grant.Outcome != "success" || grant.Agent != "orch" || grant.Origin == nil || grant.Origin.Via != "api" || grant.Grant == nil || !grant.Grant.Widened || "sha256:"+grant.Grant.AcceptSHA256 != d.Digest {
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
// BOTH phases, each recorded, and a disclose never shows such a caller the
// before/after.
func TestGrantAuthzRequiresVerbAndApplyBothPhases(t *testing.T) {
	h, ctl, _ := grantHost(t, "", "")
	// Add roles by re-applying: grant-only (no apply), apply-only (no grant).
	bundle, err := config.SnapshotBundle(installedStore(ctl), readPointer(t, ctl))
	if err != nil {
		t.Fatal(err)
	}
	bundle["roles/granter.yaml"] = []byte("name: granter\nworkflows: [main]\nallowed_groups: [granters]\ncontrol: [grant, revoke]\n")
	bundle["roles/revoker.yaml"] = []byte("name: revoker\nworkflows: [main]\nallowed_groups: [revokers]\ncontrol: [apply, revoke]\n")
	bundle["roles/applier.yaml"] = []byte("name: applier\nworkflows: [main]\nallowed_groups: [appliers]\ncontrol: [apply]\n")
	if r := h.Apply(grantOps, bundle, apiclient.Precondition{ExpectInstalled: readPointer(t, ctl)}, apiVia()); r.Status != apiclient.ApplyInstalled {
		t.Fatalf("%+v", r)
	}
	granter := identity.Invoker{Subject: "g@example.com", Issuer: "https://idp.test", Method: "oidc", Groups: []string{"granters"}}
	applier := identity.Invoker{Subject: "a@example.com", Issuer: "https://idp.test", Method: "oidc", Groups: []string{"appliers"}}
	revoker := identity.Invoker{Subject: "r@example.com", Issuer: "https://idp.test", Method: "oidc", Groups: []string{"revokers"}}
	for name, inv := range map[string]identity.Invoker{"grant-only": granter, "apply-only": applier, "revoke-only": revoker} {
		hs := readPointer(t, ctl)
		before := len(controlEvents(t, ctl))
		d := h.Grant(inv, "grant", toolReq("orch", "docs", "read"), "", "", apiVia())
		if d.Outcome != apiclient.GrantRefused || d.Reason != control.CodeNotAuthorized || d.Change != nil || d.Before != "" || d.After != "" || d.Digest != "" {
			t.Fatalf("%s disclose: %+v", name, d)
		}
		if ev := controlEvents(t, ctl); len(ev) != before+1 || ev[len(ev)-1].Outcome != "refused" || ev[len(ev)-1].Reason.Code != control.CodeNotAuthorized || ev[len(ev)-1].Invoker.Subject != inv.Subject {
			t.Fatalf("%s: a refused disclose is recorded too (no untraced probing): %+v", name, ev[len(ev)-1])
		}
		before++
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
	before := len(controlEvents(t, ctl))
	for name, r := range map[string]apiclient.GrantRequest{
		"empty agent":  toolReq("", "docs"),
		"unknown kind": {Kind: "frob", Agent: "orch"},
		"empty kind":   {Agent: "orch"},
	} {
		for _, inv := range []identity.Invoker{grantOps, {Subject: "x@example.com", Issuer: "https://idp.test", Method: "oidc"}} {
			if res := h.Grant(inv, "grant", r, "", "", apiVia()); res.Outcome != apiclient.GrantBadRequest {
				t.Fatalf("%s: %+v", name, res)
			}
		}
	}
	if len(controlEvents(t, ctl)) != before {
		t.Fatal("a malformed request records nothing")
	}
	if res := h.Grant(grantOps, "frob", toolReq("orch", "docs"), "", "", apiVia()); res.Outcome != apiclient.GrantBadRequest {
		t.Fatalf("%+v", res)
	}
}

// Edit refusals (the 422 class) carry their fine-grained code on the wire,
// are path-free, and are NEVER recorded, in either phase.
func TestGrantEditRefusalIsPathFreeAndUnrecorded(t *testing.T) {
	h, ctl, _ := grantHost(t, "", "")
	hs := readPointer(t, ctl)
	before := len(controlEvents(t, ctl))
	noPath := func(r apiclient.GrantResult) {
		t.Helper()
		for _, m := range append([]string{r.Message}, r.Errors...) {
			if strings.Contains(m, os.TempDir()) || strings.Contains(m, filepath.Dir(ctl)) || strings.Contains(m, ".staging") {
				t.Fatalf("a refusal must name no path: %q", m)
			}
		}
	}
	cases := map[string]struct {
		req  apiclient.GrantRequest
		want grantReasonCode
	}{
		"unknown agent":     {toolReq("ghost", "docs", "read"), reasonUnknownAgent},
		"undefined model":   {apiclient.GrantRequest{Kind: "model", Agent: "orch", Model: "nope"}, reasonModelUndefined},
		"candidate invalid": {toolReq("orch", "nosuchresource", "x"), reasonCandidateInvalid},
	}
	for name, c := range cases {
		for _, phase := range []string{"disclose", "commit"} {
			accept, ifm := "", ""
			if phase == "commit" {
				accept, ifm = "sha256:"+strings.Repeat("a", 64), hs
			}
			r := h.Grant(grantOps, "grant", c.req, accept, ifm, apiVia())
			if r.Outcome != apiclient.GrantRefused || r.Reason != string(c.want) || r.Head != nil {
				t.Fatalf("%s/%s: %+v", name, phase, r)
			}
			noPath(r)
		}
	}
	if len(controlEvents(t, ctl)) != before {
		t.Fatal("edit refusals must never be recorded")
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
		t.Fatal("test premise: apply must reject the stray")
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
	cres := h.Grant(grantOps, "grant", toolReq("orch", "docs", "read"), "sha256:"+strings.Repeat("a", 64), hash, apiVia())
	if cres.Outcome != apiclient.GrantRefused || cres.Reason != reasonInstalledInvalid {
		t.Fatalf("commit phase: %+v", cres)
	}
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

// While an agent is disabled by the kill switch the installed config
// references a disabled agent; that is not a validation finding, so an edit
// over the door is disclosed AND committed, the agent stays disabled, and the
// host logs the paused-workflow warning so an older client is not left silent.
func TestGrantWithDisabledAgentRef(t *testing.T) {
	h, ctl, logs := grantHost(t, "control: [apply, grant, revoke, disable]", "")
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
	// Non-vacuity: the installed config really does reference the disabled agent,
	// so the test cannot pass for the wrong reason.
	inst, _, _, instErrs := config.LoadInstalled(installedStore(ctl))
	if len(instErrs) > 0 {
		t.Fatalf("load installed: %v", instErrs)
	}
	if got := config.WorkflowDisabledAgents(inst, "main"); len(got) == 0 {
		t.Fatalf("precondition: workflow main must reference the disabled orch, got %v", got)
	}
	d := h.Grant(grantOps, "grant", toolReq("orch", "docs", "read"), "", "", apiVia())
	if d.Outcome != apiclient.GrantDisclosure {
		t.Fatalf("a disabled-agent reference must not block the disclose: %+v", d)
	}
	res := h.Grant(grantOps, "grant", toolReq("orch", "docs", "read"), d.Digest, hs, apiVia())
	if res.Outcome != apiclient.GrantInstalled {
		t.Fatalf("%+v", res)
	}
	got := installedAgentFile(t, ctl, "orch")
	if !strings.Contains(got, "enabled: false") {
		t.Fatalf("the agent must stay disabled:\n%s", got)
	}
	// The host logs the paused-workflow warning for the committed apply, so an
	// older client that ignores the wire field is not left silent.
	if l := logs.String(); !strings.Contains(l, "paused") || !strings.Contains(l, "main") {
		t.Fatalf("host must log the paused-workflow warning:\n%s", l)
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

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// The committed install is exactly the installed snapshot with the one agent
// file replaced by the bytes the accepted digest names.
func TestGrantCommitBindsDigestAndKeepsEverythingElse(t *testing.T) {
	h, ctl, _ := grantHost(t, "", "")
	oldHash := readPointer(t, ctl)
	old, err := config.SnapshotBundle(installedStore(ctl), oldHash)
	if err != nil {
		t.Fatal(err)
	}
	d := h.Grant(grantOps, "grant", toolReq("orch", "docs", "read"), "", "", apiVia())
	res := h.Grant(grantOps, "grant", toolReq("orch", "docs", "read"), d.Digest, d.InstalledHash, apiVia())
	if res.Outcome != apiclient.GrantInstalled {
		t.Fatalf("%+v", res)
	}
	now, err := config.SnapshotBundle(installedStore(ctl), res.ConfigHash)
	if err != nil {
		t.Fatal(err)
	}
	if len(now) != len(old) {
		t.Fatalf("key set changed: %d -> %d", len(old), len(now))
	}
	for k, v := range old {
		got, ok := now[k]
		if !ok {
			t.Fatalf("file %s vanished", k)
		}
		if k == "agents/orch.yaml" {
			if "sha256:"+sha256Hex(got) != d.Digest {
				t.Fatalf("the installed agent file must hash as the accepted digest")
			}
			continue
		}
		if !bytes.Equal(got, v) {
			t.Fatalf("%s changed", k)
		}
	}
}

// The digest disclosed for one request is no consent for another.
func TestGrantCrossRequestDigestRefused(t *testing.T) {
	h, ctl, _ := grantHost(t, "", "")
	hs := readPointer(t, ctl)
	a := h.Grant(grantOps, "grant", toolReq("orch", "docs", "read"), "", "", apiVia())
	res := h.Grant(grantOps, "grant", toolReq("orch", "wiki", "find"), a.Digest, hs, apiVia())
	if res.Outcome != apiclient.GrantRefused || res.Reason != control.CodeConsentDeclined || readPointer(t, ctl) != hs {
		t.Fatalf("%+v", res)
	}
}

func TestGrantRevokeWrongDigestRefused(t *testing.T) {
	h, ctl, _ := grantHost(t, "", "")
	hs := readPointer(t, ctl)
	req := apiclient.GrantRequest{Kind: "tool", Agent: "orch", Resource: "docs"}
	res := h.Grant(grantOps, "revoke", req, "sha256:"+strings.Repeat("c", 64), hs, apiVia())
	if res.Outcome != apiclient.GrantRefused || res.Reason != control.CodeConsentDeclined || readPointer(t, ctl) != hs {
		t.Fatalf("%+v", res)
	}
}

// The compare-and-swap on Hs is the guard: an install landing between the
// snapshot read and the apply must yield precondition_failed with nothing
// installed over it. Removing ExpectInstalled makes this test fail.
func TestGrantInstallLandingBeforeApplyIsPreconditionFailed(t *testing.T) {
	h, ctl, _ := grantHost(t, "", "")
	hs := readPointer(t, ctl)
	d := h.Grant(grantOps, "grant", toolReq("orch", "docs", "read"), "", "", apiVia())
	var landed string
	grantBeforeApply = func() {
		b, err := config.SnapshotBundle(installedStore(ctl), hs)
		if err != nil {
			t.Fatal(err)
		}
		b["agents/orch.yaml"] = append(b["agents/orch.yaml"], []byte("description: raced\n")...)
		r := h.Apply(grantOps, b, apiclient.Precondition{ExpectInstalled: hs}, apiVia())
		if r.Status != apiclient.ApplyInstalled {
			t.Fatalf("racing install: %+v", r)
		}
		landed = r.ConfigHash
	}
	defer func() { grantBeforeApply = nil }()
	res := h.Grant(grantOps, "grant", toolReq("orch", "docs", "read"), d.Digest, hs, apiVia())
	if res.Outcome != apiclient.GrantPreconditionFailed || res.CurrentHash != landed || readPointer(t, ctl) != landed {
		t.Fatalf("%+v (landed %s)", res, landed)
	}
	ev := controlEvents(t, ctl)
	if last := ev[len(ev)-1]; last.Action == "grant" {
		t.Fatalf("no grant record may follow a failed install: %+v", last)
	}
}

// A refusal that cannot be recorded is a server error, not a quiet refusal.
func TestGrantUnrecordableRefusalIsServerError(t *testing.T) {
	h, ctl, _ := grantHost(t, "", "")
	old := registryGrantAppend
	registryGrantAppend = func(string, control.Event) (ledger.Head, error) { return ledger.Head{}, os.ErrPermission }
	defer func() { registryGrantAppend = old }()
	nobody := identity.Invoker{Subject: "x@example.com", Issuer: "https://idp.test", Method: "oidc"}
	before := len(controlEvents(t, ctl))
	res := h.Grant(nobody, "grant", toolReq("orch", "docs", "read"), "", "", apiVia())
	if res.Outcome != apiclient.GrantError || res.Message != apiclient.ReasonNotRecorded || len(controlEvents(t, ctl)) != before {
		t.Fatalf("%+v", res)
	}
}

// A caller with no rights can put any agent string on the wire; where a
// refusal records it, it lands cleaned and bounded, never raw.
func TestGrantRecordedRefusalCleansTheAgent(t *testing.T) {
	_, ctl, _ := grantHost(t, "", "")
	h := &configHost{controlLog: ctl, logger: obs.New(&bytes.Buffer{}, slog.LevelDebug, obs.FormatText)}
	nobody := identity.Invoker{Subject: "x@example.com", Issuer: "https://idp.test", Method: "oidc"}
	for name, c := range map[string]struct{ raw, want string }{
		"escape":   {"or\x1b[2Jch", "or[2Jch"},
		"bidi":     {"or\u202ech", "orch"},
		"overlong": {strings.Repeat("a", 5000), ""},
	} {
		before := len(controlEvents(t, ctl))
		res := h.Grant(nobody, "grant", toolReq(c.raw, "docs", "read"), "", "", apiVia())
		if res.Outcome != apiclient.GrantRefused || res.Reason != control.CodeNotAuthorized {
			t.Fatalf("%s: %+v", name, res)
		}
		ev := controlEvents(t, ctl)
		if len(ev) != before+1 {
			t.Fatalf("%s: the authz refusal is recorded", name)
		}
		got := ev[len(ev)-1].Agent
		if got != origin.Clean(c.raw) || strings.ContainsAny(got, "\x1b\u202e") || len(got) > 800 {
			t.Fatalf("%s: stored agent must be clean and bounded, got %q", name, got)
		}
		if c.want != "" && got != c.want {
			t.Fatalf("%s: got %q want %q", name, got, c.want)
		}
	}
}

// A validly installed agent with an unusual name (long, non-ASCII) is fully
// editable over the door, as it is natively.
func TestGrantUnusualValidAgentNameDiscloses(t *testing.T) {
	name := "orch-" + strings.Repeat("é", 40) // > 64 bytes, non-ASCII
	h, ctl, _ := grantHost(t, "", "")
	b, err := config.SnapshotBundle(installedStore(ctl), readPointer(t, ctl))
	if err != nil {
		t.Fatal(err)
	}
	b["agents/orch.yaml"] = []byte("name: " + name + "\nendpoint: http://localhost:9\nmodel: fast\ntools:\n  - {resource: docs, tools: [search], mode: read-only}\n")
	b["workflows/main.yaml"] = []byte("name: main\nsteps:\n  - {name: s, agent: " + name + "}\n")
	if r := h.Apply(grantOps, b, apiclient.Precondition{ExpectInstalled: readPointer(t, ctl)}, apiVia()); r.Status != apiclient.ApplyInstalled {
		t.Fatalf("%+v", r)
	}
	d := h.Grant(grantOps, "grant", toolReq(name, "docs", "read"), "", "", apiVia())
	if d.Outcome != apiclient.GrantDisclosure {
		t.Fatalf("%+v", d)
	}
	res := h.Grant(grantOps, "grant", toolReq(name, "docs", "read"), d.Digest, d.InstalledHash, apiVia())
	if res.Outcome != apiclient.GrantInstalled {
		t.Fatalf("%+v", res)
	}
}

// A refusal that names the agent file reports the bundle-relative key, never
// a temp or staging path.
func TestGrantSourceFileReasonIsBundleRelative(t *testing.T) {
	yaml := "name: orch\nendpoint: http://localhost:9\nmodel: &m fast\ninstruction: *m\ntools:\n  - {resource: docs, tools: [search], mode: read-only}\n"
	h, _, _ := grantHost(t, "", yaml)
	res := h.Grant(grantOps, "grant", apiclient.GrantRequest{Kind: "model", Agent: "orch", Model: "slow"}, "", "", apiVia())
	if res.Outcome != apiclient.GrantRefused || (res.Reason != string(reasonOtherFieldChange) && res.Reason != string(reasonDanglingAlias)) {
		t.Fatalf("%+v", res)
	}
	if !strings.Contains(res.Message, "agents/orch.yaml") {
		t.Fatalf("the reason must name the bundle-relative file: %q", res.Message)
	}
	for _, m := range append([]string{res.Message}, res.Errors...) {
		if strings.Contains(m, os.TempDir()) || strings.Contains(m, ".staging") || strings.Contains(m, "/private/") {
			t.Fatalf("no temp or staging path: %q", m)
		}
	}
}

// Every config-free problem, driven through the real host, answers in wire
// vocabulary: never a CLI flag, never a usage line.
func TestGrantWireProblemsSpeakWireVocabulary(t *testing.T) {
	h, _, _ := grantHost(t, "", "")
	ro, rw := "read-only", "read-write"
	bad := "bogus"
	long := strings.Repeat("x", control.MaxEnrollArgLen+1)
	manyArgs := make([]string, control.MaxEnrollCommand+1)
	for i := range manyArgs {
		manyArgs[i] = "a"
	}
	cases := []struct {
		name string
		verb string
		req  apiclient.GrantRequest
	}{
		{"tool needs resource", "grant", apiclient.GrantRequest{Kind: "tool", Agent: "orch"}},
		{"tool name", "grant", apiclient.GrantRequest{Kind: "tool", Agent: "orch", Resource: "docs", Tools: []string{"a b"}}},
		{"mode invalid", "grant", apiclient.GrantRequest{Kind: "tool", Agent: "orch", Resource: "docs", Mode: &bad}},
		{"revoke write mode", "revoke", apiclient.GrantRequest{Kind: "tool", Agent: "orch", Resource: "docs", Mode: &rw}},
		{"revoke mode narrows only", "revoke", apiclient.GrantRequest{Kind: "tool", Agent: "orch", Resource: "docs", Mode: &bad}},
		{"revoke mode and tools", "revoke", apiclient.GrantRequest{Kind: "tool", Agent: "orch", Resource: "docs", Mode: &ro, Tools: []string{"read"}}},
		{"exec needs exe", "grant", apiclient.GrantRequest{Kind: "exec", Agent: "orch"}},
		{"exec exe not printable", "grant", apiclient.GrantRequest{Kind: "exec", Agent: "orch", ExecExe: "a\x1bb"}},
		{"exec exe too long", "grant", apiclient.GrantRequest{Kind: "exec", Agent: "orch", ExecExe: long}},
		{"exec too many args", "grant", apiclient.GrantRequest{Kind: "exec", Agent: "orch", ExecExe: "ls", ExecArgs: manyArgs}},
		{"exec arg not printable", "grant", apiclient.GrantRequest{Kind: "exec", Agent: "orch", ExecExe: "ls", ExecArgs: []string{"a\x1bb"}}},
		{"exec arg too long", "grant", apiclient.GrantRequest{Kind: "exec", Agent: "orch", ExecExe: "ls", ExecArgs: []string{long}}},
		{"spawn missing workflow", "grant", apiclient.GrantRequest{Kind: "spawn", Agent: "orch", SpawnRole: "r"}},
		{"spawn role slash", "grant", apiclient.GrantRequest{Kind: "spawn", Agent: "orch", SpawnRole: "r/x", SpawnWorkflow: "w"}},
		{"spawn workflow slash", "grant", apiclient.GrantRequest{Kind: "spawn", Agent: "orch", SpawnRole: "r", SpawnWorkflow: "w/x"}},
		{"spawn not printable", "grant", apiclient.GrantRequest{Kind: "spawn", Agent: "orch", SpawnRole: "r\x1b", SpawnWorkflow: "w"}},
		{"model grant empty", "grant", apiclient.GrantRequest{Kind: "model", Agent: "orch"}},
		{"embedding revoke value", "revoke", apiclient.GrantRequest{Kind: "embedding", Agent: "orch", Model: "fast"}},
	}
	for _, c := range cases {
		res := h.Grant(grantOps, c.verb, c.req, "", "", apiVia())
		if res.Outcome != apiclient.GrantBadRequest || res.Message == "" {
			t.Fatalf("%s: %+v", c.name, res)
		}
		if strings.Contains(res.Message, "--") || strings.Contains(res.Message, "usage:") || strings.Contains(res.Message, "registry ") {
			t.Fatalf("%s: CLI vocabulary on the wire: %q", c.name, res.Message)
		}
	}
	if got := wireGrantProblem(grantProblem{code: "unlisted"}); got != "invalid grant request" {
		t.Fatalf("default must be the generic message: %q", got)
	}
}

// The door's disclose judges a candidate with the same findings apply does
// (Build plus the no-apply floor): configFindings carries the floor, so a
// floor-lacking candidate is refused at disclose, not disclosed clean and
// rejected at commit. The validator choice (configFindings, not Build-alone) is pinned
// at the function level by TestGrantDisclose_StillCatchesApplyFloor; the door
// itself cannot reach a floor-lacking snapshot, because authorizing apply
// already requires a role that grants apply to a named group.
func TestConfigFindingsCarriesApplyFloor(t *testing.T) {
	noFloor := config.Config{Roles: []config.RoleDef{
		{Name: "ops", AllowedGroups: []string{"*"}, Workflows: []string{"w"}},
	}}
	var floor bool
	for _, e := range configFindings(noFloor) {
		if e.Code == "no-apply-floor" {
			floor = true
		}
	}
	if !floor {
		t.Fatal("configFindings must carry the floor")
	}
}
