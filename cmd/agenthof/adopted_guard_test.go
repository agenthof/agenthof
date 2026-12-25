package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agenthof/agenthof/internal/config"
	"github.com/agenthof/agenthof/internal/control"
	"github.com/agenthof/agenthof/internal/identity"
	"github.com/agenthof/agenthof/internal/sink/sinktest"
)

// dropSigningPair writes a local signing pair beside ctl by hand: the host
// the guards must protect from signing, whatever keys are on it.
func dropSigningPair(t *testing.T, ctl string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := config.EncodeSigningKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM, err := config.EncodeSigningPub(pub)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(signingKeyPath(ctl), keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(signingPubPath(ctl), pubPEM, 0o600); err != nil {
		t.Fatal(err)
	}
}

// hostFacts is what a refused writer must leave exactly as it found it.
type hostFacts struct {
	sig        []byte
	current    string
	installing int
}

func factsOf(t *testing.T, h adoptedHost, ctl string) hostFacts {
	t.Helper()
	n := 0
	for _, e := range controlEvents(t, ctl) {
		if control.Installing(e) {
			n++
		}
	}
	return hostFacts{sig: sigFileOf(t, ctl, h.Hash), current: readPointer(t, ctl), installing: n}
}

// assertUntouched: the control plane's .sig is byte-identical, the pointer has
// not moved, and no record that Installing accepts was appended.
func assertUntouched(t *testing.T, h adoptedHost, before hostFacts) {
	t.Helper()
	after := factsOf(t, h, h.Ctl)
	if !bytes.Equal(before.sig, after.sig) {
		t.Fatal("the control plane's signature file was rewritten")
	}
	if before.current != after.current {
		t.Fatalf("the installed pointer moved: %s -> %s", before.current, after.current)
	}
	if before.installing != after.installing {
		t.Fatalf("an installing record was appended: %d -> %d", before.installing, after.installing)
	}
}

func TestAdoptedLineageRefusesEveryWriter(t *testing.T) {
	const as = "dana@example.com"
	type row struct {
		name string
		// setup runs before the facts are taken.
		setup func(t *testing.T, h adoptedHost)
		run   func(t *testing.T, h adoptedHost, root string) (int, string)
		// action and outcome name the recorded refusal; "" means nothing is recorded.
		action  string
		outcome string
	}
	flip := func(verb string) func(*testing.T, adoptedHost, string) (int, string) {
		return func(t *testing.T, h adoptedHost, root string) (int, string) {
			var out bytes.Buffer
			code := cmdRegistry([]string{verb, "coder", "--config", root, "--control-log", h.Ctl, "--as", as, "--groups", "platform-eng"}, &out)
			return code, out.String()
		}
	}
	grant := func(verb string) func(*testing.T, adoptedHost, string) (int, string) {
		return func(t *testing.T, h adoptedHost, root string) (int, string) {
			var out bytes.Buffer
			code := cmdRegistryGrant(verb, []string{"coder", "--tool", "wiki", "--config", root, "--control-log", h.Ctl, "--as", as, "--groups", "platform-eng"}, &out)
			return code, out.String()
		}
	}
	rows := []row{
		{name: "apply", action: "apply", outcome: "refused", run: func(t *testing.T, h adoptedHost, root string) (int, string) {
			var out bytes.Buffer
			code := cmdApply([]string{"--config", root, "--control-log", h.Ctl, "--as", as, "--groups", "platform-eng"}, &out)
			return code, out.String()
		}},
		{name: "registry disable", action: "disable", outcome: "refused", run: flip("disable")},
		{name: "registry enable", action: "enable", outcome: "refused", run: flip("enable")},
		{name: "registry grant", action: "grant", outcome: "refused", run: grant("grant")},
		{name: "registry revoke", action: "revoke", outcome: "refused", run: grant("revoke")},
		{name: "enroll", action: "enroll", outcome: "refused", run: func(t *testing.T, h adoptedHost, root string) (int, string) {
			var o, e bytes.Buffer
			code := cmdEnroll([]string{filepath.Join(t.TempDir(), "card.json"), "--name", "triage", "--role", "software-engineer", "--config", root, "--control-log", h.Ctl, "--as", as, "--groups", "platform-eng"}, &o, &e)
			return code, o.String() + e.String()
		}},
		{name: "enroll mcp", action: "enroll_mcp", outcome: "refused", run: func(t *testing.T, h adoptedHost, root string) (int, string) {
			var o, e bytes.Buffer
			code := cmdEnrollMCP([]string{"drive", "--config", root, "--control-log", h.Ctl, "--as", as, "--groups", "platform-eng",
				"--socket", "/run/agenthof/m.sock", "--token-env", "MCP_TOKEN", "--command", "/opt/x", "--tools", "a"}, &o, &e)
			return code, o.String() + e.String()
		}},
		{name: "config vouch", action: "vouch", outcome: "refused", run: func(t *testing.T, h adoptedHost, root string) (int, string) {
			return vouchCode(t, h.Ctl)
		}},
		{name: "config sign", setup: func(t *testing.T, h adoptedHost) { dropSigningPair(t, h.Ctl) }, run: func(t *testing.T, h adoptedHost, root string) (int, string) {
			var out bytes.Buffer
			code := cmdConfigSign([]string{"--control-log", h.Ctl}, &out)
			return code, out.String()
		}},
		{name: "config keygen", run: func(t *testing.T, h adoptedHost, root string) (int, string) {
			var out bytes.Buffer
			code := cmdConfigKeygen([]string{"--control-log", h.Ctl}, &out)
			if _, err := os.Stat(signingKeyPath(h.Ctl)); err == nil {
				t.Fatal("keygen wrote a private key in an adopted lineage")
			}
			if _, err := os.Stat(signingPubPath(h.Ctl)); err == nil {
				t.Fatal("keygen wrote a public key in an adopted lineage")
			}
			return code, out.String()
		}},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			t.Setenv("AGENTHOF_TOKEN", "")
			t.Setenv("AGENTHOF_SERVER", "")
			t.Setenv("AGENTHOF_CONTROL_PLANE", "")
			h := adoptedRoot(t)
			root := pullSample(t)
			if r.setup != nil {
				r.setup(t, h)
			}
			before := factsOf(t, h, h.Ctl)
			ledgerBefore := ledgerBytes(t, h.Ctl)
			code, out := r.run(t, h, root)
			if code != 1 {
				t.Fatalf("exit %d\n%s", code, out)
			}
			if !strings.Contains(out, msgAdoptedLineage) {
				t.Fatalf("output lacks the refusal:\n%s", out)
			}
			if r.action == "" {
				if !bytes.Equal(ledgerBefore, ledgerBytes(t, h.Ctl)) {
					t.Fatal("an unrecorded refusal wrote the ledger")
				}
			} else {
				e := lastControlEvent(t, h.Ctl)
				if e.Action != r.action || e.Outcome != r.outcome || e.Reason == nil || e.Reason.Code != control.CodeConfigAdopted {
					t.Fatalf("recorded %+v", e)
				}
			}
			assertUntouched(t, h, before)
		})
	}
}

func TestApplyAdoptedRefusalPrecedesAuthorization(t *testing.T) {
	t.Setenv("AGENTHOF_TOKEN", "")
	h := adoptedRoot(t)
	root := pullSample(t)
	var out bytes.Buffer
	if code := cmdApply([]string{"--config", root, "--control-log", h.Ctl, "--as", "nobody@example.com", "--groups", "nobody"}, &out); code != 1 {
		t.Fatalf("exit %d\n%s", code, out.String())
	}
	e := lastControlEvent(t, h.Ctl)
	if e.Action != "apply" || e.Outcome != "refused" || e.Reason == nil || e.Reason.Code != control.CodeConfigAdopted {
		t.Fatalf("a caller the roles grant nothing must be refused as adopted, not unauthorized: %+v", e)
	}
}

func TestBuildSignatureRefusesInAnAdoptedLineage(t *testing.T) {
	t.Setenv("AGENTHOF_TOKEN", "")
	localApply := func(t *testing.T, h adoptedHost, hash string) {
		t.Helper()
		if _, err := control.Append(h.Ctl, control.Event{Action: "apply", Outcome: "success", Invoker: identity.Static("dana@example.com"), Witness: control.CaptureWitness(), ConfigHash: hash}); err != nil {
			t.Fatal(err)
		}
	}
	allRefuse := func(t *testing.T, h adoptedHost) {
		t.Helper()
		if _, err := buildSignature(h.Ctl); !errors.Is(err, errAdoptedLineage) {
			t.Fatalf("buildSignature: %v", err)
		}
		if _, err := signInstalled(h.Ctl); !errors.Is(err, errAdoptedLineage) {
			t.Fatalf("signInstalled: %v", err)
		}
		if _, _, err := signIfConfigured(h.Ctl); !errors.Is(err, errAdoptedLineage) {
			t.Fatalf("signIfConfigured: %v", err)
		}
	}

	t.Run("a local install of the same hash", func(t *testing.T) {
		h := adoptedRoot(t)
		dropSigningPair(t, h.Ctl)
		want := sigFileOf(t, h.Ctl, h.Hash)
		localApply(t, h, h.Hash)
		allRefuse(t, h)
		if !bytes.Equal(want, sigFileOf(t, h.Ctl, h.Hash)) {
			t.Fatal("the foreign signature was overwritten")
		}
	})

	t.Run("a local install of a different hash", func(t *testing.T) {
		h := adoptedRoot(t)
		dropSigningPair(t, h.Ctl)
		want := sigFileOf(t, h.Ctl, h.Hash)
		store := installedStore(h.Ctl)
		files, err := config.SnapshotBundle(store, h.Hash)
		if err != nil {
			t.Fatal(err)
		}
		files["gateway.yaml"] = append(files["gateway.yaml"], []byte("\n# local edit\n")...)
		second, err := config.HashFiles(files)
		if err != nil {
			t.Fatal(err)
		}
		temp, err := config.StageFiles(store, files)
		if err != nil {
			t.Fatal(err)
		}
		if err := config.CommitSnapshot(store, temp, second); err != nil {
			t.Fatal(err)
		}
		localApply(t, h, second)
		allRefuse(t, h)
		if !bytes.Equal(want, sigFileOf(t, h.Ctl, h.Hash)) {
			t.Fatal("the foreign signature was overwritten")
		}
		if sigFileOf(t, h.Ctl, second) != nil {
			t.Fatal("a signature was written for the locally authored hash")
		}
	})

	t.Run("no signing key is present", func(t *testing.T) {
		h := adoptedRoot(t)
		if _, err := buildSignature(h.Ctl); !errors.Is(err, errAdoptedLineage) {
			t.Fatalf("the refusal must precede every key read: %v", err)
		}
	})
}

func TestLeavingAdoptionEndsTheLineage(t *testing.T) {
	t.Setenv("AGENTHOF_TOKEN", "")
	h := adoptedRoot(t)
	root := pullSample(t)
	if err := os.Remove(filepath.Join(installedStore(h.Ctl), config.InstalledPointer)); err != nil {
		t.Fatal(err)
	}
	const as, groups = "dana@example.com", "platform-eng"
	var out bytes.Buffer
	if code := cmdRegistry([]string{"disable", "coder", "--config", root, "--control-log", h.Ctl, "--as", as, "--groups", groups}, &out); code != 0 || strings.Contains(out.String(), msgAdoptedLineage) {
		t.Fatalf("the Bootstrap flip is not refused: %d\n%s", code, out.String())
	}
	if _, installed, err := config.InstalledHash(installedStore(h.Ctl)); err != nil || installed {
		t.Fatalf("the Bootstrap flip installs nothing: %v %v", installed, err)
	}
	out.Reset()
	if code := cmdApply([]string{"--config", root, "--control-log", h.Ctl, "--as", as, "--groups", groups}, &out); code != 0 {
		t.Fatalf("apply as a Bootstrap apply: %d\n%s", code, out.String())
	}
	if e := lastControlEvent(t, h.Ctl); e.Action != "apply" || !e.Bootstrap {
		t.Fatalf("%+v", e)
	}
	if control.InAdoptedLineage(adoptRecords(t, h.Ctl)) {
		t.Fatal("a Bootstrap apply must end the adopted lineage")
	}
	out.Reset()
	if code := cmdRegistry([]string{"disable", "planner", "--config", root, "--control-log", h.Ctl, "--as", as, "--groups", groups}, &out); code != 0 {
		t.Fatalf("a later disable: %d\n%s", code, out.String())
	}
	dropSigningPair(t, h.Ctl)
	out.Reset()
	if code := cmdConfigSign([]string{"--control-log", h.Ctl}, &out); code != 0 || !strings.Contains(out.String(), "signed:") {
		t.Fatalf("config sign: %d\n%s", code, out.String())
	}
}

func TestConfigVouchRefusesAFirstAdoptionCrashGap(t *testing.T) {
	t.Setenv("AGENTHOF_TOKEN", "")
	cp, _ := adoptPlane(t)
	snapFile := writeSnapshotFile(t, planeSnapshot(t, cp))
	ctl := applied(t, writeSample(t))
	if err := os.WriteFile(verifyPubPath(ctl), mustRead(t, signingPubPath(cp)), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AGENTHOF_TEST_CRASH_AT", "adopt_after_sig_before_record")
	if code, out := adoptCode(t, ctl, snapFile); code != 1 {
		t.Fatalf("crash: exit %d\n%s", code, out)
	}
	t.Setenv("AGENTHOF_TEST_CRASH_AT", "")
	before := len(controlEvents(t, ctl))

	code, out := vouchCode(t, ctl)
	if code != 1 || !strings.Contains(out, "config adopt") || !strings.Contains(out, msgAdoptedLineage) {
		t.Fatalf("vouch: exit %d\n%s", code, out)
	}
	evs := controlEvents(t, ctl)
	if len(evs) != before+1 {
		t.Fatalf("exactly the refusal is recorded: %d -> %d", before, len(evs))
	}
	e := evs[len(evs)-1]
	if e.Action != "vouch" || e.Outcome != "refused" || e.Reason == nil || e.Reason.Code != control.CodeConfigAdopted || control.Installing(e) {
		t.Fatalf("%+v", e)
	}
	_, _, _, _, _, unverified := resolveRunConfig(ctl, "", verifyOnly)
	if unverified == nil || unverified.Kind != verifyNotOnRecord || !strings.HasSuffix(unverified.Detail, remedyAdopt) {
		t.Fatalf("the run must refuse with the adopt remedy: %+v", unverified)
	}
	if code, out := adoptCode(t, ctl, snapFile); code != 0 {
		t.Fatalf("heal: exit %d\n%s", code, out)
	}
	if _, reg, _, _, errs, unverified := resolveRunConfig(ctl, "", verifyOnly); reg == nil || len(errs) != 0 || unverified != nil {
		t.Fatalf("healed host must run: %v %v", errs, unverified)
	}
}

func TestNotOnRecordRemedyFitsTheRecordingCap(t *testing.T) {
	hash := "sha256:" + strings.Repeat("a", 64)
	r := (&verifyRefusal{Kind: verifyNotOnRecord, Detail: "last recorded install is " + hash + " (adopted); " + remedyAdopt}).Error()
	if len(r) > maxRecordedErrLen {
		t.Fatalf("adopted label: %d bytes exceeds %d", len(r), maxRecordedErrLen)
	}
	none := (&verifyRefusal{Kind: verifyNotOnRecord, Detail: "no install on record; " + remedyAdopt}).Error()
	if len(none) > maxRecordedErrLen {
		t.Fatalf("no-install form: %d bytes", len(none))
	}
}

func TestFreshLedgerGenesisAfterTheFileIsLostSelfPinned(t *testing.T) {
	t.Setenv("AGENTHOF_TOKEN", "")
	ctl, root, _ := pinnedRoot(t)
	oldID := controlLogID(t, ctl)
	if err := os.Remove(ctl); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if code := cmdApply([]string{"--config", root, "--control-log", ctl, "--as", "dana@example.com", "--groups", "platform-eng"}, &out); code != 1 || !strings.Contains(out.String(), "no install on record; "+remedyNotOnRecord) {
		t.Fatalf("%d\n%s", code, out.String())
	}
	if controlLogID(t, ctl) == oldID {
		t.Fatal("a re-created ledger has a fresh log_id")
	}
	code, vout := vouchCode(t, ctl)
	if code != 0 || !strings.Contains(vout, "signed: key_id") {
		t.Fatalf("a self-pinned host's own old signature must not read as foreign: %d\n%s", code, vout)
	}
	if err := os.Remove(verifyFloorPath(ctl)); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if _, _, _, _, errs, unverified := resolveRunConfig(ctl, "", verifyAndAdvance); len(errs) != 0 || unverified != nil {
		t.Fatalf("%v %+v", errs, unverified)
	}
}

func TestServeStartupHasNoSignHintWhenAdopted(t *testing.T) {
	t.Setenv("AGENTHOF_TOKEN", "")
	h := adoptedRoot(t)
	dropSigningPair(t, h.Ctl)
	if got := signingStartupWarning(h.Ctl); got != "" {
		t.Fatalf("an adopted host has nothing to sign: %q", got)
	}
}

// A first adoption of the very snapshot this host already installed locally,
// cut off after the .sig and before the record, leaves the plane's signature
// beside a local record: the pinned run must refuse, local signing must not
// repair it, and only a re-adopt (after the host's own key is gone) heals it.
func TestConfigAdoptCrashGapOverALocalInstallStaysClosed(t *testing.T) {
	cp, root := adoptPlane(t)
	snapFile := writeSnapshotFile(t, planeSnapshot(t, cp))
	ctl := filepath.Join(t.TempDir(), "control.jsonl")
	appliedAt(t, root, ctl)
	if err := os.WriteFile(verifyPubPath(ctl), mustRead(t, signingPubPath(cp)), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AGENTHOF_TEST_CRASH_AT", "adopt_after_sig_before_record")
	if code, out := adoptCode(t, ctl, snapFile); code != 1 {
		t.Fatalf("crash: exit %d\n%s", code, out)
	}
	t.Setenv("AGENTHOF_TEST_CRASH_AT", "")

	refused := func(stage string) {
		t.Helper()
		_, _, _, _, _, unverified := resolveRunConfig(ctl, "", verifyOnly)
		if unverified == nil || (unverified.Kind != verifyUnsigned && unverified.Kind != verifyUnknownKey) {
			t.Fatalf("%s: the pinned run must refuse as unsigned or unknown key: %+v", stage, unverified)
		}
	}
	refused("after the crash")

	keygenAt(t, ctl)
	if code, out := signCode(t, ctl); code != 0 {
		t.Fatalf("sign: exit %d\n%s", code, out)
	}
	refused("after local keygen and sign")

	if code, out := adoptCode(t, ctl, snapFile); code != 1 || !strings.Contains(out, "signing key is configured") {
		t.Fatalf("adopt with a key configured: exit %d\n%s", code, out)
	}
	for _, p := range []string{signingKeyPath(ctl), signingPubPath(ctl)} {
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
	if code, out := adoptCode(t, ctl, snapFile); code != 0 {
		t.Fatalf("heal: exit %d\n%s", code, out)
	}
	if _, reg, _, _, errs, unverified := resolveRunConfig(ctl, "", verifyOnly); reg == nil || len(errs) != 0 || unverified != nil {
		t.Fatalf("healed host must run: %v %v", errs, unverified)
	}
}

// Restoring the control ledger from its protected copy writes no snapshot and
// no signature, so an adopted lineage does not stand in its way: a ledger
// that is truncated at its tail still reads as a valid chain, and this is the
// command that repairs it.
func TestAuditRestoreControlIsNotRefusedInAnAdoptedLineage(t *testing.T) {
	t.Setenv("AGENTHOF_TOKEN", "")
	t.Setenv("AGENTHOF_SERVER", "")
	t.Setenv("AGENTHOF_CONTROL_PLANE", "")
	h := adoptedRoot(t)
	wormPostureFor(t, h.Ctl, sinktest.NewFake(t), "/agenthof", "1d")
	if _, out := restoreControl(t, h.Ctl); strings.Contains(out, msgAdoptedLineage) {
		t.Fatalf("restore must not be refused as an adopted lineage:\n%s", out)
	}
}
