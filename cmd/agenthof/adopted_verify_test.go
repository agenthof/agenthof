package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/agenthof/agenthof/internal/config"
	"github.com/agenthof/agenthof/internal/control"
	"github.com/agenthof/agenthof/internal/engine"
	"github.com/agenthof/agenthof/internal/identity"
	"github.com/agenthof/agenthof/internal/ledger"
)

func TestPinnedVerifyReadsItsFactsFromTheAdoptedRecord(t *testing.T) {
	h := adoptedRoot(t)
	local := controlEvents(t, h.Ctl)
	if len(local) != 1 {
		t.Fatalf("premise: the adopting ledger holds one record, got %d", len(local))
	}
	if controlLogID(t, h.Ctl) == h.Snap.Signature.LogID {
		t.Fatal("premise: the adopting ledger's genesis log_id must differ from the control plane's")
	}
	if local[0].Seq == h.Snap.Version {
		t.Fatalf("premise: the local seq %d must differ from the control plane's version", local[0].Seq)
	}
	if local[0].Time.UTC().Equal(h.Snap.InstalledAt) {
		t.Fatal("premise: the local record time must differ from the control plane's installed_at")
	}
	_, reg, _, installed, errs, unverified := resolveRunConfig(h.Ctl, "", verifyAndAdvance)
	if unverified != nil || errs != nil || !installed || reg == nil {
		t.Fatalf("an adopted install must verify under the control plane's facts: unverified=%v errs=%v installed=%v reg=%v", unverified, errs, installed, reg != nil)
	}
	want := fmt.Sprintf("%s %d\n", h.Snap.Signature.LogID, h.Snap.Version)
	if got := floorBytes(t, h.Ctl); got != want {
		t.Fatalf("verify.floor = %q, want %q", got, want)
	}
}

func TestAdoptedRunRefusals(t *testing.T) {
	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherPEM, err := config.EncodeSigningPub(otherPub)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		mutate func(t *testing.T, h adoptedHost)
		want   verifyKind
		store  bool // a store fault: no verdict, errs set
	}{
		{"snapshot byte flipped", func(t *testing.T, h adoptedHost) {
			p := filepath.Join(config.SnapshotDir(installedStore(h.Ctl), h.Hash), "agents", "planner.yaml")
			b := mustRead(t, p)
			b[0] ^= 1
			if err := os.WriteFile(p, b, 0o600); err != nil {
				t.Fatal(err)
			}
		}, 0, true},
		{"signature flipped", func(t *testing.T, h adoptedHost) {
			p := config.SignaturePath(installedStore(h.Ctl), h.Hash)
			b := mustRead(t, p)
			i := bytes.Index(b, []byte("signature: ")) + len("signature: ") + 8
			if b[i] == 'A' {
				b[i] = 'B'
			} else {
				b[i] = 'A'
			}
			if err := os.WriteFile(p, b, 0o600); err != nil {
				t.Fatal(err)
			}
		}, verifyBadSignature, false},
		{"another pinned key", func(t *testing.T, h adoptedHost) {
			if err := os.WriteFile(verifyPubPath(h.Ctl), otherPEM, 0o600); err != nil {
				t.Fatal(err)
			}
		}, verifyUnknownKey, false},
		{"floor of another ledger", func(t *testing.T, h adoptedHost) {
			if err := os.WriteFile(verifyFloorPath(h.Ctl), []byte(strings.Repeat("f", 32)+" 1\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, verifyForeignLedger, false},
		{"floor above the version", func(t *testing.T, h adoptedHost) {
			f := fmt.Sprintf("%s %d\n", h.Snap.Signature.LogID, h.Snap.Version+1)
			if err := os.WriteFile(verifyFloorPath(h.Ctl), []byte(f), 0o600); err != nil {
				t.Fatal(err)
			}
		}, verifyStale, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := adoptedRoot(t)
			c.mutate(t, h)
			_, reg, _, _, errs, unverified := resolveRunConfig(h.Ctl, "", verifyAndAdvance)
			if reg != nil {
				t.Fatal("a refused adopted install must not build a registry")
			}
			if c.store {
				if len(errs) == 0 || unverified != nil {
					t.Fatalf("want a store fault (errs, no verdict): errs=%v unverified=%v", errs, unverified)
				}
				return
			}
			if unverified == nil || unverified.Kind != c.want {
				t.Fatalf("verdict = %v, want kind %d", unverified, c.want)
			}
		})
	}
}

func TestLocalInstallOfAnAdoptedHashDoesNotVerifyUnderAdoptedFacts(t *testing.T) {
	h := adoptedRoot(t)
	if _, err := control.Append(h.Ctl, control.Event{
		Action: "apply", Outcome: "success", Invoker: identity.Static("dana@example.com"),
		Witness: control.CaptureWitness(), ConfigHash: h.Hash,
	}); err != nil {
		t.Fatal(err)
	}
	r, err := pinnedVerify(h.Ctl, h.Hash, h.Pub, verifyOnly)
	if err != nil {
		t.Fatal(err)
	}
	if r == nil || r.Kind != verifyUnsigned || !strings.Contains(r.Detail, "signature is for log_id") {
		t.Fatalf("a later local install must be judged by the local ledger's facts: %v", r)
	}
}

// writeRawLedger writes lines as a control ledger, each hash-chained to the
// one before, so a record the writer would refuse can still sit in a valid
// chain.
func writeRawLedger(t *testing.T, path string, lines ...string) {
	t.Helper()
	c, err := ledger.Create(path, ledger.Locked)
	if err != nil {
		t.Fatal(err)
	}
	for i, l := range lines {
		if err := c.Append([]byte(fmt.Sprintf(l, i+1, c.Prev()))); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestAdoptedRecordWithoutAUsablePayloadIsNotVerifiable(t *testing.T) {
	hash := "sha256:" + strings.Repeat("ab", 32)
	line := func(payload string) string {
		return `{"v":"control/1","seq":%d,"time":"2026-12-23T10:00:00Z","action":"adopted","outcome":"success",` +
			`"invoker":{"subject":"dana@example.com","issuer":"local","method":"asserted"},` +
			`"witness":{"os_user":"dana","hostname":"host"},"config_hash":"` + hash + `",` + payload + `"prev":"%s"}`
	}
	logID := strings.Repeat("c", 32)
	for name, payload := range map[string]string{
		"no payload":       "",
		"non-canonical at": `"adopted":{"control_log_id":"` + logID + `","version":3,"installed_at":"2026-12-23T10:00:00.120Z"},`,
		"bad log id":       `"adopted":{"control_log_id":"nope","version":3,"installed_at":"2026-12-23T10:00:00Z"},`,
	} {
		t.Run(name, func(t *testing.T) {
			ctl := filepath.Join(t.TempDir(), "control.jsonl")
			writeRawLedger(t, ctl, line(payload))
			_, r := recordedInstall(ctl, hash)
			if r == nil || r.Kind != verifyNotVerifiable || !strings.Contains(r.Detail, "config adopt") {
				t.Fatalf("verdict = %v", r)
			}
		})
	}
}

// A payload whose field types do not decode is not a record at all to
// LastInstalling or LastAdopted, so the install is simply not on record: the
// refusal is the not-on-record verdict, never a pass under any other facts.
func TestAdoptedRecordWithATypeMismatchedPayloadIsNotOnRecord(t *testing.T) {
	hash := "sha256:" + strings.Repeat("ab", 32)
	ctl := filepath.Join(t.TempDir(), "control.jsonl")
	writeRawLedger(t, ctl, `{"v":"control/1","seq":%d,"time":"2026-12-23T10:00:00Z","action":"adopted","outcome":"success",`+
		`"invoker":{"subject":"dana@example.com","issuer":"local","method":"asserted"},`+
		`"witness":{"os_user":"dana","hostname":"host"},"config_hash":"`+hash+`",`+
		`"adopted":{"control_log_id":"`+strings.Repeat("c", 32)+`","version":"x","installed_at":"2026-12-23T10:00:00Z"},"prev":"%s"}`)
	if _, r := recordedInstall(ctl, hash); r == nil || r.Kind != verifyNotOnRecord {
		t.Fatalf("verdict = %v", r)
	}
}

// A newer adopted record whose payload does not decode is skipped, so the
// older record's facts are the vouched ones. The .sig on disk is for the newer
// version, so the install is refused: the fall-back never verifies under
// stale facts.
func TestNewerAdoptedRecordWithATypeMismatchedPayloadFailsClosed(t *testing.T) {
	h := adoptedRoot(t)
	if r, err := pinnedVerify(h.Ctl, h.Hash, h.Pub, verifyOnly); err != nil || r != nil {
		t.Fatalf("premise: the install must verify under the older record: %v %v", r, err)
	}
	c, err := ledger.Open(h.Ctl, ledger.Locked)
	if err != nil {
		t.Fatal(err)
	}
	line := fmt.Sprintf(`{"v":"control/1","seq":%d,"time":"2026-12-23T11:00:00Z","action":"adopted","outcome":"success",`+
		`"invoker":{"subject":"dana@example.com","issuer":"local","method":"asserted"},`+
		`"witness":{"os_user":"dana","hostname":"host"},"config_hash":%q,`+
		`"adopted":{"control_log_id":%q,"version":"x","installed_at":"2026-12-23T11:00:00Z"},"prev":%q}`,
		c.Count()+1, h.Hash, h.Snap.Signature.LogID, c.Prev())
	if err := c.Append([]byte(line)); err != nil {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	newer := h.Snap.Version + 1
	payload, err := config.SignaturePayload(h.Hash, h.Snap.Signature.LogID, newer, h.Snap.InstalledAt.Add(time.Hour), h.Snap.Signature.KeyID)
	if err != nil {
		t.Fatal(err)
	}
	if err := config.WriteSignatureFile(installedStore(h.Ctl), h.Hash, payload, config.Sign(hostPriv(t, h.CPCtl), payload)); err != nil {
		t.Fatal(err)
	}
	r, err := pinnedVerify(h.Ctl, h.Hash, h.Pub, verifyOnly)
	if err != nil {
		t.Fatal(err)
	}
	if r == nil || r.Kind != verifyUnsigned {
		t.Fatalf("verdict = %v, want unsigned (the signature is newer than the vouched facts)", r)
	}
}

func TestAdoptedLineageRunsOnlyPinned(t *testing.T) {
	h := adoptedRoot(t)
	if err := os.Remove(verifyPubPath(h.Ctl)); err != nil {
		t.Fatal(err)
	}
	_, reg, _, installed, _, unverified := resolveRunConfig(h.Ctl, "", verifyAndAdvance)
	if unverified == nil || unverified.Kind != verifyNotVerifiable || reg != nil || !installed {
		t.Fatalf("an adopted install with no pin must not run: %v reg=%v installed=%v", unverified, reg != nil, installed)
	}
	if !strings.Contains(unverified.Detail, verifyPubPath(h.Ctl)) {
		t.Fatalf("the refusal must name the pin to restore: %q", unverified.Detail)
	}

	// The flag IS a pin.
	key := filepath.Join(t.TempDir(), "key.pub")
	if err := os.WriteFile(key, mustRead(t, signingPubPath(h.CPCtl)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, reg, _, _, _, unverified = resolveRunConfig(h.Ctl, key, verifyAndAdvance); unverified != nil || reg == nil {
		t.Fatalf("a pin by flag must pass: %v", unverified)
	}

	// The rule keys on the lineage, not on the last record's action.
	if _, err := control.Append(h.Ctl, control.Event{
		Action: "apply", Outcome: "success", Invoker: identity.Static("dana@example.com"),
		Witness: control.CaptureWitness(), ConfigHash: h.Hash,
	}); err != nil {
		t.Fatal(err)
	}
	if _, reg, _, _, _, unverified = resolveRunConfig(h.Ctl, "", verifyOnly); unverified == nil || unverified.Kind != verifyNotVerifiable || reg != nil {
		t.Fatalf("a later local install must not lift the pin requirement: %v", unverified)
	}

	// End to end: the run is refused and recorded under the existing reason.
	logs := t.TempDir()
	var out bytes.Buffer
	code := cmdRun([]string{"software-engineer", "fix-bug", "--input", "hi", "--as", "dana@example.com", "--control-log", h.Ctl, "--log-dir", logs}, &out, io.Discard)
	if code != 1 {
		t.Fatalf("exit %d\n%s", code, out.String())
	}
	m := regexp.MustCompile(`run (r-[0-9a-f]{16}) refused: configuration not verifiable\n`).FindStringSubmatch(out.String())
	if m == nil {
		t.Fatalf("result line:\n%s", out.String())
	}
	ev, _, err := engine.ReadLog(logs, m[1])
	if err != nil || len(ev) != 1 || ev[0].Type != "run_refused" || ev[0].Reason != "configuration not verifiable: adopted configuration and no pinned key; restore verify.pub" {
		t.Fatalf("run ledger: %+v %v", ev, err)
	}
}

func TestUnpinnedNonAdoptedRootIsUnchanged(t *testing.T) {
	t.Setenv("AGENTHOF_TOKEN", "")
	root := writeSample(t)
	ctl := applied(t, root)
	_, reg, _, installed, errs, unverified := resolveRunConfig(ctl, "", verifyAndAdvance)
	if unverified != nil || errs != nil || !installed || reg == nil {
		t.Fatalf("an unpinned, non-adopted root runs as before: %v %v", unverified, errs)
	}
}

func TestInstallLabelAdopted(t *testing.T) {
	h := adoptedRoot(t)
	recs, _, err := ledger.ReadVerify(h.Ctl, ledger.Locked)
	if err != nil {
		t.Fatal(err)
	}
	last, ok := control.LastInstalling(recs)
	if !ok || installLabel(last) != "adopted" {
		t.Fatalf("installLabel = %q", installLabel(last))
	}
	line, mismatch := installedPointerLine(h.Ctl, recs)
	if mismatch || !strings.Contains(line, "matches the last recorded install (adopted)") {
		t.Fatalf("pointer line (mismatch=%v): %q", mismatch, line)
	}
	var out bytes.Buffer
	if code := cmdAuditVerifyControl([]string{"--control-log", h.Ctl}, &out); code != 0 {
		t.Fatalf("audit verify control: exit %d\n%s", code, out.String())
	}
}
