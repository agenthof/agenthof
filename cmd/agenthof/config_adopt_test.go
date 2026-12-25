package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/agenthof/agenthof/internal/apiclient"
	"github.com/agenthof/agenthof/internal/config"
	"github.com/agenthof/agenthof/internal/control"
	"github.com/agenthof/agenthof/internal/ledger"
	"github.com/agenthof/agenthof/internal/obs"
	"github.com/agenthof/agenthof/internal/serve"
)

// TestAdoptPayloadIsByteIdenticalToTheControlPlanes: the payload an adopting
// host rebuilds from the served snapshot is the byte string the control plane
// signed, whatever shape the installed_at instant takes on the wire.
func TestAdoptPayloadIsByteIdenticalToTheControlPlanes(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyID := config.KeyID(pub)
	const hash = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	const logID = "0123456789abcdef0123456789abcdef"
	base := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)

	build := func(t *testing.T, at time.Time) (apiclient.ConfigSnapshot, []byte) {
		t.Helper()
		cp, err := config.SignaturePayload(hash, logID, 7, at, keyID)
		if err != nil {
			t.Fatal(err)
		}
		return apiclient.ConfigSnapshot{
			Hash: hash, Version: 7, InstalledAt: at,
			Signature: &apiclient.ConfigSignature{Format: config.SignatureFormatV1, LogID: logID, KeyID: keyID, Sig: config.Sign(priv, cp)},
		}, cp
	}
	wire := func(t *testing.T, snap apiclient.ConfigSnapshot, mutate func(map[string]json.RawMessage)) apiclient.ConfigSnapshot {
		t.Helper()
		raw, err := json.Marshal(snap)
		if err != nil {
			t.Fatal(err)
		}
		if mutate != nil {
			var m map[string]json.RawMessage
			if err := json.Unmarshal(raw, &m); err != nil {
				t.Fatal(err)
			}
			mutate(m)
			if raw, err = json.Marshal(m); err != nil {
				t.Fatal(err)
			}
		}
		var got apiclient.ConfigSnapshot
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatal(err)
		}
		return got
	}

	rows := []struct {
		name string
		at   time.Time
		zone *time.Location
	}{
		{"whole second", base, nil},
		{"nanosecond fraction", base.Add(123456789 * time.Nanosecond), nil},
		{"trailing-zero fraction", base.Add(120 * time.Millisecond), nil},
		{"non-UTC wire offset", base.Add(120 * time.Millisecond), time.FixedZone("", 2*3600)},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			snap, cp := build(t, r.at)
			var mutate func(map[string]json.RawMessage)
			if r.zone != nil {
				mutate = func(m map[string]json.RawMessage) {
					m["installed_at"] = json.RawMessage(`"` + r.at.In(r.zone).Format(time.RFC3339Nano) + `"`)
				}
			}
			got := wire(t, snap, mutate)
			if r.zone != nil && got.InstalledAt.Location() == time.UTC {
				t.Fatal("premise: the decoded instant must carry the wire's non-UTC zone")
			}
			payload, facts, err := adoptPayload(got, pub)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(payload, cp) {
				t.Fatalf("payload differs:\n%q\n%q", payload, cp)
			}
			if !config.Verify(pub, payload, got.Signature.Sig) {
				t.Fatal("the control plane's signature must verify over the rebuilt payload")
			}
			if err := control.ValidateAdopted(&facts); err != nil {
				t.Fatalf("facts: %v", err)
			}
			if facts.ControlLogID != logID || facts.Version != 7 {
				t.Fatalf("facts: %+v", facts)
			}
		})
	}

	t.Run("unsigned", func(t *testing.T) {
		snap, _ := build(t, base)
		snap.Signature = nil
		if _, _, err := adoptPayload(snap, pub); !errors.Is(err, errAdoptUnsigned) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("another key", func(t *testing.T) {
		snap, _ := build(t, base)
		if _, _, err := adoptPayload(snap, other); !errors.Is(err, errAdoptUnknownKey) {
			t.Fatalf("got %v", err)
		}
	})
}

// adoptPlane is a signing control plane whose installed configuration is at a
// version above 1: a signedRoot applied once more, which reproduces the
// installed hash and raises the version.
func adoptPlane(t *testing.T) (cp, root string) {
	t.Helper()
	t.Setenv("AGENTHOF_TOKEN", "")
	t.Setenv("AGENTHOF_SERVER_TOKEN", "")
	t.Setenv("AGENTHOF_SERVER", "")
	t.Setenv("AGENTHOF_CONTROL_PLANE", "")
	t.Setenv("AGENTHOF_TEST_CRASH_AT", "")
	cp, root, _ = signedRoot(t)
	before := readPointer(t, cp)
	applyAs(t, root, cp)
	if readPointer(t, cp) != before {
		t.Fatal("premise: a second apply of the same directory must reproduce the installed hash")
	}
	return cp, root
}

// planeSnapshot is what the control plane serves right now.
func planeSnapshot(t *testing.T, cp string) apiclient.ConfigSnapshot {
	t.Helper()
	out := pullConfig(pullRequest{ControlLog: cp})
	if out.Kind != pulled || out.Snapshot.Signature == nil {
		t.Fatalf("pull: kind %d err %v", out.Kind, out.Err)
	}
	return out.Snapshot
}

func writeSnapshotFile(t *testing.T, snap apiclient.ConfigSnapshot) string {
	t.Helper()
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "snapshot.json")
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// adoptFrom writes the control plane's snapshot to a file and prepares a
// fresh adopting root whose verify.pub is the plane's signing.pub.
func adoptFrom(t *testing.T, cp string) (ctl, snapFile string) {
	t.Helper()
	snapFile = writeSnapshotFile(t, planeSnapshot(t, cp))
	ctl = filepath.Join(t.TempDir(), "control.jsonl")
	if err := os.WriteFile(verifyPubPath(ctl), mustRead(t, signingPubPath(cp)), 0o600); err != nil {
		t.Fatal(err)
	}
	return ctl, snapFile
}

func adoptCode(t *testing.T, ctl, snapFile string, extra ...string) (int, string) {
	t.Helper()
	args := append([]string{"--snapshot", snapFile, "--control-log", ctl, "--as", "dana@example.com"}, extra...)
	var out bytes.Buffer
	code := cmdConfigAdopt(args, &out)
	return code, out.String()
}

func mutateSnapshotFile(t *testing.T, file string, f func(*apiclient.ConfigSnapshot)) {
	t.Helper()
	var snap apiclient.ConfigSnapshot
	if err := json.Unmarshal(mustRead(t, file), &snap); err != nil {
		t.Fatal(err)
	}
	f(&snap)
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func sigFileOf(t *testing.T, ctl, hash string) []byte {
	t.Helper()
	b, err := os.ReadFile(config.SignaturePath(installedStore(ctl), hash))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func adoptRecords(t *testing.T, ctl string) []ledger.Record {
	t.Helper()
	recs, _, err := ledger.ReadVerify(ctl, ledger.Locked)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return recs
}

func TestConfigAdoptFreshHost(t *testing.T) {
	cp, _ := adoptPlane(t)
	ctl, snapFile := adoptFrom(t, cp)
	snap := planeSnapshot(t, cp)

	code, out := adoptCode(t, ctl, snapFile)
	if code != 0 || !strings.Contains(out, "adopted: "+snap.Hash) {
		t.Fatalf("exit %d\n%s", code, out)
	}
	logID := controlLogID(t, cp)
	for _, want := range []string{"version: " + strconv.Itoa(snap.Version) + "  control ledger: " + logID + "  key_id: " + snap.Signature.KeyID, "control head: seq=1 "} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in\n%s", want, out)
		}
	}
	evs := controlEvents(t, ctl)
	if len(evs) != 1 {
		t.Fatalf("want exactly one record, got %d", len(evs))
	}
	e := evs[0]
	want := control.Adopted{ControlLogID: logID, Version: snap.Version, InstalledAt: snap.InstalledAt.UTC().Format(time.RFC3339Nano)}
	if e.Action != "adopted" || e.Outcome != "success" || !e.Bootstrap || e.ConfigHash != snap.Hash || e.Adopted == nil || *e.Adopted != want {
		t.Fatalf("record: %+v adopted=%+v", e, e.Adopted)
	}
	if !bytes.Equal(sigFileOf(t, ctl, snap.Hash), sigFileOf(t, cp, snap.Hash)) {
		t.Fatal(".sig must equal the control plane's own bytes")
	}
	if got := floorBytes(t, ctl); got != logID+" "+strconv.Itoa(snap.Version)+"\n" {
		t.Fatalf("floor %q", got)
	}
	if _, reg, _, installed, errs, unverified := resolveRunConfig(ctl, "", verifyOnly); reg == nil || !installed || len(errs) != 0 || unverified != nil {
		t.Fatalf("resolve: reg=%v errs=%v unverified=%v", reg, errs, unverified)
	}
	id, err := control.GenesisLogID(adoptRecords(t, ctl))
	if err != nil || id == logID {
		t.Fatalf("the adopting ledger keeps its own identity: %q %v", id, err)
	}
}

func TestConfigAdoptMatchesTheFixture(t *testing.T) {
	h := adoptedRoot(t)
	ctl := filepath.Join(t.TempDir(), "control.jsonl")
	if err := os.WriteFile(verifyPubPath(ctl), mustRead(t, verifyPubPath(h.Ctl)), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out := adoptCode(t, ctl, writeSnapshotFile(t, h.Snap)); code != 0 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	got, want := controlEvents(t, ctl), controlEvents(t, h.Ctl)
	if len(got) != 1 || len(want) != 1 {
		t.Fatalf("records: %d vs %d", len(got), len(want))
	}
	g, w := got[0], want[0]
	if g.Action != w.Action || g.Outcome != w.Outcome || g.ConfigHash != w.ConfigHash || g.Bootstrap != w.Bootstrap || g.Reason != nil || w.Reason != nil || g.Adopted == nil || w.Adopted == nil || *g.Adopted != *w.Adopted {
		t.Fatalf("record differs from the fixture:\ncommand: %+v %+v\nfixture: %+v %+v", g, g.Adopted, w, w.Adopted)
	}
	if !bytes.Equal(sigFileOf(t, ctl, h.Hash), sigFileOf(t, h.Ctl, h.Hash)) {
		t.Fatal(".sig differs from the fixture's")
	}
	if !bytes.Equal(mustRead(t, filepath.Join(installedStore(ctl), config.InstalledPointer)), mustRead(t, filepath.Join(installedStore(h.Ctl), config.InstalledPointer))) {
		t.Fatal("pointer differs from the fixture's")
	}
}

func TestConfigAdoptRefusals(t *testing.T) {
	otherPub, otherPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	type env struct {
		cp, ctl, snapFile string
	}
	floor := func(t *testing.T, e env, logID string, version int) {
		t.Helper()
		if err := os.WriteFile(verifyFloorPath(e.ctl), config.VerifyFloorBytes(logID, version), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	rows := []struct {
		name    string
		setup   func(t *testing.T, e env)
		print   string
		code    string
		hashSet bool
		noPath  bool
	}{
		{name: "no pinned key", setup: func(t *testing.T, e env) {
			if err := os.Remove(verifyPubPath(e.ctl)); err != nil {
				t.Fatal(err)
			}
		}, print: "verify.pub", code: control.CodeSignatureFailure},
		{name: "unparseable pinned key", setup: func(t *testing.T, e env) {
			if err := os.WriteFile(verifyPubPath(e.ctl), []byte("not a key"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, print: "pinned key", code: control.CodeSignatureFailure, noPath: true},
		{name: "signing pair configured", setup: func(t *testing.T, e env) { keygenAt(t, e.ctl) },
			print: "does not sign", code: control.CodeValidationFailed},
		{name: "signing.pub only", setup: func(t *testing.T, e env) {
			if err := os.WriteFile(signingPubPath(e.ctl), mustRead(t, signingPubPath(e.cp)), 0o600); err != nil {
				t.Fatal(err)
			}
		}, print: "does not sign", code: control.CodeValidationFailed},
		{name: "a file byte changed", setup: func(t *testing.T, e env) {
			mutateSnapshotFile(t, e.snapFile, func(s *apiclient.ConfigSnapshot) {
				for k := range s.Files {
					s.Files[k] += "x"
					break
				}
			})
		}, print: "hash", code: control.CodeValidationFailed},
		{name: "path escape", setup: func(t *testing.T, e env) {
			mutateSnapshotFile(t, e.snapFile, func(s *apiclient.ConfigSnapshot) { s.Files["../x"] = "y" })
		}, print: "path", code: control.CodeValidationFailed},
		{name: "unsigned", setup: func(t *testing.T, e env) {
			mutateSnapshotFile(t, e.snapFile, func(s *apiclient.ConfigSnapshot) { s.Signature = nil })
		}, print: "not signed", code: control.CodeSignatureFailure, hashSet: true},
		{name: "another key", setup: func(t *testing.T, e env) {
			mutateSnapshotFile(t, e.snapFile, func(s *apiclient.ConfigSnapshot) {
				kid := config.KeyID(otherPub)
				p, err := config.SignaturePayload(s.Hash, s.Signature.LogID, s.Version, s.InstalledAt.UTC(), kid)
				if err != nil {
					t.Fatal(err)
				}
				s.Signature.KeyID, s.Signature.Sig = kid, config.Sign(otherPriv, p)
			})
		}, print: "pinned key is", code: control.CodeSignatureFailure, hashSet: true},
		{name: "unsupported format", setup: func(t *testing.T, e env) {
			mutateSnapshotFile(t, e.snapFile, func(s *apiclient.ConfigSnapshot) { s.Signature.Format = "agenthof-config-signature/v9" })
		}, print: "unsupported signature format", code: control.CodeSignatureFailure, hashSet: true},
		{name: "malformed log_id", setup: func(t *testing.T, e env) {
			mutateSnapshotFile(t, e.snapFile, func(s *apiclient.ConfigSnapshot) { s.Signature.LogID = "nope" })
		}, print: "malformed", code: control.CodeSignatureFailure, hashSet: true},
		{name: "version below 1", setup: func(t *testing.T, e env) {
			mutateSnapshotFile(t, e.snapFile, func(s *apiclient.ConfigSnapshot) { s.Version = 0 })
		}, print: "malformed", code: control.CodeSignatureFailure, hashSet: true},
		{name: "signature byte changed", setup: func(t *testing.T, e env) {
			mutateSnapshotFile(t, e.snapFile, func(s *apiclient.ConfigSnapshot) {
				raw, err := base64.StdEncoding.DecodeString(s.Signature.Sig)
				if err != nil {
					t.Fatal(err)
				}
				raw[0] ^= 1
				s.Signature.Sig = base64.StdEncoding.EncodeToString(raw)
			})
		}, print: "does not verify", code: control.CodeSignatureFailure, hashSet: true},
		{name: "floor of another ledger", setup: func(t *testing.T, e env) {
			floor(t, e, strings.Repeat("ab", 16), 1)
		}, print: "remove", code: control.CodeSignatureFailure, hashSet: true},
		{name: "floor above the snapshot", setup: func(t *testing.T, e env) {
			floor(t, e, controlLogID(t, e.cp), 999)
		}, print: "below", code: control.CodeSignatureFailure, hashSet: true},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			cp, _ := adoptPlane(t)
			ctl, snapFile := adoptFrom(t, cp)
			e := env{cp, ctl, snapFile}
			r.setup(t, e)
			hash := planeSnapshot(t, cp).Hash
			wantFloor := floorBytes(t, ctl) // a refusal leaves the floor exactly as it was
			code, out := adoptCode(t, ctl, snapFile)
			if code != 1 || !strings.Contains(out, r.print) {
				t.Fatalf("exit %d, want 1 with %q:\n%s", code, r.print, out)
			}
			evs := controlEvents(t, ctl)
			if len(evs) != 1 {
				t.Fatalf("want one recorded refusal, got %d", len(evs))
			}
			ev := evs[0]
			if ev.Action != "adopted" || ev.Outcome != "refused" || ev.Reason == nil || ev.Reason.Code != r.code || ev.Adopted != nil || ev.Bootstrap {
				t.Fatalf("record: %+v reason=%+v", ev, ev.Reason)
			}
			if r.noPath && strings.Contains(ev.Reason.Message, filepath.Dir(ctl)) {
				t.Fatalf("the recorded reason must not carry a host path: %q", ev.Reason.Message)
			}
			if r.hashSet != (ev.ConfigHash == hash) || (!r.hashSet && ev.ConfigHash != "") {
				t.Fatalf("config_hash %q (hash recorded only after the bytes verified: %v)", ev.ConfigHash, r.hashSet)
			}
			if _, installed, err := config.InstalledHash(installedStore(ctl)); err != nil || installed {
				t.Fatalf("no pointer may be written: %v %v", installed, err)
			}
			if b := sigFileOf(t, ctl, hash); b != nil {
				t.Fatalf("no .sig may be written: %q", b)
			}
			if got := floorBytes(t, ctl); got != wantFloor {
				t.Fatalf("floor %q, want %q", got, wantFloor)
			}
		})
	}
}

func TestConfigAdoptUnrecordedFailures(t *testing.T) {
	cp, _ := adoptPlane(t)
	ctl, snapFile := adoptFrom(t, cp)
	missing := filepath.Join(t.TempDir(), "absent.json")
	malformed := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(malformed, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	rows := []struct {
		name string
		env  map[string]string
		args []string
		code int
		want string
	}{
		{name: "both sources", args: []string{"--snapshot", snapFile, "--server", "http://127.0.0.1:1", "--server-token", "x"}, code: 2},
		{name: "neither source", args: nil, code: 2},
		{name: "server without a bearer", args: []string{"--server", "http://127.0.0.1:1"}, code: 2},
		{name: "invoker token is never the bearer", env: map[string]string{"AGENTHOF_TOKEN": "invoker-token"}, args: []string{"--server", "http://127.0.0.1:1"}, code: 2, want: "--server needs --server-token"},
		{name: "missing snapshot file", args: []string{"--snapshot", missing}, code: 1},
		{name: "malformed snapshot file", args: []string{"--snapshot", malformed}, code: 1},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			for k, v := range r.env {
				t.Setenv(k, v)
			}
			before := ledgerBytes(t, ctl)
			var out bytes.Buffer
			code := cmdConfigAdopt(append([]string{"--control-log", ctl, "--as", "dana@example.com"}, r.args...), &out)
			if code != r.code {
				t.Fatalf("exit %d, want %d\n%s", code, r.code, out.String())
			}
			if !strings.Contains(out.String(), r.want) {
				t.Fatalf("output %q lacks %q", out.String(), r.want)
			}
			if !bytes.Equal(before, ledgerBytes(t, ctl)) {
				t.Fatal("an unrecorded failure must leave the ledger byte-identical")
			}
			if _, installed, _ := config.InstalledHash(installedStore(ctl)); installed {
				t.Fatal("nothing may be installed")
			}
		})
	}

	t.Run("AGENTHOF_SERVER is not a source", func(t *testing.T) {
		var hits atomic.Int32
		hs := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
		t.Cleanup(hs.Close)
		t.Setenv("AGENTHOF_SERVER", hs.URL)
		if code, out := adoptCode(t, ctl, snapFile); code != 0 {
			t.Fatalf("exit %d\n%s", code, out)
		}
		if hits.Load() != 0 {
			t.Fatal("adopt must make no request when only --snapshot is given")
		}
	})
}

// TestConfigAdoptRefusesWhenTheInstallLockIsBusy waits the real lock timeout.
func TestConfigAdoptRefusesWhenTheInstallLockIsBusy(t *testing.T) {
	t.Parallel()
	cp, _, _ := signedRoot(t)
	ctl, snapFile := adoptFrom(t, cp)
	unlock, err := ledger.LockFile(installedLock(ctl))
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	before := ledgerBytes(t, ctl)
	code, out := adoptCode(t, ctl, snapFile)
	if code != 1 || !strings.Contains(out, msgLockBusy) {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if !bytes.Equal(before, ledgerBytes(t, ctl)) {
		t.Fatal("a busy lock must leave the ledger byte-identical")
	}
}

func TestConfigAdoptOverHTTP(t *testing.T) {
	cp, _ := adoptPlane(t)
	logger := obs.New(io.Discard, slog.LevelDebug, obs.FormatText)
	srv, err := serve.New(serve.Config{
		Auth: staticAuth{opsInvoker}, Host: &runHost{controlLog: cp, logger: logger},
		Config: &configHost{controlLog: cp, logger: logger}, LogDir: t.TempDir(), ControlLog: cp,
		MaxConcurrentRuns: 1, ServerHost: "127.0.0.1:0", Logger: logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	var seen atomic.Value
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.Store(r.Header.Get("Authorization"))
		srv.Handler().ServeHTTP(w, r)
	}))
	t.Cleanup(hs.Close)

	ctl, _ := adoptFrom(t, cp)
	var out bytes.Buffer
	code := cmdConfigAdopt([]string{"--server", hs.URL, "--server-token", "tok-server", "--control-log", ctl, "--as", "dana@example.com"}, &out)
	snap := planeSnapshot(t, cp)
	if code != 0 || !strings.Contains(out.String(), "adopted: "+snap.Hash) {
		t.Fatalf("exit %d\n%s", code, out.String())
	}
	if got, _ := seen.Load().(string); got != "Bearer tok-server" {
		t.Fatalf("the server saw %q", got)
	}
	if !bytes.Equal(sigFileOf(t, ctl, snap.Hash), sigFileOf(t, cp, snap.Hash)) {
		t.Fatal(".sig must equal the control plane's own bytes")
	}
}

func TestConfigAdoptTransitions(t *testing.T) {
	t.Run("same hash, higher version, then the same again, then lower", func(t *testing.T) {
		cp, root := adoptPlane(t)
		ctl, fileA := adoptFrom(t, cp)
		snapA := planeSnapshot(t, cp)
		if code, out := adoptCode(t, ctl, fileA); code != 0 {
			t.Fatalf("first adopt: exit %d\n%s", code, out)
		}
		// (a) the plane re-applies the same directory: same hash, higher version.
		applyAs(t, root, cp)
		snapB := planeSnapshot(t, cp)
		if snapB.Hash != snapA.Hash || snapB.Version <= snapA.Version {
			t.Fatalf("premise: same hash and higher version: %s v%d -> %s v%d", snapA.Hash, snapA.Version, snapB.Hash, snapB.Version)
		}
		fileB := writeSnapshotFile(t, snapB)
		if code, out := adoptCode(t, ctl, fileB); code != 0 || strings.Contains(out, "already adopted") {
			t.Fatalf("re-adopt: exit %d\n%s", code, out)
		}
		evs := controlEvents(t, ctl)
		if len(evs) != 2 || evs[1].Action != "adopted" || evs[1].Outcome != "success" || evs[1].Adopted.Version != snapB.Version {
			t.Fatalf("records: %+v", evs)
		}
		if !bytes.Equal(sigFileOf(t, ctl, snapB.Hash), sigFileOf(t, cp, snapB.Hash)) {
			t.Fatal(".sig must be overwritten with the new version's")
		}
		wantFloor := controlLogID(t, cp) + " " + strconv.Itoa(snapB.Version) + "\n"
		if got := floorBytes(t, ctl); got != wantFloor {
			t.Fatalf("floor %q, want %q", got, wantFloor)
		}

		// (b) the same snapshot again is a no-op that writes nothing.
		ledgerBefore, sigBefore, floorBefore := ledgerBytes(t, ctl), sigFileOf(t, ctl, snapB.Hash), floorBytes(t, ctl)
		code, out := adoptCode(t, ctl, fileB)
		if code != 0 || !strings.Contains(out, "already adopted: "+snapB.Hash) {
			t.Fatalf("no-op: exit %d\n%s", code, out)
		}
		if !bytes.Equal(ledgerBefore, ledgerBytes(t, ctl)) || !bytes.Equal(sigBefore, sigFileOf(t, ctl, snapB.Hash)) || floorBefore != floorBytes(t, ctl) {
			t.Fatal("an already-adopted run must write nothing")
		}

		// (c) the older snapshot is now stale, and the refusal is recorded.
		code, out = adoptCode(t, ctl, fileA)
		if code != 1 || !strings.Contains(out, "below") {
			t.Fatalf("stale: exit %d\n%s", code, out)
		}
		evs = controlEvents(t, ctl)
		if len(evs) != 3 || evs[2].Outcome != "refused" || evs[2].Reason.Code != control.CodeSignatureFailure {
			t.Fatalf("records: %+v", evs)
		}
		if !bytes.Equal(sigBefore, sigFileOf(t, ctl, snapB.Hash)) {
			t.Fatal("a stale refusal must not touch the .sig")
		}
	})

	t.Run("a prior local install", func(t *testing.T) {
		cp, _ := adoptPlane(t)
		ctl, snapFile := adoptFrom(t, cp)
		keygenAt(t, ctl)
		applyAs(t, writeSample(t), ctl)
		for _, p := range []string{signingKeyPath(ctl), signingPubPath(ctl)} {
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
		}
		if code, out := adoptCode(t, ctl, snapFile); code != 0 {
			t.Fatalf("exit %d\n%s", code, out)
		}
		evs := controlEvents(t, ctl)
		last := evs[len(evs)-1]
		if last.Action != "adopted" || last.Outcome != "success" || last.Bootstrap {
			t.Fatalf("record: %+v", last)
		}
		if !control.InAdoptedLineage(adoptRecords(t, ctl)) {
			t.Fatal("the install is now in the adopted lineage")
		}
	})

	t.Run("a formerly self-pinned host", func(t *testing.T) {
		cp, _ := adoptPlane(t)
		ctl, snapFile := adoptFrom(t, cp)
		cpPin := mustRead(t, verifyPubPath(ctl))
		keygenAt(t, ctl)
		applyAs(t, writeSample(t), ctl)
		if err := os.WriteFile(verifyPubPath(ctl), mustRead(t, signingPubPath(ctl)), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, _, _, _, unverified := resolveRunConfig(ctl, "", verifyAndAdvance); unverified != nil || floorBytes(t, ctl) == "" {
			t.Fatalf("premise: the host's own floor: %v %q", unverified, floorBytes(t, ctl))
		}
		for _, p := range []string{signingKeyPath(ctl), signingPubPath(ctl)} {
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(verifyPubPath(ctl), cpPin, 0o600); err != nil {
			t.Fatal(err)
		}
		code, out := adoptCode(t, ctl, snapFile)
		if code != 1 || !strings.Contains(out, "verify.floor") {
			t.Fatalf("exit %d\n%s", code, out)
		}
		evs := controlEvents(t, ctl)
		if last := evs[len(evs)-1]; last.Action != "adopted" || last.Outcome != "refused" || last.Reason.Code != control.CodeSignatureFailure {
			t.Fatalf("record: %+v", last)
		} else if strings.Contains(last.Reason.Message, filepath.Dir(ctl)) || strings.Contains(last.Reason.Message, "verify.floor") ||
			strings.Contains(last.Reason.Message, string(filepath.Separator)) ||
			!strings.Contains(last.Reason.Message, "this host last verified ledger "+floorLogIDOf(t, ctl)) ||
			!strings.Contains(last.Reason.Message, "snapshot is of control ledger "+controlLogID(t, cp)) {
			t.Fatalf("the recorded reason must name both ledgers and no host path: %q", last.Reason.Message)
		}
		if err := os.Remove(verifyFloorPath(ctl)); err != nil {
			t.Fatal(err)
		}
		if code, out := adoptCode(t, ctl, snapFile); code != 0 {
			t.Fatalf("after removing the floor: exit %d\n%s", code, out)
		}
	})
}

func TestConfigAdoptHealsEachCrashGap(t *testing.T) {
	const (
		afterCommit = "adopt_after_commit_before_sig"
		afterSig    = "adopt_after_sig_before_record"
		afterRecord = "adopt_after_record_before_floor"
	)
	crash := func(t *testing.T, hook, ctl, snapFile string) {
		t.Helper()
		t.Setenv("AGENTHOF_TEST_CRASH_AT", hook)
		if code, out := adoptCode(t, ctl, snapFile); code != 1 {
			t.Fatalf("%s: exit %d\n%s", hook, code, out)
		}
		t.Setenv("AGENTHOF_TEST_CRASH_AT", "")
	}
	for _, hook := range []string{afterCommit, afterSig} {
		t.Run(hook, func(t *testing.T) {
			cp, _ := adoptPlane(t)
			ctl, snapFile := adoptFrom(t, cp)
			crash(t, hook, ctl, snapFile)
			if _, _, _, _, _, unverified := resolveRunConfig(ctl, "", verifyOnly); unverified == nil || unverified.Kind != verifyNotOnRecord {
				t.Fatalf("the half-adopted host must refuse as not on record: %+v", unverified)
			}
			code, out := adoptCode(t, ctl, snapFile)
			if code != 0 || strings.Contains(out, "already adopted") {
				t.Fatalf("heal: exit %d\n%s", code, out)
			}
			evs := controlEvents(t, ctl)
			if len(evs) != 1 || evs[0].Action != "adopted" || evs[0].Outcome != "success" || !evs[0].Bootstrap {
				t.Fatalf("a bootstrap record must be appended: %+v", evs)
			}
			if _, reg, _, _, errs, unverified := resolveRunConfig(ctl, "", verifyOnly); reg == nil || len(errs) != 0 || unverified != nil {
				t.Fatalf("healed host must run: %v %v", errs, unverified)
			}
		})
	}

	t.Run("a re-adopt cut off after the new .sig", func(t *testing.T) {
		cp, root := adoptPlane(t)
		ctl, fileA := adoptFrom(t, cp)
		if code, out := adoptCode(t, ctl, fileA); code != 0 {
			t.Fatalf("exit %d\n%s", code, out)
		}
		applyAs(t, root, cp)
		fileB := writeSnapshotFile(t, planeSnapshot(t, cp))
		crash(t, afterSig, ctl, fileB)
		if _, _, _, _, _, unverified := resolveRunConfig(ctl, "", verifyOnly); unverified == nil || unverified.Kind != verifyUnsigned {
			t.Fatalf("the new .sig over the old record must refuse as unsigned: %+v", unverified)
		}
		if code, out := adoptCode(t, ctl, fileB); code != 0 || strings.Contains(out, "already adopted") {
			t.Fatalf("heal: exit %d\n%s", code, out)
		}
		if _, _, _, _, _, unverified := resolveRunConfig(ctl, "", verifyOnly); unverified != nil {
			t.Fatalf("healed: %+v", unverified)
		}
	})

	t.Run(afterRecord, func(t *testing.T) {
		cp, _ := adoptPlane(t)
		ctl, snapFile := adoptFrom(t, cp)
		snap := planeSnapshot(t, cp)
		crash(t, afterRecord, ctl, snapFile)
		if got := floorBytes(t, ctl); got != "" {
			t.Fatalf("the floor must not be written yet: %q", got)
		}
		if _, reg, _, _, errs, unverified := resolveRunConfig(ctl, "", verifyOnly); reg == nil || len(errs) != 0 || unverified != nil {
			t.Fatalf("the record and .sig are whole, so the host runs: %v %v", errs, unverified)
		}
		code, out := adoptCode(t, ctl, snapFile)
		if code != 0 || !strings.Contains(out, "already adopted") {
			t.Fatalf("re-run: exit %d\n%s", code, out)
		}
		if got, want := floorBytes(t, ctl), controlLogID(t, cp)+" "+strconv.Itoa(snap.Version)+"\n"; got != want {
			t.Fatalf("floor %q, want %q", got, want)
		}
	})
}

// An unreadable floor is a store fault: printed whole for the operator,
// recorded as an io fault that carries no host path.
func TestConfigAdoptUnreadableFloorRecordsNoPath(t *testing.T) {
	cp, _ := adoptPlane(t)
	ctl, snapFile := adoptFrom(t, cp)
	if err := os.WriteFile(verifyFloorPath(ctl), []byte("not a floor\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out := adoptCode(t, ctl, snapFile)
	if code != 1 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	evs := controlEvents(t, ctl)
	last := evs[len(evs)-1]
	if last.Action != "adopted" || last.Outcome != "error" || last.Reason == nil || last.Reason.Code != control.CodeIOError {
		t.Fatalf("record: %+v", last)
	}
	if strings.Contains(last.Reason.Message, filepath.Dir(ctl)) || strings.Contains(last.Reason.Message, "verify.floor") {
		t.Fatalf("the recorded reason carries a host path: %q", last.Reason.Message)
	}
}

func floorLogIDOf(t *testing.T, ctl string) string {
	t.Helper()
	id, _, present, err := readVerifyFloor(ctl)
	if err != nil || !present {
		t.Fatalf("floor: %v present=%v", err, present)
	}
	return id
}
