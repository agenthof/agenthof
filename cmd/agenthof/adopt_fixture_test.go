package main

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/agenthof/agenthof/internal/apiclient"
	"github.com/agenthof/agenthof/internal/config"
	"github.com/agenthof/agenthof/internal/control"
	"github.com/agenthof/agenthof/internal/identity"
)

// adoptedHost is a control-plane root and a separate root that adopted its install.
type adoptedHost struct {
	CPCtl, Ctl string                   // control plane's ledger; adopting host's ledger
	Snap       apiclient.ConfigSnapshot // what the control plane served (signed)
	Pub        ed25519.PublicKey        // the pinned key
	Hash       string
}

// adoptedRoot builds a control plane whose installed configuration is at a
// version above 1 (so its position differs from any fresh ledger's), pulls
// its signed snapshot, and installs that snapshot on a second, fresh root the
// way an adoption leaves it: the files and the control plane's detached
// signature in the store, the control plane's key pinned as verify.pub, and
// one successful bootstrap "adopted" record carrying the signed facts.
func adoptedRoot(t *testing.T) adoptedHost {
	t.Helper()
	return adoptedRootFrom(t, pullSample(t))
}

// adoptedRootFrom is adoptedRoot for a caller-supplied configuration directory.
func adoptedRootFrom(t *testing.T, root string) adoptedHost {
	t.Helper()
	t.Setenv("AGENTHOF_TOKEN", "")
	cpCtl := filepath.Join(t.TempDir(), "control.jsonl")
	keygenAt(t, cpCtl)
	applyAs(t, root, cpCtl)
	before := readPointer(t, cpCtl)
	// A disable/enable pair rewrites the snapshot with different bytes, so it
	// does not reproduce the installed hash; a second apply of the same
	// directory does, and raises the control plane's version.
	applyAs(t, root, cpCtl)
	if readPointer(t, cpCtl) != before {
		t.Fatal("premise: a second apply of the same directory must reproduce the installed hash")
	}

	out := pullConfig(pullRequest{ControlLog: cpCtl})
	if out.Kind != pulled || out.Snapshot.Signature == nil {
		t.Fatalf("pull: kind %d err %v", out.Kind, out.Err)
	}
	snap := out.Snapshot
	if snap.Version <= 1 {
		t.Fatalf("premise: the control plane's version must exceed 1, got %d", snap.Version)
	}

	ctl := filepath.Join(t.TempDir(), "control.jsonl")
	store := installedStore(ctl)
	bundle := make(map[string][]byte, len(snap.Files))
	for rel, body := range snap.Files {
		bundle[rel] = []byte(body)
	}
	if h, err := config.HashFiles(bundle); err != nil || h != snap.Hash {
		t.Fatalf("premise: the served files must hash to the served hash: %q %v", h, err)
	}
	temp, err := config.StageFiles(store, bundle)
	if err != nil {
		t.Fatal(err)
	}
	if err := config.CommitSnapshot(store, temp, snap.Hash); err != nil {
		t.Fatal(err)
	}
	sig := snap.Signature
	payload, err := config.SignaturePayload(snap.Hash, sig.LogID, snap.Version, snap.InstalledAt, sig.KeyID)
	if err != nil {
		t.Fatal(err)
	}
	if err := config.WriteSignatureFile(store, snap.Hash, payload, sig.Sig); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(verifyPubPath(ctl), mustRead(t, signingPubPath(cpCtl)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := control.Append(ctl, control.Event{
		Action:     "adopted",
		Outcome:    "success",
		Invoker:    identity.Static("dana@example.com"),
		Witness:    control.CaptureWitness(),
		ConfigHash: snap.Hash,
		Bootstrap:  true,
		Adopted: &control.Adopted{
			ControlLogID: sig.LogID,
			Version:      snap.Version,
			InstalledAt:  snap.InstalledAt.UTC().Format(time.RFC3339Nano),
		},
	}); err != nil {
		t.Fatal(err)
	}
	return adoptedHost{CPCtl: cpCtl, Ctl: ctl, Snap: snap, Pub: signingPub(t, cpCtl), Hash: snap.Hash}
}
