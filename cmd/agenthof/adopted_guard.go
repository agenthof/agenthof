package main

import (
	"crypto/ed25519"
	"errors"
	"os"

	"github.com/agenthof/agenthof/internal/config"
	"github.com/agenthof/agenthof/internal/control"
	"github.com/agenthof/agenthof/internal/ledger"
)

// msgAdoptedLineage is the refusal every local authoring or signing act
// answers while this host runs a configuration it adopted from a control
// plane: the host is a pure consumer, so the configuration is authored there.
const msgAdoptedLineage = "this host runs an adopted configuration; author it on the control plane"

// remedyAdopt is the not-on-record remedy for an install that came from a
// control plane: adopt it (which verifies it again), never vouch for it.
const remedyAdopt = "if this install is legitimate, run: agenthof config adopt"

// errAdoptedLineage is the signing backstop's refusal.
var errAdoptedLineage = errors.New(msgAdoptedLineage)

// refuseIfAdoptedLineage is the entry guard of every command that would author
// a configuration here: non-nil iff something is installed and the records
// put this host in an adopted lineage. Call it under the installed.lock the
// caller already holds, on the records its own vouchInstalled returned — never
// a separate unlocked read.
func refuseIfAdoptedLineage(records []ledger.Record, installed bool) *control.Reason {
	if installed && control.InAdoptedLineage(records) {
		return &control.Reason{Code: control.CodeConfigAdopted, Message: msgAdoptedLineage}
	}
	return nil
}

// isOwnSigner reports whether signing.pub loads and carries the pin's key id:
// the pinned key is this host's own. Unreadable or absent is false, so the
// caller errs toward refusing the vouch.
func isOwnSigner(controlLog string, pin ed25519.PublicKey) bool {
	pub, err := loadSigningPub(controlLog)
	if err != nil {
		return false
	}
	return config.KeyID(pub) == config.KeyID(pin)
}

// foreignSigUnderPin reports whether installed/<hash>.sig is a signature the
// pinned key made for hash under a ledger identity other than this one, by a
// key that is not this host's own: the install-to-record gap of a first
// adoption, which only config adopt may heal. It checks the Ed25519 signature
// itself — verifySignatureFile answers "foreign" on the log_id before it
// verifies anything, so it cannot tell a control plane's signature from
// junk. An empty ledger has no identity, so any log_id differs from it.
func foreignSigUnderPin(controlLog, hash string, records []ledger.Record) bool {
	pin, err := loadVerifyPub(verifyPubPath(controlLog))
	if err != nil {
		return false
	}
	data, err := os.ReadFile(config.SignaturePath(installedStore(controlLog), hash))
	if err != nil {
		return false
	}
	f, err := config.ParseSignatureFile(data)
	if err != nil || f.KeyID != config.KeyID(pin) || f.Hash != hash || !config.Verify(pin, f.Payload, f.Sig) {
		return false
	}
	if id, idErr := control.GenesisLogID(records); idErr == nil && f.LogID == id {
		return false
	}
	return !isOwnSigner(controlLog, pin)
}
