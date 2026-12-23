package main

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"io/fs"
	"time"
	"unicode/utf8"

	"github.com/agenthof/agenthof/internal/apiclient"
	"github.com/agenthof/agenthof/internal/authz"
	"github.com/agenthof/agenthof/internal/config"
	"github.com/agenthof/agenthof/internal/control"
	"github.com/agenthof/agenthof/internal/identity"
	"github.com/agenthof/agenthof/internal/ledger"
)

// pullRequest is one read of the installed configuration for distribution.
type pullRequest struct {
	ControlLog string
	// Authorize is true on the API path: Invoker is the verified token and
	// is authorized against the installed roles (pull, or apply). The local
	// reader (config pull without --server) passes false: the caller owns
	// the filesystem and reads the store as audit control reads the ledger,
	// with no identity and no gate.
	Authorize bool
	Invoker   identity.Invoker
}

// pullKind is the terminal outcome of pullConfig. The host maps it to a
// status and the handler to an HTTP code; none of them is recorded.
type pullKind int

const (
	pulled               pullKind = iota // 200
	pullNothingInstalled                 // 404: no pointer
	pullRefused                          // 403: no role grants pull or apply to the invoker
	pullStoreUnusable                    // 500: pointer unreadable or malformed, roles unreadable, snapshot gone or mismatched
	pullNotBundleable                    // 500: a file name or encoding a bundle cannot carry
	pullLedgerDamaged                    // 500: torn, broken or unreadable control ledger
	pullBusy                             // 503: the ledger's flock is held past the retry
	pullNotRecorded                      // 503: the ledger does not vouch for the pointer
	pullNotSigned                        // 503: signing is configured and installed/<hex>.sig is absent, stale, foreign or does not verify
	pullAdopted                          // 422: the installed configuration is adopted; this host does not re-serve it
)

// pullOutcome is what both callers read.
type pullOutcome struct {
	Kind     pullKind
	Snapshot apiclient.ConfigSnapshot // hash, version, installed_at (UTC), files, signature — set on pulled
	Err      error                    // the real cause for the host's log; never served
}

// errNotSigned wraps every cause of a not-signed verdict; errSignatureNewer
// is the one benign cause — the .sig names a version above the vouched
// install, so this read raced an install that landed between the ledger
// read and the file read; a retry gets 200 and no remedy is due.
var (
	errNotSigned      = errors.New("not signed")
	errSignatureNewer = errors.New("signature is newer than the vouched install; retry")
)

// pullAllowed is the pull action's authorization: pull, or apply, which
// includes it (constitution, Article VI). It is the ONE place the
// implication lives; authz.ControlAllows stays op-by-op.
func pullAllowed(roles []config.RoleDef, inv identity.Invoker) bool {
	return authz.ControlAllows(roles, inv, "pull") || authz.ControlAllows(roles, inv, "apply")
}

// pullConfig is THE pull — the server (Authorize) and the local reader
// both call it. It is a read: nothing here appends to the control ledger,
// nothing takes the installed-configuration writer lock, nothing writes
// under the store. Order, pinned: (1) the lenient roles read decides
// nothing-installed and store-unusable before anyone is authorized — with
// no readable roles there is nobody to decide with; (2) authorize; (3) the
// snapshot named by the hash step 1 returned, verified over the bytes
// returned — never a second pointer read, so a concurrent apply cannot
// make this serve one snapshot under another's roles; (4) every file must
// be text a bundle can carry; (5) the ledger, last, because it is the
// expensive step and the one that can block on a lock — a refused or empty
// pull never pays it; (6) the ledger must vouch for the hash served: the
// last installing event names it, or the answer is "not yet on record";
// (6b) an adopted lineage is not re-served: the answer is refused as
// adopted, before any signing state is read; (7) when a signing key is configured beside the ledger, installed/<hex>.sig
// must exist and verify — under signing.pub, for exactly the served hash,
// log_id, version and installed_at — or the answer is "not yet signed"; the
// pull never reads signing.key.
func pullConfig(req pullRequest) pullOutcome {
	store := installedStore(req.ControlLog)
	var (
		files map[string][]byte
		hash  string
	)
	if req.Authorize {
		roles, h, installed, err := config.InstalledRoles(store)
		if err != nil {
			return pullOutcome{Kind: pullStoreUnusable, Err: err}
		}
		if !installed {
			return pullOutcome{Kind: pullNothingInstalled}
		}
		if !pullAllowed(roles, req.Invoker) {
			return pullOutcome{Kind: pullRefused}
		}
		files, err = config.SnapshotBundle(store, h)
		if err != nil {
			return bundleFailure(err)
		}
		hash = h
	} else {
		f, h, installed, err := config.InstalledBundle(store)
		if err != nil {
			return bundleFailure(err)
		}
		if !installed {
			return pullOutcome{Kind: pullNothingInstalled}
		}
		files, hash = f, h
	}
	for rel, data := range files {
		if !utf8.Valid(data) {
			return pullOutcome{Kind: pullNotBundleable, Err: fmt.Errorf("installed config %s: %s: not valid UTF-8; a bundle carries text", hash, rel)}
		}
	}

	v, verr := control.Read(req.ControlLog, ledger.Locked)
	records := v.Records
	switch {
	case errors.Is(verr, ledger.ErrLockHeld):
		return pullOutcome{Kind: pullBusy, Err: verr}
	case errors.Is(verr, fs.ErrNotExist):
		// Something is installed and no ledger exists: an empty chain, which
		// vouches for nothing. Not damage — the answer below is "not yet on
		// record", the same answer as any unrecorded install.
		records = nil
	case verr != nil:
		// Torn, broken, or unreadable. The valid prefix of a torn ledger is
		// not used to vouch: the interrupted write may be the very record
		// this read needs, and a distribution read must not guess.
		return pullOutcome{Kind: pullLedgerDamaged, Err: verr}
	}
	last, found := control.LastInstalling(records)
	if !found || last.ConfigHash != hash {
		return pullOutcome{Kind: pullNotRecorded}
	}
	// An adopted configuration is not re-served: it is the control plane's to
	// distribute, so this host answers no pull for it, signed or not. Decided
	// here, before the signing state is read, so a host with signing off
	// never serves the adopted bytes unsigned under a local version.
	if control.InAdoptedLineage(records) {
		return pullOutcome{Kind: pullAdopted}
	}
	// The ONE normalization of the install time: the served installed_at
	// and — when signing — the signed line are both this value, so the two
	// strings are one rendering by construction. Nothing else touches last.Time.
	at := last.Time.UTC()
	snap := apiclient.ConfigSnapshot{Hash: hash, Version: last.Seq, InstalledAt: at, Files: make(map[string]string, len(files))}
	for rel, data := range files {
		snap.Files[rel] = string(data)
	}

	// (7) The signature, last: its payload needs the vouched (log_id,
	// version, time). Key-file faults are named before ledger faults, and
	// neither is reported as "not signed". Not configured → unsigned 200;
	// signing.key without signing.pub → store unusable (the keygen remedy
	// in the cause); signing.pub unreadable → store unusable; a genesis
	// without log_id → ledger damaged; then the .sig itself.
	state, err := signingStateOf(req.ControlLog)
	if err != nil {
		return pullOutcome{Kind: pullStoreUnusable, Err: err}
	}
	switch state {
	case signingOff:
		return pullOutcome{Kind: pulled, Snapshot: snap}
	case signingKeyOnly:
		return pullOutcome{Kind: pullStoreUnusable, Err: fmt.Errorf("%s present without %s; run: agenthof config keygen --control-log %s", signingKeyPath(req.ControlLog), signingPubPath(req.ControlLog), req.ControlLog)}
	}
	pub, err := loadSigningPub(req.ControlLog)
	if err != nil {
		return pullOutcome{Kind: pullStoreUnusable, Err: err}
	}
	logID, err := control.GenesisLogID(records)
	if err != nil {
		return pullOutcome{Kind: pullLedgerDamaged, Err: err}
	}
	sig, err := servedSignature(store, hash, logID, last.Seq, at, pub)
	switch {
	case errors.Is(err, errNotSigned):
		return pullOutcome{Kind: pullNotSigned, Err: err}
	case err != nil:
		return pullOutcome{Kind: pullStoreUnusable, Err: err}
	}
	snap.Signature = sig
	return pullOutcome{Kind: pulled, Snapshot: snap}
}

// servedSignature is verifySignatureFile for the pull: THE signature of the
// vouched install under the host's own signing.pub — existence is never
// enough, since the file is overwritten on every install of <hex> and a stale
// one would make every edge see "bad signature" with nothing telling either
// side to retry — converted to the wire shape. Every not-signed cause is a
// *signatureVerdict (errors.Is(err, errNotSigned)); a read failure other than
// not-exist is store damage.
func servedSignature(store, hash, logID string, version int, at time.Time, pub ed25519.PublicKey) (*apiclient.ConfigSignature, error) {
	f, err := verifySignatureFile(store, hash, logID, version, at, pub)
	if err != nil {
		return nil, err
	}
	return &apiclient.ConfigSignature{Format: config.SignatureFormatV1, LogID: f.LogID, KeyID: f.KeyID, Sig: f.Sig}, nil
}

// bundleFailure classifies a snapshot read that failed: a name a bundle
// cannot carry is its own kind; everything else — a malformed pointer, a
// snapshot that is gone, bytes that do not hash as the pointer — is store
// damage.
func bundleFailure(err error) pullOutcome {
	if errors.Is(err, config.ErrNotBundleable) {
		return pullOutcome{Kind: pullNotBundleable, Err: err}
	}
	return pullOutcome{Kind: pullStoreUnusable, Err: err}
}
