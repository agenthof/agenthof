package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"regexp"
	"time"

	"github.com/agenthof/agenthof/internal/apiclient"
	"github.com/agenthof/agenthof/internal/clientenv"
	"github.com/agenthof/agenthof/internal/config"
	"github.com/agenthof/agenthof/internal/control"
	"github.com/agenthof/agenthof/internal/identity"
	"github.com/agenthof/agenthof/internal/ledger"
)

var (
	// errAdoptUnsigned: the snapshot carries no signature.
	errAdoptUnsigned = errors.New("snapshot is not signed")
	// errAdoptUnknownKey: the signature names a key other than the pinned one.
	errAdoptUnknownKey = errors.New("signature is by a key other than the pinned key")
	// errAdoptFormat: the signature is in a payload format this build does not read.
	errAdoptFormat = errors.New("unsupported signature format")
)

// adoptPayload rebuilds the byte string the control plane signed for snap,
// from the facts the snapshot carries, and the adopted facts the local
// ledger will record. It is pure and does NOT verify: the caller verifies the
// signature over the returned payload under the pinned key. installed_at is
// normalized to UTC before it is rendered, so a wire offset (or a fraction
// with trailing zeros) cannot change a byte of the payload; the recorded
// installed_at is that same instant in canonical UTC form.
func adoptPayload(snap apiclient.ConfigSnapshot, pub ed25519.PublicKey) (payload []byte, facts control.Adopted, err error) {
	sig := snap.Signature
	switch {
	case sig == nil:
		return nil, control.Adopted{}, errAdoptUnsigned
	case sig.Format != config.SignatureFormatV1:
		return nil, control.Adopted{}, errAdoptFormat
	case sig.KeyID != config.KeyID(pub):
		return nil, control.Adopted{}, errAdoptUnknownKey
	}
	at := snap.InstalledAt.UTC()
	payload, err = config.SignaturePayload(snap.Hash, sig.LogID, snap.Version, at, sig.KeyID)
	if err != nil {
		return nil, control.Adopted{}, err
	}
	return payload, control.Adopted{
		ControlLogID: sig.LogID,
		Version:      snap.Version,
		InstalledAt:  at.Format(time.RFC3339Nano),
	}, nil
}

// maxSnapshotFile is the size cap on a saved snapshot document: the cap the
// API client puts on a response body.
const maxSnapshotFile = 8 << 20

// readSnapshotFile reads a saved `config pull --json` document. Unknown
// fields are tolerated (the wire is additive); a document without a hash is
// not a snapshot.
func readSnapshotFile(path string) (apiclient.ConfigSnapshot, error) {
	f, err := os.Open(path)
	if err != nil {
		return apiclient.ConfigSnapshot{}, err
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxSnapshotFile+1))
	if err != nil {
		return apiclient.ConfigSnapshot{}, err
	}
	if len(raw) > maxSnapshotFile {
		return apiclient.ConfigSnapshot{}, fmt.Errorf("%s is larger than %d bytes", path, maxSnapshotFile)
	}
	var snap apiclient.ConfigSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return apiclient.ConfigSnapshot{}, fmt.Errorf("%s is not a snapshot document: %w", path, err)
	}
	if snap.Hash == "" {
		return apiclient.ConfigSnapshot{}, fmt.Errorf("%s is not a snapshot document: no hash", path)
	}
	return snap, nil
}

// adoptRecorder appends the terminal "adopted" event of one invocation.
type adoptRecorder struct {
	controlLog string
	inv        identity.Invoker
	assertedAs string
	out        io.Writer
}

// record appends the event and prints the control head. The chain is known
// writable, so the recorded outcome and the exit code disagree only on an
// append that itself fails.
func (r adoptRecorder) record(outcome string, reason *control.Reason, hash string, facts *control.Adopted, bootstrap bool, code int) int {
	head, err := control.Append(r.controlLog, control.Event{
		Action:     "adopted",
		Outcome:    outcome,
		Reason:     reason,
		Invoker:    r.inv,
		AssertedAs: r.assertedAs,
		Witness:    control.CaptureWitness(),
		ConfigHash: hash,
		Bootstrap:  bootstrap,
		Adopted:    facts,
	})
	if err != nil {
		_, _ = fmt.Fprintln(r.out, err)
		if outcome == "success" {
			_, _ = fmt.Fprintln(r.out, "adopted; event NOT recorded")
		}
		return 1
	}
	_, _ = fmt.Fprintf(r.out, "control head: seq=%d sha256=%s\n", head.Count, head.Hash)
	return code
}

// keyIDText mirrors config.keyIDRE (a key id is 64 lowercase hex); the
// coupling is intentional, config exports no validator.
var keyIDText = regexp.MustCompile(`^[0-9a-f]{64}$`)

// printableKeyID is a key id fit to print and record: the snapshot is
// untrusted, so anything but the 64-hex form is not echoed.
func printableKeyID(id string) string {
	if keyIDText.MatchString(id) {
		return id
	}
	return "(malformed)"
}

// adoptSnapshot installs a control-plane-signed snapshot unaltered on this
// root, verifying everything BEFORE anything is installed, and records an
// "adopted" event carrying the facts the plane signed. It is the core of
// `config adopt`: no flag, environment or network access, so an engine can
// call it in-process. The pinned key is loaded under the exclusive
// installed-configuration lock, so a missing pin is a recorded refusal and
// cannot race. Order, pinned: the lock; the pin (never written here) and the
// no-signing-key hygiene; the bytes hash as the snapshot says; the signature
// verifies under the pin; the floor accepts the plane's (log_id, version);
// the record-keyed no-op test; then stage, re-verify the staged bytes, commit
// the pointer, write the detached signature, append the record, and advance
// the floor LAST. Returns 0 adopted or already adopted, 1 every refusal or
// fault. A refusal carries the snapshot's hash only after the bytes have
// been verified, and never an adopted payload.
func adoptSnapshot(req adoptRequest, out io.Writer) int {
	ctl, snap := req.ControlLog, req.Snapshot
	rec := adoptRecorder{controlLog: ctl, inv: req.Invoker, assertedAs: req.AssertedAs, out: out}
	refuse := func(code, msg, hash string) int {
		_, _ = fmt.Fprintf(out, "config adopt: %s\n", msg)
		return rec.record("refused", &control.Reason{Code: code, Message: truncateErr(errors.New(msg))}, hash, nil, false, 1)
	}
	// A fault's recorded reason names files relative to the control root and
	// store (the staging copy lives under it); the printed line keeps the full
	// error.
	roots := rootsFor(ctl, "", "", "")
	fault := func(err error, hash string) int {
		_, _ = fmt.Fprintf(out, "config adopt: %v\n", err)
		return rec.record("error", &control.Reason{Code: control.CodeIOError, Message: roots.recordedReason(err)}, hash, nil, false, 1)
	}

	unlock, lockErr := ledger.LockFile(installedLock(ctl))
	if lockErr != nil {
		if errors.Is(lockErr, ledger.ErrLockHeld) {
			_, _ = fmt.Fprintf(out, "config adopt: %s\n", msgLockBusy)
			return 1
		}
		return fault(lockErr, "")
	}
	defer unlock()

	// 1. The pin, and an adopting host does not sign.
	pinPath := verifyPubPath(ctl)
	pinBytes, err := os.ReadFile(pinPath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			_, _ = fmt.Fprintf(out, "config adopt: no pinned key at %s; pin the control plane's public key there first\n", pinPath)
			return rec.record("refused", &control.Reason{Code: control.CodeSignatureFailure, Message: "no pinned key"}, "", nil, false, 1)
		}
		// A read fault is not a verdict on the key. Printed whole; recorded
		// without the host path.
		_, _ = fmt.Fprintf(out, "config adopt: pinned key %s: %v\n", pinPath, err)
		return rec.record("error", &control.Reason{Code: control.CodeIOError, Message: "pinned key could not be read"}, "", nil, false, 1)
	}
	pub, err := config.ParseSigningPub(pinBytes)
	if err != nil {
		_, _ = fmt.Fprintf(out, "config adopt: pinned key %s: %v\n", pinPath, err)
		return rec.record("refused", &control.Reason{Code: control.CodeSignatureFailure, Message: "pinned key is not a usable public key"}, "", nil, false, 1)
	}
	state, err := signingStateOf(ctl)
	if err != nil {
		return fault(err, "")
	}
	if state.configured() {
		return refuse(control.CodeValidationFailed, "a signing key is configured on this host; an adopting host does not sign", "")
	}

	// 2. The bytes are the snapshot's.
	files := make(map[string][]byte, len(snap.Files))
	for rel, body := range snap.Files {
		if !config.ValidBundlePath(rel) {
			return refuse(control.CodeValidationFailed, "snapshot holds an invalid config path", "")
		}
		files[rel] = []byte(body)
	}
	got, err := config.HashFiles(files)
	if err != nil {
		return refuse(control.CodeValidationFailed, "snapshot files cannot be hashed: "+err.Error(), "")
	}
	if got != snap.Hash {
		return refuse(control.CodeValidationFailed, "snapshot does not hash as its pointer", "")
	}
	hash := snap.Hash

	// 3. The signature, under the pin.
	payload, facts, err := adoptPayload(snap, pub)
	switch {
	case errors.Is(err, errAdoptUnsigned):
		return refuse(control.CodeSignatureFailure, "snapshot is not signed", hash)
	case errors.Is(err, errAdoptUnknownKey):
		return refuse(control.CodeSignatureFailure, fmt.Sprintf("signature is by key %s; pinned key is %s", printableKeyID(snap.Signature.KeyID), config.KeyID(pub)), hash)
	case errors.Is(err, errAdoptFormat):
		return refuse(control.CodeSignatureFailure, "unsupported signature format", hash)
	case err != nil:
		return refuse(control.CodeSignatureFailure, "snapshot signature fields are malformed", hash)
	}
	if !config.Verify(pub, payload, snap.Signature.Sig) {
		return refuse(control.CodeSignatureFailure, "signature does not verify", hash)
	}

	// 4. The floor accepts the plane's position; nothing is written yet.
	if r := judgeFloor(ctl, facts.ControlLogID, facts.Version, verifyOnly); r != nil {
		return refuseFloor(ctl, facts, r, hash, out, rec)
	}

	// 4b. Already adopted: keyed on the record, the pointer and the .sig
	// together, never the hash alone, so a crash that left the .sig without
	// its record is healed by re-adopting rather than read as done.
	store := installedStore(ctl)
	sigBytes := config.SignatureFileBytes(payload, snap.Signature.Sig)
	ptr, hadPointer, ptrErr := config.InstalledHash(store)
	if ptrErr != nil {
		return fault(ptrErr, hash)
	}
	records, last, vref := vouchInstalled(ctl, hash)
	switch {
	case vref == nil:
		onDisk, readErr := os.ReadFile(config.SignaturePath(store, hash))
		if last.Action == "adopted" && last.Adopted != nil && *last.Adopted == facts &&
			readErr == nil && bytes.Equal(onDisk, sigBytes) &&
			ptrErr == nil && hadPointer && ptr == hash && config.VerifyInstalled(store, hash) == nil {
			_, _ = fmt.Fprintf(out, "already adopted: %s  version: %d\n", hash, facts.Version)
			// A record that outran a crashed floor write is healed here:
			// advancing is idempotent and never lowers the floor.
			if r := judgeFloor(ctl, facts.ControlLogID, facts.Version, verifyAndAdvance); r != nil {
				_, _ = fmt.Fprintf(out, "config adopt: floor NOT advanced: %s\n", r.Error())
				return 1
			}
			return 0
		}
	case vref.Transient():
		_, _ = fmt.Fprintf(out, "config adopt: %s\n", msgLockBusy)
		return 1
	case vref.Kind != verifyNotOnRecord:
		_, _ = fmt.Fprintf(out, "config adopt: %s\n", vref.Error())
		return 1
	}
	// Bootstrap: nothing was installed before this adoption. Unlike apply
	// (which keys on pointer absence alone), adopt also requires that the
	// ledger holds no installing record, so a first adoption over an
	// unrecorded local pointer is not called a bootstrap. A pointer that
	// already names this very snapshot with no install on record is this
	// adoption's own interrupted attempt.
	_, installedOnRecord := control.LastInstalling(records)
	bootstrap := !installedOnRecord && (!hadPointer || ptr == hash)

	// 5. Install.
	temp, err := config.StageFiles(store, files)
	if err != nil {
		return fault(err, hash)
	}
	staged, err := config.HashDir(temp)
	if err != nil {
		_ = os.RemoveAll(temp)
		return fault(err, hash)
	}
	if staged != hash {
		_ = os.RemoveAll(temp)
		return refuse(control.CodeValidationFailed, "staged bytes do not hash as the snapshot", hash)
	}
	if err := config.CommitSnapshot(store, temp, hash); err != nil {
		_ = os.RemoveAll(temp)
		return fault(err, hash)
	}
	if os.Getenv("AGENTHOF_TEST_CRASH_AT") == "adopt_after_commit_before_sig" {
		_, _ = fmt.Fprintln(out, "adopt: process ended after the pointer moved, before the signature was written")
		return 1
	}
	if err := config.WriteSignatureFile(store, hash, payload, snap.Signature.Sig); err != nil {
		return fault(err, hash)
	}
	if os.Getenv("AGENTHOF_TEST_CRASH_AT") == "adopt_after_sig_before_record" {
		_, _ = fmt.Fprintln(out, "adopt: process ended after the signature was written, before the record")
		return 1
	}
	_, _ = fmt.Fprintf(out, "adopted: %s\nversion: %d  control ledger: %s  key_id: %s\n", hash, facts.Version, facts.ControlLogID, snap.Signature.KeyID)
	if code := rec.record("success", nil, hash, &facts, bootstrap, 0); code != 0 {
		return code
	}
	if os.Getenv("AGENTHOF_TEST_CRASH_AT") == "adopt_after_record_before_floor" {
		_, _ = fmt.Fprintln(out, "adopt: process ended after the record, before the floor advanced")
		return 1
	}
	if r := judgeFloor(ctl, facts.ControlLogID, facts.Version, verifyAndAdvance); r != nil {
		_, _ = fmt.Fprintf(out, "config adopt: floor NOT advanced: %s\n", r.Error())
		return 1
	}
	return 0
}

// refuseFloor prints a floor refusal whole (the foreign-ledger line names the
// verify.floor path so the operator can act on it) and records a path-free
// reason: a foreign ledger by its two ids only, an unreadable or unwritable
// floor as an io fault with fixed text.
func refuseFloor(ctl string, facts control.Adopted, r *verifyRefusal, hash string, out io.Writer, rec adoptRecorder) int {
	_, _ = fmt.Fprintf(out, "config adopt: %s\n", r.Error())
	switch r.Kind {
	case verifyForeignLedger:
		floorID, _, _, _ := readVerifyFloor(ctl)
		msg := fmt.Sprintf("snapshot is of control ledger %s; this host last verified ledger %s", facts.ControlLogID, floorID)
		return rec.record("refused", &control.Reason{Code: control.CodeSignatureFailure, Message: truncateErr(errors.New(msg))}, hash, nil, false, 1)
	case verifyNotVerifiable:
		return rec.record("error", &control.Reason{Code: control.CodeIOError, Message: "verified floor could not be read"}, hash, nil, false, 1)
	}
	return rec.record("refused", &control.Reason{Code: control.CodeSignatureFailure, Message: truncateErr(r)}, hash, nil, false, 1)
}

// adoptRequest is what adoptSnapshot needs: no flag, no environment.
type adoptRequest struct {
	ControlLog string
	Snapshot   apiclient.ConfigSnapshot
	Invoker    identity.Invoker
	AssertedAs string
}

// cmdConfigAdopt is `config adopt`: install a control-plane-signed snapshot
// on this root unaltered, from a running serve API (--server, with its own
// bearer --server-token or AGENTHOF_SERVER_TOKEN; never the invoker's
// --token, which says who is adopting) or from a saved `config pull --json`
// document (--snapshot). Exactly one source. The host is a pure consumer: it
// holds only the control plane's PINNED public key (verify.pub, put there out
// of band) and never signs. Order: flags; the invoker; the root's integrity
// posture; the ledger writable; a refused token (recorded); the fetch,
// outside any lock; then adoptSnapshot. Exit 0 adopted or already adopted; 1
// every refusal or fault; 2 usage.
func cmdConfigAdopt(args []string, out io.Writer) int {
	fs := flag.NewFlagSet("config adopt", flag.ContinueOnError)
	controlLog := fs.String("control-log", ".agenthof/control.jsonl", "control-plane ledger path; the configuration is installed beside it")
	server := fs.String("server", "", "adopt the snapshot an agenthof serve API at this base URL serves; needs --server-token or AGENTHOF_SERVER_TOKEN")
	serverToken := fs.String("server-token", "", "bearer for --server (env AGENTHOF_SERVER_TOKEN); never --token or AGENTHOF_TOKEN")
	snapshot := fs.String("snapshot", "", "adopt the snapshot in this file, a saved config pull --json document")
	as := fs.String("as", "", "invoker identity (defaults to the OS user); ignored when --token is given")
	groups := fs.String("groups", "", "comma-separated groups asserted for the --as identity; DEV ONLY — self-asserted, not verified, ignored when --token is given")
	token := fs.String("token", "", "raw OIDC token to authenticate the invoker (env AGENTHOF_TOKEN fallback); when set, identity comes from the token; it must carry a verified email")
	fs.SetOutput(out)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	// p1. Exactly one source; a server needs its bearer.
	if (*server == "") == (*snapshot == "") {
		_, _ = fmt.Fprintln(out, "config adopt: give exactly one of --server or --snapshot")
		return 2
	}
	bearer := *serverToken
	if bearer == "" {
		bearer = os.Getenv("AGENTHOF_SERVER_TOKEN")
	}
	if *server != "" && bearer == "" {
		_, _ = fmt.Fprintln(out, "config adopt: --server needs --server-token or AGENTHOF_SERVER_TOKEN")
		return 2
	}
	// p2. The invoker.
	inv, assertedAs, refused, usageErr, verifyErr := resolveInvoker(*as, *groups, *token)
	if usageErr {
		_, _ = fmt.Fprintln(out, "config adopt: AGENTHOF_OIDC_ISSUER must be set in the environment to authenticate --token")
		return 2
	}
	// p3. The root's integrity posture.
	if _, err := loadIntegrity(*controlLog); err != nil {
		_, _ = fmt.Fprintf(out, "config adopt: %v\n", err)
		return 2
	}
	// p4. The ledger must be writable before anything is recorded.
	if !controlLedgerWritable("config adopt", *controlLog, out) {
		return 1
	}
	// p5. A refused token: the recorded reason is fixed.
	if refused {
		_, _ = fmt.Fprintf(out, "config adopt: token authentication failed: %v\n", verifyErr)
		return adoptRecorder{controlLog: *controlLog, inv: inv, assertedAs: assertedAs, out: out}.
			record("refused", &control.Reason{Code: control.CodeTokenVerificationFailed, Message: "token verification failed"}, "", nil, false, 1)
	}
	// p6. The snapshot, outside any lock.
	var snap apiclient.ConfigSnapshot
	if *server != "" {
		clientenv.WarnInsecureServer(*server, os.Stderr)
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		s, err := apiclient.New(*server, bearer, nil).PullConfig(ctx)
		cancel()
		if err != nil {
			_, _ = fmt.Fprintf(out, "config adopt: %v\n", err)
			return 1
		}
		if s.Hash == "" {
			_, _ = fmt.Fprintln(out, "config adopt: the server answered no snapshot")
			return 1
		}
		snap = s
	} else {
		s, err := readSnapshotFile(*snapshot)
		if err != nil {
			_, _ = fmt.Fprintf(out, "config adopt: %v\n", err)
			return 1
		}
		snap = s
	}
	return adoptSnapshot(adoptRequest{ControlLog: *controlLog, Snapshot: snap, Invoker: inv, AssertedAs: assertedAs}, out)
}
