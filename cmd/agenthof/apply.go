package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"

	"github.com/agenthof/agenthof/internal/authz"
	"github.com/agenthof/agenthof/internal/config"
	"github.com/agenthof/agenthof/internal/control"
	"github.com/agenthof/agenthof/internal/identity"
	"github.com/agenthof/agenthof/internal/ledger"
	"github.com/agenthof/agenthof/internal/origin"
	"github.com/agenthof/agenthof/internal/registry"
)

// hashConfigDir computes a config directory's join-key hash for
// applyConfig and cmdRegistryFlip. It is a var (rather than a direct
// config.HashDir call) so tests can force a hash failure independently of
// LoadDir/Build's own read of the same files — the two read the same
// bytes via the same enumeration, so there is no way to make one fail
// without the other through the filesystem alone.
var hashConfigDir = config.HashDir

// msgInstalledNotRecorded is apply's analogue of the kill switch's "state
// changed; event NOT recorded": the snapshot is installed and the pointer
// flipped, but the success event could not be appended. audit control and
// audit verify control surface the resulting pointer-vs-ledger mismatch.
const msgInstalledNotRecorded = "installed; event NOT recorded"

// msgInstalledNotSigned is the twin of msgInstalledNotRecorded for the
// sign step: the snapshot is installed and its success recorded, but
// signing is configured and the signature could not be written. The pull
// answers "not yet signed" until config sign repairs it.
const msgInstalledNotSigned = "installed; signature NOT written"

// msgInstalledCompanionNotRecorded: the install is recorded but the companion
// (grant/revoke) event is not; the caller must not treat it as a clean success.
const msgInstalledCompanionNotRecorded = "installed; companion event NOT recorded"

// applyCompanionAppend appends the Companion event; a variable so a test can
// force its failure after a real install append.
var applyCompanionAppend = control.Append

// msgLockBusy is printed, after the command's own prefix, when another
// process holds the installed-configuration writer lock (or, at the
// ledger-writable check, the ledger's own flock) past the lock timeout.
// Nothing was read, nothing is recorded: contention, not a denial.
const msgLockBusy = "another agenthof process holds the installed-configuration lock; retry"

// msgBootstrapDisabled is the recorded not_authorized reason for an apply
// that arrives while nothing is installed and the caller did not permit a
// bootstrap (the server without --allow-api-bootstrap).
const msgBootstrapDisabled = "not authorized: nothing is installed and bootstrap over the API is not enabled (serve --allow-api-bootstrap); apply locally first"

// msgNothingInstalled is the recorded not_authorized reason for a control
// command that reads no configuration directory and finds nothing installed
// to authorize against (gateway provision, runs prune): there are no roles
// to grant anything, and nothing to fall back to. Path-free; the hint
// printed beside it names the store and the apply to run.
const msgNothingInstalled = "not authorized: nothing is installed; apply a configuration first"

// msgStagedDiffers is the recorded io_error reason when a bundle's staged
// copy does not hash as the bundle itself: the filesystem changed a name or
// the bytes between staging and hashing, and nothing is installed.
const msgStagedDiffers = "staged copy differs from the proposal"

// applySource is the proposed configuration: the --config directory (CLI)
// or a bundle received over the API. Stage copies it into a fresh
// .staging-* temp under store; Hash is its config hash WITHOUT staging —
// the forensic hash a refused record carries (the directory is hashed
// before any copy, as it always was: an unauthorized caller causes no
// write to the store).
type applySource interface {
	Stage(store string) (temp string, err error)
	Hash() (string, error)
	// verifyStaged reports whether applyConfig must confirm the staged copy
	// hashes exactly as Hash() before it commits (step 9a). A source answers
	// for itself, so a future source cannot silently skip the identity check
	// by escaping a concrete type assertion.
	verifyStaged() bool
	// sourceDir is the host directory the proposal is read from, "" for a
	// source that has none. Its read errors name it, so the recorded reason
	// must strip it.
	sourceDir() string
}

// dirSource is a configuration directory, read once by StageSnapshot.
type dirSource string

func (d dirSource) Stage(store string) (string, error) { return config.StageSnapshot(store, string(d)) }
func (d dirSource) Hash() (string, error)              { return hashConfigDir(string(d)) }

// verifyStaged is false: a directory is read once by StageSnapshot, whose
// copy is HashDir-identical to the source by construction.
func (d dirSource) verifyStaged() bool { return false }

// sourceDir is the --config directory.
func (d dirSource) sourceDir() string { return string(d) }

// bundleSource is an in-memory proposal whose bytes the client already
// hashed; applyConfig requires the staged copy to hash exactly as the
// bundle before it commits (step 9a).
type bundleSource map[string][]byte

func (b bundleSource) Stage(store string) (string, error) { return config.StageFiles(store, b) }
func (b bundleSource) Hash() (string, error)              { return config.HashFiles(b) }

// verifyStaged is true: the bytes arrived over the wire and the filesystem
// may fold a name or normalize a rune, so the staged copy must hash as the
// proposal before anything installs.
func (b bundleSource) verifyStaged() bool { return true }

// sourceDir is "": a bundle has no host directory.
func (b bundleSource) sourceDir() string { return "" }

// applyPrecondition is the compare-and-swap on the installed pointer. nil
// means none (the CLI without --if-installed). ExpectNone: proceed only if
// nothing is installed. Otherwise ExpectInstalled must equal the pointer
// read under the writer lock.
type applyPrecondition struct {
	ExpectInstalled string
	ExpectNone      bool
}

// applyRequest is everything one apply needs.
type applyRequest struct {
	ControlLog   string
	Invoker      identity.Invoker
	AssertedAs   string
	Source       applySource
	Precondition *applyPrecondition
	// AllowBootstrap permits an apply while nothing is installed. The CLI
	// always passes true (the caller owns the filesystem); the server passes
	// its --allow-api-bootstrap flag.
	AllowBootstrap bool
	// Origin is nil on the CLI; via:"api" from the server.
	Origin *origin.Origin
	// Companion (door-only, default nil) is one extra event — a grant/revoke
	// record — appended inside the writer lock after the install event, so no
	// other install can land between them (unlocked refusal records may
	// interleave; the two are not guaranteed seq-adjacent). It is validated
	// BEFORE anything installs (control.ValidateCompanion); a malformed one is
	// a recorded refusal with nothing installed. A genuine append failure
	// after the install yields applyInstalledCompanionFailed, never a clean
	// success.
	Companion *control.Event
}

// applyKind is the terminal outcome of applyConfig.
type applyKind int

const (
	applyInstalled                applyKind = iota // success recorded (Bootstrap when nothing was installed)
	applyLedgerDamaged                             // control.Writable failed; nothing recorded; the caller prints the repair hint
	applyBusy                                      // the writer lock (or the ledger flock) is held elsewhere; nothing recorded
	applyRotationIncomplete                        // the active segment is sealed and not yet rotated; nothing recorded; the caller prints the completion hint
	applyRefused                                   // recorded refused/not_authorized
	applyAdopted                                   // recorded refused/config_adopted: the installed configuration is adopted, so it is not authored here
	applyPreconditionFailed                        // CAS mismatch; nothing recorded
	applyRejected                                  // recorded rejected/validation_failed
	applyError                                     // recorded error/io_error
	applyAppendFailed                              // a terminal append itself failed (printed, exit 1)
	applyInstalledNotRecorded                      // committed; the success append failed
	applyInstalledNotSigned                        // committed and recorded; signing is configured and the signature could not be written
	applyInstalledCompanionFailed                  // committed and recorded, but the Companion event's append failed (it is NOT recorded)
)

// applyOutcome is what both callers read; every line the CLI prints was
// already written to out by applyConfig.
type applyOutcome struct {
	Kind        applyKind
	ConfigHash  string          // the hash recorded (installed / rejected / refused), else ""
	CurrentHash string          // the pointer read under the lock; "" when nothing was installed
	Installed   bool            // something was installed when the apply began
	Head        ledger.Head     // the control head after the apply's own recorded event (zero when none); a Companion's head is CompanionHead
	Reason      *control.Reason // refused / rejected / error
	Errors      []error         // rejected: every load error, then every validation error, in print order
	Agents      int             // installed: the registry ok counts
	Workflows   int
	Roles       int
	KeyID       string // installed: the signing key's id, when a signature was written
	SignCause   error  // the sign step's failure, set whenever it failed (also under installed_companion_failed); printed by the CLI, logged by the host, never served
	// Cause is the full, path-bearing error behind an applyError outcome. The
	// CLI has already printed it; the serve host logs it, because over the API
	// the apply prints to io.Discard and the recorded reason is the only other
	// place the failure is named. Never served.
	Cause error
	// Staging is the staging copy's directory when one was made: the root a
	// load error's path is relative to, so the host can strip it from a served
	// error. Never served.
	Staging string
	// CompanionHead is the control head after the Companion event, set only
	// when it was appended; CompanionCause is why it was not (kind
	// applyInstalledCompanionFailed).
	CompanionHead  *ledger.Head
	CompanionCause error
	// KillSwitchReverts: on an install over an existing snapshot, the agents
	// whose enabled bit this apply overwrote relative to the installed snapshot
	// — the signature of a kill-switch flip being overwritten (a declared
	// enabled change produces the same diff). Empty on a bootstrap and on every
	// non-installed outcome. The CLI prints the loud warning; the server
	// surfaces it on the wire and logs it.
	KillSwitchReverts []enabledChange
	// PausedWorkflows: after a successful install, the workflows whose steps
	// reference a disabled agent — installed and valid, but paused at admission
	// until the agent is enabled. Set on every installed-class outcome (a
	// bootstrap included), empty otherwise. The CLI prints the advisory; the
	// server surfaces it on the wire and logs it.
	PausedWorkflows []pausedWorkflow
}

// pausedWorkflow is one workflow left paused because one or more of its steps
// reference a disabled agent.
type pausedWorkflow struct {
	Workflow       string
	DisabledAgents []string
}

// enabledChange is one agent whose enabled bit the installed snapshot and the
// applied source disagree on — what a kill-switch flip being overwritten, or a
// declared enabled change, looks like.
type enabledChange struct {
	Agent      string
	WasEnabled bool // the installed snapshot's state (a kill-switch flip, or a prior install)
	NowEnabled bool // the state the source installs
}

// applyRun carries one apply's state through its recording helpers.
type applyRun struct {
	req applyRequest
	out io.Writer
	res applyOutcome
}

// applyConfig is THE apply — the CLI and the server both call it. Order,
// pinned: (1) ledger writable; (2) writer lock, held through the success
// append; (3) InstalledRoles, byte-verified; (3b) the ledger's vouch; (4) authorize against the installed roles
// (or refuse a bootstrap the caller did not permit); (5) precondition; (6)
// stage; (7) load; (8) build + no-apply-floor; (9) hash, and 9a for a
// bundle: the staged copy must hash as the proposal; (10) commit; (11)
// registry ok, the crash hook, the success append; (12) sign, when a signing
// key is configured. It writes to out
// exactly the lines cmdApply printed before it existed; the CLI passes
// stdout, the server io.Discard, and both read the outcome.
func applyConfig(req applyRequest, out io.Writer) applyOutcome {
	a := &applyRun{req: req, out: out}

	// 1. The control chain must be writable before anything is recorded.
	// Contention on a healthy ledger is busy, never damage; a sealed, not
	// yet rotated active is an owed completion (audit seal), never damage.
	if err := control.Writable(req.ControlLog); err != nil {
		switch {
		case errors.Is(err, ledger.ErrLockHeld):
			_, _ = fmt.Fprintf(out, "apply: %s\n", msgLockBusy)
			return a.done(applyBusy)
		case errors.Is(err, control.ErrSealed):
			_, _ = fmt.Fprintf(out, "apply: %v\n", err)
			return a.done(applyRotationIncomplete)
		}
		return a.done(applyLedgerDamaged)
	}

	// 2. The writer lock: every pointer writer — this apply, a concurrent
	// apply in another process, the kill switch — serializes here, so the
	// roles read below are the roles of the configuration this apply
	// installs over. Lock order is store → ledger (each Append takes the
	// ledger flock inside the writer lock); nothing takes them the other
	// way round. Released by defer after the success append (step 11).
	unlock, lockErr := ledger.LockFile(installedLock(req.ControlLog))
	if lockErr != nil {
		if errors.Is(lockErr, ledger.ErrLockHeld) {
			_, _ = fmt.Fprintf(out, "apply: %s\n", msgLockBusy)
			return a.done(applyBusy)
		}
		// The lock file cannot be created or opened (an unwritable
		// .agenthof/): the StageSnapshot-failure class — the ledger is known
		// writable, so it is recorded.
		_, _ = fmt.Fprintln(out, lockErr)
		return a.ioError(lockErr)
	}
	defer unlock()

	// 3. The installed configuration's roles, read under the lock.
	store := installedStore(req.ControlLog)
	installedRoles, currentHash, installed, instErr := config.InstalledRoles(store)
	if instErr != nil {
		// A pointer that is present but cannot be honored — malformed, or
		// naming a snapshot whose roles cannot be read or whose bytes do not
		// hash as the pointer: nobody can be
		// authorized. Fail closed, recorded, and name the one way out, which
		// is itself recorded as a bootstrap.
		_, _ = fmt.Fprintln(out, instErr)
		_, _ = fmt.Fprint(out, installedHatch("apply", "apply", store))
		return a.ioError(instErr)
	}
	a.res.CurrentHash, a.res.Installed = currentHash, installed

	// 3b. The ledger must vouch for the pointer those roles came from: the
	// LAST install it records is this hash (vouchInstalled — the execution
	// read's judgment, under this exclusive lock definitive). No vouched
	// roles exist until it passes, so it precedes authorization — an
	// unauthorized caller learns the store's vouch STATE, never its hash —
	// and the precondition. Busy and a damaged ledger are unrecorded, as at
	// step 1 (a damaged ledger here is a race past step 1); not on record is
	// a recorded refusal with the proposal's hash, as every refusal is.
	if installed {
		records, _, refusal := vouchInstalled(req.ControlLog, currentHash)
		switch {
		case refusal == nil:
			// 3b'. The vouched install descends from an adoption: nothing here
			// authors it, whoever asks. Same disclosure class as the vouch
			// verdict, and no role can make it succeed, so it too precedes
			// authorization.
			if reason := refuseIfAdoptedLineage(records, installed); reason != nil {
				return a.refusedAs(applyAdopted, reason)
			}
		case refusal.Transient():
			_, _ = fmt.Fprintf(out, "apply: %s\n", msgLockBusy)
			return a.done(applyBusy)
		case refusal.Kind != verifyNotOnRecord:
			_, _ = fmt.Fprintf(out, "apply: %s\n", refusal.Error())
			return a.done(applyLedgerDamaged)
		default:
			_, _ = fmt.Fprintf(out, "apply: %s\n", refusal.Error())
			h, hashErr := req.Source.Hash()
			if hashErr != nil {
				return a.hashFailure(hashErr)
			}
			return a.record(applyRefused, "refused", vouchRefused(refusal), h)
		}
	}

	// 4. Authorize BEFORE the proposal is read, against the roles of the
	// configuration already installed: a caller those roles grant no `apply`
	// learns one refusal — never the proposal's validation errors — and
	// cannot grant themselves anything in the change itself. Nothing
	// installed is the bootstrap: permitted when the caller allows it (the
	// CLI always does — in CLI mode the filesystem is the root of trust;
	// docs/control-plane-lifecycle.md says so) and a recorded refusal
	// otherwise. Authorization precedes the precondition so an unauthorized
	// caller learns nothing about the installed hash and, since the vouch
	// precedes it, nothing about whether the pointer is on record beyond that
	// verdict.
	if installed && !authz.ControlAllows(installedRoles, req.Invoker, "apply") {
		return a.refused(control.NotAuthorized("apply"))
	}
	if !installed && !req.AllowBootstrap {
		return a.refused(&control.Reason{Code: control.CodeNotAuthorized, Message: msgBootstrapDisabled})
	}

	// 5. The precondition — a stale-client check against the pointer read
	// under the lock. Not recorded: no governance decision was made and the
	// proposal was never looked at.
	if p := req.Precondition; p != nil {
		if (p.ExpectNone && installed) || (!p.ExpectNone && p.ExpectInstalled != currentHash) {
			_, _ = fmt.Fprintf(out, "apply: precondition failed: installed configuration is %s, not %s\n", orNothing(currentHash), expected(p))
			return a.done(applyPreconditionFailed)
		}
	}

	// 5b. A Companion is judged before anything installs: it may only be a
	// well-formed grant/revoke record, so its later append cannot fail on shape
	// and can never be an installing record.
	if req.Companion != nil {
		if err := control.ValidateCompanion(req.Companion); err != nil {
			return a.refused(&control.Reason{Code: control.CodeValidationFailed, Message: truncateErr(err)})
		}
	}

	// 6. Snapshot-first: one read of the proposed bytes into the store, then
	// everything below — parse, validate, hash, install — is over the copy.
	// A copy that cannot be made is a genuine I/O denial, recorded hash-less.
	temp, stageErr := req.Source.Stage(store)
	if stageErr != nil {
		_, _ = fmt.Fprintln(out, stageErr)
		return a.ioError(stageErr)
	}
	a.res.Staging = temp
	committed := false
	defer func() {
		// A copy that was never installed is removed; after CommitSnapshot
		// the temp no longer exists (renamed, or discarded as a duplicate).
		if !committed {
			_ = os.RemoveAll(temp)
		}
	}()

	// 7. Load.
	cfg, loadErrs := config.LoadDir(temp)
	for _, e := range loadErrs {
		_, _ = fmt.Fprintln(out, e)
	}
	a.res.Errors = append(a.res.Errors, loadErrs...)
	if len(loadErrs) > 0 {
		// The copy succeeded, so the bytes are readable: a parse failure here
		// is a rejectable config, recorded with the copy's hash.
		return a.rejected(temp, loadErrs[0])
	}

	// 8. Build + the no-apply floor.
	valErrs := configFindings(cfg)
	for _, e := range valErrs {
		_, _ = fmt.Fprintln(out, e.Error())
		a.res.Errors = append(a.res.Errors, e)
	}
	if len(valErrs) > 0 {
		return a.rejected(temp, valErrs[0])
	}

	// 9. config_hash is required on a "success" event, and it names the
	// snapshot directory: routed through the hashConfigDir seam so a hash
	// failure is exercisable by a test — recorded as io_error, never a
	// hash-less success, and nothing installed.
	h, hashErr := hashConfigDir(temp)
	if hashErr != nil {
		return a.hashFailure(hashErr)
	}
	// 9a. A bundle must install exactly the bytes the client hashed: a 200
	// can never name a hash the client did not compute, whatever the
	// filesystem did to names or bytes in between (case folding, Unicode
	// normalization). A directory is read once by StageSnapshot and may
	// legitimately differ from a hash computed earlier, so it is exempt.
	if req.Source.verifyStaged() {
		want, err := req.Source.Hash()
		if err != nil {
			return a.hashFailure(err)
		}
		if want != h {
			_, _ = fmt.Fprintln(out, msgStagedDiffers)
			return a.ioError(errors.New(msgStagedDiffers))
		}
	}

	// 10. Install. CommitSnapshot leaves `current` untouched on any error:
	// nothing is installed, so this is a plain recorded error.
	if err := config.CommitSnapshot(store, temp, h); err != nil {
		_, _ = fmt.Fprintln(out, err)
		return a.ioError(err)
	}
	committed = true
	a.res.Agents, a.res.Workflows, a.res.Roles = len(cfg.Agents), len(cfg.Workflows), len(cfg.Roles)
	_, _ = fmt.Fprintf(out, "registry ok: %d agents, %d workflows, %d roles\n", a.res.Agents, a.res.Workflows, a.res.Roles)

	// 10b. The enabled-state advisory: compare the source just installed against
	// the snapshot it replaced and, when their per-agent enabled bits disagree,
	// say so loudly — this is how a kill-switch flip gets overwritten, and the
	// one case the state diff cannot distinguish is a declared enabled change in
	// the source taking effect, so the wording below names both. Only when
	// something was installed before — a bootstrap has no baseline. Never fatal:
	// apply is the recovery path, so a baseline that cannot be compared is noted
	// and skipped, never an error. The server reads KillSwitchReverts off the
	// outcome (out is io.Discard there); the CLI prints these lines.
	if installed {
		if changes, compared := killSwitchReverts(store, currentHash, cfg); !compared {
			_, _ = fmt.Fprintln(out, msgKillSwitchCompareFailed)
		} else if len(changes) > 0 {
			a.res.KillSwitchReverts = changes
			renderKillSwitchWarning(out, changes)
		}
	}

	// 10c. The paused-workflows advisory: the source is installed and valid, but
	// any workflow whose step references a disabled agent is paused at admission
	// until that agent is enabled. Computed from the source just installed, so it
	// covers a bootstrap too (a bootstrap has no kill-switch baseline but can
	// still carry a disabled reference). Never fatal: it is an advisory about a
	// valid install. The server reads PausedWorkflows off the outcome (out is
	// io.Discard there); the CLI prints these lines.
	if paused := pausedWorkflows(cfg); len(paused) > 0 {
		a.res.PausedWorkflows = paused
		renderPausedWorkflows(out, paused)
	}

	// 11. Test-only crash hook (the apply twin of cmdRegistryFlip's): the
	// process dies after the snapshot is installed and the pointer flipped
	// but before the success append — the documented residual window,
	// exercisable by a test instead of an unreproducible race.
	if os.Getenv("AGENTHOF_TEST_CRASH_AT") == "after_install_before_append" {
		_, _ = fmt.Fprintln(out, msgInstalledNotRecorded)
		return a.done(applyInstalledNotRecorded)
	}
	res := a.record(applyInstalled, "success", nil, h)
	if res.Kind != applyInstalled {
		return res
	}
	// 11b. The companion event, in the same lock, after the install.
	if c := req.Companion; c != nil {
		head, err := applyCompanionAppend(req.ControlLog, *c)
		if err != nil {
			_, _ = fmt.Fprintln(out, err)
			_, _ = fmt.Fprintln(out, msgInstalledCompanionNotRecorded)
			// The install stands recorded, so it is still signed; the kind
			// stays the companion failure, and a sign failure stays visible
			// in SignCause.
			signed := a.sign()
			signed.Kind, signed.CompanionCause = applyInstalledCompanionFailed, err
			return signed
		}
		a.res.CompanionHead = &head
	}
	// 12. Sign — only a RECORDED install: the payload binds the record's seq
	// and time, so an install whose append failed stays
	// installed_not_recorded and is never relabelled. Opt-in: with no key
	// file this is the unsigned success. Configured and failing, the install
	// stands recorded; only the signature is missing, and the remedy is named.
	return a.sign()
}

// configFindings is the one validation an installed configuration must pass:
// the registry's own checks plus the no-apply floor. apply and the grant
// door's disclose both call it, so they cannot disagree about what a
// configuration's findings are.
func configFindings(cfg config.Config) []registry.ValidationError {
	_, errs := registry.Build(cfg)
	return append(errs, applyFloorErrors(cfg)...)
}

// pausedWorkflows returns, in config order, every workflow whose steps
// reference a disabled agent — the workflows a valid install leaves paused at
// admission. A workflow with no disabled reference contributes nothing.
func pausedWorkflows(cfg config.Config) []pausedWorkflow {
	var out []pausedWorkflow
	for _, wf := range cfg.Workflows {
		if disabled := config.WorkflowDisabledAgents(cfg, wf.Name); len(disabled) > 0 {
			out = append(out, pausedWorkflow{Workflow: wf.Name, DisabledAgents: disabled})
		}
	}
	return out
}

// renderPausedWorkflows prints the advisory for an install whose workflows
// reference a disabled agent: the config installed and is valid, but those
// workflows are paused until the named agent is enabled. applyConfig calls it
// natively; printApplyResult renders the same lines from the wire field, so the
// two paths are byte-identical.
func renderPausedWorkflows(out io.Writer, paused []pausedWorkflow) {
	subject, isAre, reference := "workflows", "are", "they reference"
	if len(paused) == 1 {
		subject, isAre, reference = "workflow", "is", "it references"
	}
	_, _ = fmt.Fprintf(out, "apply NOTE: installed, but %d %s %s paused because %s a disabled agent:\n", len(paused), subject, isAre, reference)
	for _, p := range paused {
		_, _ = fmt.Fprintf(out, "  - %s: references disabled agent(s) %s\n", p.Workflow, strings.Join(p.DisabledAgents, ", "))
	}
	// Two ways to unpause: enable the agent in the source config (the next apply
	// reinstates it), or flip it with `registry enable` — a source that still
	// declares enabled: false is reverted by the next apply (which warns).
	_, _ = fmt.Fprintln(out, "Enable the named agent(s) — in the source config, or with `registry enable <agent>` — to resume.")
}

// msgKillSwitchCompareFailed is printed, after an install, when the snapshot
// just replaced cannot be read even leniently to compare its enabled-state:
// the advisory is skipped, never fatal (apply is the recovery path).
const msgKillSwitchCompareFailed = "apply: could not read the installed snapshot to compare its enabled-state; applied anyway"

// killSwitchReverts compares the source this apply just installed against the
// snapshot it replaced and returns the agents whose enabled bit differs. That
// difference is what a kill-switch flip being overwritten looks like; a
// declared enabled change in the source produces the same diff, and the state
// comparison cannot tell them apart (so the warning names both). The baseline
// is read with the LENIENT installed loader (an installed snapshot may carry a
// pre-upgrade construct the strict admission loader rejects — the kill switch
// itself reads it leniently for the same reason), and a baseline that cannot be
// read even leniently yields no comparison and no error (compared=false): the
// advisory must never block the apply. Only agents present on BOTH sides count;
// one added or removed by this apply is an ordinary edit, not an enabled flip.
func killSwitchReverts(store, installedHash string, source config.Config) (changes []enabledChange, compared bool) {
	base, loadErrs := config.LoadInstalledDir(config.SnapshotDir(store, installedHash))
	if len(loadErrs) > 0 {
		return nil, false
	}
	was := make(map[string]bool, len(base.Agents))
	for _, a := range base.Agents {
		was[a.Name] = a.IsEnabled()
	}
	for _, a := range source.Agents {
		if w, ok := was[a.Name]; ok && w != a.IsEnabled() {
			changes = append(changes, enabledChange{Agent: a.Name, WasEnabled: w, NowEnabled: a.IsEnabled()})
		}
	}
	return changes, true
}

// renderKillSwitchWarning prints the loud advisory for an apply whose source
// disagreed with the installed snapshot on one or more agents' enabled bit.
// applyConfig calls it natively; printApplyResult renders the same lines from
// the wire field, so the two paths are byte-identical. The wording states only
// what the diff proves (the installed bit differed and the apply overwrote it)
// and names the two ways that happens without asserting either.
func renderKillSwitchWarning(out io.Writer, changes []enabledChange) {
	noun := "agent"
	if len(changes) != 1 {
		noun = "agents"
	}
	_, _ = fmt.Fprintf(out, "apply WARNING: this apply overwrote the installed enabled-state of %d %s (the source disagreed with the installed snapshot):\n", len(changes), noun)
	for _, c := range changes {
		_, _ = fmt.Fprintf(out, "  - %s: was %s, now %s\n", c.Agent, enabledWord(c.WasEnabled), enabledWord(c.NowEnabled))
	}
	_, _ = fmt.Fprintln(out, "This is how a `registry disable|enable` (kill-switch) flip gets overwritten — the flip writes the installed snapshot, which the source does not record — but a declared `enabled:` change in the source produces the same result. If a flip was overwritten, re-run `registry disable|enable <agent>` to re-apply it; to make a disable stick across applies, declare `enabled: false` on the agent in the source and apply: that is accepted, and only the workflow(s) that reference the agent are paused.")
}

func enabledWord(b bool) string {
	if b {
		return "enabled"
	}
	return "disabled"
}

// sign is step 12. The crash hook fires only once signing is known to be
// configured: in the unsigned case there is no step to crash before.
func (a *applyRun) sign() applyOutcome {
	state, err := signingStateOf(a.req.ControlLog)
	if err != nil {
		return a.notSigned(err)
	}
	if !state.configured() {
		return a.res
	}
	if os.Getenv("AGENTHOF_TEST_CRASH_AT") == "after_record_before_sign" {
		return a.notSigned(errors.New("process ended before the sign step"))
	}
	info, err := signInstalled(a.req.ControlLog)
	if err != nil {
		return a.notSigned(err)
	}
	a.res.KeyID = info.KeyID
	_, _ = fmt.Fprintf(a.out, "signed: key_id %s\n", info.KeyID)
	return a.res
}

// notSigned prints the cause and the remedy and marks the outcome.
func (a *applyRun) notSigned(cause error) applyOutcome {
	_, _ = fmt.Fprintf(a.out, "%s: %v; %s\n", msgInstalledNotSigned, cause, signRemedy(a.req.ControlLog, cause))
	a.res.Kind, a.res.SignCause = applyInstalledNotSigned, cause
	return a.res
}

// done sets the terminal kind on an unrecorded outcome.
func (a *applyRun) done(kind applyKind) applyOutcome {
	a.res.Kind = kind
	return a.res
}

// record appends the terminal control event and prints the head line. An
// append that itself fails is printed and reported as applyAppendFailed —
// or, after the install landed, as applyInstalledNotRecorded with the
// msgInstalledNotRecorded line, since the pointer already moved.
func (a *applyRun) record(kind applyKind, outcome string, reason *control.Reason, hash string) applyOutcome {
	a.res.Kind, a.res.Reason, a.res.ConfigHash = kind, reason, hash
	head, appendErr := control.Append(a.req.ControlLog, control.Event{
		Action:     "apply",
		Outcome:    outcome,
		Reason:     reason,
		Invoker:    a.req.Invoker,
		AssertedAs: a.req.AssertedAs,
		Witness:    control.CaptureWitness(),
		ConfigHash: hash,
		Bootstrap:  kind == applyInstalled && !a.res.Installed,
		Origin:     a.req.Origin,
	})
	if appendErr != nil {
		_, _ = fmt.Fprintln(a.out, appendErr)
		a.res.Kind = applyAppendFailed
		if kind == applyInstalled {
			_, _ = fmt.Fprintln(a.out, msgInstalledNotRecorded)
			a.res.Kind = applyInstalledNotRecorded
		}
		return a.res
	}
	a.res.Head = head
	_, _ = fmt.Fprintf(a.out, "control head: seq=%d sha256=%s\n", head.Count, head.Hash)
	return a.res
}

// refused prints the refusal and records it with the proposal's hash — the
// forensic value of recording it. The same rule as success/rejected
// applies: no hash, no refused record (a hash failure is an io_error).
func (a *applyRun) refused(reason *control.Reason) applyOutcome {
	return a.refusedAs(applyRefused, reason)
}

// refusedAs is refused with the outcome kind the caller reads.
func (a *applyRun) refusedAs(kind applyKind, reason *control.Reason) applyOutcome {
	_, _ = fmt.Fprintf(a.out, "apply: %s\n", reason.Message)
	h, hashErr := a.req.Source.Hash()
	if hashErr != nil {
		return a.hashFailure(hashErr)
	}
	return a.record(kind, "refused", reason, h)
}

// ioError records an already-printed I/O failure as error/io_error with no
// config_hash.
func (a *applyRun) ioError(err error) applyOutcome {
	a.res.Cause = err
	return a.record(applyError, "error", &control.Reason{Code: control.CodeIOError, Message: a.roots().recordedReason(err)}, "")
}

// roots is the host directories this apply works under: the control root, the
// installed store, the source directory (a relative --config is named as given,
// which no type-driven strip can rescue) and the staging copy once one exists.
// The printed line keeps the full error; the recorded reason names files
// relative to these.
func (a *applyRun) roots() cmdRoots {
	return rootsFor(a.req.ControlLog, a.req.Source.sourceDir(), "", "").with(a.res.Staging)
}

// hashFailure records a hash that could not be computed after
// LoadDir/Build already judged the same bytes: config_hash is required on
// success and rejected, so this is itself a writable-ledger denial —
// error/io_error, never a hash-less success/rejected.
func (a *applyRun) hashFailure(hashErr error) applyOutcome {
	_, _ = fmt.Fprintln(a.out, hashErr)
	return a.ioError(hashErr)
}

// rejected records rejected/validation_failed with the staged copy's hash
// — required on that outcome — or the honest io_error when the copy cannot
// be hashed. cause is the first load or validation error; over the API the
// proposer is any authorized token-holder and the message carries names
// from the proposed YAML, so over the API (Origin present) it is cleaned
// (printable, 200 runes) before the byte cap; a CLI apply (no Origin) records
// it scrubbed of host paths and byte-capped, as the local command does.
func (a *applyRun) rejected(temp string, cause error) applyOutcome {
	h, hashErr := hashConfigDir(temp)
	if hashErr != nil {
		return a.hashFailure(hashErr)
	}
	return a.record(applyRejected, "rejected", &control.Reason{Code: control.CodeValidationFailed, Message: a.cleanReason(cause)}, h)
}

// cleanReason bounds the recorded reason. On the API path (Origin present —
// the proposer is any authorized token-holder) it sanitizes through
// origin.Clean first, so attacker-shaped names from the proposed YAML cannot
// put control runes or an over-long line into the ledger. On the CLI path
// (no Origin) it is the scrubbed, byte-capped reason (a multi-line yaml
// TypeError keeps its original form on the CLI; a blanket Clean would have
// collapsed it to one line). Both paths strip host paths first.
func (a *applyRun) cleanReason(err error) string {
	if a.req.Origin == nil {
		return a.roots().recordedReason(err)
	}
	// origin.Clean already bounds the result (printable runes, length-capped);
	// do NOT then truncateErr it — a byte cap over a rune cap would split a
	// multibyte rune into U+FFFD, defeating the sanitizer it just applied.
	return origin.Clean(a.roots().scrub(err))
}

func orNothing(hash string) string {
	if hash == "" {
		return "nothing"
	}
	return hash
}

func expected(p *applyPrecondition) string {
	if p.ExpectNone {
		return "none"
	}
	return p.ExpectInstalled
}

// ifInstalledRE is --if-installed's hash grammar: the pointer's own.
var ifInstalledRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// parseIfInstalled turns --if-installed into a precondition: "" is nil (no
// check — the default), "none" expects nothing installed, a sha256:<hex>
// expects that pointer; anything else is a usage error.
func parseIfInstalled(v string) (*applyPrecondition, bool) {
	switch {
	case v == "":
		return nil, true
	case v == "none":
		return &applyPrecondition{ExpectNone: true}, true
	case ifInstalledRE.MatchString(v):
		return &applyPrecondition{ExpectInstalled: v}, true
	}
	return nil, false
}
