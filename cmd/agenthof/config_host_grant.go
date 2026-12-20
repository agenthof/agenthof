package main

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/agenthof/agenthof/internal/apiclient"
	"github.com/agenthof/agenthof/internal/authz"
	"github.com/agenthof/agenthof/internal/config"
	"github.com/agenthof/agenthof/internal/control"
	"github.com/agenthof/agenthof/internal/engine"
	"github.com/agenthof/agenthof/internal/identity"
	"github.com/agenthof/agenthof/internal/ledger"
	"github.com/agenthof/agenthof/internal/origin"
	"github.com/agenthof/agenthof/internal/registry"
)

// reasonInstalledInvalid is the machine reason for a refusal because the
// installed configuration does not load strictly (a file that predates the
// current load rules). It is the host's own code; the proposeEdit refusals
// carry their grantReasonCode.
const reasonInstalledInvalid = "installed-config-invalid"

// msgInstalledInvalid is its fixed, path-free text.
const msgInstalledInvalid = "the installed configuration has a file that no longer loads under the current rules; pull it, fix it, and apply a clean copy before editing rights over the API"

// grantRequestFromWire converts the wire request to the editing core's. The
// verb comes from the caller (the HTTP path), never from the body. An empty
// list is the same as an absent one, as on the flag path.
func grantRequestFromWire(verb string, w apiclient.GrantRequest) grantRequest {
	r := grantRequest{
		verb: verb, agent: w.Agent, kind: w.Kind, resource: w.Resource,
		model: w.Model, execExe: w.ExecExe,
		spawnRole: w.SpawnRole, spawnWorkflow: w.SpawnWorkflow,
	}
	if len(w.Tools) > 0 {
		r.tools = append([]string(nil), w.Tools...)
	}
	if len(w.ExecArgs) > 0 {
		r.execArgs = append([]string(nil), w.ExecArgs...)
	}
	if w.Mode != nil {
		r.mode, r.modeSet = *w.Mode, true
	}
	return r
}

// grantBeforeApply is a test seam between the snapshot read (lock released)
// and the apply; nil in production.
var grantBeforeApply func()

// grantCall is one Grant invocation's fixed inputs.
type grantCall struct {
	h      *configHost
	inv    identity.Invoker
	verb   string
	req    grantRequest
	via    *engine.Origin
	commit bool // the committing phase
}

// Grant is serve.ConfigHost's registry grant/revoke: the shared editing core
// (proposeEdit) run over a copy of the INSTALLED snapshot, in two stateless
// phases. A disclose (accept and ifMatch both empty) installs and records
// nothing of its own (only a governance refusal is recorded, in either phase). A commit (both set: the disclosed digest and the disclosed
// installed hash) re-derives the edit, requires the digest to be the one just
// recomputed, and installs the one edited agent file through the one apply
// path, with the grant/revoke event appended inside apply's writer lock.
//
// Every read — authorization, the vouch, the snapshot the edit is made on —
// comes from ONE installed hash Hs, and the install is compare-and-swapped on
// Hs, so what the operator was shown and consented to is what is installed.
func (h *configHost) Grant(inv identity.Invoker, verb string, wire apiclient.GrantRequest, accept, ifMatch string, via *engine.Origin) apiclient.GrantResult {
	bad := func(msg string) apiclient.GrantResult {
		return apiclient.GrantResult{Outcome: apiclient.GrantBadRequest, Message: origin.Clean(msg)}
	}
	if verb != "grant" && verb != "revoke" {
		return bad("the verb must be grant or revoke")
	}
	// An empty agent or an unknown kind is a structurally malformed request.
	// Any other agent name is a legitimate installed name (the config rule is
	// only non-empty and unique), so it is never rejected here; where it
	// reaches the ledger on a refusal it is cleaned (govRefuse).
	if wire.Agent == "" {
		return bad("agent must be named")
	}
	switch wire.Kind {
	case "tool", "model", "embedding", "exec", "spawn":
	default:
		return bad("kind must be tool, model, embedding, exec or spawn")
	}
	req, prob := checkGrantRequest(grantRequestFromWire(verb, wire))
	if prob != nil {
		return bad(wireGrantProblem(*prob))
	}
	var acceptHex string
	if accept != "" {
		d, ok := parseAccept(accept)
		if !ok {
			return bad("accept must be sha256:<64 lowercase hex digits>")
		}
		acceptHex = d
	}
	if (accept == "") != (ifMatch == "") {
		return bad("a commit needs both the accepted digest and If-Match; a dry run needs neither")
	}
	c := &grantCall{h: h, inv: inv, verb: verb, req: req, via: via, commit: accept != ""}

	// The chain must be writable before anything is recorded, as for apply.
	if err := control.Writable(h.controlLog); err != nil {
		switch {
		case errors.Is(err, ledger.ErrLockHeld):
			return apiclient.GrantResult{Outcome: apiclient.GrantBusy}
		case errors.Is(err, control.ErrSealed):
			h.logger.Error("control ledger rotation incomplete; run: agenthof audit seal --control-log " + h.controlLog)
			return apiclient.GrantResult{Outcome: apiclient.GrantError, Message: apiclient.ReasonRotationIncomplete}
		}
		h.logger.Error("control ledger damaged; run: agenthof audit repair control --control-log "+h.controlLog, "err", err)
		return apiclient.GrantResult{Outcome: apiclient.GrantError, Message: apiclient.ReasonLedgerDamaged}
	}

	snap, early := c.readSnapshot(ifMatch)
	if early != nil {
		return *early
	}

	o := proposeEditTolerating(req, snap.work, snap.inst, func(sf string) ([]byte, error) {
		b, ok := snap.files[sf]
		if !ok {
			return nil, errors.New("the agent file is not in the installed configuration")
		}
		return b, nil
	}, baselineTolerance(snap.work))
	switch o.kind {
	case outcomeRefusal:
		return c.refuseReason(o.reason)
	case outcomeNoop:
		return apiclient.GrantResult{Outcome: apiclient.GrantNoop, InstalledHash: snap.hash}
	case outcomeDisclosure:
	default:
		h.logger.Error("grant: unknown propose outcome", "kind", int(o.kind))
		return apiclient.GrantResult{Outcome: apiclient.GrantError, Message: apiclient.ReasonStoreUnusable}
	}

	res := disclosureResult(verb, req.agent, o, snap.hash)
	if !c.commit {
		return res
	}

	// The consent: the digest the operator accepted must be the digest of the
	// edit just recomputed over the installed snapshot at Hs. A mismatch is a
	// wrong or forged digest (the edit is a function of Hs and the request),
	// declined and recorded, nothing installed.
	if acceptHex != o.digest {
		return c.govRefuse(control.CodeConsentDeclined, msgGrantDeclined, nil, toControlGrant(grantProposal{change: o.change, def: o.def}, ""))
	}

	sf := o.def.SourceFile
	if _, ok := snap.files[sf]; !ok {
		h.logger.Error("grant: edited agent file is not in the installed bundle")
		return apiclient.GrantResult{Outcome: apiclient.GrantError, Message: apiclient.ReasonStoreUnusable}
	}
	files := make(map[string][]byte, len(snap.files))
	for k, v := range snap.files {
		files[k] = v
	}
	files[sf] = o.newBytes

	// The grant/revoke record, built by the server from the recomputed edit:
	// the consent digest is the one just verified, and the actor and channel
	// are the request's own (the witness is this host's).
	ev := control.Event{
		Action:  verb,
		Agent:   req.agent,
		Outcome: "success",
		Invoker: inv,
		Witness: control.CaptureWitness(),
		Origin:  via,
		Grant:   toControlGrant(grantProposal{change: o.change, def: o.def}, o.digest),
	}
	if err := control.ValidateCompanion(&ev); err != nil {
		// The server built this record: a malformed one is a bug here, not a
		// client fault. Nothing was installed.
		h.logger.Error("grant: built a malformed companion event", "err", err)
		return apiclient.GrantResult{Outcome: apiclient.GrantError, Message: apiclient.ReasonStoreUnusable}
	}

	if grantBeforeApply != nil {
		grantBeforeApply()
	}
	out := h.runApply(applyRequest{
		ControlLog:       h.controlLog,
		Invoker:          inv,
		Source:           bundleSource(files),
		Precondition:     &applyPrecondition{ExpectInstalled: snap.hash},
		AllowBootstrap:   false,
		Origin:           via,
		TolerateBaseline: true,
		Companion:        &ev,
	})
	return grantApplyResult(out, res.Change)
}

// baselineTolerance is the disclose-time twin of applyRequest.TolerateBaseline:
// it drops the candidate findings the installed configuration (base) already
// carries and the allow-list tolerates, via the one shared filter.
func baselineTolerance(base config.Config) func([]registry.ValidationError) []registry.ValidationError {
	_, baseErrs := registry.Build(base)
	return func(cand []registry.ValidationError) []registry.ValidationError {
		return filterIntroduced(cand, baseErrs)
	}
}

// grantSnapshot is the one installed read every later step uses.
type grantSnapshot struct {
	hash  string
	inst  config.Config     // the installed configuration (lenient load): the baseline and the model catalog
	work  config.Config     // the same bytes loaded strictly: what the edit is made against
	files map[string][]byte // the verified bundle at hash
}

// readSnapshot is the door's own up-front sequence: the installed read at Hs,
// the vouch, authorization (the verb op AND apply, in both phases), the
// If-Match check, then the snapshot the edit is made on. The shared
// installed-configuration lock is held for the reads only and released before
// any apply. A non-nil result is the final answer.
func (c *grantCall) readSnapshot(ifMatch string) (grantSnapshot, *apiclient.GrantResult) {
	h := c.h
	fail := func(r apiclient.GrantResult) (grantSnapshot, *apiclient.GrantResult) { return grantSnapshot{}, &r }
	store := installedStore(h.controlLog)
	unlock, lockErr := ledger.LockFileShared(installedLock(h.controlLog))
	if lockErr != nil {
		if errors.Is(lockErr, ledger.ErrLockHeld) {
			return fail(apiclient.GrantResult{Outcome: apiclient.GrantBusy})
		}
		h.logger.Error("grant: installed lock unusable", "err", lockErr)
		return fail(apiclient.GrantResult{Outcome: apiclient.GrantError, Message: apiclient.ReasonStoreUnusable})
	}
	defer unlock()

	roles, hs, installed, err := config.InstalledRoles(store)
	if err != nil {
		// A pointer that cannot be honored: nobody can be authorized. The
		// cause can name store paths: logged, never returned.
		h.logger.Error("grant: installed configuration unusable", "err", fmt.Sprintf("%v; remove %s and re-apply", err, store))
		return fail(apiclient.GrantResult{Outcome: apiclient.GrantError, Message: apiclient.ReasonStoreUnusable})
	}
	if !installed {
		return fail(c.govRefuse(control.CodeNotAuthorized, msgNothingInstalled, nil, nil))
	}
	if _, _, rf := vouchInstalled(h.controlLog, hs); rf != nil {
		switch {
		case rf.Transient():
			return fail(apiclient.GrantResult{Outcome: apiclient.GrantBusy})
		case rf.Kind != verifyNotOnRecord:
			h.logger.Error("control ledger damaged; run: agenthof audit repair control --control-log "+h.controlLog, "err", rf.Error())
			return fail(apiclient.GrantResult{Outcome: apiclient.GrantError, Message: apiclient.ReasonLedgerDamaged})
		}
		return fail(c.govRefuse(control.CodeNotOnRecord, apiclient.ReasonNotOnRecord, nil, nil))
	}
	// Authorization BEFORE anything of the configuration is read for the
	// caller: the editing op AND apply (this installs). Either missing is one
	// refusal, and a disclose never shows a caller who may not install the
	// before/after.
	for _, op := range []string{c.verb, "apply"} {
		if !authz.ControlAllows(roles, c.inv, op) {
			r := control.NotAuthorized(op)
			return fail(c.govRefuse(r.Code, r.Message, nil, nil))
		}
	}
	if ifMatch != "" && ifMatch != hs {
		return fail(apiclient.GrantResult{Outcome: apiclient.GrantPreconditionFailed, CurrentHash: hs})
	}

	inst, ih, _, instErrs := config.LoadInstalled(store)
	if len(instErrs) == 0 && ih != hs {
		instErrs = []error{errors.New("installed pointer moved under the lock")}
	}
	if len(instErrs) > 0 {
		h.logger.Error("grant: installed configuration does not load", "err", instErrs[0])
		return fail(apiclient.GrantResult{Outcome: apiclient.GrantError, Message: apiclient.ReasonStoreUnusable})
	}
	files, err := config.SnapshotBundle(store, hs)
	if err != nil {
		h.logger.Error("grant: installed snapshot unusable", "err", err)
		return fail(apiclient.GrantResult{Outcome: apiclient.GrantError, Message: apiclient.ReasonStoreUnusable})
	}
	// The strict load of the very bytes just verified: the edit is made
	// against what the loader accepts today, not the lenient installed read.
	temp, err := config.StageFiles(store, files)
	if err != nil {
		h.logger.Error("grant: cannot stage the installed snapshot", "err", err)
		return fail(apiclient.GrantResult{Outcome: apiclient.GrantError, Message: apiclient.ReasonStoreUnusable})
	}
	work, loadErrs := config.LoadDir(temp)
	_ = os.RemoveAll(temp)
	if len(loadErrs) > 0 {
		errs := make([]string, 0, len(loadErrs))
		for _, e := range loadErrs {
			errs = append(errs, origin.Clean(strings.ReplaceAll(e.Error(), temp, "")))
		}
		return fail(editRefuse(reasonInstalledInvalid, msgInstalledInvalid, errs))
	}
	return grantSnapshot{hash: hs, inst: inst, work: work, files: files}, nil
}

// editRefuse answers a refusal of the edit itself (the 422 class). It is
// never recorded — as native registry grant records no edit refusals — and its
// fine-grained code travels on the wire only.
func editRefuse(code, message string, errs []string) apiclient.GrantResult {
	return apiclient.GrantResult{Outcome: apiclient.GrantRefused, Reason: code, Message: origin.Clean(message), Errors: errs}
}

// govRefuse answers a governance refusal (not authorized, nothing installed,
// not on record, consent declined) and records it as one refused grant/revoke
// event under the existing control reason vocabulary, in BOTH phases, so a
// caller cannot probe the door by dry run untraced. A refusal that cannot be
// recorded is a server error, not a quiet refusal.
func (c *grantCall) govRefuse(code, message string, errs []string, payload *control.GrantChange) apiclient.GrantResult {
	res := editRefuse(code, message, errs)
	msg := res.Message
	head, err := registryGrantAppend(c.h.controlLog, control.Event{
		Action: c.verb,
		// The caller may hold no rights and the name is unverified: record it
		// cleaned and bounded, as the ledger treats every other untrusted field.
		Agent:   origin.Clean(c.req.agent),
		Outcome: "refused",
		Reason:  &control.Reason{Code: code, Message: msg},
		Invoker: c.inv,
		Witness: control.CaptureWitness(),
		Origin:  c.via,
		Grant:   payload,
	})
	if err != nil {
		c.h.logger.Error("grant: refusal could not be recorded", "err", err)
		return apiclient.GrantResult{Outcome: apiclient.GrantError, Message: apiclient.ReasonNotRecorded}
	}
	res.Head = &apiclient.Head{Hash: head.Hash, Count: head.Count}
	return res
}

// refuseReason answers a proposeEdit refusal: the machine reason is the core's
// code, the text is built from the code alone (no path, no front-end phrasing).
func (c *grantCall) refuseReason(r grantReason) apiclient.GrantResult {
	var errs []string
	for _, e := range r.errs {
		errs = append(errs, origin.Clean(e))
	}
	return editRefuse(string(r.code), grantReasonMessage(r), errs)
}

// grantReasonMessage is the path-free, wire-appropriate text of a refusal.
func grantReasonMessage(r grantReason) string {
	agent := origin.Clean(r.agent)
	sf := origin.Clean(r.sourceFile)
	et := origin.Clean(r.errText)
	switch r.code {
	case reasonUnknownAgent:
		return fmt.Sprintf("%q is not an agent in the installed configuration", agent)
	case reasonSpawnOnlyExec:
		return fmt.Sprintf("%q is a spawn-only agent (enrolled with provenance) and can never hold exec", agent)
	case reasonGrantOnlyWidens:
		return fmt.Sprintf("grant only widens; %q holds %q read-write, to narrow it use revoke with mode read-only", agent, origin.Clean(r.resource))
	case reasonModelUndefined:
		return fmt.Sprintf("model %q is not defined in the installed configuration", origin.Clean(r.model))
	case reasonWrongDirection:
		if r.widened {
			return "that request would widen the agent's rights: use grant for it"
		}
		return "that request would narrow the agent's rights: use revoke for it"
	case reasonCandidateInvalid:
		return "the edited agent would not pass validation"
	case reasonUnknownKind:
		return fmt.Sprintf("unknown change kind %q", origin.Clean(r.kind))
	case reasonBadVerb:
		return "the verb must be grant or revoke"
	case reasonReadFile, reasonMutator, reasonEncode, reasonInvalidGrant:
		return et
	case reasonPlainKeys, reasonYAMLParse:
		return fmt.Sprintf("the agent file %s cannot be edited: %s", sf, et)
	case reasonNotMapping:
		return fmt.Sprintf("the agent file %s: top level is not a mapping", sf)
	case reasonNoopCrossCheck, reasonNoEffect:
		return fmt.Sprintf("the agent file %s: %s", sf, et)
	case reasonDanglingAlias:
		return fmt.Sprintf("that edit would remove a YAML anchor that an alias elsewhere in %s still points to", sf)
	case reasonEditNotParse:
		return "the edited agent file does not parse: " + et
	case reasonOtherFieldChange:
		return fmt.Sprintf("the edit would also change another field of %s through a YAML anchor or merge key", sf)
	case reasonExecBeyondEntry:
		return fmt.Sprintf("the edit changed the exec block of %s beyond the one entry", sf)
	case reasonSpawnBeyondEntry:
		return fmt.Sprintf("the edit changed may_spawn in %s beyond the one target", sf)
	}
	return "the edit was refused"
}

// disclosureResult is the dry-run answer: the structured change, its two
// sides rendered, the digest to accept (sha256:<hex> of the edited agent file)
// and the installed hash to If-Match.
func disclosureResult(verb, agent string, o grantOutcome, hs string) apiclient.GrantResult {
	ch := &apiclient.GrantChange{Verb: verb, Kind: o.change.Kind, Agent: agent}
	c := o.change
	switch c.Kind {
	case "tool":
		ch.Target, ch.Tools, ch.Mode = c.Resource, c.Tools, c.Mode
		if c.Widened {
			ch.Tools, ch.Mode = effectiveGrant(grantsFor(o.def.Tools, c.Resource))
		}
	case "model", "embedding":
		ch.Target = c.To
	case "exec":
		ch.Target, ch.Args = c.Exe, c.Args
	case "spawn":
		ch.Target = origin.Clean(c.SpawnRole) + "/" + origin.Clean(c.SpawnWorkflow)
	}
	switch {
	case c.Kind == "exec" || c.Kind == "spawn":
		ch.Effect = map[bool]string{true: "added", false: "removed"}[c.Widened]
	default:
		ch.Effect = map[bool]string{true: "widened", false: "narrowed"}[c.Widened]
	}
	res := apiclient.GrantResult{
		Outcome: apiclient.GrantDisclosure, Change: ch,
		Digest: "sha256:" + o.digest, InstalledHash: hs,
	}
	show := func(s string) string {
		if s == "" {
			return "(none)"
		}
		return origin.Clean(s)
	}
	switch c.Kind {
	case "tool":
		res.Before, res.After = fmtGrants(grantsFor(o.before, c.Resource)), fmtGrants(grantsFor(o.def.Tools, c.Resource))
	case "model", "embedding":
		res.Before, res.After = show(c.From), show(c.To)
	case "exec":
		res.Before, res.After = fmtExecAllow(o.beforeExec), fmtExecAllow(o.def.Exec.Allow)
	case "spawn":
		res.Before, res.After = fmtMaySpawn(o.beforeSpawn), fmtMaySpawn(o.def.MaySpawn)
	}
	if prov := o.def.Provenance; prov != nil && c.Widened {
		res.Message = fmt.Sprintf("this agent was enrolled from card version %s; this widening may go beyond what that card requested", origin.Clean(prov.CardVersion))
	}
	return res
}

// grantApplyResult maps the apply outcome of a commit to the grant result.
// The causes of a failure are logged by runApply, never returned.
func grantApplyResult(o applyOutcome, change *apiclient.GrantChange) apiclient.GrantResult {
	head := func() *apiclient.Head {
		if o.CompanionHead != nil {
			return &apiclient.Head{Hash: o.CompanionHead.Hash, Count: o.CompanionHead.Count}
		}
		if o.Head.Count > 0 {
			return &apiclient.Head{Hash: o.Head.Hash, Count: o.Head.Count}
		}
		return nil
	}
	switch o.Kind {
	case applyInstalled:
		return apiclient.GrantResult{Outcome: apiclient.GrantInstalled, Change: change, ConfigHash: o.ConfigHash, Head: head()}
	case applyInstalledNotSigned:
		// Installed and both events recorded; only the signature is missing.
		return apiclient.GrantResult{Outcome: apiclient.GrantInstalled, Change: change, ConfigHash: o.ConfigHash, Head: head(), Message: msgInstalledNotSigned}
	case applyInstalledCompanionFailed, applyInstalledNotRecorded:
		return apiclient.GrantResult{Outcome: apiclient.GrantInstalledNotRecorded, ConfigHash: o.ConfigHash, Head: head(), Message: apiclient.ReasonNotRecorded}
	case applyPreconditionFailed:
		return apiclient.GrantResult{Outcome: apiclient.GrantPreconditionFailed, CurrentHash: o.CurrentHash}
	case applyBusy:
		return apiclient.GrantResult{Outcome: apiclient.GrantBusy}
	case applyRefused:
		// The roles moved between the door's read and apply's own check; apply
		// recorded it. Never a companion-validation refusal: the door
		// validated the companion before calling.
		res := apiclient.GrantResult{Outcome: apiclient.GrantRefused, Head: head()}
		if o.Reason != nil {
			res.Reason, res.Message = o.Reason.Code, origin.Clean(o.Reason.Message)
			if o.Reason.Code == control.CodeNotOnRecord {
				res.Message = apiclient.ReasonNotOnRecord
			}
		}
		return res
	case applyRejected:
		res := apiclient.GrantResult{Outcome: apiclient.GrantRefused, Reason: control.CodeValidationFailed, Head: head()}
		for _, e := range o.Errors {
			res.Errors = append(res.Errors, origin.Clean(e.Error()))
		}
		if len(res.Errors) > 0 {
			res.Message = res.Errors[0]
		}
		return res
	case applyLedgerDamaged:
		return apiclient.GrantResult{Outcome: apiclient.GrantError, Message: apiclient.ReasonLedgerDamaged}
	case applyRotationIncomplete:
		return apiclient.GrantResult{Outcome: apiclient.GrantError, Message: apiclient.ReasonRotationIncomplete}
	case applyAppendFailed:
		return apiclient.GrantResult{Outcome: apiclient.GrantError, Message: apiclient.ReasonNotRecorded}
	}
	return apiclient.GrantResult{Outcome: apiclient.GrantError, Message: apiclient.ReasonStoreUnusable}
}

// wireGrantProblem renders a problem for the serve door: field vocabulary,
// never a CLI flag or usage line. Every code is listed; the default is a fixed
// generic message.
func wireGrantProblem(p grantProblem) string {
	switch p.code {
	case probBadVerb:
		return "the verb must be grant or revoke"
	case probToolNeedsResource:
		return "a tool grant needs a resource name"
	case probToolName:
		return fmt.Sprintf("%q is not a valid tool name (letters, digits and _ . : / - only)", origin.Clean(p.token))
	case probModeInvalid:
		return "mode must be read-only or read-write"
	case probRevokeWriteMode:
		return "revoke only narrows; a read-write mode belongs to a grant"
	case probRevokeModeNarrow:
		return "a revoke mode can only narrow to read-only"
	case probRevokeModeAndTools:
		return "name tools or a mode, not both"
	case probExecNeedsExe:
		return "an exec change needs an executable name"
	case probExecExeNotPrintable:
		return "the executable has a non-printable character"
	case probExecExeTooLong:
		return fmt.Sprintf("the executable is %d bytes; the cap is %d", p.n, p.limit)
	case probExecTooManyArgs:
		return fmt.Sprintf("%d arguments; the cap is %d", p.n, p.limit)
	case probExecArgNotPrintable:
		return "an argument has a non-printable character"
	case probExecArgTooLong:
		return fmt.Sprintf("an argument is %d bytes; the cap is %d", p.n, p.limit)
	case probSpawnShape:
		return "a may_spawn target needs a role and a workflow, neither containing '/'"
	case probSpawnNotPrintable:
		return "the may_spawn role or workflow has a non-printable character"
	case probModelGrantEmpty:
		return "a model grant needs a model name"
	case probModelRevokeValue:
		return "a model revoke clears the model and takes no value"
	}
	return "invalid grant request"
}
