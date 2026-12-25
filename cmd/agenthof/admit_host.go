package main

import (
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/agenthof/agenthof/internal/config"
	"github.com/agenthof/agenthof/internal/control"
	"github.com/agenthof/agenthof/internal/engine"
	"github.com/agenthof/agenthof/internal/identity"
	"github.com/agenthof/agenthof/internal/ledger"
	"github.com/agenthof/agenthof/internal/points"
	"github.com/agenthof/agenthof/internal/registry"
	"github.com/agenthof/agenthof/internal/serve"
)

// Admission windows: how long an admitted root run's authority lasts, and how
// long after admission a child spawn may still be authorised. Fixed defaults,
// never read from the point's token.
const (
	admissionWindow = 15 * time.Minute
	childWindow     = 10 * time.Minute
)

// Fixed recorded reasons. They never echo request text: the execution point
// travels in the run_refused point field.
const (
	reasonPointClass    = "unknown point class"
	reasonPointInvoker  = "the invoker is not the one this execution point is bound to"
	reasonStatedHash    = "the configuration the execution point holds is not the installed configuration"
	reasonAdmitAdopted  = "this host's configuration is adopted; not an authoritative control plane for admission"
	reasonAdmitPrepared = "the admission request could not be prepared"
)

// admitHost is serve.AdmitHost over this process's control root: the control
// plane's admission authority. It resolves the install through the same
// Prepare the run door uses, so the gate it applies is the run door's gate.
type admitHost struct {
	host *runHost
	now  func() time.Time // nil: time.Now
}

func (h *admitHost) clock() time.Time {
	if h.now != nil {
		return h.now()
	}
	return time.Now()
}

func authRefused(status int, logReason string) serve.AdmitRootResult {
	return serve.AdmitRootResult{AuthRefused: true, Status: status, LogReason: logReason}
}

type classResult int

const (
	classOK classResult = iota
	classWrongInvoker
	classUnknown
)

// classVerdict applies the point's operator class. It fails closed: a class
// that is neither of the two known values — empty, unknown, or one a later
// version adds — is refused, never treated as the least restrictive.
func classVerdict(pt control.EnrollPoint, inv identity.Invoker) classResult {
	switch pt.Class {
	case "user-operated":
		if inv.Issuer != pt.InvokerIssuer || inv.Subject != pt.InvokerSubject {
			return classWrongInvoker
		}
		return classOK
	case "org-operated":
		return classOK
	default:
		return classUnknown
	}
}

// ResolvePoint maps an authenticated execution-point client and a run id to
// the enrolled point name that holds the run's witness, and that name's
// current revocation status. Unlike admission, a revoked point still resolves:
// a run admitted before the revocation may report, and the report is accepted
// and marked.
//
// A client can hold several names over time (revoked, then enrolled again
// under a new name), so the run's witness decides which: the first of the
// client's own names under which the witness exists. A name since enrolled for
// a different client is not the client's, so another point's run is never
// reachable. When no name of the client holds the witness the answer is still
// the client's current name (the still-revoked one if none is current), so the
// ingest path records its refusal against the right point. It is a pure
// resolver: the status says why it could not answer (busy or unreadable
// control ledger, an adopted host, an unenrolled caller); it writes nothing.
// The caller must have validated runID, which becomes part of a path.
func (h *admitHost) ResolvePoint(wl identity.Workload, runID string) (pointName string, revoked bool, status serve.ResolveStatus) {
	if runID == "" || runID == "." || runID == ".." || filepath.Base(runID) != runID {
		return "", false, serve.ResolveUnknown
	}
	records, _, refusal := vouchInstalled(h.host.controlLog, "")
	if refusal != nil && refusal.Kind != verifyNotOnRecord {
		if refusal.Transient() {
			return "", false, serve.ResolveBusy
		}
		return "", false, serve.ResolveUnreadable
	}
	if control.InAdoptedLineage(records) {
		return "", false, serve.ResolveAdopted
	}
	candidates := control.PointsForClient(records, wl.Issuer, wl.Subject)
	if len(candidates) == 0 {
		return "", false, serve.ResolveUnknown
	}
	root := filepath.Dir(h.host.controlLog)
	for _, c := range candidates {
		_, err := os.Stat(points.WitnessPath(root, c.Name, runID))
		switch {
		case err == nil:
			return c.Name, c.Revoked, serve.ResolveOK
		case errors.Is(err, fs.ErrNotExist):
			// Not this name's run; try the client's next name.
		default:
			// A fault is not a miss: falling through would refuse a run this
			// name may hold, on another name's ledger.
			return "", false, serve.ResolveUnreadable
		}
	}
	// candidates lists the currently enrolled names first.
	return candidates[0].Name, candidates[0].Revoked, serve.ResolveOK
}

// AdmitRoot decides one admission request, failing closed: every path that
// cannot positively admit refuses. Refusals before the point is known to be
// enrolled are logged by the caller and never ledgered; from the
// one-invoker check on they are recorded as a run_refused naming the point.
func (h *admitHost) AdmitRoot(req serve.AdmitRootRequest) serve.AdmitRootResult {
	// Read the control ledger once. The hash is empty, so a clean read is a
	// not-on-record verdict that still returns the records; only a busy or
	// unreadable ledger is a failure to decide.
	records, _, refusal := vouchInstalled(h.host.controlLog, "")
	if refusal != nil && refusal.Kind != verifyNotOnRecord {
		if refusal.Transient() {
			return authRefused(http.StatusServiceUnavailable, "control ledger busy")
		}
		return authRefused(http.StatusInternalServerError, "control ledger unreadable: "+refusal.Error())
	}
	// An adopted host's enrolled set is not authoritative.
	if control.InAdoptedLineage(records) {
		return authRefused(http.StatusForbidden, reasonAdmitAdopted)
	}
	// A revoked point is removed by the fold, so it is refused here exactly
	// as one never enrolled is: logged, not ledgered.
	pt, ok := control.LookupPointByClient(records, req.Point.Issuer, req.Point.Subject)
	if !ok {
		return authRefused(http.StatusUnauthorized, "caller is not an enrolled execution point")
	}
	if control.IsEnrolledPointClient(records, req.Invoker.Issuer, req.Invoker.Subject) {
		return authRefused(http.StatusForbidden, "an execution point's own identity may not be the invoker")
	}
	// An ask root is gated and bound under the server-fixed orchestrator role
	// and ask workflow, whatever the request named.
	role, workflow := req.Role, req.Workflow
	if req.IsAsk {
		role, workflow = serve.OrchestratorRole, serve.AskWorkflow
	}
	refuse := func(status int, kind engine.RefusalKind, reason string) serve.AdmitRootResult {
		id, err := engine.RecordRefused(engine.Options{LogDir: h.host.logDir, Origin: req.Origin, Point: pt.Name}, req.Invoker, role, workflow, reason)
		if err != nil {
			h.host.logger.Error("admission refusal could not be recorded", "err", err)
			return authRefused(http.StatusInternalServerError, "refusal could not be recorded")
		}
		return serve.AdmitRootResult{Refused: true, Status: status, Reason: reason, Kind: kind, RecordedRunID: id}
	}
	switch verdict := classVerdict(pt, req.Invoker); verdict {
	case classOK:
	case classWrongInvoker:
		return refuse(http.StatusForbidden, engine.RefuseAuthorization, reasonPointInvoker)
	default:
		return refuse(http.StatusForbidden, engine.RefuseAuthorization, reasonPointClass)
	}
	// The two control-ledger reads (the enrollment lookup above, the install
	// Prepare resolves below) are not one atomic snapshot: a revoke landing
	// between them is accepted for this run. expires_at bounds how long an
	// issued admission stands.
	prep, err := h.host.Prepare(req.Invoker, req.SubjectToken)
	if err != nil {
		var nv *serve.ConfigNotVerifiedError
		switch {
		case errors.Is(err, serve.ErrConfigBusy):
			return authRefused(http.StatusServiceUnavailable, "configuration busy")
		case errors.Is(err, serve.ErrConfigInvalid), errors.Is(err, serve.ErrNoConfigInstalled):
			return refuse(http.StatusUnprocessableEntity, engine.RefuseConfigState, err.Error())
		case errors.As(err, &nv):
			return refuse(http.StatusUnprocessableEntity, engine.RefuseConfigState, nv.Reason)
		}
		h.host.logger.Error("admission preparation failed", "err", err)
		return authRefused(http.StatusInternalServerError, reasonAdmitPrepared)
	}
	vouched := prep.ConfigHash()
	if vouched == "" || req.StatedConfigHash != vouched {
		return refuse(http.StatusConflict, engine.RefuseAuthorization, reasonStatedHash)
	}
	if reason, kind, ok := prep.Admit(role, workflow, req.Invoker); !ok {
		return refuse(refusalStatus(kind), kind, reason)
	}
	if req.IsAsk {
		if reason, kind, ok := prep.AdmitAsk(req.Invoker); !ok {
			return refuse(refusalStatus(kind), kind, reason)
		}
	}

	root := filepath.Dir(h.host.controlLog)
	var (
		w *points.WitnessLog
		b engine.Binding
	)
	for range 3 {
		id := engine.NewRunID()
		// Fresh in both namespaces: never an existing witness, and never an
		// ordinary run ledger's id.
		if _, err := os.Stat(points.WitnessPath(root, pt.Name, id)); err == nil {
			continue
		}
		if _, err := os.Stat(filepath.Join(h.host.logDir, id+".jsonl")); err == nil {
			continue
		}
		b = engine.Binding{Invoker: req.Invoker, Role: role, Workflow: workflow, RunID: id}
		w, err = points.OpenWitness(root, pt.Name, b)
		if errors.Is(err, points.ErrWitnessExists) {
			continue
		}
		break
	}
	if w == nil {
		h.host.logger.Error("admission witness could not be opened", "err", err)
		return authRefused(http.StatusInternalServerError, "witness ledger could not be opened")
	}
	now := h.clock()
	expiresAt := now.Add(admissionWindow)
	if err := w.AppendAdmitted(vouched, pt.Class, vouched, expiresAt, now.Add(childWindow), req.IsAsk); err != nil {
		_ = w.Close()
		// Leave no half-made witness behind; an empty one would fail closed anyway.
		_ = os.Remove(points.WitnessPath(root, pt.Name, b.RunID))
		h.host.logger.Error("admission could not be witnessed", "err", err)
		return authRefused(http.StatusInternalServerError, "admission could not be witnessed")
	}
	// Nothing appends to this witness after run_admitted, and the record is
	// durable on disk, so the handle is not held open: holding one per admit
	// would pin a file descriptor for the server's lifetime. A close error is
	// only logged.
	if err := w.Close(); err != nil {
		h.host.logger.Warn("admission witness close failed; the record is durable", "run", b.RunID, "err", err)
	}
	return serve.AdmitRootResult{
		OK: true, RunID: b.RunID, ConfigHash: vouched, PointName: pt.Name, Binding: b, ExpiresAt: expiresAt,
	}
}

// pointAudienceConflict reports whether the execution-point audience collides
// with an audience the invoker path accepts (the effective OIDC client id, or
// AGENTHOF_OIDC_AUDIENCE). Such a collision lets an invoker token verify as a
// point, collapsing the person/machine separation.
func pointAudienceConflict(pointAud, clientID, oidcAud string) (string, bool) {
	if pointAud == "" {
		return "", false
	}
	switch {
	case pointAud == clientID:
		return "serve: AGENTHOF_POINT_AUDIENCE must differ from the OIDC client id (" + clientID + "): a shared audience lets an invoker token verify as a point", true
	case oidcAud != "" && pointAud == oidcAud:
		return "serve: AGENTHOF_POINT_AUDIENCE must differ from AGENTHOF_OIDC_AUDIENCE: a shared audience lets an invoker token verify as a point", true
	}
	return "", false
}

// refusalStatus maps a gate refusal to its HTTP status: a configuration-state
// refusal is 422, any other 403.
func refusalStatus(kind engine.RefusalKind) int {
	if kind == engine.RefuseConfigState {
		return http.StatusUnprocessableEntity
	}
	return http.StatusForbidden
}

// rootHashShape is a configuration hash as a witness records it: an optional
// "sha256:" prefix and 64 lowercase hex digits. It is checked before the hash
// becomes a path under the install store.
var rootHashShape = regexp.MustCompile(`^(sha256:)?[0-9a-f]{64}$`)

func childAuthRefused(status int, logReason string) serve.AdmitChildResult {
	return serve.AdmitChildResult{AuthRefused: true, Status: status, LogReason: logReason}
}

// AdmitChild decides one enrolled point's request to start a child of one of
// its own admitted runs, failing closed: every path that cannot positively
// admit refuses. The point's token is the only credential; the invoker, the
// structure and the deadline all come from the parent's witnessed admission.
//
// Two configurations are read. The STRUCTURE (which roles and workflows exist,
// who may start what, how deep a tree may go) is the snapshot the ROOT was
// admitted under, found by the config hash the root's admission recorded and
// carried unchanged down the tree, so a tree runs under one spawn graph
// whatever is installed after it. The ENABLED-STATE of the agents the child
// would run is read from BOTH: an agent the root's snapshot disabled stays
// refused for the whole tree, and one the CURRENT vouched install disables
// refuses at once. Both disabled checks come after the structure checks
// (reachability, depth, per-run cap), so a structural refusal is always the
// reason given.
func (h *admitHost) AdmitChild(req serve.AdmitChildRequest) serve.AdmitChildResult {
	records, _, refusal := vouchInstalled(h.host.controlLog, "")
	if refusal != nil && refusal.Kind != verifyNotOnRecord {
		if refusal.Transient() {
			return childAuthRefused(http.StatusServiceUnavailable, "control ledger busy")
		}
		return childAuthRefused(http.StatusInternalServerError, "control ledger unreadable: "+refusal.Error())
	}
	if control.InAdoptedLineage(records) {
		return childAuthRefused(http.StatusForbidden, reasonAdmitAdopted)
	}
	// Revocation is re-checked on every child: a revoked point is removed by
	// the fold, so it is refused exactly as one never enrolled is.
	pt, ok := control.LookupPointByClient(records, req.Point.Issuer, req.Point.Subject)
	if !ok {
		return childAuthRefused(http.StatusUnauthorized, "caller is not an enrolled execution point")
	}

	// The parent must be one of THIS point's admitted runs: the witness is
	// looked up under the point's own directory, so another point's run is
	// simply absent. A ledger that does not verify end to end decides nothing.
	root := filepath.Dir(h.host.controlLog)
	evs, _, err := points.ReadWitness(root, pt.Name, req.ParentRunID)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, points.ErrBadName) {
			return childAuthRefused(http.StatusForbidden, "parent run is not an admitted run of this point")
		}
		h.host.logger.Error("parent witness unreadable", "parent", req.ParentRunID, "point", pt.Name, "err", err)
		return childAuthRefused(http.StatusInternalServerError, "parent witness unreadable")
	}
	if len(evs) == 0 || evs[0].Kind != points.KindRunAdmitted {
		return childAuthRefused(http.StatusForbidden, "parent run is not an admitted run of this point")
	}
	adm := evs[0]
	if adm.Point != pt.Name || adm.Binding.RunID != req.ParentRunID {
		return childAuthRefused(http.StatusForbidden, "parent run is not an admitted run of this point")
	}
	// The tree belongs to the enrollment that admitted its root. A point revoked
	// and re-enrolled under another class is a different enrollment and does
	// not continue the old tree.
	if adm.Class != pt.Class {
		return childAuthRefused(http.StatusForbidden, "execution point class changed since the run was admitted")
	}
	parent := adm.Binding
	invoker := parent.Invoker // from the witnessed admission, never the request
	// The one-invoker rule is applied again, to the WITNESSED invoker: a user
	// point revoked and re-enrolled under another bound invoker, in the same
	// class, does not continue the old tree.
	// NOTE (deferred residual): any re-enrollment under the same point NAME and
	// CLASS within the child-admission window can still continue a pre-existing
	// tree. That includes an org-operated point re-enrolled for a different
	// client (classVerdict is a no-op for org points), and a user-operated point
	// re-enrolled under a different client subject with the same bound invoker.
	// run_admitted records no client identity or enrollment epoch to compare, so
	// closing this needs an enrollment-epoch (or client-identity) binding
	// recorded on run_admitted.
	if classVerdict(pt, invoker) != classOK {
		return childAuthRefused(http.StatusForbidden, "execution point enrollment changed since the run was admitted")
	}

	// One exclusive section per point covers everything from the per-run count to
	// the witness write, so two concurrent admissions cannot both see a free
	// slot, and a refusal is appended to a parent no other admission is
	// appending to. The lock file sits in the point's directory, beside its
	// witness directory, and is never a ledger.
	unlock, lockErr := ledger.LockFile(filepath.Join(points.PointDir(root, pt.Name), "admission.lock"))
	if lockErr != nil {
		if errors.Is(lockErr, ledger.ErrLockHeld) {
			return childAuthRefused(http.StatusServiceUnavailable, "point admission busy")
		}
		h.host.logger.Error("point admission lock failed", "point", pt.Name, "err", lockErr)
		return childAuthRefused(http.StatusInternalServerError, "point admission lock failed")
	}
	defer unlock()

	// appendRefusal records the refusal on the parent through pw and closes it.
	appendRefusal := func(pw *points.WitnessLog, status int, reason, installHash, agent string) serve.AdmitChildResult {
		written, err := pw.AppendChildRefused(req.ChildRole, req.ChildWorkflow, reason, installHash, agent)
		if err != nil {
			_ = pw.Close()
			h.host.logger.Error("child refusal could not be recorded", "parent", req.ParentRunID, "err", err)
			return childAuthRefused(http.StatusInternalServerError, "child refusal could not be recorded")
		}
		if err := pw.Close(); err != nil {
			h.host.logger.Warn("parent witness close failed; the refusal is durable", "parent", req.ParentRunID, "err", err)
		}
		return serve.AdmitChildResult{Refused: true, Status: status, Reason: reason, RecordedOnParent: written}
	}
	openParent := func() (*points.WitnessLog, *serve.AdmitChildResult) {
		pw, err := points.OpenWitnessExisting(root, pt.Name, req.ParentRunID)
		if err != nil {
			if errors.Is(err, ledger.ErrLockHeld) {
				// Another writer holds the parent: the point can retry. Do not
				// pretend the refusal was recorded.
				r := childAuthRefused(http.StatusServiceUnavailable, "parent witness busy")
				return nil, &r
			}
			h.host.logger.Error("parent witness could not be opened", "parent", req.ParentRunID, "err", err)
			r := childAuthRefused(http.StatusInternalServerError, "parent witness could not be opened")
			return nil, &r
		}
		return pw, nil
	}
	recordRefusal := func(status int, reason, installHash, agent string) serve.AdmitChildResult {
		pw, failed := openParent()
		if failed != nil {
			return *failed
		}
		return appendRefusal(pw, status, reason, installHash, agent)
	}

	for _, e := range evs[1:] {
		if e.Kind == points.KindRunClosed {
			return recordRefusal(http.StatusConflict, points.ReasonChildParentClosed, "", "")
		}
	}
	now := h.clock()
	if adm.ChildDeadline.IsZero() || now.After(adm.ChildDeadline) {
		return recordRefusal(http.StatusConflict, points.ReasonChildDeadline, "", "")
	}

	// The current vouched install supplies the enabled-state and the install
	// hash. A host that cannot resolve one decides nothing.
	_, currentReg, currentHash, installed, errs, unverified := resolveRunConfig(h.host.controlLog, "", verifyAndAdvance)
	switch {
	case unverified != nil && unverified.Transient():
		return childAuthRefused(http.StatusServiceUnavailable, "configuration busy")
	case unverified != nil:
		return childAuthRefused(http.StatusInternalServerError, "installed configuration not verified: "+unverified.Error())
	case len(errs) > 0:
		return childAuthRefused(http.StatusInternalServerError, "installed configuration invalid: "+errs[0].Error())
	case !installed || currentReg == nil || currentHash == "":
		return childAuthRefused(http.StatusInternalServerError, "no configuration installed")
	}

	// The structure comes from the root's snapshot. Its load error can name a
	// host path, so it goes to the operator log scrubbed and the record gets a
	// fixed reason.
	rootHash := adm.ConfigHash
	var (
		rootCfg config.Config
		rootReg *registry.Registry
	)
	if !rootHashShape.MatchString(rootHash) {
		h.host.logger.Warn("root snapshot hash malformed", "parent", req.ParentRunID)
		return recordRefusal(http.StatusUnprocessableEntity, points.ReasonChildSnapshotGone, currentHash, "")
	}
	roots := runRoots(h.host.controlLog, "", h.host.logDir, h.host.artifactDir, "")
	rootCfg, err = config.LoadSnapshotByHash(installedStore(h.host.controlLog), rootHash)
	if err != nil {
		h.host.logger.Warn("root snapshot unavailable", "parent", req.ParentRunID, "err", roots.recordedReason(err))
		return recordRefusal(http.StatusUnprocessableEntity, points.ReasonChildSnapshotGone, currentHash, "")
	}
	var verrs []registry.ValidationError
	if rootReg, verrs = registry.Build(rootCfg); len(verrs) > 0 {
		h.host.logger.Warn("root snapshot does not build", "parent", req.ParentRunID, "problems", len(verrs))
		return recordRefusal(http.StatusUnprocessableEntity, points.ReasonChildSnapshotGone, currentHash, "")
	}

	// Structure gate against the ROOT snapshot. A refusal that is not a
	// configuration-state one is a structure refusal. A configuration-state
	// refusal is an agent the ROOT snapshot disabled: the tree runs under that
	// snapshot's enabled-state as well as the current install's, so a later
	// re-enable admits nothing the root's snapshot refuses. It is only noted
	// here and refused after reachability, depth and the cap, so it never masks
	// a structural refusal. Its reason text names the request, so no AdmitKind
	// reason is recorded. RefuseSpawnOnlyRoot is a root-only guard and does not
	// apply: a child may legitimately be a spawn-only agent.
	var (
		rootDisabled      bool
		rootDisabledAgent string
	)
	if _, kind, ok := engine.AdmitKind(rootReg, req.ChildRole, req.ChildWorkflow, invoker); !ok {
		if kind != engine.RefuseConfigState {
			return recordRefusal(http.StatusForbidden, points.ReasonChildNotAllowed, currentHash, "")
		}
		rootDisabled = true
		if dis := rootReg.WorkflowDisabledAgents(req.ChildWorkflow); len(dis) > 0 {
			rootDisabledAgent = dis[0]
		}
	}
	// The pre-run gate every spawned child passes in process: an on-behalf-of
	// workflow needs the invoker's verified token, which an asserted invoker
	// does not have.
	if _, refused := preRunRefusal(rootCfg, rootReg, req.ChildWorkflow, invoker); refused {
		return recordRefusal(http.StatusForbidden, points.ReasonChildNotAllowed, currentHash, "")
	}
	if !spawnReachable(rootReg, adm.IsAsk, parent, req.ChildRole, req.ChildWorkflow) {
		return recordRefusal(http.StatusForbidden, points.ReasonChildNotAllowed, currentHash, "")
	}
	if parent.Depth+1 > rootCfg.Gateway.Spawn.MaxDepth {
		return recordRefusal(http.StatusForbidden, points.ReasonChildDepth, currentHash, "")
	}
	// Per-run spawn cap: the asking parent's DIRECT children, counted from the
	// control plane's own witnesses under the admission lock. The count is of
	// admitted children, so it never gives a slot back: whatever a child later
	// reports, or fails to do, its witness stands.
	links, err := points.AdmissionLinks(root, pt.Name)
	if err != nil {
		h.host.logger.Error("point witnesses could not be listed", "point", pt.Name, "err", roots.recordedReason(err))
		return childAuthRefused(http.StatusInternalServerError, "point witnesses could not be listed")
	}
	if directChildCount(links, req.ParentRunID) >= rootCfg.Gateway.Spawn.MaxTotalSpawns {
		return recordRefusal(http.StatusForbidden, points.ReasonChildTotalSpawns, currentHash, "")
	}

	// Enabled-state. The root snapshot's refusal comes first, then the live one:
	// every agent a step of the child's workflow names (by the root snapshot's
	// step list) must be present and enabled in the current install.
	if rootDisabled {
		return recordRefusal(http.StatusUnprocessableEntity, points.ReasonChildAgentDisabled, rootHash, rootDisabledAgent)
	}
	wf, ok := rootReg.Workflow(req.ChildWorkflow)
	if !ok { // AdmitKind passed, so unreachable; refuse rather than skip the check
		return recordRefusal(http.StatusForbidden, points.ReasonChildNotAllowed, currentHash, "")
	}
	for _, st := range wf.Steps {
		if a, ok := currentReg.Agent(st.Agent); !ok || !a.IsEnabled() {
			return recordRefusal(http.StatusUnprocessableEntity, points.ReasonChildAgentDisabled, currentHash, st.Agent)
		}
	}

	// Hold the parent while admitting under it, and look again: a run_closed
	// can land between the first read and here, and a closed parent starts no
	// child.
	pw, failed := openParent()
	if failed != nil {
		return *failed
	}
	cur, _, rerr := points.ReadWitness(root, pt.Name, req.ParentRunID)
	if rerr != nil || len(cur) == 0 {
		_ = pw.Close()
		h.host.logger.Error("parent witness unreadable", "parent", req.ParentRunID, "err", rerr)
		return childAuthRefused(http.StatusInternalServerError, "parent witness unreadable")
	}
	for _, e := range cur[1:] {
		if e.Kind == points.KindRunClosed {
			return appendRefusal(pw, http.StatusConflict, points.ReasonChildParentClosed, "", "")
		}
	}
	defer func() { _ = pw.Close() }()

	var (
		w *points.WitnessLog
		b engine.Binding
	)
	for range 3 {
		id := engine.NewRunID()
		if _, err := os.Stat(points.WitnessPath(root, pt.Name, id)); err == nil {
			continue
		}
		if _, err := os.Stat(filepath.Join(h.host.logDir, id+".jsonl")); err == nil {
			continue
		}
		// Linked under the parent exactly as the engine links a spawned child
		// (engine.Binding.linkedTo is unexported): the parent's run id, and its
		// depth plus one.
		b = engine.Binding{
			Invoker: invoker, Role: req.ChildRole, Workflow: req.ChildWorkflow, RunID: id,
			ParentRunID: parent.RunID, Depth: parent.Depth + 1,
		}
		w, err = points.OpenWitness(root, pt.Name, b)
		if errors.Is(err, points.ErrWitnessExists) {
			continue
		}
		break
	}
	if w == nil {
		h.host.logger.Error("child admission witness could not be opened", "err", err)
		return childAuthRefused(http.StatusInternalServerError, "witness ledger could not be opened")
	}
	expiresAt := now.Add(admissionWindow)
	// The child's configuration hash is the ROOT's, propagated; its install
	// hash is the current install that supplied the enabled-state. It inherits
	// the root's child deadline, and is never itself an ask root.
	if err := w.AppendAdmitted(rootHash, pt.Class, currentHash, expiresAt, adm.ChildDeadline, false); err != nil {
		_ = w.Close()
		_ = os.Remove(points.WitnessPath(root, pt.Name, b.RunID))
		h.host.logger.Error("child admission could not be witnessed", "err", err)
		return childAuthRefused(http.StatusInternalServerError, "admission could not be witnessed")
	}
	if err := w.Close(); err != nil {
		h.host.logger.Warn("child admission witness close failed; the record is durable", "run", b.RunID, "err", err)
	}
	return serve.AdmitChildResult{
		OK: true, ChildRunID: b.RunID, Binding: b, Depth: b.Depth, InstallHash: currentHash, ConfigHash: rootHash, ExpiresAt: expiresAt,
	}
}

// directChildCount is how many children the run parentRunID has been admitted:
// the witnesses whose first record names it as parent. The cap is per run, so
// descendants, siblings' children and other trees do not count. It is a count
// of admissions, never decremented, so a child that later fails still holds
// its slot. A witness whose admission could not be read may be anyone's child
// and is counted: an over-count only refuses early, an under-count would let
// the run past its cap.
func directChildCount(links []points.AdmissionLink, parentRunID string) int {
	n := 0
	for _, l := range links {
		if !l.Known || l.ParentRunID == parentRunID {
			n++
		}
	}
	return n
}

// spawnReachable reports whether (role, workflow) is a child the parent may
// start under reg, the root's registry. An ask root's authority is the
// orchestrator agent's may_spawn; any other parent's is the may_spawn of the
// agents named by the steps of the workflow it runs.
func spawnReachable(reg *registry.Registry, parentIsAsk bool, parent engine.Binding, role, workflow string) bool {
	if parentIsAsk {
		orch, ok := reg.Agent(orchestratorAgent)
		return ok && orch.MaySpawnTarget(role, workflow)
	}
	wf, ok := reg.Workflow(parent.Workflow)
	if !ok {
		return false
	}
	for _, st := range wf.Steps {
		if a, ok := reg.Agent(st.Agent); ok && a.MaySpawnTarget(role, workflow) {
			return true
		}
	}
	return false
}
