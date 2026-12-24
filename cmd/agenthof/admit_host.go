package main

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/agenthof/agenthof/internal/control"
	"github.com/agenthof/agenthof/internal/engine"
	"github.com/agenthof/agenthof/internal/points"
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
	refuse := func(status int, kind engine.RefusalKind, reason string) serve.AdmitRootResult {
		id, err := engine.RecordRefused(engine.Options{LogDir: h.host.logDir, Origin: req.Origin, Point: pt.Name}, req.Invoker, req.Role, req.Workflow, reason)
		if err != nil {
			h.host.logger.Error("admission refusal could not be recorded", "err", err)
			return authRefused(http.StatusInternalServerError, "refusal could not be recorded")
		}
		return serve.AdmitRootResult{Refused: true, Status: status, Reason: reason, Kind: kind, RecordedRunID: id}
	}
	if pt.Class == "user-operated" && (req.Invoker.Issuer != pt.InvokerIssuer || req.Invoker.Subject != pt.InvokerSubject) {
		return refuse(http.StatusForbidden, engine.RefuseAuthorization, reasonPointInvoker)
	}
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
	if reason, kind, ok := prep.Admit(req.Role, req.Workflow, req.Invoker); !ok {
		status := http.StatusForbidden
		if kind == engine.RefuseConfigState {
			status = http.StatusUnprocessableEntity
		}
		return refuse(status, kind, reason)
	}

	root := filepath.Dir(h.host.controlLog)
	var (
		w *points.WitnessLog
		b engine.Binding
	)
	for range 3 {
		id := engine.NewRunID()
		if _, err := os.Stat(points.WitnessPath(root, pt.Name, id)); err == nil {
			continue
		}
		b = engine.Binding{Invoker: req.Invoker, Role: req.Role, Workflow: req.Workflow, RunID: id}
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
	if err := w.AppendAdmitted(vouched, pt.Class, vouched, expiresAt, now.Add(childWindow), false); err != nil {
		_ = w.Close()
		// Leave no half-made witness behind; an empty one would fail closed anyway.
		_ = os.Remove(points.WitnessPath(root, pt.Name, b.RunID))
		h.host.logger.Error("admission could not be witnessed", "err", err)
		return authRefused(http.StatusInternalServerError, "admission could not be witnessed")
	}
	return serve.AdmitRootResult{
		OK: true, Witness: w, RunID: b.RunID, ConfigHash: vouched, PointName: pt.Name, Binding: b, ExpiresAt: expiresAt,
	}
}
