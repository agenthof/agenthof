package serve

import (
	"errors"
	"net/http"
	"path/filepath"
	"time"

	"github.com/agenthof/agenthof/internal/apiclient"
	"github.com/agenthof/agenthof/internal/completeness"
	"github.com/agenthof/agenthof/internal/identity"
	"github.com/agenthof/agenthof/internal/points"
)

// pointReadAttempts bounds the re-read of a witness whose tail is torn: a
// concurrent append is momentary, so a short bounded retry shows a consistent
// snapshot, and a tail that stays torn is answered as retryable busy.
const pointReadAttempts = 4

// getPointRun is GET /v1/points/runs/{id}: a point run shown to the invoker it
// was admitted for and to nobody else. Default-deny: the caller's verified
// subject and issuer must equal the admitted invoker's; anything else is a
// fixed 403 that says nothing about whose run it is. A concurrent append is a
// retryable 503, never a damage verdict.
func (s *Server) getPointRun(w http.ResponseWriter, r *http.Request, inv identity.Invoker, _ string) {
	id := r.PathValue("id")
	if len(id) > maxRunIDLen || !runIDPattern.MatchString(id) {
		http.Error(w, "invalid run id", http.StatusBadRequest)
		return
	}
	root := filepath.Dir(s.cfg.ControlLog)
	adm, point, found, err := points.AdmittedInvoker(root, id)
	switch {
	case errors.Is(err, points.ErrWitnessBusy):
		pointBusy(w)
		return
	case err != nil:
		s.logger.Error("point run read failed", "run", id, "stage", "admission")
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	case !found:
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if inv.Subject != adm.Subject || inv.Issuer != adm.Issuer {
		s.logger.Warn("point run read refused", "run", id, "reason", "not the admitted invoker")
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	for attempt := 0; attempt < pointReadAttempts; attempt++ {
		res, wevs, werr := points.VerifyReportEvents(root, point, id)
		if werr != nil {
			s.logger.Error("point run read failed", "run", id, "stage", "verify")
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		if res.Witnessed.Integrity == points.IntegrityTorn || res.Reported.Integrity == points.IntegrityTorn {
			time.Sleep(time.Duration(attempt+1) * 5 * time.Millisecond)
			continue
		}
		if res.Witnessed.Integrity == points.IntegrityBroken {
			s.logger.Error("point run witness ledger is broken", "run", id)
		} else {
			rep := completeness.CheckWitness(wevs)
			res.SetWitnessVerdict(rep.Verdict, rep.Detail)
		}
		if res.Reported.Present && res.Reported.State != points.StateBroken {
			rep := completeness.Check(res.Reported.Events)
			res.SetCompleteness(rep.Verdict, rep.Detail)
		}
		writeJSON(w, http.StatusOK, pointRunView(res))
		return
	}
	pointBusy(w)
}

func pointBusy(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "1")
	http.Error(w, "run is being written; retry", http.StatusServiceUnavailable)
}

// pointRunView maps the verify result onto the wire view field by field, so
// the shape only ever grows by an explicit edit here.
func pointRunView(res points.Result) apiclient.PointRunView {
	wt, adm := res.Witnessed, res.Witnessed.Admission
	v := apiclient.PointRunView{
		Point: res.Point, RunID: res.RunID,
		Witnessed: apiclient.PointWitnessedView{
			Label: "witnessed", Integrity: wt.Integrity, Verdict: wt.Verdict, VerdictDetail: wt.VerdictDetail,
			Role: adm.Binding.Role, Workflow: adm.Binding.Workflow, Class: adm.Class, ConfigHash: adm.ConfigHash,
			Receipts: len(wt.Receipts), Refusals: wt.Refusals, SuppressionRecorded: wt.SuppressionRecorded,
			ChildRefusals: wt.ChildRefusals, Closed: wt.Closed, TerminalStatus: wt.TerminalStatus,
		},
	}
	if !adm.Time.IsZero() {
		v.Witnessed.AdmittedAt = adm.Time.UTC().Format(time.RFC3339)
	}
	rp := res.Reported
	v.Reported = apiclient.PointReportedRunView{
		Label: "reported", State: rp.State, Integrity: rp.Integrity,
		Verdict: rp.Completeness, VerdictDetail: rp.CompletenessDetail, HeldLines: rp.HeldLines, Reason: rp.Reason,
	}
	switch {
	case rp.Present:
		v.Reported.Status = apiclient.PointReportedPresent
	case rp.State == points.StateMissing:
		v.Reported.Status = apiclient.PointReportedMissing
	case wt.Integrity == points.IntegrityBroken:
		v.Reported.Status = apiclient.PointReportedNotYet
		v.Reported.Reason = "not judged: the witness ledger is broken"
	default:
		v.Reported.Status = apiclient.PointReportedNotYet
	}
	return v
}
