package serve

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/agenthof/agenthof/internal/apiclient"
	"github.com/agenthof/agenthof/internal/identity"
	"github.com/agenthof/agenthof/internal/ledger"
	"github.com/agenthof/agenthof/internal/points"
)

// fromIndexHeader names the 1-based index of the first line in a report body.
const fromIndexHeader = "Agenthof-From-Index"

// reportResponse is the answer to an ingest request: the receipt the control
// plane recorded (zero through_index when the request added nothing new to
// receipt), how many lines were newly held or were already held, whether the
// run was closed by it, and, when a line ended the batch, the fixed reason.
type reportResponse struct {
	ThroughIndex    int    `json:"through_index"`
	HeadAfter       string `json:"head_after,omitempty"`
	Late            bool   `json:"late,omitempty"`
	AfterRevocation bool   `json:"after_revocation,omitempty"`
	Accepted        int    `json:"accepted"`
	AlreadyHeld     int    `json:"already_held"`
	Closed          bool   `json:"closed,omitempty"`
	Reason          string `json:"reason,omitempty"`
}

// cursorResponse is where a point resuming a stream continues from.
type cursorResponse struct {
	Index int    `json:"index"`
	Head  string `json:"head"`
	// Receipted is the highest line the control plane has receipted; Closed is
	// whether it has closed the run. Both read the witness ledger.
	Receipted int  `json:"receipted"`
	Closed    bool `json:"closed"`
}

// pointForRun runs the checks the report and cursor doors share, after the
// drain gate: the point's own token, the run id shape, and the point's
// resolution to the enrolled name that holds the run. The run id is validated
// BEFORE it reaches the resolver, which uses it to build a path. It answers
// every failure itself. A point that does not resolve is refused with the
// fixed 401 and nothing is ledgered here; the operator log carries the
// reason.
func (s *Server) pointForRun(w http.ResponseWriter, r *http.Request) (wl identity.Workload, name string, revoked bool, id string, ok bool) {
	wl, ok = s.authPointOrAnswer(w, r)
	if !ok {
		return wl, "", false, "", false
	}
	id = r.PathValue("id")
	if len(id) > maxRunIDLen || !runIDPattern.MatchString(id) {
		http.Error(w, "invalid run id", http.StatusBadRequest)
		return wl, "", false, "", false
	}
	name, revoked, status := s.cfg.Admit.ResolvePoint(wl, id)
	switch status {
	case ResolveOK:
		return wl, name, revoked, id, true
	case ResolveBusy:
		w.Header().Set("Retry-After", "1")
		http.Error(w, "control ledger busy; retry", http.StatusServiceUnavailable)
	case ResolveUnreadable:
		s.logger.Error("point resolution failed", "reason", "control ledger or witness unreadable", "path", r.URL.Path)
		http.Error(w, "internal error", http.StatusInternalServerError)
	default:
		reason := "caller is not an enrolled execution point"
		if status == ResolveAdopted {
			reason = "this host's configuration is adopted; not an authoritative control plane"
		}
		s.logger.Warn("point request refused", "reason", reason, "path", r.URL.Path,
			"point_subject", wl.Subject, "point_issuer", wl.Issuer)
		admitAnswer(w, http.StatusUnauthorized, apiclient.AdmitOutcomeUnauthorized, "unauthorized")
	}
	return wl, "", false, "", false
}

// reportPointRun is POST /v1/points/runs/{id}/report: the point's reported
// ledger lines, one record per physical line, starting at the 1-based index in
// the Agenthof-From-Index header. The point's own token is the whole
// credential. Malformed input is a 4xx; only an infrastructure failure is a
// 5xx, and only lock contention is a retryable one.
func (s *Server) reportPointRun(w http.ResponseWriter, r *http.Request) {
	release, ok := s.admit()
	if !ok {
		http.Error(w, "server is shutting down", http.StatusServiceUnavailable)
		return
	}
	defer release()

	wl, name, revoked, id, ok := s.pointForRun(w, r)
	if !ok {
		return
	}
	from, err := strconv.Atoi(r.Header.Get(fromIndexHeader))
	if err != nil || from < 1 {
		http.Error(w, fromIndexHeader+" must be an integer of at least 1", http.StatusBadRequest)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, apiclient.MaxReportBytesPerRequest))
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "unreadable request body", http.StatusBadRequest)
		return
	}
	var lines [][]byte
	if len(body) > 0 {
		lines = bytes.Split(bytes.TrimSuffix(body, []byte("\n")), []byte("\n"))
	}
	if len(lines) > apiclient.MaxReportLinesPerRequest {
		http.Error(w, "too many lines in one request", http.StatusRequestEntityTooLarge)
		return
	}

	res, err := points.Ingest(filepath.Dir(s.cfg.ControlLog), name, revoked, id, from, lines, time.Now().UTC())
	if res.TornCutBytes > 0 {
		// The only record of bytes removed from a reported ledger.
		s.logger.Warn("truncated a torn tail from a reported ledger", "run", id, "point_subject", wl.Subject,
			"bytes", res.TornCutBytes, "sha256", res.TornCutSHA256)
	}
	switch {
	case errors.Is(err, ledger.ErrLockHeld):
		pointBusy(w)
		return
	case err != nil:
		// Permanent until repaired (a torn tail the heal does not cover, a held ledger shorter than its
		// receipt, an unwritable store): not a retryable answer, and path-free.
		s.logger.Error("report ingest failed", "run", id, "point_subject", wl.Subject, "point_issuer", wl.Issuer, "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	case res.NoWitness:
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	resp := reportResponse{
		ThroughIndex: res.Receipt.ThroughIndex, HeadAfter: res.Receipt.HeadAfter, Late: res.Receipt.Late,
		AfterRevocation: res.Receipt.AfterRevocation, Accepted: res.Accepted, AlreadyHeld: res.AlreadyHeld,
		Closed: res.Closed, Reason: res.Reason,
	}
	if res.Refused {
		s.logger.Warn("reported line refused", "run", id, "reason", res.Reason, "point_subject", wl.Subject)
		writeJSON(w, http.StatusUnprocessableEntity, resp)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// pointRunCursor is GET /v1/points/runs/{id}/cursor: how many lines of its
// reported ledger the control plane holds and the chain head there, so a point
// can resume. A point reads the cursor of its own admitted run only; a mere
// read records nothing.
func (s *Server) pointRunCursor(w http.ResponseWriter, r *http.Request) {
	release, ok := s.admit()
	if !ok {
		http.Error(w, "server is shutting down", http.StatusServiceUnavailable)
		return
	}
	defer release()

	_, name, _, id, ok := s.pointForRun(w, r)
	if !ok {
		return
	}
	root := filepath.Dir(s.cfg.ControlLog)
	if _, err := os.Stat(points.WitnessPath(root, name, id)); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		s.logger.Error("cursor read failed", "run", id, "stage", "witness")
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	held, head, err := points.Cursor(root, name, id)
	if err != nil {
		s.logger.Error("cursor read failed", "run", id, "stage", "reported")
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	receipted, closed, err := points.RunStatus(root, name, id)
	if err != nil {
		s.logger.Error("cursor read failed", "run", id, "stage", "witness")
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, cursorResponse{Index: held, Head: head, Receipted: receipted, Closed: closed})
}
