package serve

import (
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"

	"github.com/agenthof/agenthof/internal/apiclient"
	"github.com/agenthof/agenthof/internal/identity"
)

// configHashShape is a configuration hash as the installed pointer spells it:
// an optional "sha256:" prefix and lowercase hex, bounded. The shape check
// keeps terminal escapes and megabyte strings out of everything downstream;
// whether the hash is the RIGHT one is the host's decision.
var configHashShape = regexp.MustCompile(`^(sha256:)?[0-9a-f]{1,128}$`)

// admitRoot is POST /v1/admit. The invoker bearer is already verified. Order:
// shape-check the body (400), verify the point's own token (503 when the leg
// is unconfigured, else a fixed 401 — the token is never echoed or ledgered),
// then let the host decide. Nothing is ledgered here: the host records its own refusals.
func (s *Server) admitRoot(w http.ResponseWriter, r *http.Request, inv identity.Invoker, token string) {
	// The drain gate first: Shutdown waits for every admit that got past it,
	// so an in-flight admission finishes writing its witness, and none starts
	// after the drain began.
	release, ok := s.admit()
	if !ok {
		http.Error(w, "server is shutting down", http.StatusServiceUnavailable)
		return
	}
	defer release()

	var req apiclient.AdmitRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRunBody)).Decode(&req); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "malformed request body", http.StatusBadRequest)
		return
	}
	if req.IsAsk {
		// An ask root is gated under the server-fixed orchestrator role and ask
		// workflow, so the names the point sent (none) play no part.
		req.Role, req.Workflow = OrchestratorRole, AskWorkflow
	}
	if !validName(req.Role) || !validName(req.Workflow) || !configHashShape.MatchString(req.ConfigHash) {
		http.Error(w, "role and workflow must be non-empty printable names and config_hash a hex digest", http.StatusBadRequest)
		return
	}

	wl, ok := s.authPointOrAnswer(w, r)
	if !ok {
		return
	}

	res := s.cfg.Admit.AdmitRoot(AdmitRootRequest{
		Invoker: inv, Point: wl, Role: req.Role, Workflow: req.Workflow, IsAsk: req.IsAsk,
		StatedConfigHash: req.ConfigHash, Origin: originFrom(r, s.cfg.ServerHost), SubjectToken: token,
	})
	switch {
	case res.OK:
		s.logger.Info("run admitted", "run", res.RunID, "point", res.PointName, "invoker", inv.Subject)
		writeJSON(w, http.StatusAccepted, apiclient.AdmitResponse{
			Outcome: apiclient.AdmitOutcomeAdmitted, RunID: res.RunID, Binding: res.Binding, ConfigHash: res.ConfigHash,
			Point: res.PointName, ExpiresAt: res.ExpiresAt,
		})
	case res.AuthRefused:
		// These fields carry identities, never the token: a revoked or
		// unknown point's attempts are not ledgered, so this operator-log
		// line is their only trail. LogReason is operator-facing and may
		// name a config path; it never reaches the response or the ledger.
		s.logger.Warn("admission refused", "reason", res.LogReason, "path", r.URL.Path,
			"point_subject", wl.Subject, "point_issuer", wl.Issuer, "invoker", inv.Subject)
		outcome := apiclient.AdmitOutcomeUnauthorized
		if res.Status >= http.StatusInternalServerError {
			// A server fault or outage is not the caller's authorization.
			outcome = apiclient.AdmitOutcomeUnavailable
		}
		if res.Status == http.StatusServiceUnavailable {
			w.Header().Set("Retry-After", "1")
		}
		admitAnswer(w, res.Status, outcome, strings.ToLower(http.StatusText(res.Status)))
	case res.Refused:
		s.logger.Warn("admission refused and recorded", "run", res.RecordedRunID, "kind", int(res.Kind), "status", res.Status,
			"point_subject", wl.Subject, "point_issuer", wl.Issuer, "invoker", inv.Subject)
		writeJSON(w, res.Status, apiclient.AdmitResponse{
			Outcome: apiclient.AdmitOutcomeRefused, Reason: res.Reason, RecordedRunID: res.RecordedRunID,
		})
	default:
		s.logger.Error("admission host returned no outcome", "path", r.URL.Path)
		admitAnswer(w, http.StatusInternalServerError, apiclient.AdmitOutcomeUnavailable, "admission failed")
	}
}

// admitAnswer writes an outcome that carries no run: only the outcome and a
// fixed reason, so a caller can tell the four outcomes apart without parsing
// prose.
func admitAnswer(w http.ResponseWriter, status int, outcome, reason string) {
	writeJSON(w, status, apiclient.AdmitResponse{Outcome: outcome, Reason: reason})
}

// authPointOrAnswer verifies the point's own token and, when it cannot, writes
// the fixed answer: 503 when the leg is unconfigured or the identity provider
// is down, else a fixed 401. The token is never echoed or ledgered.
func (s *Server) authPointOrAnswer(w http.ResponseWriter, r *http.Request) (identity.Workload, bool) {
	wl, err := s.authPoint(r)
	if err == nil {
		return wl, true
	}
	if errors.Is(err, errPointNotConfigured) {
		s.logger.Warn("admission unavailable", "reason", "point authentication not configured", "path", r.URL.Path)
		admitAnswer(w, http.StatusServiceUnavailable, apiclient.AdmitOutcomeUnavailable, "admission is not available")
		return identity.Workload{}, false
	}
	if errors.Is(err, identity.ErrProviderUnavailable) {
		// An outage is not the token's fault.
		s.logger.Warn("admission unavailable", "reason", "identity provider unavailable", "path", r.URL.Path)
		w.Header().Set("Retry-After", "1")
		admitAnswer(w, http.StatusServiceUnavailable, apiclient.AdmitOutcomeUnavailable, "identity provider unavailable")
		return identity.Workload{}, false
	}
	s.logger.Warn("request rejected", "reason", "point authorization failed", "path", r.URL.Path)
	admitAnswer(w, http.StatusUnauthorized, apiclient.AdmitOutcomeUnauthorized, "unauthorized")
	return identity.Workload{}, false
}

// maxRunIDLen bounds a parent run id before it is logged: the id pattern alone
// has no upper bound.
const maxRunIDLen = 128

// admitChild is POST /v1/admit/child, authenticated by the point's own token
// alone: the invoker is the one the parent run was admitted for, so the
// request names none. Order: the drain gate, the point's token, the shape of
// the body (the parent run id is checked before any path is built from it),
// then the host decides. Nothing is ledgered here: the host records its own
// refusals.
func (s *Server) admitChild(w http.ResponseWriter, r *http.Request) {
	release, ok := s.admit()
	if !ok {
		http.Error(w, "server is shutting down", http.StatusServiceUnavailable)
		return
	}
	defer release()

	wl, ok := s.authPointOrAnswer(w, r)
	if !ok {
		return
	}
	var req apiclient.AdmitChildRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRunBody)).Decode(&req); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "malformed request body", http.StatusBadRequest)
		return
	}
	if len(req.ParentRunID) > maxRunIDLen || !runIDPattern.MatchString(req.ParentRunID) || !validName(req.Role) || !validName(req.Workflow) {
		http.Error(w, "parent_run_id must be a run id, and role and workflow non-empty printable names", http.StatusBadRequest)
		return
	}

	res := s.cfg.Admit.AdmitChild(AdmitChildRequest{
		Point: wl, ParentRunID: req.ParentRunID, ChildRole: req.Role, ChildWorkflow: req.Workflow,
		Origin: originFrom(r, s.cfg.ServerHost),
	})
	switch {
	case res.OK:
		s.logger.Info("child run admitted", "run", res.ChildRunID, "parent", req.ParentRunID, "depth", res.Depth, "point_subject", wl.Subject)
		writeJSON(w, http.StatusAccepted, apiclient.AdmitResponse{
			Outcome: apiclient.AdmitOutcomeAdmitted, RunID: res.ChildRunID, Binding: res.Binding, ConfigHash: res.ConfigHash,
			ExpiresAt: res.ExpiresAt, Depth: res.Depth, InstallHash: res.InstallHash,
		})
	case res.AuthRefused:
		s.logger.Warn("child admission refused", "reason", res.LogReason, "path", r.URL.Path, "parent", req.ParentRunID,
			"point_subject", wl.Subject, "point_issuer", wl.Issuer)
		outcome := apiclient.AdmitOutcomeUnauthorized
		if res.Status >= http.StatusInternalServerError {
			outcome = apiclient.AdmitOutcomeUnavailable
		}
		if res.Status == http.StatusServiceUnavailable {
			w.Header().Set("Retry-After", "1")
		}
		admitAnswer(w, res.Status, outcome, strings.ToLower(http.StatusText(res.Status)))
	case res.Refused:
		s.logger.Warn("child admission refused", "parent", req.ParentRunID, "recorded", res.RecordedOnParent,
			"status", res.Status, "point_subject", wl.Subject, "point_issuer", wl.Issuer)
		resp := apiclient.AdmitResponse{Outcome: apiclient.AdmitOutcomeRefused, Reason: res.Reason}
		if res.RecordedOnParent {
			resp.RecordedRunID = req.ParentRunID
		}
		writeJSON(w, res.Status, resp)
	default:
		s.logger.Error("admission host returned no outcome", "path", r.URL.Path)
		admitAnswer(w, http.StatusInternalServerError, apiclient.AdmitOutcomeUnavailable, "admission failed")
	}
}
