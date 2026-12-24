package serve

import (
	"encoding/json"
	"errors"
	"net/http"
	"regexp"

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
	if !validName(req.Role) || !validName(req.Workflow) || !configHashShape.MatchString(req.ConfigHash) {
		http.Error(w, "role and workflow must be non-empty printable names and config_hash a hex digest", http.StatusBadRequest)
		return
	}

	wl, err := s.authPoint(r)
	if err != nil {
		if errors.Is(err, errPointNotConfigured) {
			s.logger.Warn("admission unavailable", "reason", "point authentication not configured", "path", r.URL.Path)
			http.Error(w, "admission is not available", http.StatusServiceUnavailable)
			return
		}
		if errors.Is(err, identity.ErrProviderUnavailable) {
			// An outage is not the token's fault.
			s.logger.Warn("admission unavailable", "reason", "identity provider unavailable", "path", r.URL.Path)
			w.Header().Set("Retry-After", "1")
			http.Error(w, "identity provider unavailable", http.StatusServiceUnavailable)
			return
		}
		s.logger.Warn("request rejected", "reason", "point authorization failed", "path", r.URL.Path)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	res := s.cfg.Admit.AdmitRoot(AdmitRootRequest{
		Invoker: inv, Point: wl, Role: req.Role, Workflow: req.Workflow,
		StatedConfigHash: req.ConfigHash, Origin: originFrom(r, s.cfg.ServerHost), SubjectToken: token,
	})
	switch {
	case res.OK:
		s.logger.Info("run admitted", "run", res.RunID, "point", res.PointName, "invoker", inv.Subject)
		writeJSON(w, http.StatusAccepted, apiclient.AdmitResult{
			RunID: res.RunID, Binding: res.Binding, ConfigHash: res.ConfigHash,
			Point: res.PointName, ExpiresAt: res.ExpiresAt,
		})
	case res.AuthRefused:
		// These fields carry identities, never the token: a revoked or
		// unknown point's attempts are not ledgered, so this operator-log
		// line is their only trail. LogReason is operator-facing and may
		// name a config path; it never reaches the response or the ledger.
		s.logger.Warn("admission refused", "reason", res.LogReason, "path", r.URL.Path,
			"point_subject", wl.Subject, "point_issuer", wl.Issuer, "invoker", inv.Subject)
		if res.Status == http.StatusServiceUnavailable {
			w.Header().Set("Retry-After", "1")
		}
		http.Error(w, http.StatusText(res.Status), res.Status)
	case res.Refused:
		s.logger.Warn("admission refused and recorded", "run", res.RecordedRunID, "kind", int(res.Kind), "status", res.Status,
			"point_subject", wl.Subject, "point_issuer", wl.Issuer, "invoker", inv.Subject)
		http.Error(w, res.Reason+" (recorded as "+res.RecordedRunID+")", res.Status)
	default:
		s.logger.Error("admission host returned no outcome", "path", r.URL.Path)
		http.Error(w, "admission failed", http.StatusInternalServerError)
	}
}
