package serve

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/agenthof/agenthof/internal/apiclient"
	"github.com/agenthof/agenthof/internal/engine"
	"github.com/agenthof/agenthof/internal/identity"
)

// getRun answers from the table for a hosted run, else from the ledger on
// disk; a run nowhere is 404.
func (s *Server) getRun(w http.ResponseWriter, r *http.Request, _ identity.Invoker, _ string) {
	id, ok := runID(w, r)
	if !ok {
		return
	}
	if st, ok := s.runs.get(id); ok {
		writeJSON(w, http.StatusOK, st.wire())
		return
	}
	st, found, err := summarizeOnDisk(s.cfg.LogDir, id)
	if err != nil {
		s.logger.Error("run ledger read failed", "run", id, "err", err)
		http.Error(w, "run ledger unreadable", http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "run not found", http.StatusNotFound)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

// listRuns is the hosted table plus every run log under LogDir, skipping
// exactly what investigate.Timeline and runs prune skip: the control ledger
// by name, its torn fragments, anything that is not a run log — and the
// file ControlLog names by identity, when it can be stat'd (a stat failure
// disables only that skip, never a 500).
func (s *Server) listRuns(w http.ResponseWriter, _ *http.Request, _ identity.Invoker, _ string) {
	status := map[string]string{}
	for _, st := range s.runs.snapshot() {
		status[st.id] = st.status
	}
	entries, err := os.ReadDir(s.cfg.LogDir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		s.logger.Error("log dir unreadable", "err", err)
		http.Error(w, "log directory unreadable", http.StatusInternalServerError)
		return
	}
	var ctlInfo os.FileInfo
	if info, err := os.Stat(s.cfg.ControlLog); err == nil {
		ctlInfo = info
	}
	for _, ent := range entries {
		name := ent.Name()
		if ent.IsDir() || name == "control.jsonl" || strings.Contains(name, ".torn-") || !strings.HasSuffix(name, ".jsonl") {
			continue
		}
		if ctlInfo != nil {
			if info, err := os.Stat(filepath.Join(s.cfg.LogDir, name)); err == nil && os.SameFile(info, ctlInfo) {
				continue
			}
		}
		id := strings.TrimSuffix(name, ".jsonl")
		if _, hosted := status[id]; hosted || !runIDPattern.MatchString(id) {
			continue
		}
		st, found, err := summarizeOnDisk(s.cfg.LogDir, id)
		if err != nil {
			s.logger.Warn("run ledger unreadable; omitted from the listing", "run", id, "err", err)
			continue
		}
		if found {
			status[id] = st.Status
		}
	}
	out := apiclient.RunList{Runs: make([]apiclient.RunSummary, 0, len(status))}
	for _, id := range sortedKeys(status) {
		out.Runs = append(out.Runs, apiclient.RunSummary{RunID: id, Status: status[id]})
	}
	writeJSON(w, http.StatusOK, out)
}

// cancelRun cancels a hosted, running run's context; a normal run's engine
// records cancelled at or after the current step, while a hosted ask's
// orchestration ends its ledger "failed" (reason "confirmation ended" when
// cancelled while paused). 404 for a run not hosted here
// (an on-disk run has nothing to cancel), 409 for one already over. A run
// paused on an approval can be cancelled only by its own invoker (403
// otherwise, nothing consumed); that cancel is recorded as a denial
// attributed to them.
func (s *Server) cancelRun(w http.ResponseWriter, r *http.Request, inv identity.Invoker, _ string) {
	id, ok := runID(w, r)
	if !ok {
		return
	}
	st, out := s.runs.cancelRun(id, inv)
	switch out {
	case cancelNotFound:
		http.Error(w, "run not hosted here", http.StatusNotFound)
	case cancelNotActive:
		http.Error(w, "run is not running", http.StatusConflict)
	case cancelForbidden:
		s.logger.Warn("cancel refused: caller is not the paused run's invoker", "run", id, "caller", inv.Subject, "issuer", inv.Issuer)
		http.Error(w, "forbidden", http.StatusForbidden)
	case cancelInconsistent:
		s.logger.Error("cancel refused: run is paused with no pending request", "run", id)
		http.Error(w, "internal error", http.StatusInternalServerError)
	default:
		s.logger.Info("run cancel requested", "run", id, "invoker", inv.Subject)
		writeJSON(w, http.StatusAccepted, st.wire())
	}
}

// maxResumeBody caps POST /v1/runs/{id}/resume's body: a request id and a verdict.
const maxResumeBody = 1 << 12

// resumeRequest is the body of POST /v1/runs/{id}/resume.
type resumeRequest struct {
	RequestID string `json:"request_id"`
	Decision  string `json:"decision"`
}

// resumeRun is POST /v1/runs/{id}/resume: it resolves a paused run's pending
// consent request exactly once, and only for the run's own verified invoker
// (the request id is a name, never a capability). Order is the point: a run
// not hosted here is 404; a caller who is not the run's invoker is 403 with
// an operational-log line and NO ledger write; only then is the body read
// (400) and the claim made through the table's arbiter, where every loser
// (not paused, stale request id, or a timer/cancel/other resume that won) is
// 409. The handler never appends: the run goroutine records
// approval_resolved from the decision it is handed.
func (s *Server) resumeRun(w http.ResponseWriter, r *http.Request, inv identity.Invoker, _ string) {
	id, ok := runID(w, r)
	if !ok {
		return
	}
	st, found := s.runs.get(id)
	if !found {
		http.Error(w, "run not hosted here", http.StatusNotFound)
		return
	}
	if st.invoker.Subject != inv.Subject || st.invoker.Issuer != inv.Issuer {
		s.logger.Warn("resume refused: caller is not the run's invoker", "run", id, "caller", inv.Subject, "issuer", inv.Issuer)
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	var body resumeRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxResumeBody)).Decode(&body); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "malformed request body", http.StatusBadRequest)
		return
	}
	if body.RequestID == "" || (body.Decision != "grant" && body.Decision != "deny") {
		http.Error(w, `request_id is required and decision must be "grant" or "deny"`, http.StatusBadRequest)
		return
	}
	d := decision{granted: body.Decision == "grant", mode: ModeResume, approver: &inv}
	if !s.runs.resolvePending(id, body.RequestID, d) {
		http.Error(w, "run is not awaiting that approval", http.StatusConflict)
		return
	}
	s.logger.Info("run resumed", "run", id, "decision", body.Decision, "invoker", inv.Subject)
	writeJSON(w, http.StatusAccepted, map[string]string{"run_id": id, "status": apiclient.StatusRunning})
}

// maxRunBody caps POST /v1/runs' body: role, workflow and an input.
const maxRunBody = 1 << 20

// maxNameLen caps a role/workflow name from an untrusted request.
const maxNameLen = 200

// validName reports whether a role/workflow name is safe to record and
// render: non-empty, at most maxNameLen runes, every rune printable.
func validName(s string) bool {
	if s == "" || utf8.RuneCountInString(s) > maxNameLen {
		return false
	}
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

// startRun is POST /v1/runs. Order is the point: the bearer was verified
// before this ran; a slot is reserved BEFORE the body is read or the
// config loaded, so an authenticated caller cannot hammer LoadDir outside
// the cap; then the config resolves, the host's gate and engine.Admit
// decide synchronously (a refusal is recorded and answered 403/422 here,
// not after a 202), and only then is a run id minted and the engine
// started — in a goroutine, under the SERVER's context, so the client
// hanging up never cancels the run.
func (s *Server) startRun(w http.ResponseWriter, r *http.Request, inv identity.Invoker, token string) {
	release, code := s.reserve()
	if code != 0 {
		if code == http.StatusTooManyRequests {
			w.Header().Set("Retry-After", "1")
			http.Error(w, "too many concurrent runs", code)
			return
		}
		http.Error(w, "server is shutting down", code)
		return
	}
	started := false
	defer func() {
		if !started {
			release()
		}
	}()

	var req apiclient.RunRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRunBody)).Decode(&req); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "malformed request body", http.StatusBadRequest)
		return
	}
	// role and workflow are attacker-controlled strings that land in the
	// run's Binding and are printed verbatim by audit.Render; a crafted name
	// (terminal escapes, megabyte padding) must never reach the ledger or a
	// reader's terminal. Registry names are identifiers, so a non-empty,
	// printable, capped name is the whole contract — reject anything else
	// here, before Prepare, with no run recorded.
	if !validName(req.Role) || !validName(req.Workflow) {
		http.Error(w, "role and workflow must be non-empty printable names", http.StatusBadRequest)
		return
	}
	if req.Input == "" {
		http.Error(w, "input is required", http.StatusBadRequest)
		return
	}
	origin := originFrom(r, s.cfg.ServerHost)

	prep, ok := s.prepare(w, inv, token, req, origin)
	if !ok {
		return
	}
	if reason, kind, ok := prep.Admit(req.Role, req.Workflow, inv); !ok {
		s.refuse(w, inv, req, origin, reason, reason, refusalStatus(kind))
		return
	}

	runCtx, cancel := context.WithCancel(s.base)
	id, err := s.runs.mint(s.cfg.LogDir, inv, cancel, time.Now().UTC())
	if err != nil {
		cancel()
		s.logger.Error("run id mint failed", "err", err)
		http.Error(w, "could not mint a run id", http.StatusInternalServerError)
		return
	}
	started = true
	logger := s.logger.With("run", id, "role", req.Role, "workflow", req.Workflow)
	logger.Info("run accepted", "invoker", inv.Subject)
	go func() {
		defer release()
		defer cancel()
		// A panic in the run (adapter, gateway, supervisor) must not take
		// the server and every other in-flight run down with it: recover,
		// record the run failed, and let this goroutine unwind cleanly.
		defer func() {
			if rec := recover(); rec != nil {
				logger.Error("run panicked", "panic", rec)
				s.runs.finish(id, engine.Result{RunID: id, Status: "failed"}, "run error", time.Now().UTC())
			}
		}()
		res, err := prep.Run(runCtx, id, req.Role, req.Workflow, req.Input, inv, origin)
		s.runs.finish(id, res, finishReason(s.cfg.LogDir, id, res, err), time.Now().UTC())
		logger.Info("run finished", "status", res.Status)
	}()
	w.Header().Set("Location", "/v1/runs/"+id)
	writeJSON(w, http.StatusAccepted, apiclient.RunAccepted{RunID: id, Status: apiclient.StatusRunning})
}

// refusalStatus maps an admission refusal's kind to its HTTP status: a
// configuration-state refusal (a disabled agent) is 422, like "configuration
// invalid"; every authorization refusal is 403. The kind comes from the
// decision that produced the reason, never from re-checking after the fact.
func refusalStatus(kind engine.RefusalKind) int {
	if kind == engine.RefuseConfigState {
		return http.StatusUnprocessableEntity
	}
	return http.StatusForbidden
}

// prepare resolves one run's configuration and answers the failure itself:
// the mapping from Prepare's errors to a recorded 422, an unrecorded 503 or a
// 500, shared by POST /v1/runs and POST /v1/ask. ok is false when w has been
// written.
func (s *Server) prepare(w http.ResponseWriter, inv identity.Invoker, token string, req apiclient.RunRequest, origin *engine.Origin) (Prepared, bool) {
	prep, err := s.cfg.Host.Prepare(inv, token)
	if err == nil {
		return prep, true
	}
	if errors.Is(err, ErrConfigInvalid) {
		s.refuse(w, inv, req, origin, err.Error(), "configuration invalid", http.StatusUnprocessableEntity)
		return nil, false
	}
	if errors.Is(err, ErrNoConfigInstalled) {
		// The configuration is the problem, not the caller: 422 like
		// "configuration invalid", after auth and the slot reservation.
		s.refuse(w, inv, req, origin, ErrNoConfigInstalled.Error(), ErrNoConfigInstalled.Error(), http.StatusUnprocessableEntity)
		return nil, false
	}
	var nv *ConfigNotVerifiedError
	if errors.As(err, &nv) {
		// The operator's verdict on the configuration: recorded like
		// "configuration invalid" — 422, the headline in the body, the
		// whole reason in the ledger.
		s.refuse(w, inv, req, origin, nv.Reason, nv.Headline, http.StatusUnprocessableEntity)
		return nil, false
	}
	if errors.Is(err, ErrConfigBusy) {
		// Availability, not a verdict: nothing recorded, retry — the
		// PullBusy shape.
		s.logger.Info("run not started", "status", "busy")
		w.Header().Set("Retry-After", "1")
		http.Error(w, ErrConfigBusy.Error(), http.StatusServiceUnavailable)
		return nil, false
	}
	s.logger.Error("run preparation failed", "err", err)
	http.Error(w, "run could not be prepared", http.StatusInternalServerError)
	return nil, false
}

// The orchestrator's own run is labelled with one role and workflow, shared
// with the ask command (which takes them from here), so the admission gate
// here and the binding the run carries cannot drift apart.
const (
	OrchestratorRole = "orchestrator"
	AskWorkflow      = "ask"
)

// askRequest is POST /v1/ask's body.
type askRequest struct {
	Prompt string `json:"prompt"`
}

// startAsk is POST /v1/ask: startRun's shape for the orchestration loop. The
// gate is the orchestrator's own role and workflow, decided synchronously and
// recorded as a refusal before any run id is minted; the run itself is asked
// of the host in a goroutine under the server's context. A pick that needs
// consent parks the run (approval_required) on the table's arbiter until it is
// resolved, times out or is cancelled (servePause).
func (s *Server) startAsk(w http.ResponseWriter, r *http.Request, inv identity.Invoker, token string) {
	release, code := s.reserve()
	if code != 0 {
		if code == http.StatusTooManyRequests {
			w.Header().Set("Retry-After", "1")
			http.Error(w, "too many concurrent runs", code)
			return
		}
		http.Error(w, "server is shutting down", code)
		return
	}
	started := false
	defer func() {
		if !started {
			release()
		}
	}()

	var body askRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRunBody)).Decode(&body); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "malformed request body", http.StatusBadRequest)
		return
	}
	if body.Prompt == "" {
		http.Error(w, "prompt is required", http.StatusBadRequest)
		return
	}
	origin := originFrom(r, s.cfg.ServerHost)
	req := apiclient.RunRequest{Role: OrchestratorRole, Workflow: AskWorkflow}

	prep, ok := s.prepare(w, inv, token, req, origin)
	if !ok {
		return
	}
	if reason, kind, ok := prep.Admit(OrchestratorRole, AskWorkflow, inv); !ok {
		s.refuse(w, inv, req, origin, reason, reason, refusalStatus(kind))
		return
	}
	if reason, kind, ok := prep.AdmitAsk(inv); !ok {
		s.refuse(w, inv, req, origin, reason, reason, refusalStatus(kind))
		return
	}

	runCtx, cancel := context.WithCancel(s.base)
	id, err := s.runs.mint(s.cfg.LogDir, inv, cancel, time.Now().UTC())
	if err != nil {
		cancel()
		s.logger.Error("run id mint failed", "err", err)
		http.Error(w, "could not mint a run id", http.StatusInternalServerError)
		return
	}
	started = true
	logger := s.logger.With("run", id, "role", OrchestratorRole, "workflow", AskWorkflow)
	logger.Info("ask accepted", "invoker", inv.Subject)
	go func() {
		defer release()
		defer cancel()
		defer func() {
			if rec := recover(); rec != nil {
				logger.Error("ask panicked", "panic", rec)
				s.runs.finish(id, engine.Result{RunID: id, Status: "failed"}, "run error", time.Now().UTC())
			}
		}()
		res, err := prep.RunAsk(runCtx, id, body.Prompt, inv, origin, servePause{runs: s.runs, timeout: s.cfg.ApprovalTimeout, maxPending: s.cfg.MaxPendingPerInvoker, logger: logger})
		s.runs.finish(id, res, finishReason(s.cfg.LogDir, id, res, err), time.Now().UTC())
		logger.Info("ask finished", "status", res.Status)
	}()
	w.Header().Set("Location", "/v1/runs/"+id)
	writeJSON(w, http.StatusAccepted, apiclient.RunAccepted{RunID: id, Status: apiclient.StatusRunning})
}

// refuse records an authenticated invoker's policy refusal — the same
// run_refused event the CLI writes, plus origin — and answers with the
// reason the client prints. ledgerReason and bodyReason differ only for an
// invalid or unverified config: the ledger keeps the first error, the body
// the fixed "configuration invalid" the CLI prints.
func (s *Server) refuse(w http.ResponseWriter, inv identity.Invoker, req apiclient.RunRequest, origin *engine.Origin, ledgerReason, bodyReason string, code int) {
	id, err := engine.RecordRefused(engine.Options{LogDir: s.cfg.LogDir, Origin: origin}, inv, req.Role, req.Workflow, ledgerReason)
	if err != nil {
		s.logger.Error("refusal record failed", "err", err)
		http.Error(w, "refusal could not be recorded", http.StatusInternalServerError)
		return
	}
	s.logger.Warn("run refused", "run", id, "role", req.Role, "workflow", req.Workflow, "reason", ledgerReason)
	writeJSON(w, code, apiclient.RunAccepted{RunID: id, Status: apiclient.StatusRefused, Reason: bodyReason})
}

// originFrom is the request channel's account of itself. Every field is
// capped and stripped by the engine before it is written; forwarded_for is
// recorded verbatim and is unverified.
func originFrom(r *http.Request, serverHost string) *engine.Origin {
	return &engine.Origin{
		Via:          "api",
		RemoteAddr:   r.RemoteAddr,
		ForwardedFor: r.Header.Get("X-Forwarded-For"),
		UserAgent:    r.UserAgent(),
		ServerHost:   serverHost,
	}
}

// finishReason is what the status view says about a finished run. A
// recorded refusal's reason is the engine's own; an engine error carries a
// path and is replaced by a fixed word; a lost exclusive create (another
// process wrote this id first) is named; everything else reads the reason
// back from the ledger the run wrote.
func finishReason(logDir, id string, res engine.Result, err error) string {
	switch {
	case err == nil:
		return terminalReason(logDir, id)
	case res.Status == apiclient.StatusRefused && !errors.Is(err, engine.ErrLedgerWrite):
		return err.Error()
	case errors.Is(err, engine.ErrRunExists):
		return "run id collision"
	default:
		return "run error"
	}
}

// shaPattern is an artifact name: the lowercase-hex sha256 the engine records.
var shaPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// getAnswer is GET /v1/runs/{id}/answer: the one place an ask's answer body
// travels, and only to the run's own invoker. The order is resumeRun's: not
// hosted here is 404, a caller who is not the run's invoker (Subject and
// Issuer) is 403 with a log line and nothing else, and only then is the run's
// state looked at. The answer's digest is the one the ask orchestration
// recorded on the run table when its picked leaf answered; a run that routed
// nowhere, or is not an ask, has none. Its body is read from the artifact
// store by that digest. Non-200 bodies are fixed text: no store path ever
// reaches the client.
func (s *Server) getAnswer(w http.ResponseWriter, r *http.Request, inv identity.Invoker, _ string) {
	id, ok := runID(w, r)
	if !ok {
		return
	}
	st, found := s.runs.get(id)
	if !found {
		http.Error(w, "run not hosted here", http.StatusNotFound)
		return
	}
	if st.invoker.Subject != inv.Subject || st.invoker.Issuer != inv.Issuer {
		s.logger.Warn("answer refused: caller is not the run's invoker", "run", id, "caller", inv.Subject, "issuer", inv.Issuer)
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if apiclient.Active(st.status) {
		http.Error(w, "run has no answer yet", http.StatusConflict)
		return
	}
	if st.status != "succeeded" || !shaPattern.MatchString(st.answerSHA) {
		http.Error(w, "run has no answer", http.StatusConflict)
		return
	}
	if s.cfg.ArtifactDir == "" {
		s.logger.Error("answer read refused: no artifact directory configured", "run", id)
		http.Error(w, "answers are not available on this server", http.StatusInternalServerError)
		return
	}
	// A plain read: the store's constructor would create the directory on a GET.
	data, err := os.ReadFile(filepath.Join(s.cfg.ArtifactDir, st.answerSHA))
	if err != nil {
		s.logger.Warn("answer read failed", "run", id, "sha", st.answerSHA, "err", err)
		if errors.Is(err, fs.ErrNotExist) {
			http.Error(w, "answer is no longer in the artifact store", http.StatusGone)
			return
		}
		http.Error(w, "answer could not be read", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}
