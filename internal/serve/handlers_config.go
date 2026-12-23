package serve

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/agenthof/agenthof/internal/apiclient"
	"github.com/agenthof/agenthof/internal/config"
	"github.com/agenthof/agenthof/internal/control"
	"github.com/agenthof/agenthof/internal/identity"
	"github.com/agenthof/agenthof/internal/origin"
)

// ifMatchPattern is the only If-Match value honored: the installed
// pointer's own grammar, lowercase hex. Uppercase is a 400 that says so.
var ifMatchPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// applyConfig is POST /v1/config/apply. Order is the point: the bearer was
// verified before this ran; the request is admitted (503 while draining)
// and the WaitGroup given back on EVERY exit, 400/413/409 included; the
// body is read whole under the cap, checked for valid UTF-8 before any
// decode (encoding/json would otherwise coerce bad bytes to U+FFFD and the
// server would stage bytes the client never sent), decoded, and the bundle
// and precondition validated — all without a control event, since a
// malformed request is not a governance decision; then one apply at a time
// (409 otherwise) runs the host's applyConfig, unbound from the request
// context (a client hanging up never interrupts an install), and the answer
// follows from the outcome's status.
func (s *Server) applyConfig(w http.ResponseWriter, r *http.Request, inv identity.Invoker, _ string) {
	release, ok := s.admit()
	if !ok {
		http.Error(w, "server is shutting down", http.StatusServiceUnavailable)
		return
	}
	defer release()

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, apiclient.MaxApplyBody))
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "malformed request body", http.StatusBadRequest)
		return
	}
	if !utf8.Valid(body) {
		http.Error(w, "request body is not valid UTF-8", http.StatusBadRequest)
		return
	}
	var req apiclient.ApplyRequest
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, "malformed request body", http.StatusBadRequest)
		return
	}
	files, problem := bundleFrom(req)
	if problem != "" {
		http.Error(w, problem, http.StatusBadRequest)
		return
	}
	pre, problem := preconditionFrom(r.Header)
	if problem != "" {
		http.Error(w, problem, http.StatusBadRequest)
		return
	}

	if !s.applyMu.TryLock() {
		answerBusy(w)
		return
	}
	defer s.applyMu.Unlock()

	via := originFrom(r, s.cfg.ServerHost)
	res := s.cfg.Config.Apply(inv, files, pre, via)
	s.answerApply(w, inv, res)
}

// bundleFrom validates the bundle: present and non-empty, at most
// MaxBundleFiles entries, every key a path config.ValidBundlePath accepts.
// The first problem is named; a key is attacker-controlled and echoed into
// an HTTP body, so it is cleaned the way every origin field is (printable,
// capped) — it never reaches a ledger or a log. Keys are checked in sorted
// order so the named problem is deterministic.
func bundleFrom(req apiclient.ApplyRequest) (map[string][]byte, string) {
	if len(req.Files) == 0 {
		return nil, "files is required"
	}
	if len(req.Files) > apiclient.MaxBundleFiles {
		return nil, "too many files"
	}
	keys := make([]string, 0, len(req.Files))
	for rel := range req.Files {
		keys = append(keys, rel)
	}
	sort.Strings(keys)
	files := make(map[string][]byte, len(keys))
	for _, rel := range keys {
		if !config.ValidBundlePath(rel) {
			return nil, "invalid config path: " + origin.Clean(rel)
		}
		files[rel] = []byte(req.Files[rel])
	}
	return files, ""
}

// preconditionFrom parses exactly one of If-Match: sha256:<hex> (optionally
// quoted, as an entity-tag) and If-None-Match: * (RFC 9110's create-only
// idiom). A weak validator, a list, "*" on If-Match, uppercase hex or any
// other shape is a 400 whose text says what was expected.
func preconditionFrom(h http.Header) (apiclient.Precondition, string) {
	im, inm := h.Values("If-Match"), h.Values("If-None-Match")
	switch {
	case len(im) == 0 && len(inm) == 0, len(im) > 0 && len(inm) > 0:
		return apiclient.Precondition{}, "exactly one of If-Match and If-None-Match is required"
	case len(inm) > 0:
		if len(inm) != 1 || strings.TrimSpace(inm[0]) != "*" {
			return apiclient.Precondition{}, "If-None-Match must be *"
		}
		return apiclient.Precondition{ExpectNone: true}, ""
	}
	v := strings.TrimSpace(im[0])
	if len(im) == 1 && len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		v = v[1 : len(v)-1]
	}
	if len(im) != 1 || !ifMatchPattern.MatchString(v) {
		return apiclient.Precondition{}, "If-Match must be a single sha256: followed by 64 lowercase hex digits"
	}
	return apiclient.Precondition{ExpectInstalled: v}, ""
}

// answerBusy is every 409: the same JSON body whether this handler's
// TryLock or the host's writer-lock timeout produced it, so the client
// decodes one shape.
func answerBusy(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "1")
	writeJSON(w, http.StatusConflict, apiclient.ApplyResult{Status: apiclient.ApplyBusy})
}

// answerApply maps an outcome to its status, headers and fixed 500 bodies,
// logs one line (never the token, never the body), and writes the JSON.
func (s *Server) answerApply(w http.ResponseWriter, inv identity.Invoker, res apiclient.ApplyResult) {
	code := http.StatusInternalServerError
	switch res.Status {
	case apiclient.ApplyInstalled:
		code = http.StatusOK
		w.Header().Set("ETag", `"`+res.ConfigHash+`"`)
	case apiclient.ApplyRefused:
		code = http.StatusForbidden
	case apiclient.ApplyPreconditionFailed:
		code = http.StatusPreconditionFailed
		if res.CurrentHash != "" {
			w.Header().Set("ETag", `"`+res.CurrentHash+`"`)
		}
	case apiclient.ApplyRejected:
		code = http.StatusUnprocessableEntity
	case apiclient.ApplyBusy:
		s.logger.Info("config apply", "invoker", inv.Subject, "status", res.Status)
		answerBusy(w)
		return
	case apiclient.ApplyError:
		// The reason is a fixed word on the wire; the recorded reason omits
		// host paths and the server's log carries the full cause, so a client
		// never sees either.
		if res.Head == nil {
			res.Reason = apiclient.ReasonNotRecorded
		} else {
			res.Reason = apiclient.ReasonStoreUnusable
		}
	case apiclient.ApplyLedgerDamaged:
		res.Reason = apiclient.ReasonLedgerDamaged
	case apiclient.ApplyRotationIncomplete:
		res.Reason = apiclient.ReasonRotationIncomplete
	case apiclient.ApplyInstalledNotRecorded, apiclient.ApplyInstalledNotSigned:
		// the counts, hash and head are known: the install landed and was
		// recorded; only the server's own follow-up failed
	default:
		res = apiclient.ApplyResult{Status: apiclient.ApplyError, Reason: apiclient.ReasonStoreUnusable}
	}
	if code == http.StatusOK || code == http.StatusPreconditionFailed {
		s.logger.Info("config apply", "invoker", inv.Subject, "status", res.Status, "config_hash", res.ConfigHash)
	} else {
		s.logger.Warn("config apply", "invoker", inv.Subject, "status", res.Status, "config_hash", res.ConfigHash)
	}
	writeJSON(w, code, res)
}

// grantKinds is the closed set of kinds the door accepts; grantWireProblem
// rejects, per kind, every field that does not belong to it.
var grantKinds = map[string]bool{"tool": true, "model": true, "embedding": true, "exec": true, "spawn": true}

// grantWireProblem validates the wire request's shape and returns the first
// problem, in wire vocabulary (field names, not CLI flags). The host
// re-validates semantics; this is the untrusted-input gate. An empty list is
// the same as an absent one, as the host treats it.
func grantWireProblem(req apiclient.GrantRequest) string {
	if req.Agent == "" {
		return "agent is required"
	}
	if req.Kind == "" {
		return "kind is required"
	}
	if !grantKinds[req.Kind] {
		return "kind must be tool, model, embedding, exec or spawn"
	}
	stray := func(field string) string { return field + " does not apply to kind " + req.Kind }
	if req.Kind != "tool" {
		switch {
		case req.Resource != "":
			return stray("resource")
		case len(req.Tools) > 0:
			return stray("tools")
		case req.Mode != nil:
			return stray("mode")
		}
	}
	if req.Kind != "model" && req.Kind != "embedding" && req.Model != "" {
		return stray("model")
	}
	if req.Kind != "exec" {
		switch {
		case req.ExecExe != "":
			return stray("exec_exe")
		case len(req.ExecArgs) > 0:
			return stray("exec_args")
		}
	}
	if req.Kind != "spawn" {
		switch {
		case req.SpawnRole != "":
			return stray("spawn_role")
		case req.SpawnWorkflow != "":
			return stray("spawn_workflow")
		}
	}
	if strings.Contains(req.SpawnRole, "/") {
		return "spawn_role must not contain /"
	}
	return ""
}

// grantBodyKeys is the exact-case set of top-level keys the wire body may
// carry.
var grantBodyKeys = map[string]bool{
	"kind": true, "agent": true, "resource": true, "tools": true, "mode": true,
	"model": true, "exec_exe": true, "exec_args": true, "spawn_role": true,
	"spawn_workflow": true, "accept": true,
}

// grantBodyShape is the pre-pass over the raw body, run before any decode
// into a struct: it must be ONE top-level JSON object, with no duplicate key,
// no key in a different case (encoding/json would case-fold it onto a field
// and keep the last of any duplicates: a parser differential), no unknown
// key, and nothing after the closing brace.
func grantBodyShape(body []byte) string {
	const bad = "malformed request body"
	dec := json.NewDecoder(bytes.NewReader(body))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return "request body must be a JSON object"
	}
	seen := map[string]bool{}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return bad
		}
		key, _ := t.(string)
		if !grantBodyKeys[key] {
			return "unknown or mis-cased field in request body"
		}
		if seen[key] {
			return "duplicate field in request body: " + key
		}
		seen[key] = true
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			return bad
		}
	}
	if t, err := dec.Token(); err != nil || t != json.Delim('}') {
		return bad
	}
	if _, err := dec.Token(); err != io.EOF {
		return "request body has data after the JSON object"
	}
	return ""
}

// grantIfMatch reads the optional If-Match baseline: absent is "" (a dry run,
// or a commit the host will refuse as half-specified); present must be one
// sha256:<hex> value, optionally quoted, lowercase hex.
func grantIfMatch(h http.Header) (string, string) {
	vals := h.Values("If-Match")
	if len(vals) == 0 {
		return "", ""
	}
	v := strings.TrimSpace(vals[0])
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		v = v[1 : len(v)-1]
	}
	if len(vals) != 1 || !ifMatchPattern.MatchString(v) {
		return "", "If-Match must be a single sha256: followed by 64 lowercase hex digits"
	}
	return v, ""
}

// grantConfig returns the handler for POST /v1/config/{grant,revoke}; the
// verb is the route, never the body. The two phases are the host's call: a
// dry-run disclosure carries neither accept nor If-Match, a commit carries
// both (accept = the disclosed digest, in the body; If-Match = the disclosed
// installed hash), and exactly one is a bad_request the host reports.
func (s *Server) grantConfig(verb string) authedHandler {
	return func(w http.ResponseWriter, r *http.Request, inv identity.Invoker, _ string) {
		release, ok := s.admit()
		if !ok {
			http.Error(w, "server is shutting down", http.StatusServiceUnavailable)
			return
		}
		defer release()

		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, apiclient.MaxApplyBody))
		if err != nil {
			var tooBig *http.MaxBytesError
			if errors.As(err, &tooBig) {
				http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, "malformed request body", http.StatusBadRequest)
			return
		}
		if !utf8.Valid(body) {
			http.Error(w, "request body is not valid UTF-8", http.StatusBadRequest)
			return
		}
		var gb struct {
			apiclient.GrantRequest
			Accept string `json:"accept,omitempty"`
		}
		if problem := grantBodyShape(body); problem != "" {
			http.Error(w, problem, http.StatusBadRequest)
			return
		}
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&gb); err != nil {
			http.Error(w, "malformed request body", http.StatusBadRequest)
			return
		}
		if problem := grantWireProblem(gb.GrantRequest); problem != "" {
			http.Error(w, problem, http.StatusBadRequest)
			return
		}
		ifMatch, problem := grantIfMatch(r.Header)
		if problem != "" {
			http.Error(w, problem, http.StatusBadRequest)
			return
		}

		via := originFrom(r, s.cfg.ServerHost)
		res := s.cfg.Config.Grant(inv, verb, gb.GrantRequest, gb.Accept, ifMatch, via)
		s.answerGrant(w, inv, verb, res)
	}
}

// answerGrant maps a host outcome to its status, headers and body. 412 (the
// installed config moved) and 409 (busy) are distinct and never conflated.
func (s *Server) answerGrant(w http.ResponseWriter, inv identity.Invoker, verb string, res apiclient.GrantResult) {
	code := http.StatusInternalServerError
	switch res.Outcome {
	case apiclient.GrantDisclosure, apiclient.GrantNoop:
		code = http.StatusOK
	case apiclient.GrantInstalled:
		code = http.StatusOK
		if res.ConfigHash != "" {
			w.Header().Set("ETag", `"`+res.ConfigHash+`"`)
		}
	case apiclient.GrantPreconditionFailed:
		code = http.StatusPreconditionFailed
		if res.CurrentHash != "" {
			w.Header().Set("ETag", `"`+res.CurrentHash+`"`)
		}
	case apiclient.GrantBusy:
		ra := res.RetryAfter
		if ra <= 0 {
			ra = 1
		}
		w.Header().Set("Retry-After", strconv.Itoa(ra))
		code = http.StatusConflict
	case apiclient.GrantRefused:
		code = http.StatusUnprocessableEntity
		if res.Reason == control.CodeNotAuthorized || res.Reason == control.CodeNotOnRecord {
			code = http.StatusForbidden
		}
	case apiclient.GrantBadRequest:
		code = http.StatusBadRequest
	case apiclient.GrantInstalledNotRecorded:
		// the install stands: the client must learn the hash and head
		if res.ConfigHash != "" {
			w.Header().Set("ETag", `"`+res.ConfigHash+`"`)
		}
		res = apiclient.GrantResult{Outcome: apiclient.GrantInstalledNotRecorded, Message: apiclient.ReasonNotRecorded, ConfigHash: res.ConfigHash, Head: res.Head}
	case apiclient.GrantError:
		// The host's text can name store paths; only its fixed reason codes
		// pass through, anything else is the generic one.
		switch res.Message {
		case apiclient.ReasonLedgerDamaged, apiclient.ReasonRotationIncomplete, apiclient.ReasonNotRecorded:
		default:
			res.Message = apiclient.ReasonStoreUnusable
		}
		res = apiclient.GrantResult{Outcome: apiclient.GrantError, Message: res.Message}
	default:
		res = apiclient.GrantResult{Outcome: apiclient.GrantError, Message: apiclient.ReasonStoreUnusable}
	}
	if code == http.StatusOK || code == http.StatusPreconditionFailed || code == http.StatusConflict {
		s.logger.Info("config "+verb, "invoker", inv.Subject, "outcome", res.Outcome)
	} else {
		s.logger.Warn("config "+verb, "invoker", inv.Subject, "outcome", res.Outcome, "status", code)
	}
	writeJSON(w, code, res)
}
