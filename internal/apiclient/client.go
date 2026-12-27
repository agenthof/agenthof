package apiclient

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// ErrUnauthorized is a 401 from the server: the bearer was missing or
// rejected. The token itself never enters an error.
var ErrUnauthorized = errors.New("server rejected the token")

// StatusError is any other non-success answer, with the body capped so a
// misbehaving proxy cannot flood a terminal.
type StatusError struct {
	Code int
	Body string
}

func (e *StatusError) Error() string { return fmt.Sprintf("server answered %d: %s", e.Code, e.Body) }

// Client speaks the serve API with one bearer.
type Client struct {
	base  string
	token string
	http  *http.Client
}

// New builds a client for base (scheme://host[:port]) with token. hc nil
// means a 30-second-timeout client.
func New(base, token string, hc *http.Client) *Client {
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	return &Client{base: strings.TrimRight(base, "/"), token: token, http: hc}
}

func (c *Client) do(ctx context.Context, method, path string, body any, prepare ...func(*http.Request)) (*http.Response, error) {
	resp, err := c.send(ctx, method, path, body, prepare...)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusUnauthorized {
		_ = resp.Body.Close()
		return nil, ErrUnauthorized
	}
	return resp, nil
}

// send performs the request and returns the response whatever its status.
func (c *Client) send(ctx context.Context, method, path string, body any, prepare ...func(*http.Request)) (*http.Response, error) {
	var raw []byte
	contentType := ""
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		raw, contentType = b, "application/json"
	}
	return c.sendRaw(ctx, method, path, raw, contentType, prepare...)
}

// sendRaw performs the request with body sent exactly as given (nil sends
// none) and returns the response whatever its status.
func (c *Client) sendRaw(ctx context.Context, method, path string, body []byte, contentType string, prepare ...func(*http.Request)) (*http.Response, error) {
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rdr)
	if err != nil {
		return nil, fmt.Errorf("server: bad request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json, text/plain")
	if body != nil {
		req.Header.Set("Content-Type", contentType)
	}
	for _, p := range prepare {
		p(req)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("server: %w", err)
	}
	return resp, nil
}

// readBody drains and caps a response body.
func readBody(resp *http.Response) ([]byte, error) {
	defer func() { _ = resp.Body.Close() }()
	return io.ReadAll(io.LimitReader(resp.Body, 8<<20))
}

func statusError(resp *http.Response, body []byte) error {
	s := strings.TrimSpace(string(body))
	if utf8.RuneCountInString(s) > 200 {
		s = string([]rune(s)[:200])
	}
	return &StatusError{Code: resp.StatusCode, Body: s}
}

// StartRun posts a run. 202 and the refusal answers (403, 422) all decode
// into RunAccepted — a refusal is an outcome, not an error.
func (c *Client) StartRun(ctx context.Context, req RunRequest) (RunAccepted, error) {
	resp, err := c.do(ctx, http.MethodPost, "/v1/runs", req)
	if err != nil {
		return RunAccepted{}, err
	}
	body, err := readBody(resp)
	if err != nil {
		return RunAccepted{}, err
	}
	switch resp.StatusCode {
	case http.StatusAccepted, http.StatusForbidden, http.StatusUnprocessableEntity:
		var acc RunAccepted
		if err := json.Unmarshal(body, &acc); err != nil {
			return RunAccepted{}, fmt.Errorf("server: malformed answer: %w", err)
		}
		return acc, nil
	default:
		return RunAccepted{}, statusError(resp, body)
	}
}

// Ask posts a prompt to the governed ask loop. Like StartRun, 202 and the
// refusal answers (403, 422) decode into RunAccepted.
func (c *Client) Ask(ctx context.Context, req AskRequest) (RunAccepted, error) {
	resp, err := c.do(ctx, http.MethodPost, "/v1/ask", req)
	if err != nil {
		return RunAccepted{}, err
	}
	body, err := readBody(resp)
	if err != nil {
		return RunAccepted{}, err
	}
	switch resp.StatusCode {
	case http.StatusAccepted, http.StatusForbidden, http.StatusUnprocessableEntity:
		var acc RunAccepted
		if err := json.Unmarshal(body, &acc); err != nil {
			return RunAccepted{}, fmt.Errorf("server: malformed answer: %w", err)
		}
		return acc, nil
	default:
		return RunAccepted{}, statusError(resp, body)
	}
}

// Resume resolves a paused run's pending consent request. Any non-202
// answer (403 not the invoker, 404 not hosted, 409 not awaiting) is a
// StatusError.
func (c *Client) Resume(ctx context.Context, runID string, req ResumeRequest) error {
	resp, err := c.do(ctx, http.MethodPost, "/v1/runs/"+runID+"/resume", req)
	if err != nil {
		return err
	}
	body, err := readBody(resp)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusAccepted {
		return statusError(resp, body)
	}
	return nil
}

// Answer fetches a finished run's answer body, the invoker-scoped read: the
// body never travels on the any-invoker run status. Any non-200 (403, 404,
// 409, 422) is a StatusError.
func (c *Client) Answer(ctx context.Context, runID string) (string, error) {
	resp, err := c.do(ctx, http.MethodGet, "/v1/runs/"+runID+"/answer", nil)
	if err != nil {
		return "", err
	}
	body, err := readBody(resp)
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", statusError(resp, body)
	}
	return string(body), nil
}

// Apply posts a configuration bundle with its precondition: If-Match:
// sha256:<hex>, or If-None-Match: * for a bootstrap. Every governed answer
// — 200, 403, 412, 422, 409 and the 500s — decodes into ApplyResult: an
// outcome, not an error (the StartRun rule). 401 is ErrUnauthorized;
// anything else is a StatusError.
func (c *Client) Apply(ctx context.Context, req ApplyRequest, pre Precondition) (ApplyResult, error) {
	resp, err := c.do(ctx, http.MethodPost, "/v1/config/apply", req, func(r *http.Request) {
		if pre.ExpectNone {
			r.Header.Set("If-None-Match", "*")
		} else {
			r.Header.Set("If-Match", pre.ExpectInstalled)
		}
	})
	if err != nil {
		return ApplyResult{}, err
	}
	body, err := readBody(resp)
	if err != nil {
		return ApplyResult{}, err
	}
	switch resp.StatusCode {
	case http.StatusOK, http.StatusForbidden, http.StatusPreconditionFailed, http.StatusUnprocessableEntity,
		http.StatusConflict, http.StatusInternalServerError:
		var res ApplyResult
		if err := json.Unmarshal(body, &res); err != nil {
			return ApplyResult{}, fmt.Errorf("server: malformed answer: %w", err)
		}
		return res, nil
	default:
		return ApplyResult{}, statusError(resp, body)
	}
}

// Grant posts a registry grant or revoke (verb is "grant" or "revoke") in two
// phases. With accept and ifMatch both empty it is a dry-run disclose. To
// commit, pass the disclosed digest as accept and the disclosed installed
// hash as ifMatch; the server refuses a commit whose digest or hash moved.
// Every governed answer — 200, 400, 403, 409, 412, 422, and a 500 with a JSON body — decodes into a
// GrantResult whose Outcome tells them apart (412 and 409 are distinct: the
// first means the installed config moved, the second that the server is
// busy). A 500 is GrantError, except a body that says exactly
// installed_not_recorded, which keeps its hash and head; an empty or
// unparseable 500 is a StatusError. 401 is ErrUnauthorized and any other
// status is a StatusError.
func (c *Client) Grant(ctx context.Context, verb string, req GrantRequest, accept, ifMatch string) (GrantResult, error) {
	if verb != "grant" && verb != "revoke" {
		return GrantResult{}, fmt.Errorf("server: unknown verb %q", verb)
	}
	resp, err := c.do(ctx, http.MethodPost, "/v1/config/"+verb, grantBody{GrantRequest: req, Accept: accept}, func(r *http.Request) {
		if ifMatch != "" {
			r.Header.Set("If-Match", ifMatch)
		}
	})
	if err != nil {
		return GrantResult{}, err
	}
	body, err := readBody(resp)
	if err != nil {
		return GrantResult{}, err
	}
	var fallback string
	switch resp.StatusCode {
	case http.StatusOK:
		fallback = GrantDisclosure
	case http.StatusBadRequest:
		fallback = GrantBadRequest
	case http.StatusForbidden, http.StatusUnprocessableEntity:
		fallback = GrantRefused
	case http.StatusPreconditionFailed:
		fallback = GrantPreconditionFailed
	case http.StatusConflict:
		fallback = GrantBusy
	case http.StatusInternalServerError:
		fallback = GrantError
	default:
		return GrantResult{}, statusError(resp, body)
	}
	var res GrantResult
	parseErr := error(nil)
	if len(bytes.TrimSpace(body)) > 0 {
		parseErr = json.Unmarshal(body, &res)
	}
	// A 500 is the one non-200 whose body is read for more than a message: the
	// install-then-record gap must reach the caller with its hash and head. An
	// unparseable 500 stays the plain StatusError it always was.
	if resp.StatusCode == http.StatusInternalServerError && (parseErr != nil || len(bytes.TrimSpace(body)) == 0) {
		return GrantResult{}, statusError(resp, body)
	}
	if resp.StatusCode == http.StatusOK {
		if parseErr != nil {
			return GrantResult{}, fmt.Errorf("server: malformed answer: %w", parseErr)
		}
		if res.Outcome == "" {
			res.Outcome = fallback
		}
		switch res.Outcome {
		case GrantDisclosure, GrantNoop, GrantInstalled:
		default:
			return GrantResult{}, fmt.Errorf("server: malformed answer: outcome %q on a 200", res.Outcome)
		}
	} else {
		// The status is authoritative: an unparseable or hostile body can
		// neither discard the outcome nor make a failure look like an install.
		msg := res.Message
		if parseErr != nil {
			res = GrantResult{}
			msg = ""
			if t := strings.TrimSpace(string(body)); t != "" {
				if utf8.RuneCountInString(t) > 200 {
					t = string([]rune(t)[:200])
				}
				msg = t
			}
		}
		// The one carve-out: a 500 whose body says exactly installed_not_recorded
		// keeps the hash and head of the install that stands. Any other 500
		// (including a body claiming "installed") is a plain error, and every
		// other status zeroes the install-looking fields as before.
		keepHash, keepHead := res.ConfigHash, res.Head
		keep := resp.StatusCode == http.StatusInternalServerError && parseErr == nil && res.Outcome == GrantInstalledNotRecorded
		res.Outcome = fallback
		res.Message = msg
		res.Head, res.ConfigHash, res.Change = nil, "", nil
		res.Digest, res.InstalledHash = "", ""
		if keep {
			res.Outcome, res.ConfigHash, res.Head = GrantInstalledNotRecorded, keepHash, keepHead
		}
	}
	res.HTTPStatus = resp.StatusCode
	if et := strings.Trim(resp.Header.Get("ETag"), `"`); et != "" && (resp.StatusCode == http.StatusPreconditionFailed || res.CurrentHash == "") {
		res.CurrentHash = et
	}
	if ra := resp.Header.Get("Retry-After"); ra != "" {
		_, _ = fmt.Sscanf(ra, "%d", &res.RetryAfter)
	}
	return res, nil
}

// GetRun fetches a run's status.
func (c *Client) GetRun(ctx context.Context, id string) (RunStatus, error) {
	resp, err := c.do(ctx, http.MethodGet, "/v1/runs/"+id, nil)
	if err != nil {
		return RunStatus{}, err
	}
	body, err := readBody(resp)
	if err != nil {
		return RunStatus{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return RunStatus{}, statusError(resp, body)
	}
	var st RunStatus
	if err := json.Unmarshal(body, &st); err != nil {
		return RunStatus{}, fmt.Errorf("server: malformed answer: %w", err)
	}
	return st, nil
}

// ListRuns fetches the runs the caller may see.
func (c *Client) ListRuns(ctx context.Context) (RunList, error) {
	resp, err := c.do(ctx, http.MethodGet, "/v1/runs", nil)
	if err != nil {
		return RunList{}, err
	}
	body, err := readBody(resp)
	if err != nil {
		return RunList{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return RunList{}, statusError(resp, body)
	}
	var rl RunList
	if err := json.Unmarshal(body, &rl); err != nil {
		return RunList{}, fmt.Errorf("server: malformed answer: %w", err)
	}
	return rl, nil
}

// Events fetches a run's ledger as a one-shot snapshot: the verified
// prefix, its head, and the verdicts. It does not follow; FollowEvents is
// the streaming read.
func (c *Client) Events(ctx context.Context, runID string) (RunEvents, error) {
	resp, err := c.do(ctx, http.MethodGet, "/v1/runs/"+runID+"/events", nil)
	if err != nil {
		return RunEvents{}, err
	}
	body, err := readBody(resp)
	if err != nil {
		return RunEvents{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return RunEvents{}, statusError(resp, body)
	}
	var re RunEvents
	if err := json.Unmarshal(body, &re); err != nil {
		return RunEvents{}, fmt.Errorf("server: malformed answer: %w", err)
	}
	return re, nil
}

// WaitRun polls GetRun every interval until the run is no longer active (running or awaiting approval).
func (c *Client) WaitRun(ctx context.Context, id string, every time.Duration) (RunStatus, error) {
	for {
		st, err := c.GetRun(ctx, id)
		if err != nil {
			return RunStatus{}, err
		}
		if !Active(st.Status) {
			return st, nil
		}
		select {
		case <-ctx.Done():
			return RunStatus{}, ctx.Err()
		case <-time.After(every):
		}
	}
}

// Cancel asks the server to cancel a hosted run.
func (c *Client) Cancel(ctx context.Context, id string) (RunStatus, error) {
	resp, err := c.do(ctx, http.MethodPost, "/v1/runs/"+id+"/cancel", nil)
	if err != nil {
		return RunStatus{}, err
	}
	body, err := readBody(resp)
	if err != nil {
		return RunStatus{}, err
	}
	if resp.StatusCode != http.StatusAccepted {
		return RunStatus{}, statusError(resp, body)
	}
	var st RunStatus
	if err := json.Unmarshal(body, &st); err != nil {
		return RunStatus{}, fmt.Errorf("server: malformed answer: %w", err)
	}
	return st, nil
}

// Audit fetches the server-rendered audit text and its header verdicts.
func (c *Client) Audit(ctx context.Context, id string) (AuditResult, error) {
	resp, err := c.do(ctx, http.MethodGet, "/v1/runs/"+id+"/audit", nil)
	if err != nil {
		return AuditResult{}, err
	}
	body, err := readBody(resp)
	if err != nil {
		return AuditResult{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return AuditResult{}, statusError(resp, body)
	}
	return AuditResult{
		Text:         string(body),
		Integrity:    resp.Header.Get(IntegrityHeader),
		Completeness: resp.Header.Get(CompletenessHeader),
		Anchor:       resp.Header.Get(AnchorHeader),
	}, nil
}

// Receipt fetches the honest ask receipt: the server-rendered text and the
// structured form. Open like Audit (any authenticated caller). A non-200
// (400 for a non-ask run, 404, 422) is a StatusError.
func (c *Client) Receipt(ctx context.Context, id string) (ReceiptResult, error) {
	resp, err := c.do(ctx, http.MethodGet, "/v1/runs/"+id+"/receipt", nil)
	if err != nil {
		return ReceiptResult{}, err
	}
	body, err := readBody(resp)
	if err != nil {
		return ReceiptResult{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return ReceiptResult{}, statusError(resp, body)
	}
	var out ReceiptResult
	if err := json.Unmarshal(body, &out); err != nil {
		return ReceiptResult{}, err
	}
	return out, nil
}

// Investigate fetches the investigate/1 document for q, verbatim.
func (c *Client) Investigate(ctx context.Context, q InvestigateQuery) ([]byte, error) {
	path := "/v1/investigate"
	if v := q.Values(); len(v) > 0 {
		path += "?" + v.Encode()
	}
	resp, err := c.do(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	body, err := readBody(resp)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, statusError(resp, body)
	}
	return body, nil
}

// PullConfig fetches the installed configuration: 200 decodes into a
// ConfigSnapshot with Files; 401 is ErrUnauthorized; every other answer —
// 403, 404, 422 (an adopted configuration is not re-served), the 500s, the retry 503s — is a StatusError carrying the fixed
// body (the GetRun rule: one JSON shape, on 200 only). The body is read
// under readBody's 8 MiB cap: a snapshot larger than that is refused as a
// malformed answer, never handed over truncated.
func (c *Client) PullConfig(ctx context.Context) (ConfigSnapshot, error) {
	return c.getSnapshot(ctx, "/v1/config")
}

// ConfigHash is PullConfig without Files — the cheap poll.
func (c *Client) ConfigHash(ctx context.Context) (ConfigSnapshot, error) {
	return c.getSnapshot(ctx, "/v1/config/hash")
}

func (c *Client) getSnapshot(ctx context.Context, path string) (ConfigSnapshot, error) {
	resp, err := c.do(ctx, http.MethodGet, path, nil)
	if err != nil {
		return ConfigSnapshot{}, err
	}
	body, err := readBody(resp)
	if err != nil {
		return ConfigSnapshot{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return ConfigSnapshot{}, statusError(resp, body)
	}
	var snap ConfigSnapshot
	if err := json.Unmarshal(body, &snap); err != nil {
		return ConfigSnapshot{}, fmt.Errorf("server: malformed answer: %w", err)
	}
	return snap, nil
}

// ErrStreamClosedWithoutClose is a followed stream that ended with no "done"
// or "end" frame: the connection dropped, so the caller decides whether to
// reconnect from the last id it saw.
var ErrStreamClosedWithoutClose = errors.New("server: event stream closed without a closing frame")

// RetryableError is a 429 or 503 on a follow request: the server's pool is
// full or the run's log is not ready yet. RetryAfter is the server's
// Retry-After hint, zero when absent.
type RetryableError struct {
	Code       int
	RetryAfter time.Duration
	Body       string
}

func (e *RetryableError) Error() string {
	return fmt.Sprintf("server answered %d (retry after %s): %s", e.Code, e.RetryAfter, e.Body)
}

// FollowEvents streams a run's ledger events over SSE until the server's
// closing frame. onEvent is called per event in order with its 1-based id and
// raw JSON; an error from it stops the stream and is returned. A "done" or
// "end" frame returns its FollowClose with a nil error. A stream that ends
// without one returns ErrStreamClosedWithoutClose; resume with fromID set to
// the last id seen. The stream runs until ctx is cancelled: it uses a copy of
// the client's http.Client with the overall Timeout cleared (keeping its
// Transport), which would otherwise kill every stream.
func (c *Client) FollowEvents(ctx context.Context, runID string, fromID uint64, onEvent func(id uint64, raw []byte) error) (FollowClose, error) {
	return c.FollowEventsOpen(ctx, runID, fromID, nil, onEvent)
}

// FollowEventsOpen is FollowEvents with onOpen, if non-nil, called once the
// server has accepted the stream (a 200), before any event, so a viewer can
// tell a live connection from one that is still being attempted.
func (c *Client) FollowEventsOpen(ctx context.Context, runID string, fromID uint64, onOpen func(), onEvent func(id uint64, raw []byte) error) (FollowClose, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/v1/runs/"+runID+"/events?follow=1", nil)
	if err != nil {
		return FollowClose{}, fmt.Errorf("server: bad request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "text/event-stream")
	if fromID > 0 {
		req.Header.Set("Last-Event-ID", strconv.FormatUint(fromID, 10))
	}
	hc := *c.http
	hc.Timeout = 0
	resp, err := hc.Do(req)
	if err != nil {
		return FollowClose{}, fmt.Errorf("server: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized:
		return FollowClose{}, ErrUnauthorized
	case http.StatusTooManyRequests, http.StatusServiceUnavailable:
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<10))
		re := &RetryableError{Code: resp.StatusCode, Body: strings.TrimSpace(string(body))}
		if secs, err := strconv.Atoi(strings.TrimSpace(resp.Header.Get("Retry-After"))); err == nil && secs > 0 {
			re.RetryAfter = time.Duration(secs) * time.Second
		}
		return FollowClose{}, re
	default:
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<10))
		return FollowClose{}, statusError(resp, body)
	}
	if onOpen != nil {
		onOpen()
	}
	return parseFollow(ctx, resp.Body, onEvent)
}

// parseFollow reads SSE frames from r. It reads whole lines with no length
// cap: one event can be far larger than a Scanner's default token limit.
func parseFollow(ctx context.Context, r io.Reader, onEvent func(id uint64, raw []byte) error) (FollowClose, error) {
	br := bufio.NewReader(r)
	var (
		idStr, event string
		data         []byte
		haveData     bool
		brokenLine   int
	)
	reset := func() { idStr, event, data, haveData = "", "", nil, false }
	dispatch := func() (FollowClose, bool, error) {
		defer reset()
		switch event {
		case "":
			if !haveData {
				return FollowClose{}, false, nil
			}
			id, err := strconv.ParseUint(idStr, 10, 64)
			if err != nil {
				return FollowClose{}, false, fmt.Errorf("server: malformed event id %q", idStr)
			}
			return FollowClose{}, false, onEvent(id, data)
		case "integrity":
			var b struct {
				BrokenLine int `json:"broken_line"`
			}
			if err := json.Unmarshal(data, &b); err != nil {
				return FollowClose{}, false, fmt.Errorf("server: malformed integrity frame: %w", err)
			}
			brokenLine = b.BrokenLine
		case "done", "end":
			var fc FollowClose
			if err := json.Unmarshal(data, &fc); err != nil {
				return FollowClose{}, false, fmt.Errorf("server: malformed closing frame: %w", err)
			}
			if fc.BrokenLine == 0 {
				fc.BrokenLine = brokenLine
			}
			return fc, true, nil
		}
		return FollowClose{}, false, nil
	}
	for {
		line, err := br.ReadBytes('\n')
		if err == nil {
			l := string(bytes.TrimRight(line, "\r\n"))
			switch {
			case l == "":
				fc, done, derr := dispatch()
				if derr != nil {
					return FollowClose{}, derr
				}
				if done {
					return fc, nil
				}
			case l[0] == ':':
			default:
				field, val, _ := strings.Cut(l, ":")
				val = strings.TrimPrefix(val, " ")
				switch field {
				case "id":
					idStr = val
				case "event":
					event = val
				case "data":
					if haveData {
						data = append(data, '\n')
					}
					data = append(data, val...)
					haveData = true
				}
			}
		}
		if err != nil {
			if ctx.Err() != nil {
				return FollowClose{}, ctx.Err()
			}
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return FollowClose{}, ErrStreamClosedWithoutClose
			}
			return FollowClose{}, fmt.Errorf("server: %w", err)
		}
	}
}

// Admit asks the host to admit a root run for an execution point. The
// invoker's bearer rides as usual; pointToken is the point's own credential.
// Every outcome the admission handler produces decodes into an AdmitResponse
// — admitted, refused, unauthorized and unavailable are told apart by Outcome,
// never by an error. Anything else (a body that does not parse, an outcome
// that does not fit the status, a status the handler does not produce) is an
// error, so an unreadable answer is never taken for an admission.
func (c *Client) Admit(ctx context.Context, req AdmitRequest, pointToken string) (AdmitResponse, error) {
	resp, err := c.send(ctx, http.MethodPost, "/v1/admit", req, func(r *http.Request) {
		r.Header.Set("X-Agenthof-Point-Authorization", "Bearer "+pointToken)
	})
	if err != nil {
		return AdmitResponse{}, err
	}
	return decodeAdmit(resp)
}

// AdmitChild asks the host to admit a child run under one of the calling
// point's own admitted parent runs. Child admission is point-only: only the
// point's credential is sent, never an invoker bearer. The answer is decoded
// exactly as Admit decodes it.
func (c *Client) AdmitChild(ctx context.Context, req AdmitChildRequest, pointToken string) (AdmitResponse, error) {
	resp, err := c.send(ctx, http.MethodPost, "/v1/admit/child", req, func(r *http.Request) {
		r.Header.Del("Authorization")
		r.Header.Set("X-Agenthof-Point-Authorization", "Bearer "+pointToken)
	})
	if err != nil {
		return AdmitResponse{}, err
	}
	return decodeAdmit(resp)
}

// maxRunIDLen bounds an admitted run id, as the host bounds the ids it accepts.
const maxRunIDLen = 128

// canonicalRunID is the shape of every run id the host mints. An admitted id
// becomes a ledger file name at the point, so nothing else may pass.
var canonicalRunID = regexp.MustCompile(`^r-[0-9a-f]+$`)

func validAdmittedRunID(id string) bool {
	return len(id) <= maxRunIDLen && canonicalRunID.MatchString(id)
}

// decodeAdmit decodes an admission envelope, accepting only the outcomes that
// fit the response status and failing closed on anything else.
func decodeAdmit(resp *http.Response) (AdmitResponse, error) {
	body, err := readBody(resp)
	if err != nil {
		return AdmitResponse{}, err
	}
	// 403 carries both an authorization refusal and a policy refusal.
	var allowed []string
	switch resp.StatusCode {
	case http.StatusAccepted:
		allowed = []string{AdmitOutcomeAdmitted}
	case http.StatusUnauthorized:
		allowed = []string{AdmitOutcomeUnauthorized}
	case http.StatusForbidden:
		allowed = []string{AdmitOutcomeUnauthorized, AdmitOutcomeRefused}
	case http.StatusConflict, http.StatusUnprocessableEntity:
		allowed = []string{AdmitOutcomeRefused}
	case http.StatusServiceUnavailable, http.StatusInternalServerError:
		allowed = []string{AdmitOutcomeUnavailable}
	default:
		return AdmitResponse{}, statusError(resp, body)
	}
	var out AdmitResponse
	if err := json.Unmarshal(body, &out); err != nil {
		if resp.StatusCode == http.StatusUnauthorized {
			// The invoker's own bearer was rejected before the handler ran.
			return AdmitResponse{}, ErrUnauthorized
		}
		return AdmitResponse{}, fmt.Errorf("server: malformed admission answer (status %d): %w", resp.StatusCode, err)
	}
	if !slices.Contains(allowed, out.Outcome) ||
		(out.Outcome == AdmitOutcomeAdmitted && (!validAdmittedRunID(out.RunID) || out.ConfigHash == "")) {
		return AdmitResponse{}, fmt.Errorf("server: admission answer %q does not fit status %d", out.Outcome, resp.StatusCode)
	}
	if resp.StatusCode == http.StatusServiceUnavailable {
		out.RetryAfter = retryable(resp, body).RetryAfter
	}
	return out, nil
}

// ErrForbidden is a 403 from the point-run read: the run belongs to another
// invoker. The body is never echoed.
var ErrForbidden = errors.New("server: forbidden")

// ErrNotFound is a 404 from the point-run read: no such run.
var ErrNotFound = errors.New("server: not found")

// ReadPointRun fetches a point run the caller was admitted for. 403 is
// ErrForbidden, 404 ErrNotFound, 503 a *RetryableError (a concurrent append,
// never a damage verdict). A 200 is decoded fail-closed: malformed JSON, trailing
// data or a view missing its identity and class labels is an error, not a
// partial view (unknown fields are tolerated: the wire shape is additive).
func (c *Client) ReadPointRun(ctx context.Context, runID string) (PointRunView, error) {
	resp, err := c.do(ctx, http.MethodGet, "/v1/points/runs/"+url.PathEscape(runID), nil)
	if err != nil {
		return PointRunView{}, err
	}
	body, err := readBody(resp)
	if err != nil {
		return PointRunView{}, err
	}
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized:
		return PointRunView{}, ErrUnauthorized
	case http.StatusForbidden:
		return PointRunView{}, ErrForbidden
	case http.StatusNotFound:
		return PointRunView{}, ErrNotFound
	case http.StatusServiceUnavailable:
		re := &RetryableError{Code: resp.StatusCode, Body: strings.TrimSpace(string(body))}
		if secs, aerr := strconv.Atoi(strings.TrimSpace(resp.Header.Get("Retry-After"))); aerr == nil && secs > 0 {
			re.RetryAfter = time.Duration(secs) * time.Second
		}
		return PointRunView{}, re
	default:
		return PointRunView{}, statusError(resp, body)
	}
	var v PointRunView
	dec := json.NewDecoder(bytes.NewReader(body))
	if err := dec.Decode(&v); err != nil {
		return PointRunView{}, fmt.Errorf("server: malformed answer: %w", err)
	}
	if dec.More() {
		return PointRunView{}, errors.New("server: malformed answer: trailing data")
	}
	if v.RunID == "" || v.Witnessed.Label == "" || v.Reported.Label == "" {
		return PointRunView{}, errors.New("server: malformed answer: incomplete point run")
	}
	return v, nil
}

// MaxReportLinesPerRequest and MaxReportBytesPerRequest bound one report
// request. The control plane enforces them and a point sizes its batches by
// them, so both sides read the one definition.
const (
	MaxReportLinesPerRequest = 10000
	MaxReportBytesPerRequest = 1 << 20
)

// ErrReportRefused is a 422 from the report door: it refused a line. The
// returned error is a *ReportRefusedError carrying the door's fixed reason;
// errors.Is matches it against this value.
var ErrReportRefused = errors.New("server: report refused")

// ReportRefusedError carries the reason the report door gave for refusing a line.
type ReportRefusedError struct {
	Reason string
}

func (e *ReportRefusedError) Error() string {
	if e.Reason == "" {
		return ErrReportRefused.Error()
	}
	return ErrReportRefused.Error() + ": " + e.Reason
}

func (e *ReportRefusedError) Is(target error) bool { return target == ErrReportRefused }

// retryable maps a 503 answer to a *RetryableError.
func retryable(resp *http.Response, body []byte) *RetryableError {
	re := &RetryableError{Code: resp.StatusCode, Body: strings.TrimSpace(string(body))}
	if secs, aerr := strconv.Atoi(strings.TrimSpace(resp.Header.Get("Retry-After"))); aerr == nil && secs > 0 {
		re.RetryAfter = time.Duration(secs) * time.Second
	}
	return re
}

// pointOnly marks a request as made on the point's own credential alone: any
// ambient invoker bearer is dropped.
func pointOnly(pointToken string) func(*http.Request) {
	return func(r *http.Request) {
		r.Header.Del("Authorization")
		r.Header.Set("X-Agenthof-Point-Authorization", "Bearer "+pointToken)
	}
}

// Ingest sends a point's reported ledger lines for runID, the first being the
// 1-based fromIndex. The lines go out byte-for-byte, one per physical line,
// never re-encoded. 401 is ErrUnauthorized, 404 is ErrNotFound, 422 a
// *ReportRefusedError (matching ErrReportRefused), 503 a *RetryableError,
// anything else a *StatusError.
func (c *Client) Ingest(ctx context.Context, runID string, fromIndex int, lines [][]byte, pointToken string) (Receipt, error) {
	body := bytes.Join(lines, []byte("\n"))
	if len(lines) > 0 {
		body = append(body, '\n')
	} else {
		body = []byte{}
	}
	resp, err := c.sendRaw(ctx, http.MethodPost, "/v1/points/runs/"+url.PathEscape(runID)+"/report",
		body, "application/x-ndjson", pointOnly(pointToken), func(r *http.Request) {
			r.Header.Set("Agenthof-From-Index", strconv.Itoa(fromIndex))
		})
	if err != nil {
		return Receipt{}, err
	}
	rb, err := readBody(resp)
	if err != nil {
		return Receipt{}, err
	}
	switch resp.StatusCode {
	case http.StatusOK:
		var out Receipt
		if err := json.Unmarshal(rb, &out); err != nil {
			return Receipt{}, fmt.Errorf("server: malformed report answer: %w", err)
		}
		return out, nil
	case http.StatusUnauthorized:
		return Receipt{}, ErrUnauthorized
	case http.StatusNotFound:
		return Receipt{}, ErrNotFound
	case http.StatusUnprocessableEntity:
		var refusal struct {
			Reason string `json:"reason"`
		}
		_ = json.Unmarshal(rb, &refusal)
		return Receipt{}, &ReportRefusedError{Reason: refusal.Reason}
	case http.StatusServiceUnavailable, http.StatusBadGateway, http.StatusGatewayTimeout:
		return Receipt{}, retryable(resp, rb)
	default:
		return Receipt{}, statusError(resp, rb)
	}
}

// Cursor reads where the control plane stands on runID's reported ledger: how
// many lines it holds and the chain head there (so a point can resume), and
// whether it has closed the run. 401 is ErrUnauthorized, 404 is
// ErrNotFound, 503/502/504 a *RetryableError, anything else a *StatusError.
func (c *Client) Cursor(ctx context.Context, runID string, pointToken string) (CursorState, error) {
	resp, err := c.send(ctx, http.MethodGet, "/v1/points/runs/"+url.PathEscape(runID)+"/cursor", nil, pointOnly(pointToken))
	if err != nil {
		return CursorState{}, err
	}
	body, err := readBody(resp)
	if err != nil {
		return CursorState{}, err
	}
	switch resp.StatusCode {
	case http.StatusOK:
		var out CursorState
		if err := json.Unmarshal(body, &out); err != nil {
			return CursorState{}, fmt.Errorf("server: malformed cursor answer: %w", err)
		}
		return out, nil
	case http.StatusUnauthorized:
		return CursorState{}, ErrUnauthorized
	case http.StatusNotFound:
		return CursorState{}, ErrNotFound
	case http.StatusServiceUnavailable, http.StatusBadGateway, http.StatusGatewayTimeout:
		return CursorState{}, retryable(resp, body)
	default:
		return CursorState{}, statusError(resp, body)
	}
}
