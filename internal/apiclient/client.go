package apiclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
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
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rdr)
	if err != nil {
		return nil, fmt.Errorf("server: bad request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json, text/plain")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for _, p := range prepare {
		p(req)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("server: %w", err)
	}
	if resp.StatusCode == http.StatusUnauthorized {
		_ = resp.Body.Close()
		return nil, ErrUnauthorized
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
// 403, 404, the 500s, the retry 503s — is a StatusError carrying the fixed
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
