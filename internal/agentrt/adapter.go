package agentrt

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/agenthof/agenthof/internal/config"
	"github.com/agenthof/agenthof/internal/engine"
	"github.com/agenthof/agenthof/internal/origin"
)

// transportReason is the ledger reason for a transport fault talking to the
// adapter (dial, round-trip, body read). The error's text is never recorded:
// it can carry the child's unix-socket path. The class still tells an
// operator timeout from refused from other.
func transportReason(what string, err error) string {
	return what + ": " + origin.Class(err)
}

// transportFailure is the failed StepResult for a transport fault: the fixed
// reason for the ledger, and the cause for the operator's log only. A
// *url.Error is peeled to its inner error so the endpoint URL (and query)
// never reach the log; the dial or read detail, including a child socket
// path, is kept.
func transportFailure(what string, err error) engine.StepResult {
	cause := err
	var ue *url.Error
	if errors.As(err, &ue) {
		cause = ue.Err
	}
	return engine.StepResult{Success: false, Reason: transportReason(what, err), Cause: cause}
}

// defaultAdapterTimeout is used when AdapterExecutor.Timeout is zero. It is
// generous because a tool-using agent makes several proxied round-trips
// (through the tool proxy named by X-Agenthof-Proxy-URL) within this one
// POST, not a single quick call.
const defaultAdapterTimeout = 5 * time.Minute

// maxAdapterResponseBytes caps how much of a fronted agent's response body
// Execute will read. The adapter is a trust boundary: a misbehaving or
// compromised fronted agent must not be able to exhaust platform memory by
// returning an unbounded response body.
const maxAdapterResponseBytes = 1 << 20 // 1 MiB

// maxAdapterReasonChars caps the length of an endpoint-supplied reason
// string (the success:false path) before it's stored on StepResult. The
// adapter is a trust boundary: a misbehaving or compromised fronted agent
// must not be able to bloat the ledger/audit output with an unbounded
// reason string.
const maxAdapterReasonChars = 300

// adapterClient is used for all outbound requests to fronted agents. It
// must not follow redirects: a fronted agent is an untrusted trust
// boundary, and following a 3xx Location it names would let it redirect
// the platform's outbound request to an arbitrary third party. This is a
// dedicated client rather than a mutation of http.DefaultClient, since
// OIDC discovery elsewhere in the platform relies on DefaultClient's
// normal (redirect-following) behavior.
func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

var adapterClient = &http.Client{CheckRedirect: noRedirect}

// clientAndURL returns the HTTP client and request URL for an agent endpoint.
// For http(s) it is the shared adapterClient and the endpoint unchanged. For a
// unix:// endpoint it is a per-call client that dials the socket, and the
// placeholder URL http://agenthof/ (the host is ignored; the route is fixed).
func clientAndURL(endpoint string) (*http.Client, string) {
	if path, ok := strings.CutPrefix(endpoint, config.UnixScheme); ok {
		return &http.Client{
			CheckRedirect: noRedirect,
			Transport: &http.Transport{
				// This transport is built per call and discarded, so keep-alive
				// would only park an idle connection (and its read/write
				// goroutines) in a pool nothing reuses or closes. Disable it.
				DisableKeepAlives: true,
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, "unix", path)
				},
			},
		}, "http://agenthof/"
	}
	return adapterClient, endpoint
}

// AdapterExecutor runs a config.AgentDef as a "fronted" agent: it POSTs the
// step input to the agent's HTTP endpoint and maps the adapter's JSON
// response onto a StepResult. It implements engine.StepExecutor.
//
// It forwards the run's delegation binding (invoker, role, workflow, run ID)
// to the agent as X-Agenthof-* headers, and, when the step ctx carries
// tool-proxy coordinates, the X-Agenthof-Proxy-URL and X-Agenthof-Run-Token
// headers too. This is attested, not enforced: a non-conforming agent can
// ignore the headers.
type AdapterExecutor struct {
	// Timeout bounds the whole request/response round trip. Zero means
	// defaultAdapterTimeout.
	Timeout time.Duration
}

// adapterRequest is the JSON body POSTed to the fronted agent's endpoint.
type adapterRequest struct {
	Input     string            `json:"input"`
	Artifacts map[string]string `json:"artifacts"`
	Agent     string            `json:"agent"`
}

// Reserved for later (additive, not implemented here): a signed
// binding header (X-Agenthof-Binding-Signature) for authenticity, and a
// run_id echo field on the response for attestability.

// adapterResponse is the JSON body expected back from the fronted agent's
// endpoint on a 200 response.
type adapterResponse struct {
	Artifact string `json:"artifact"`
	Success  bool   `json:"success"`
	Reason   string `json:"reason"`
}

// Execute POSTs {"input", "artifacts", "agent"} as JSON to a.Endpoint
// (for a unix:// endpoint, to http://agenthof/ over that socket), with
// the X-Agenthof-Agent header, the X-Agenthof-* identity headers (invoker,
// issuer, method, role, workflow, run id), and, when the step ctx carries
// tool-proxy coordinates (engine.WithProxyCoordinates), the
// X-Agenthof-Proxy-URL and X-Agenthof-Run-Token headers, using a client that
// does not follow redirects (a fronted agent is a trust boundary; a 3xx is
// reported as a failed step like any other non-200). A 200 response is
// decoded and mapped onto StepResult, except that an endpoint-supplied
// failure reason (success:false) is capped at maxAdapterReasonChars. A non-200 response, a
// transport error, a timeout, or a response body over maxAdapterResponseBytes
// is reported as a failed step (Success: false) with a nil error, since those
// reflect the fronted agent's own availability or behavior, not a problem
// with the engine driving it. An empty endpoint — which validation should
// already have rejected — is a configuration error wrapping
// engine.ErrStepConfig.
func (x AdapterExecutor) Execute(ctx context.Context, binding engine.Binding, a config.AgentDef, input string, artifacts map[string]string) (engine.StepResult, error) {
	if a.Endpoint == "" {
		return engine.StepResult{}, fmt.Errorf("agent %q has no endpoint: %w", a.Name, engine.ErrStepConfig)
	}

	timeout := x.Timeout
	if timeout == 0 {
		timeout = defaultAdapterTimeout
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	reqBody, err := json.Marshal(adapterRequest{Input: input, Artifacts: artifacts, Agent: a.Name})
	if err != nil {
		return engine.StepResult{}, fmt.Errorf("marshal adapter request: %w", err)
	}

	client, reqURL := clientAndURL(a.Endpoint)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, reqURL, bytes.NewReader(reqBody))
	if err != nil {
		return engine.StepResult{Success: false, Reason: err.Error()}, nil
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Agenthof-Agent", a.Name)
	// Forward the delegation binding as the identity envelope for this gateway
	// call (Article II). Attested, not enforced: a non-conforming agent can
	// ignore these; Agenthof records the call as fronted regardless.
	req.Header.Set("X-Agenthof-Invoker", binding.Invoker.Subject)
	req.Header.Set("X-Agenthof-Invoker-Issuer", binding.Invoker.Issuer)
	req.Header.Set("X-Agenthof-Invoker-Method", binding.Invoker.Method)
	req.Header.Set("X-Agenthof-Role", binding.Role)
	req.Header.Set("X-Agenthof-Workflow", binding.Workflow)
	req.Header.Set("X-Agenthof-Run-Id", binding.RunID)
	if purl, ptok, ok := engine.ProxyCoordinatesFrom(ctx); ok {
		// The tool-proxy endpoint + this step's run token, for the agent to
		// route its gated tool calls through (credential-starvation). The token
		// is a secret handed to the agent only — never logged or ledgered.
		req.Header.Set("X-Agenthof-Proxy-URL", purl)
		req.Header.Set("X-Agenthof-Run-Token", ptok)
	}

	resp, err := client.Do(req)
	if err != nil {
		return transportFailure("adapter request failed", err), nil
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return engine.StepResult{Success: false, Reason: fmt.Sprintf("adapter returned %d", resp.StatusCode)}, nil
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAdapterResponseBytes+1))
	if err != nil {
		return transportFailure("adapter response read failed", err), nil
	}
	if len(body) > maxAdapterResponseBytes {
		return engine.StepResult{Success: false, Reason: "adapter response exceeds 1 MiB limit"}, nil
	}
	var out adapterResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return engine.StepResult{Success: false, Reason: err.Error()}, nil
	}

	reason := out.Reason
	if !out.Success && len(reason) > maxAdapterReasonChars {
		reason = reason[:maxAdapterReasonChars] + "… (truncated)"
	}

	return engine.StepResult{Success: out.Success, Artifact: out.Artifact, Reason: reason}, nil
}
