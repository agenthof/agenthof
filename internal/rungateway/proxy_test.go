package rungateway

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/agenthof/agenthof/internal/broker"
	"github.com/agenthof/agenthof/internal/config"
	"github.com/agenthof/agenthof/internal/engine"
	"github.com/agenthof/agenthof/internal/identity"
	"github.com/agenthof/agenthof/internal/obs"
)

// EchoArgs is the stub upstream tool's argument shape.
type EchoArgs struct {
	Text string `json:"text"`
}

// newStubServer builds an in-process MCP server exposing one tool,
// echo(text) -> text, that records every Authorization header it receives and
// rejects calls that don't carry the expected upstream bearer token.
func newStubServer(wantToken string) (*mcp.Server, func() string) {
	var mu sync.Mutex
	var lastAuth string

	server := mcp.NewServer(&mcp.Implementation{Name: "upstream-stub", Version: "v0.1.0"}, nil)
	mcp.AddTool(server, &mcp.Tool{Name: "echo", Description: "echo back the given text"}, func(ctx context.Context, req *mcp.CallToolRequest, args EchoArgs) (*mcp.CallToolResult, any, error) {
		var auth string
		if req.Extra != nil && req.Extra.Header != nil {
			auth = req.Extra.Header.Get("Authorization")
		}
		mu.Lock()
		lastAuth = auth
		mu.Unlock()
		if auth != "Bearer "+wantToken {
			return &mcp.CallToolResult{
				IsError: true,
				Content: []mcp.Content{&mcp.TextContent{Text: "unauthorized"}},
			}, nil, nil
		}
		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: args.Text}},
		}, nil, nil
	})
	return server, func() string {
		mu.Lock()
		defer mu.Unlock()
		return lastAuth
	}
}

// newStubUpstream serves newStubServer over loopback TCP.
func newStubUpstream(t *testing.T, wantToken string) (*httptest.Server, func() string) {
	t.Helper()
	server, readLastAuth := newStubServer(wantToken)
	ts := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, nil))
	t.Cleanup(ts.Close)
	return ts, readLastAuth
}

// countingListener counts accepted and closed connections, so a test can tell
// a keep-alive transport (few connections, reused) from one that opens a
// connection per request — and can tell a transport that drains its pool on
// session close from one that parks the last connection forever.
type countingListener struct {
	net.Listener
	mu       sync.Mutex
	accepted int
	closed   int
}

// countedConn reports its (first) Close back to the listener.
type countedConn struct {
	net.Conn
	once sync.Once
	l    *countingListener
}

func (c *countedConn) Close() error {
	c.once.Do(func() {
		c.l.mu.Lock()
		c.l.closed++
		c.l.mu.Unlock()
	})
	return c.Conn.Close()
}

func (l *countingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	l.mu.Lock()
	l.accepted++
	l.mu.Unlock()
	return &countedConn{Conn: c, l: l}, nil
}

func (l *countingListener) count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.accepted
}

// open is the number of accepted connections the server has not yet closed.
func (l *countingListener) open() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.accepted - l.closed
}

// waitNoOpenConns polls until the stub server has closed every connection it
// accepted, failing the test if that does not happen before the deadline. It
// polls rather than sleeping a fixed time so the check is deterministic on a
// slow machine and fast on a quick one.
func waitNoOpenConns(t *testing.T, l *countingListener, when string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		n := l.open()
		if n == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: upstream still has %d open connection(s); the transport's idle pool was not drained", when, n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// newStubUpstreamUnix serves newStubServer on a Unix socket, as a refbridge
// would, and returns the socket path plus the connection counter.
func newStubUpstreamUnix(t *testing.T, wantToken string) (string, *countingListener, func() string, func() int) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "gwup") // short: Unix socket paths have a small length limit
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "up.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	counting := &countingListener{Listener: ln}
	server, readLastAuth := newStubServer(wantToken)
	// Count HTTP requests the upstream handles, so a test can compare them
	// against accepted connections to prove reuse without hard-coding the
	// SDK's request count.
	var requests atomic.Int64
	base := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, nil)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		base.ServeHTTP(w, r)
	})
	srv := &http.Server{Handler: handler}
	go func() { _ = srv.Serve(counting) }()
	t.Cleanup(func() { _ = srv.Close() })
	return sock, counting, readLastAuth, func() int { return int(requests.Load()) }
}

// bearerTransport sets a fixed bearer token on every outbound request. It
// stands in for whatever presents a static credential in these tests — the
// agent's run token, or a test dialing an upstream directly — a concern
// separate from injectingTransport, which resolves a resource credential
// through the broker on the proxy's own upstream leg.
type bearerTransport struct {
	base  http.RoundTripper
	token string
}

func (t *bearerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	req.Header.Set("Authorization", "Bearer "+t.token)
	return t.base.RoundTrip(req)
}

// stubAgentSession connects to the proxy as a fronted agent would: it
// presents ONLY a run token and never sees the upstream credential.
func stubAgentSession(ctx context.Context, proxyURL, runToken string) (*mcp.ClientSession, error) {
	httpClient := &http.Client{Transport: &bearerTransport{base: http.DefaultTransport, token: runToken}}
	client := mcp.NewClient(&mcp.Implementation{Name: "agent-stub", Version: "v0.1.0"}, nil)
	return client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: proxyURL, HTTPClient: httpClient}, nil)
}

// testAgentDef builds a fronted agent with an every-tool read-write grant
// (tools: ["*"], mode: read-write) on each listed resource id.
func testAgentDef(tools ...string) config.AgentDef {
	grants := make([]config.ToolGrant, 0, len(tools))
	for _, id := range tools {
		grants = append(grants, config.ToolGrant{Resource: id, Tools: []string{"*"}, Mode: "read-write"})
	}
	return config.AgentDef{Name: "fe", Execution: "fronted", Endpoint: "https://x", Tools: grants}
}

func testBinding() engine.Binding {
	return engine.Binding{Invoker: identity.Static("dev@x"), Role: "se", Workflow: "wf", RunID: "r-test"}
}

func TestProxyRoundTripNoPassthrough(t *testing.T) {
	const upstreamToken = "upstream-secret-xyz"
	t.Setenv("GITHUB_TOKEN", upstreamToken)

	ts, lastAuth := newStubUpstream(t, upstreamToken)

	tools := map[string]config.ToolResource{
		"github": {Kind: "mcp", URL: ts.URL, CredentialSource: "static_env", TokenEnv: "GITHUB_TOKEN"},
	}
	p := New(config.GatewayConfig{Tools: tools}, "", broker.StaticEnv{}, nil, "")

	var mu sync.Mutex
	var events []engine.Event
	appendEvent := func(e engine.Event) {
		mu.Lock()
		defer mu.Unlock()
		events = append(events, e)
	}

	bind := testBinding()
	agent := testAgentDef("github")
	url, runToken, err := p.Start(context.Background(), bind, agent, appendEvent)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer p.Stop()

	if runToken == "" {
		t.Fatal("Start returned an empty run token")
	}

	ctx := context.Background()
	sess, err := stubAgentSession(ctx, url, runToken)
	if err != nil {
		t.Fatalf("agent connect: %v", err)
	}
	defer func() { _ = sess.Close() }()

	result, err := sess.CallTool(ctx, &mcp.CallToolParams{
		Name:      "echo",
		Arguments: map[string]any{"text": "hello from agent"},
	})
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	if result.IsError {
		t.Fatalf("CallTool returned an error result: %+v", result.Content)
	}
	text, ok := result.Content[0].(*mcp.TextContent)
	if !ok || text.Text != "hello from agent" {
		t.Fatalf("unexpected echo result: %+v", result.Content)
	}

	// No-passthrough: the upstream must have seen the INJECTED credential,
	// never the agent's run token.
	got := lastAuth()
	if got != "Bearer "+upstreamToken {
		t.Fatalf("upstream saw Authorization %q, want the injected upstream token", got)
	}
	if got == "Bearer "+runToken {
		t.Fatal("upstream saw the run token — no-passthrough violated")
	}

	// Only allowlisted resources' tools are exposed at all: a name that was
	// never mirrored onto the inbound server must fail at the MCP layer.
	if _, err := sess.CallTool(ctx, &mcp.CallToolParams{Name: "not-a-real-tool", Arguments: map[string]any{}}); err == nil {
		t.Fatal("expected calling an unmirrored tool name to fail")
	}

	_ = sess.Close()
	p.Stop() // Stop must be safe to call more than once, and synchronous either way.

	mu.Lock()
	defer mu.Unlock()
	var tc *engine.Event
	for i := range events {
		if events[i].Type == "tool_call" && events[i].Status == "succeeded" {
			tc = &events[i]
		}
	}
	if tc == nil {
		t.Fatal("no tool_call event appended")
	}
	if tc.Status != "succeeded" {
		t.Fatalf("tool_call.Status = %q, want succeeded", tc.Status)
	}
	if tc.AuthMode != "static_env" {
		t.Fatalf("tool_call.AuthMode = %q, want static_env", tc.AuthMode)
	}
	if tc.Agent != "fe" {
		t.Fatalf("tool_call.Agent = %q, want fe", tc.Agent)
	}
	if len(tc.ResourcesTouched) != 1 || tc.ResourcesTouched[0] != "github" {
		t.Fatalf("tool_call.ResourcesTouched = %v, want [github]", tc.ResourcesTouched)
	}
	if !reflect.DeepEqual(tc.Binding, bind) {
		t.Fatalf("tool_call.Binding = %+v, want %+v", tc.Binding, bind)
	}
	if tc.ArtifactSHA == "" {
		t.Fatal("tool_call.ArtifactSHA is empty, want a result hash")
	}
	if !strings.Contains(tc.Artifact, "hello from agent") {
		t.Fatalf("tool_call.Artifact preview = %q, want it to contain the result text", tc.Artifact)
	}
	if strings.Contains(tc.Artifact, upstreamToken) || strings.Contains(tc.Artifact, runToken) {
		t.Fatal("tool_call.Artifact preview must never contain a credential")
	}
}

func TestProxyRejectsBadRunToken(t *testing.T) {
	const upstreamToken = "upstream-secret-xyz"
	t.Setenv("GITHUB_TOKEN", upstreamToken)

	ts, _ := newStubUpstream(t, upstreamToken)
	tools := map[string]config.ToolResource{
		"github": {Kind: "mcp", URL: ts.URL, CredentialSource: "static_env", TokenEnv: "GITHUB_TOKEN"},
	}
	p := New(config.GatewayConfig{Tools: tools}, "", broker.StaticEnv{}, nil, "")

	url, _, err := p.Start(context.Background(), testBinding(), testAgentDef("github"), func(engine.Event) {})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer p.Stop()

	ctx := context.Background()
	_, err = stubAgentSession(ctx, url, "totally-wrong-token")
	if err == nil {
		t.Fatal("expected connect with a bad run token to fail, got nil error")
	}
}

// TestProxyForwardDeniesNonAllowlistedResource exercises the forwarder's
// defense-in-depth allowlist check directly: a resource that is not in the
// agent's allowlist must be denied at call time (an IsError result) and must
// append a "refused" tool_call event, independent of what got mirrored onto
// the inbound server at Start time.
func TestProxyForwardDeniesNonAllowlistedResource(t *testing.T) {
	tools := map[string]config.ToolResource{
		"github": {Kind: "mcp", URL: "http://unused.invalid", CredentialSource: "static_env", TokenEnv: "GITHUB_TOKEN"},
	}
	p := New(config.GatewayConfig{Tools: tools}, "", broker.StaticEnv{}, nil, "")

	var events []engine.Event
	appendEvent := func(e engine.Event) { events = append(events, e) }

	bind := testBinding()
	agent := testAgentDef("github")
	allow := allowedTools{} // "github" deliberately absent

	handler := p.forward(context.Background(), bind, agent, "github", allow, nil, appendEvent, obs.Discard())
	req := &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Name: "echo", Arguments: json.RawMessage(`{"text":"x"}`)}}

	result, err := handler(context.Background(), req)
	if err != nil {
		t.Fatalf("forward: unexpected transport error %v", err)
	}
	if result == nil || !result.IsError {
		t.Fatalf("expected a deny IsError result for a non-allowlisted resource, got %+v", result)
	}

	if len(events) != 1 {
		t.Fatalf("expected exactly one tool_call event, got %d: %+v", len(events), events)
	}
	ev := events[0]
	if ev.Type != "tool_call" || ev.Status != "refused" {
		t.Fatalf("event = %+v, want Type=tool_call Status=refused", ev)
	}
	if ev.AuthMode != "static_env" {
		t.Fatalf("event.AuthMode = %q, want static_env", ev.AuthMode)
	}
	if len(ev.ResourcesTouched) != 1 || ev.ResourcesTouched[0] != "github" {
		t.Fatalf("event.ResourcesTouched = %v, want [github]", ev.ResourcesTouched)
	}
	if !reflect.DeepEqual(ev.Binding, bind) {
		t.Fatalf("event.Binding = %+v, want %+v", ev.Binding, bind)
	}
	if ev.Reason == "" {
		t.Fatal("event.Reason must be set on a refused tool_call")
	}
}

// TestProxyForwardSetsReasonOnUpstreamFailure exercises forward's "failed"
// path directly: an upstream call that comes back IsError must produce a
// tool_call event with Status "failed" and a non-empty Reason describing the
// failure (Reason is set on refusal/failure), same as the "refused" path.
func TestProxyForwardSetsReasonOnUpstreamFailure(t *testing.T) {
	const upstreamToken = "upstream-secret-xyz"
	ts, _ := newStubUpstream(t, upstreamToken)

	// Connect the upstream session with the WRONG credential so the stub
	// upstream's own auth check returns an IsError result — the same shape a
	// real upstream tool failure would produce.
	httpClient := &http.Client{Transport: &bearerTransport{base: http.DefaultTransport, token: "wrong-token"}}
	client := mcp.NewClient(&mcp.Implementation{Name: "rungateway-test", Version: "v0.1.0"}, nil)
	upstream, err := client.Connect(context.Background(), &mcp.StreamableClientTransport{Endpoint: ts.URL, HTTPClient: httpClient}, nil)
	if err != nil {
		t.Fatalf("connect upstream: %v", err)
	}
	defer func() { _ = upstream.Close() }()

	tools := map[string]config.ToolResource{
		"github": {Kind: "mcp", URL: ts.URL, CredentialSource: "static_env", TokenEnv: "GITHUB_TOKEN"},
	}
	p := New(config.GatewayConfig{Tools: tools}, "", broker.StaticEnv{}, nil, "")

	var events []engine.Event
	appendEvent := func(e engine.Event) { events = append(events, e) }

	bind := testBinding()
	agent := testAgentDef("github")
	allow := allowedTools{"github": nil}

	handler := p.forward(context.Background(), bind, agent, "github", allow, upstream, appendEvent, obs.Discard())
	req := &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Name: "echo", Arguments: json.RawMessage(`{"text":"x"}`)}}

	result, err := handler(context.Background(), req)
	if err != nil {
		t.Fatalf("forward: unexpected transport error %v", err)
	}
	if result == nil || !result.IsError {
		t.Fatalf("expected an IsError result from the failing upstream call, got %+v", result)
	}

	if len(events) != 1 {
		t.Fatalf("expected exactly one tool_call event, got %d: %+v", len(events), events)
	}
	ev := events[0]
	if ev.Type != "tool_call" || ev.Status != "failed" {
		t.Fatalf("event = %+v, want Type=tool_call Status=failed", ev)
	}
	if ev.Reason == "" {
		t.Fatal("event.Reason must be set on a failed tool_call")
	}
}

// TestProxyForwardCapsReasonOnCallError pins that a JSON-RPC failure carrying
// upstream-controlled text of any length is recorded as the fixed reason and
// class, never the upstream's text.
func TestProxyForwardCapsReasonOnCallError(t *testing.T) {
	server := mcp.NewServer(&mcp.Implementation{Name: "failing-stub", Version: "v0"}, nil)
	mcp.AddTool(server, &mcp.Tool{Name: "echo", Description: "echo"}, func(_ context.Context, _ *mcp.CallToolRequest, args EchoArgs) (*mcp.CallToolResult, any, error) {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: args.Text}}}, nil, nil
	})
	server.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if method == "tools/call" {
				return nil, errors.New(strings.Repeat("é", 1000))
			}
			return next(ctx, method, req)
		}
	})
	ts := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, nil))
	t.Cleanup(ts.Close)
	client := mcp.NewClient(&mcp.Implementation{Name: "rungateway-test", Version: "v0.1.0"}, nil)
	upstream, err := client.Connect(context.Background(), &mcp.StreamableClientTransport{Endpoint: ts.URL}, nil)
	if err != nil {
		t.Fatalf("connect upstream: %v", err)
	}
	defer func() { _ = upstream.Close() }()

	tools := map[string]config.ToolResource{
		"github": {Kind: "mcp", URL: ts.URL, CredentialSource: "static_env", TokenEnv: "GITHUB_TOKEN"},
	}
	p := New(config.GatewayConfig{Tools: tools}, "", broker.StaticEnv{}, nil, "")
	var events []engine.Event
	handler := p.forward(context.Background(), testBinding(), testAgentDef("github"), "github", allowedTools{"github": nil}, upstream,
		func(e engine.Event) { events = append(events, e) }, obs.Discard())
	req := &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Name: "echo", Arguments: json.RawMessage(`{"text":"x"}`)}}
	if _, err := handler(context.Background(), req); err == nil {
		t.Fatal("forward: want the upstream's JSON-RPC error")
	}
	if len(events) != 1 || events[0].Status != "failed" {
		t.Fatalf("events = %+v, want one failed tool_call", events)
	}
	const want = "tool call failed: other"
	if events[0].Reason != want || events[0].Artifact != want {
		t.Fatalf("Reason=%q Artifact=%q, want both %q", events[0].Reason, events[0].Artifact, want)
	}
	if strings.Contains(events[0].Reason+events[0].Artifact, "é") {
		t.Fatal("the upstream's error text must not reach the ledger")
	}
}

// roundTripFunc adapts a function to http.RoundTripper.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestProxyForwardRecordsFixedReasonOnTransportFault pins that a transport
// fault reaching the upstream is recorded as a fixed, path-free reason plus
// the error class: the reason, the Artifact preview and the preview's hash
// all cover that one string, never the dial error naming the upstream
// address. The agent still receives the full error.
func TestProxyForwardRecordsFixedReasonOnTransportFault(t *testing.T) {
	ts, _ := newStubUpstream(t, "tok")
	const sock = "/run/agenthof/upstream-bridge.sock"
	var broken atomic.Bool
	httpClient := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if broken.Load() {
			return nil, &net.OpError{Op: "dial", Net: "unix", Addr: &net.UnixAddr{Name: sock, Net: "unix"}, Err: syscall.ECONNREFUSED}
		}
		return http.DefaultTransport.RoundTrip(r)
	})}
	client := mcp.NewClient(&mcp.Implementation{Name: "rungateway-test", Version: "v0.1.0"}, nil)
	upstream, err := client.Connect(context.Background(), &mcp.StreamableClientTransport{Endpoint: ts.URL, HTTPClient: httpClient}, nil)
	if err != nil {
		t.Fatalf("connect upstream: %v", err)
	}
	defer func() { _ = upstream.Close() }()
	broken.Store(true) // the next call fails dialing the socket
	host := sock

	tools := map[string]config.ToolResource{
		"github": {Kind: "mcp", URL: ts.URL, CredentialSource: "static_env", TokenEnv: "GITHUB_TOKEN"},
	}
	p := New(config.GatewayConfig{Tools: tools}, "", broker.StaticEnv{}, nil, "")
	var events []engine.Event
	var logBuf bytes.Buffer
	handler := p.forward(context.Background(), testBinding(), testAgentDef("github"), "github", allowedTools{"github": nil}, upstream,
		func(e engine.Event) { events = append(events, e) }, slog.New(slog.NewTextHandler(&logBuf, nil)))
	req := &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Name: "echo", Arguments: json.RawMessage(`{"text":"x"}`)}}
	_, callErr := handler(context.Background(), req)
	if !strings.Contains(logBuf.String(), "class=connection_refused") || strings.Contains(logBuf.String(), sock) {
		t.Fatalf("slog must carry the class and not the path, got %q", logBuf.String())
	}
	if callErr == nil {
		t.Fatal("forward: want the transport error returned to the agent")
	}
	if !strings.Contains(callErr.Error(), host) {
		t.Fatalf("the agent must still get the full error naming the address; got %q", callErr)
	}
	if len(events) != 1 || events[0].Status != "failed" {
		t.Fatalf("events = %+v, want one failed tool_call", events)
	}
	ev := events[0]
	want := "tool call failed: connection_refused"
	if ev.Reason != want || ev.Artifact != want {
		t.Fatalf("Reason=%q Artifact=%q, want both %q", ev.Reason, ev.Artifact, want)
	}
	sum := sha256.Sum256([]byte(want))
	if ev.ArtifactSHA != hex.EncodeToString(sum[:]) {
		t.Fatalf("ArtifactSHA must hash the recorded preview; got %q", ev.ArtifactSHA)
	}
	if strings.Contains(ev.Reason+ev.Artifact, host) {
		t.Fatalf("recorded text names the upstream address: %+v", ev)
	}
}

// TestProxyClientCredentialsMintsSeparateUpstreamToken exercises the
// client_credentials grant end-to-end: the proxy mints an upstream token from
// a fake OAuth token endpoint and injects THAT into the upstream call, never
// the agent's inbound run token (no-passthrough) — and the tool_call event
// records AuthMode "client_credentials".
func TestProxyClientCredentialsMintsSeparateUpstreamToken(t *testing.T) {
	const upstreamToken = "minted-upstream"
	// Fake OAuth token endpoint mints upstreamToken.
	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Form.Get("grant_type") != "client_credentials" {
			t.Errorf("grant_type = %q", r.Form.Get("grant_type"))
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"` + upstreamToken + `","token_type":"Bearer","expires_in":3600}`))
	}))
	defer tokenSrv.Close()
	t.Setenv("CC_ID", "client-abc")
	t.Setenv("CC_SECRET", "client-secret")

	// Upstream MCP stub requires Authorization: Bearer <upstreamToken>.
	ts, lastAuth := newStubUpstream(t, upstreamToken)
	defer ts.Close()

	res := config.ToolResource{
		Kind: "mcp", URL: ts.URL, CredentialSource: "static_env",
		GrantType: "client_credentials", ClientAuth: "client_secret_basic",
		Issuer: "https://id.example.com", TokenEndpoint: tokenSrv.URL,
		ClientIDEnv: "CC_ID", ClientSecretEnv: "CC_SECRET",
	}
	b := broker.Dispatch{StaticEnv: broker.StaticEnv{}, ClientCredentials: broker.NewClientCredentials(nil)}
	p := New(config.GatewayConfig{Tools: map[string]config.ToolResource{"up": res}}, "", b, nil, "")

	var events []engine.Event
	proxyURL, runToken, err := p.Start(context.Background(), testBinding(), testAgentDef("up"), func(e engine.Event) {
		events = append(events, e)
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer p.Stop()

	ctx := context.Background()
	sess, err := stubAgentSession(ctx, proxyURL, runToken)
	if err != nil {
		t.Fatalf("agent session: %v", err)
	}
	defer func() { _ = sess.Close() }()
	if _, err := sess.CallTool(ctx, &mcp.CallToolParams{Name: "echo", Arguments: map[string]any{"text": "hi"}}); err != nil {
		t.Fatalf("CallTool: %v", err)
	}

	if got := lastAuth(); got != "Bearer "+upstreamToken {
		t.Fatalf("upstream Authorization = %q, want the minted token", got)
	}
	if lastAuth() == "Bearer "+runToken {
		t.Fatal("no-passthrough violated: upstream saw the inbound run token")
	}
	var found bool
	for _, e := range events {
		if e.Type == "tool_call" {
			found = true
			if e.AuthMode != "client_credentials" {
				t.Fatalf("AuthMode = %q, want client_credentials", e.AuthMode)
			}
		}
	}
	if !found {
		t.Fatal("no tool_call event recorded")
	}
}

// TestProxyDirectBearerRegression confirms the direct-bearer (static_env)
// path still injects the env value as-is and still logs AuthMode
// "static_env".
func TestProxyDirectBearerRegression(t *testing.T) {
	const upstreamToken = "direct-bearer"
	t.Setenv("UP_TOKEN", upstreamToken)

	ts, lastAuth := newStubUpstream(t, upstreamToken)
	defer ts.Close()

	res := config.ToolResource{Kind: "mcp", URL: ts.URL, CredentialSource: "static_env", TokenEnv: "UP_TOKEN"}
	p := New(config.GatewayConfig{Tools: map[string]config.ToolResource{"up": res}}, "", broker.StaticEnv{}, nil, "")

	var events []engine.Event
	proxyURL, runToken, err := p.Start(context.Background(), testBinding(), testAgentDef("up"), func(e engine.Event) {
		events = append(events, e)
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer p.Stop()

	ctx := context.Background()
	sess, err := stubAgentSession(ctx, proxyURL, runToken)
	if err != nil {
		t.Fatalf("agent session: %v", err)
	}
	defer func() { _ = sess.Close() }()
	if _, err := sess.CallTool(ctx, &mcp.CallToolParams{Name: "echo", Arguments: map[string]any{"text": "hi"}}); err != nil {
		t.Fatalf("CallTool: %v", err)
	}

	if got := lastAuth(); got != "Bearer "+upstreamToken {
		t.Fatalf("upstream Authorization = %q, want %q", got, "Bearer "+upstreamToken)
	}

	var found bool
	for _, e := range events {
		if e.Type == "tool_call" {
			found = true
			if e.AuthMode != "static_env" {
				t.Fatalf("AuthMode = %q, want static_env", e.AuthMode)
			}
		}
	}
	if !found {
		t.Fatal("no tool_call event recorded")
	}
}

func TestProxyForwardRecordsToolAndArgsSHA(t *testing.T) {
	const upstreamToken = "up-tok"
	ts, _ := newStubUpstream(t, upstreamToken)
	defer ts.Close()
	t.Setenv("UP_TOKEN", upstreamToken)

	res := config.ToolResource{Kind: "mcp", URL: ts.URL, CredentialSource: "static_env", TokenEnv: "UP_TOKEN"}
	p := New(config.GatewayConfig{Tools: map[string]config.ToolResource{"up": res}}, "", broker.StaticEnv{}, nil, "")

	var events []engine.Event
	proxyURL, runToken, err := p.Start(context.Background(), testBinding(), testAgentDef("up"), func(e engine.Event) { events = append(events, e) })
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer p.Stop()

	ctx := context.Background()
	sess, err := stubAgentSession(ctx, proxyURL, runToken)
	if err != nil {
		t.Fatalf("agent session: %v", err)
	}
	defer func() { _ = sess.Close() }()
	if _, err := sess.CallTool(ctx, &mcp.CallToolParams{Name: "echo", Arguments: map[string]any{"text": "hi"}}); err != nil {
		t.Fatalf("CallTool: %v", err)
	}

	var tc *engine.Event
	for i := range events {
		if events[i].Type == "tool_call" {
			tc = &events[i]
		}
	}
	if tc == nil {
		t.Fatal("no tool_call event")
	}
	if tc.Tool != "echo" {
		t.Fatalf("Tool = %q, want echo", tc.Tool)
	}
	// The resource declares no read_only_tools, so echo is operator-classified
	// as a write; the tool_call event records that class.
	if tc.ToolClass != "write" {
		t.Fatalf("ToolClass = %q, want write (resource has no read_only_tools)", tc.ToolClass)
	}
	// The wire arguments are the JSON encoding of map[string]any{"text":"hi"};
	// encoding/json marshals a single-key map deterministically, so the exact
	// wire bytes (and therefore ArgsSHA) are stable — assert the precise
	// value, not just its shape, so a change to what actually reaches the
	// upstream (not merely its length) fails this test.
	wantArgs := []byte(`{"text":"hi"}`)
	wantSum := sha256.Sum256(wantArgs)
	wantSHA := hex.EncodeToString(wantSum[:])
	if tc.ArgsSHA != wantSHA {
		t.Fatalf("ArgsSHA = %q, want %q (sha256 of %s)", tc.ArgsSHA, wantSHA, wantArgs)
	}
}

func TestProxyDeniedToolRecordsRefusedEvent(t *testing.T) {
	const upstreamToken = "up-tok"
	ts, _ := newStubUpstream(t, upstreamToken) // exposes only "echo"
	defer ts.Close()
	t.Setenv("UP_TOKEN", upstreamToken)

	res := config.ToolResource{Kind: "mcp", URL: ts.URL, CredentialSource: "static_env", TokenEnv: "UP_TOKEN"}
	p := New(config.GatewayConfig{Tools: map[string]config.ToolResource{"up": res}}, "", broker.StaticEnv{}, nil, "")

	var events []engine.Event
	proxyURL, runToken, err := p.Start(context.Background(), testBinding(), testAgentDef("up"), func(e engine.Event) { events = append(events, e) })
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer p.Stop()

	ctx := context.Background()
	sess, err := stubAgentSession(ctx, proxyURL, runToken)
	if err != nil {
		t.Fatalf("agent session: %v", err)
	}
	defer func() { _ = sess.Close() }()

	// A tool the proxy does NOT expose: the call must error AND be recorded.
	// The argument carries a distinctive marker so we can assert below that
	// the raw argument value never enters the recorded event — only its hash.
	const marker = "zzz-marker-9137"
	if _, err := sess.CallTool(ctx, &mcp.CallToolParams{Name: "not-a-real-tool", Arguments: map[string]any{"secretish": marker}}); err == nil {
		t.Fatal("expected an error calling an unexposed tool")
	}

	var refused *engine.Event
	for i := range events {
		if events[i].Type == "tool_call" && events[i].Status == "refused" {
			refused = &events[i]
		}
	}
	if refused == nil {
		t.Fatal("denied attempt left no refused tool_call event")
	}
	if refused.Tool != "not-a-real-tool" {
		t.Fatalf("refused.Tool = %q, want not-a-real-tool", refused.Tool)
	}
	if refused.ArgsSHA == "" {
		t.Fatal("refused event should carry an args fingerprint")
	}

	marshaled, err := json.Marshal(refused)
	if err != nil {
		t.Fatalf("marshal refused event: %v", err)
	}
	if strings.Contains(string(marshaled), marker) {
		t.Fatalf("refused event carries the raw argument value: %s", marshaled)
	}
}

func TestProxyExposedToolEmitsExactlyOneEvent(t *testing.T) {
	const upstreamToken = "up-tok"
	ts, _ := newStubUpstream(t, upstreamToken)
	defer ts.Close()
	t.Setenv("UP_TOKEN", upstreamToken)

	res := config.ToolResource{Kind: "mcp", URL: ts.URL, CredentialSource: "static_env", TokenEnv: "UP_TOKEN"}
	p := New(config.GatewayConfig{Tools: map[string]config.ToolResource{"up": res}}, "", broker.StaticEnv{}, nil, "")

	var events []engine.Event
	proxyURL, runToken, err := p.Start(context.Background(), testBinding(), testAgentDef("up"), func(e engine.Event) { events = append(events, e) })
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer p.Stop()

	ctx := context.Background()
	sess, err := stubAgentSession(ctx, proxyURL, runToken)
	if err != nil {
		t.Fatalf("agent session: %v", err)
	}
	defer func() { _ = sess.Close() }()
	if _, err := sess.CallTool(ctx, &mcp.CallToolParams{Name: "echo", Arguments: map[string]any{"text": "hi"}}); err != nil {
		t.Fatalf("CallTool: %v", err)
	}

	n := 0
	for _, e := range events {
		if e.Type == "tool_call" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("exposed-tool call produced %d tool_call events, want exactly 1 (middleware must not double-emit)", n)
	}
}

// newMultiToolUpstream stands up an in-process MCP server exposing one
// trivial tool per name. Each tool answers "<label>:<text>" so a test can
// tell WHICH upstream served a call. No credential check: these tests are
// about which tools get mirrored, not about injection (newStubUpstream
// covers that).
func newMultiToolUpstream(t *testing.T, label string, names ...string) *httptest.Server {
	t.Helper()
	server := mcp.NewServer(&mcp.Implementation{Name: "upstream-" + label, Version: "v0.1.0"}, nil)
	for _, name := range names {
		mcp.AddTool(server, &mcp.Tool{Name: name, Description: name + " on " + label}, func(ctx context.Context, req *mcp.CallToolRequest, args EchoArgs) (*mcp.CallToolResult, any, error) {
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: label + ":" + args.Text}}}, nil, nil
		})
	}
	ts := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, nil))
	t.Cleanup(ts.Close)
	return ts
}

func mirroredToolNames(ctx context.Context, t *testing.T, sess *mcp.ClientSession) []string {
	t.Helper()
	list, err := sess.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	var names []string
	for _, tool := range list.Tools {
		names = append(names, tool.Name)
	}
	return names
}

func TestAllowedToolsAllows(t *testing.T) {
	cases := []struct {
		name  string
		allow allowedTools
		res   string
		tool  string
		want  bool
	}{
		{"resource not granted", allowedTools{}, "github", "echo", false},
		{"every-tool read-write grant (present, nil set) allows every tool", allowedTools{"github": nil}, "github", "echo", true},
		{"present, empty set allows nothing", allowedTools{"github": {}}, "github", "echo", false},
		{"restricted grant allows a listed name", allowedTools{"github": {"echo": {}}}, "github", "echo", true},
		{"restricted grant denies an unlisted name", allowedTools{"github": {"echo": {}}}, "github", "other", false},
		{"restricted grant on one resource says nothing about another", allowedTools{"github": {"echo": {}}}, "jira", "echo", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.allow.allows(tc.res, tc.tool); got != tc.want {
				t.Fatalf("allows(%q, %q) = %v, want %v", tc.res, tc.tool, got, tc.want)
			}
		})
	}
}

// TestProxyStartMirrorsOnlyAllowlistedTools: a restricted grant mirrors only
// the named tools. The agent's ListTools shows exactly those; a call to a
// tool the resource exposes but the grant left out fails at the MCP layer
// AND is recorded refused by the existing middleware — no new refusal path.
func TestProxyStartMirrorsOnlyAllowlistedTools(t *testing.T) {
	ts := newMultiToolUpstream(t, "up", "echo", "other")
	t.Setenv("UP_TOKEN", "up-tok")
	res := config.ToolResource{Kind: "mcp", URL: ts.URL, CredentialSource: "static_env", TokenEnv: "UP_TOKEN"}
	p := New(config.GatewayConfig{Tools: map[string]config.ToolResource{"up": res}}, "", broker.StaticEnv{}, nil, "")

	var mu sync.Mutex
	var events []engine.Event
	agent := config.AgentDef{Name: "fe", Execution: "fronted", Endpoint: "https://x",
		Tools: []config.ToolGrant{{Resource: "up", Tools: []string{"echo"}, Mode: "read-write"}}}
	proxyURL, runToken, err := p.Start(context.Background(), testBinding(), agent, func(e engine.Event) {
		mu.Lock()
		events = append(events, e)
		mu.Unlock()
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer p.Stop()

	ctx := context.Background()
	sess, err := stubAgentSession(ctx, proxyURL, runToken)
	if err != nil {
		t.Fatalf("agent session: %v", err)
	}
	defer func() { _ = sess.Close() }()

	if got := mirroredToolNames(ctx, t, sess); !reflect.DeepEqual(got, []string{"echo"}) {
		t.Fatalf("mirrored tools = %v, want [echo] only", got)
	}

	result, err := sess.CallTool(ctx, &mcp.CallToolParams{Name: "echo", Arguments: map[string]any{"text": "hi"}})
	if err != nil || result.IsError {
		t.Fatalf("allowlisted echo must succeed: err=%v result=%+v", err, result)
	}
	if _, err := sess.CallTool(ctx, &mcp.CallToolParams{Name: "other", Arguments: map[string]any{"text": "hi"}}); err == nil {
		t.Fatal("a tool the grant left out must not be callable")
	}

	mu.Lock()
	defer mu.Unlock()
	var refused *engine.Event
	for i := range events {
		if events[i].Type == "tool_call" && events[i].Status == "refused" {
			refused = &events[i]
		}
	}
	if refused == nil || refused.Tool != "other" || refused.Reason != "tool is not available to this run" {
		t.Fatalf("expected a refused tool_call for other, got %+v", refused)
	}
}

// TestProxyStartFailsWhenAllowlistedToolIsNotExposed: an allowlisted name
// the upstream does not expose (a typo) fails Start loudly instead of
// silently mirroring nothing. The first missing name in declared order is
// reported.
func TestProxyStartFailsWhenAllowlistedToolIsNotExposed(t *testing.T) {
	ts := newMultiToolUpstream(t, "up", "echo")
	t.Setenv("UP_TOKEN", "up-tok")
	res := config.ToolResource{Kind: "mcp", URL: ts.URL, CredentialSource: "static_env", TokenEnv: "UP_TOKEN"}
	p := New(config.GatewayConfig{Tools: map[string]config.ToolResource{"up": res}}, "", broker.StaticEnv{}, nil, "")

	agent := config.AgentDef{Name: "fe", Execution: "fronted", Endpoint: "https://x",
		Tools: []config.ToolGrant{{Resource: "up", Tools: []string{"echo", "list_issue", "get_issue"}, Mode: "read-write"}}}
	_, _, err := p.Start(context.Background(), testBinding(), agent, func(engine.Event) {})
	want := `resource "up" does not expose allowlisted tool "list_issue"`
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("Start error = %v, want it to contain %q", err, want)
	}
	p.Stop() // must be safe after a failed Start
}

// TestProxyStartAllowlistResolvesCollision: filter-first. Resource a exposes
// {echo, other}; resource b exposes {other}. Granting a restricted to [echo]
// plus b every-tool read-write must NOT trip the cross-resource collision
// guard (a's other is never mirrored), and "other" must route to b.
func TestProxyStartAllowlistResolvesCollision(t *testing.T) {
	a := newMultiToolUpstream(t, "a", "echo", "other")
	b := newMultiToolUpstream(t, "b", "other")
	t.Setenv("UP_TOKEN", "up-tok")
	tools := map[string]config.ToolResource{
		"a": {Kind: "mcp", URL: a.URL, CredentialSource: "static_env", TokenEnv: "UP_TOKEN"},
		"b": {Kind: "mcp", URL: b.URL, CredentialSource: "static_env", TokenEnv: "UP_TOKEN"},
	}
	p := New(config.GatewayConfig{Tools: tools}, "", broker.StaticEnv{}, nil, "")

	// Without the filter this exact grant list fails Start with the
	// collision error, so first prove the collision guard still fires for
	// two every-tool grants.
	if _, _, err := p.Start(context.Background(), testBinding(), testAgentDef("a", "b"), func(engine.Event) {}); err == nil || !strings.Contains(err.Error(), `tool "other" is exposed by both resource "a" and "b"`) {
		t.Fatalf("two every-tool grants exposing the same name must still collide, got %v", err)
	}
	p.Stop()

	agent := config.AgentDef{Name: "fe", Execution: "fronted", Endpoint: "https://x",
		Tools: []config.ToolGrant{{Resource: "a", Tools: []string{"echo"}, Mode: "read-write"}, {Resource: "b", Tools: []string{"*"}, Mode: "read-write"}}}
	proxyURL, runToken, err := p.Start(context.Background(), testBinding(), agent, func(engine.Event) {})
	if err != nil {
		t.Fatalf("Start with the collision allowlisted away: %v", err)
	}
	defer p.Stop()

	ctx := context.Background()
	sess, err := stubAgentSession(ctx, proxyURL, runToken)
	if err != nil {
		t.Fatalf("agent session: %v", err)
	}
	defer func() { _ = sess.Close() }()
	if got := mirroredToolNames(ctx, t, sess); !reflect.DeepEqual(got, []string{"echo", "other"}) {
		t.Fatalf("mirrored tools = %v, want [echo other]", got)
	}
	result, err := sess.CallTool(ctx, &mcp.CallToolParams{Name: "other", Arguments: map[string]any{"text": "hi"}})
	if err != nil || result.IsError {
		t.Fatalf("other: err=%v result=%+v", err, result)
	}
	if text, ok := result.Content[0].(*mcp.TextContent); !ok || text.Text != "b:hi" {
		t.Fatalf("other routed to %+v, want resource b (b:hi)", result.Content)
	}
}

// TestProxyStartRejectsRestrictedDuplicateGrant: registry validation already
// rejects this shape, but Start is callable without the registry (as here),
// so it fails closed on its own rather than letting merge order decide the
// grant.
func TestProxyStartRejectsRestrictedDuplicateGrant(t *testing.T) {
	p := New(config.GatewayConfig{Tools: map[string]config.ToolResource{
		"up": {Kind: "mcp", URL: "http://unused.invalid", CredentialSource: "static_env", TokenEnv: "UP_TOKEN"},
	}}, "", broker.StaticEnv{}, nil, "")
	agent := config.AgentDef{Name: "fe", Execution: "fronted", Endpoint: "https://x",
		Tools: []config.ToolGrant{{Resource: "up", Tools: []string{"*"}, Mode: "read-write"}, {Resource: "up", Tools: []string{"echo"}, Mode: "read-write"}}}
	_, _, err := p.Start(context.Background(), testBinding(), agent, func(engine.Event) {})
	if err == nil || !strings.Contains(err.Error(), `resource "up" is granted more than once`) {
		t.Fatalf("Start error = %v, want the restricted-duplicate rejection", err)
	}
}

// TestProxyStartRejectsGrantWithoutScope: a {Resource} grant with no tools
// and no mode is the struct twin of the retired bare id. Start is reachable
// without the registry, so it refuses the grant itself — and it does so
// before the duplicate guard, so a pair of such grants names the real cause
// (no scope), not a duplicate.
func TestProxyStartRejectsGrantWithoutScope(t *testing.T) {
	p := New(config.GatewayConfig{Tools: map[string]config.ToolResource{
		"up": {Kind: "mcp", URL: "http://unused.invalid", CredentialSource: "static_env", TokenEnv: "UP_TOKEN"},
	}}, "", broker.StaticEnv{}, nil, "")
	for name, grants := range map[string][]config.ToolGrant{
		"single":                   {{Resource: "up"}},
		"duplicate":                {{Resource: "up"}, {Resource: "up"}},
		"every-tool then no scope": {{Resource: "up", Tools: []string{"*"}, Mode: "read-write"}, {Resource: "up"}},
	} {
		t.Run(name, func(t *testing.T) {
			agent := config.AgentDef{Name: "fe", Execution: "fronted", Endpoint: "https://x", Tools: grants}
			_, _, err := p.Start(context.Background(), testBinding(), agent, func(engine.Event) {})
			if err == nil || !strings.Contains(err.Error(), `resource "up" grant needs tools and mode: write {resource: "up", tools: ["*"], mode: read-write}`) {
				t.Fatalf("Start error = %v, want the no-scope rejection naming the every-tool shape", err)
			}
			if strings.Contains(err.Error(), "granted more than once") {
				t.Fatalf("the no-scope rejection must come before the duplicate guard, got %v", err)
			}
		})
	}
}

// TestProxyStartAcceptsDuplicateEveryToolGrant: two every-tool read-write
// grants of one resource stay legal — restating the every-tool grant is not
// a semantic conflict. Only a narrower grant among duplicates changes the
// grant's meaning; that shape is rejected by
// TestProxyStartRejectsRestrictedDuplicateGrant.
func TestProxyStartAcceptsDuplicateEveryToolGrant(t *testing.T) {
	const upstreamToken = "up-tok"
	ts, _ := newStubUpstream(t, upstreamToken)
	t.Setenv("UP_TOKEN", upstreamToken)
	res := config.ToolResource{Kind: "mcp", URL: ts.URL, CredentialSource: "static_env", TokenEnv: "UP_TOKEN"}
	p := New(config.GatewayConfig{Tools: map[string]config.ToolResource{"up": res}}, "", broker.StaticEnv{}, nil, "")

	agent := config.AgentDef{Name: "fe", Execution: "fronted", Endpoint: "https://x",
		Tools: []config.ToolGrant{{Resource: "up", Tools: []string{"*"}, Mode: "read-write"}, {Resource: "up", Tools: []string{"*"}, Mode: "read-write"}}}
	proxyURL, runToken, err := p.Start(context.Background(), testBinding(), agent, func(engine.Event) {})
	if err != nil {
		t.Fatalf("Start with two every-tool grants of one resource: %v", err)
	}
	defer p.Stop()

	ctx := context.Background()
	sess, err := stubAgentSession(ctx, proxyURL, runToken)
	if err != nil {
		t.Fatalf("agent session: %v", err)
	}
	defer func() { _ = sess.Close() }()
	if got := mirroredToolNames(ctx, t, sess); !reflect.DeepEqual(got, []string{"echo"}) {
		t.Fatalf("mirrored tools = %v, want [echo] (the resource's one tool)", got)
	}

	_ = sess.Close()
	p.Stop() // Stop must be safe to call more than once.
}

// newAnnotatedUpstream stands up an in-process MCP server exposing one tool
// carrying the given annotations pointer (nil means the server sent none), so
// a test can drive the read-only hint check on both shapes.
func newAnnotatedUpstream(t *testing.T, name string, ann *mcp.ToolAnnotations) *httptest.Server {
	t.Helper()
	server := mcp.NewServer(&mcp.Implementation{Name: "upstream-annotated", Version: "v0.1.0"}, nil)
	mcp.AddTool(server, &mcp.Tool{Name: name, Description: name, Annotations: ann}, func(ctx context.Context, req *mcp.CallToolRequest, args EchoArgs) (*mcp.CallToolResult, any, error) {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: args.Text}}}, nil, nil
	})
	ts := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, nil))
	t.Cleanup(ts.Close)
	return ts
}

// TestProxyStartReadOnlyMirrorsClassifiedTools: `tools: ["*"]` + `mode:
// read-only` mirrors exactly the resource's read_only_tools, not every tool.
func TestProxyStartReadOnlyMirrorsClassifiedTools(t *testing.T) {
	ts := newMultiToolUpstream(t, "up", "echo", "other")
	t.Setenv("UP_TOKEN", "up-tok")
	res := config.ToolResource{Kind: "mcp", URL: ts.URL, CredentialSource: "static_env", TokenEnv: "UP_TOKEN", ReadOnlyTools: []string{"echo"}}
	p := New(config.GatewayConfig{Tools: map[string]config.ToolResource{"up": res}}, "", broker.StaticEnv{}, nil, "")
	agent := config.AgentDef{Name: "fe", Tools: []config.ToolGrant{{Resource: "up", Tools: []string{"*"}, Mode: "read-only"}}}
	proxyURL, runToken, err := p.Start(context.Background(), testBinding(), agent, func(engine.Event) {})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Stop()
	ctx := context.Background()
	sess, err := stubAgentSession(ctx, proxyURL, runToken)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sess.Close() }()
	if got := mirroredToolNames(ctx, t, sess); !reflect.DeepEqual(got, []string{"echo"}) {
		t.Fatalf("mirrored = %v, want [echo]", got)
	}
}

// TestProxyStartEveryToolMirrorsEveryTool: `tools: ["*"]` + `mode:
// read-write` is the every-tool grant — read_only_tools on the resource does
// not narrow it.
func TestProxyStartEveryToolMirrorsEveryTool(t *testing.T) {
	ts := newMultiToolUpstream(t, "up", "echo", "other")
	t.Setenv("UP_TOKEN", "up-tok")
	res := config.ToolResource{Kind: "mcp", URL: ts.URL, CredentialSource: "static_env", TokenEnv: "UP_TOKEN", ReadOnlyTools: []string{"echo"}}
	p := New(config.GatewayConfig{Tools: map[string]config.ToolResource{"up": res}}, "", broker.StaticEnv{}, nil, "")
	agent := config.AgentDef{Name: "fe", Tools: []config.ToolGrant{{Resource: "up", Tools: []string{"*"}, Mode: "read-write"}}}
	proxyURL, runToken, err := p.Start(context.Background(), testBinding(), agent, func(engine.Event) {})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Stop()
	ctx := context.Background()
	sess, err := stubAgentSession(ctx, proxyURL, runToken)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sess.Close() }()
	if got := mirroredToolNames(ctx, t, sess); !reflect.DeepEqual(got, []string{"echo", "other"}) {
		t.Fatalf("mirrored = %v, want [echo other]", got)
	}
}

// TestProxyStartReadOnlySkipsAbsentAndWarns: a classified name the upstream
// no longer exposes is a partial miss, not a failure — it is warned and
// skipped, and the rest of the intersection still mirrors.
func TestProxyStartReadOnlySkipsAbsentAndWarns(t *testing.T) {
	ts := newMultiToolUpstream(t, "up", "echo")
	t.Setenv("UP_TOKEN", "up-tok")
	var buf bytes.Buffer
	logger := obs.New(&buf, slog.LevelWarn, obs.FormatText)
	res := config.ToolResource{Kind: "mcp", URL: ts.URL, CredentialSource: "static_env", TokenEnv: "UP_TOKEN", ReadOnlyTools: []string{"echo", "gone"}}
	p := New(config.GatewayConfig{Tools: map[string]config.ToolResource{"up": res}}, "", broker.StaticEnv{}, logger, "")
	agent := config.AgentDef{Name: "fe", Tools: []config.ToolGrant{{Resource: "up", Tools: []string{"*"}, Mode: "read-only"}}}
	proxyURL, runToken, err := p.Start(context.Background(), testBinding(), agent, func(engine.Event) {})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Stop()
	if !strings.Contains(buf.String(), "read-only tool absent upstream") || !strings.Contains(buf.String(), "tool=gone") {
		t.Fatalf("log missing the partial-absence warn:\n%s", buf.String())
	}
	ctx := context.Background()
	sess, err := stubAgentSession(ctx, proxyURL, runToken)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sess.Close() }()
	if got := mirroredToolNames(ctx, t, sess); !reflect.DeepEqual(got, []string{"echo"}) {
		t.Fatalf("mirrored = %v, want [echo]", got)
	}
}

// TestProxyStartReadOnlyEmptyIntersectionFails: a read-only grant that would
// mirror nothing fails the step loudly rather than handing the agent an empty
// tool list it can never report.
func TestProxyStartReadOnlyEmptyIntersectionFails(t *testing.T) {
	ts := newMultiToolUpstream(t, "up", "other")
	t.Setenv("UP_TOKEN", "up-tok")
	res := config.ToolResource{Kind: "mcp", URL: ts.URL, CredentialSource: "static_env", TokenEnv: "UP_TOKEN", ReadOnlyTools: []string{"echo"}}
	p := New(config.GatewayConfig{Tools: map[string]config.ToolResource{"up": res}}, "", broker.StaticEnv{}, nil, "")
	agent := config.AgentDef{Name: "fe", Tools: []config.ToolGrant{{Resource: "up", Tools: []string{"*"}, Mode: "read-only"}}}
	_, _, err := p.Start(context.Background(), testBinding(), agent, func(engine.Event) {})
	// Stop unconditionally: a regression that lets Start succeed here leaves
	// an upstream session open, which would block the stub server's cleanup
	// instead of reporting the failure.
	defer p.Stop()
	if err == nil || !strings.Contains(err.Error(), "matches no exposed tool") {
		t.Fatalf("Start error = %v, want empty-intersection failure", err)
	}
}

// TestProxyStartRejectsMutatingToolUnderReadOnly: `tools` + `mode: read-only`
// is a narrowing of read_only_tools, so a name outside that list is refused
// before any upstream is contacted.
func TestProxyStartRejectsMutatingToolUnderReadOnly(t *testing.T) {
	p := New(config.GatewayConfig{Tools: map[string]config.ToolResource{
		"up": {Kind: "mcp", URL: "http://unused.invalid", CredentialSource: "static_env", TokenEnv: "UP_TOKEN", ReadOnlyTools: []string{"echo"}},
	}}, "", broker.StaticEnv{}, nil, "")
	agent := config.AgentDef{Name: "fe", Tools: []config.ToolGrant{{Resource: "up", Tools: []string{"other"}, Mode: "read-only"}}}
	_, _, err := p.Start(context.Background(), testBinding(), agent, func(engine.Event) {})
	if err == nil || !strings.Contains(err.Error(), "not classified read-only") {
		t.Fatalf("Start error = %v, want classification rejection", err)
	}
}

// TestProxyStartReadOnlyNarrowedMirrorsSubset: `tools` + `mode: read-only`
// mirrors exactly the listed tools (a subset of read_only_tools), not the whole
// classification — proving the narrowed form's effective set is Tools.
func TestProxyStartReadOnlyNarrowedMirrorsSubset(t *testing.T) {
	ts := newMultiToolUpstream(t, "up", "echo", "other")
	t.Setenv("UP_TOKEN", "up-tok")
	res := config.ToolResource{Kind: "mcp", URL: ts.URL, CredentialSource: "static_env", TokenEnv: "UP_TOKEN", ReadOnlyTools: []string{"echo", "other"}}
	p := New(config.GatewayConfig{Tools: map[string]config.ToolResource{"up": res}}, "", broker.StaticEnv{}, nil, "")
	agent := config.AgentDef{Name: "fe", Tools: []config.ToolGrant{{Resource: "up", Tools: []string{"echo"}, Mode: "read-only"}}}
	proxyURL, runToken, err := p.Start(context.Background(), testBinding(), agent, func(engine.Event) {})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Stop()
	ctx := context.Background()
	sess, err := stubAgentSession(ctx, proxyURL, runToken)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sess.Close() }()
	if got := mirroredToolNames(ctx, t, sess); !reflect.DeepEqual(got, []string{"echo"}) {
		t.Fatalf("mirrored = %v, want [echo] (narrowed subset of read_only_tools)", got)
	}
}

// TestProxyStartRejectsNamedReadOnlyDuplicateGrant: a named grant alongside a
// read-only grant of the same resource is a duplicate conflict at Start too, so
// the F1 anti-widening guarantee holds even for a Go-built def with no registry.
func TestProxyStartRejectsNamedReadOnlyDuplicateGrant(t *testing.T) {
	p := New(config.GatewayConfig{Tools: map[string]config.ToolResource{
		"up": {Kind: "mcp", URL: "http://unused.invalid", CredentialSource: "static_env", TokenEnv: "UP_TOKEN", ReadOnlyTools: []string{"echo"}},
	}}, "", broker.StaticEnv{}, nil, "")
	agent := config.AgentDef{Name: "fe", Tools: []config.ToolGrant{
		{Resource: "up", Tools: []string{"echo"}, Mode: "read-write"},
		{Resource: "up", Tools: []string{"*"}, Mode: "read-only"},
	}}
	_, _, err := p.Start(context.Background(), testBinding(), agent, func(engine.Event) {})
	if err == nil || !strings.Contains(err.Error(), "granted more than once") {
		t.Fatalf("Start error = %v, want duplicate-grant rejection", err)
	}
}

// TestProxyStartRejectsRetiredModeAll: mode: all is retired at Start too —
// with or without a tools list — naming its replacement, so a Go-built def
// that still says it is never read as every-tool (or as anything).
func TestProxyStartRejectsRetiredModeAll(t *testing.T) {
	p := New(config.GatewayConfig{Tools: map[string]config.ToolResource{
		"up": {Kind: "mcp", URL: "http://unused.invalid", CredentialSource: "static_env", TokenEnv: "UP_TOKEN"},
	}}, "", broker.StaticEnv{}, nil, "")
	for name, grant := range map[string]config.ToolGrant{
		"mode all alone":      {Resource: "up", Mode: "all"},
		"mode all with tools": {Resource: "up", Mode: "all", Tools: []string{"echo"}},
		"mode all with star":  {Resource: "up", Mode: "all", Tools: []string{"*"}},
	} {
		t.Run(name, func(t *testing.T) {
			agent := config.AgentDef{Name: "fe", Tools: []config.ToolGrant{grant}}
			_, _, err := p.Start(context.Background(), testBinding(), agent, func(engine.Event) {})
			if err == nil || !strings.Contains(err.Error(), "mode: all is retired") || !strings.Contains(err.Error(), `tools: ["*"], mode: read-write`) {
				t.Fatalf("Start error = %v, want the mode: all retirement naming its replacement", err)
			}
		})
	}
}

// TestProxyStartRejectsGrantShapes: the Start twins of the parse/Validate
// shape rules. Start is reachable without the registry, so each malformed
// shape is refused here by name — and before the duplicate guard and the
// effective-set block, which therefore only ever see a well-formed grant.
func TestProxyStartRejectsGrantShapes(t *testing.T) {
	p := New(config.GatewayConfig{Tools: map[string]config.ToolResource{
		"up": {Kind: "mcp", URL: "http://unused.invalid", CredentialSource: "static_env", TokenEnv: "UP_TOKEN", ReadOnlyTools: []string{"echo"}},
	}}, "", broker.StaticEnv{}, nil, "")
	cases := map[string]struct {
		grant config.ToolGrant
		want  string
	}{
		"no tools with a mode":           {config.ToolGrant{Resource: "up", Mode: "read-write"}, `resource "up" grant has no tools`},
		"empty tools with a mode":        {config.ToolGrant{Resource: "up", Tools: []string{}, Mode: "read-only"}, `resource "up" grant has no tools`},
		"star not alone":                 {config.ToolGrant{Resource: "up", Tools: []string{"*", "echo"}, Mode: "read-write"}, `"*" must be the only entry`},
		"named, no mode":                 {config.ToolGrant{Resource: "up", Tools: []string{"echo"}}, `resource "up" grant has no mode`},
		"star, no mode never every-tool": {config.ToolGrant{Resource: "up", Tools: []string{"*"}}, `resource "up" grant has no mode`},
		"bad mode":                       {config.ToolGrant{Resource: "up", Tools: []string{"*"}, Mode: "write"}, `resource "up" grant has mode "write" (want read-only or read-write)`},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			agent := config.AgentDef{Name: "fe", Tools: []config.ToolGrant{tc.grant}}
			_, _, err := p.Start(context.Background(), testBinding(), agent, func(engine.Event) {})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Start error = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

// TestProxyStartEffectiveSetByShape is the correctness anchor for the shape
// change: the effective tool set of each cell of the 2×2 (breadth ×
// read/write) is exactly what the old spellings resolved to. The upstream
// exposes echo and other; the operator classifies echo read-only.
func TestProxyStartEffectiveSetByShape(t *testing.T) {
	ts := newMultiToolUpstream(t, "up", "echo", "other")
	t.Setenv("UP_TOKEN", "up-tok")
	res := config.ToolResource{Kind: "mcp", URL: ts.URL, CredentialSource: "static_env", TokenEnv: "UP_TOKEN", ReadOnlyTools: []string{"echo"}}
	cases := []struct {
		name  string
		grant config.ToolGrant
		want  []string
	}{
		{"every tool, read-write (was mode: all)", config.ToolGrant{Resource: "up", Tools: []string{"*"}, Mode: "read-write"}, []string{"echo", "other"}},
		{"every read-only tool (was bare mode: read-only)", config.ToolGrant{Resource: "up", Tools: []string{"*"}, Mode: "read-only"}, []string{"echo"}},
		{"named, read-write (was tools with no mode)", config.ToolGrant{Resource: "up", Tools: []string{"other"}, Mode: "read-write"}, []string{"other"}},
		{"named, read-only (unchanged)", config.ToolGrant{Resource: "up", Tools: []string{"echo"}, Mode: "read-only"}, []string{"echo"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := New(config.GatewayConfig{Tools: map[string]config.ToolResource{"up": res}}, "", broker.StaticEnv{}, nil, "")
			agent := config.AgentDef{Name: "fe", Tools: []config.ToolGrant{tc.grant}}
			proxyURL, runToken, err := p.Start(context.Background(), testBinding(), agent, func(engine.Event) {})
			if err != nil {
				t.Fatalf("Start: %v", err)
			}
			defer p.Stop()
			ctx := context.Background()
			sess, err := stubAgentSession(ctx, proxyURL, runToken)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = sess.Close() }()
			if got := mirroredToolNames(ctx, t, sess); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("mirrored = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestProxyStartRejectsReadOnlyDuplicateGrant: a read-only grant alongside an
// every-tool read-write one changes what the agent may see, so it is the same
// duplicate conflict a named grant is — merge order must never decide it.
func TestProxyStartRejectsReadOnlyDuplicateGrant(t *testing.T) {
	p := New(config.GatewayConfig{Tools: map[string]config.ToolResource{
		"up": {Kind: "mcp", URL: "http://unused.invalid", CredentialSource: "static_env", TokenEnv: "UP_TOKEN", ReadOnlyTools: []string{"echo"}},
	}}, "", broker.StaticEnv{}, nil, "")
	agent := config.AgentDef{Name: "fe", Tools: []config.ToolGrant{{Resource: "up", Tools: []string{"*"}, Mode: "read-write"}, {Resource: "up", Tools: []string{"*"}, Mode: "read-only"}}}
	_, _, err := p.Start(context.Background(), testBinding(), agent, func(engine.Event) {})
	if err == nil || !strings.Contains(err.Error(), `resource "up" is granted more than once`) {
		t.Fatalf("Start error = %v, want duplicate rejection", err)
	}
}

// TestProxyStartReadOnlyHintWarnsOnlyWhenAnnotated: the upstream's own
// readOnlyHint is a hint, never a gate — it can only warn that the operator's
// classification disagrees with what the tool says about itself, and only
// when the server actually sent annotations. Either way the tool mirrors.
func TestProxyStartReadOnlyHintWarnsOnlyWhenAnnotated(t *testing.T) {
	cases := []struct {
		name     string
		ann      *mcp.ToolAnnotations
		wantWarn bool
	}{
		{"no annotations sent", nil, false},
		{"annotated as mutating", &mcp.ToolAnnotations{ReadOnlyHint: false}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ts := newAnnotatedUpstream(t, "echo", tc.ann)
			t.Setenv("UP_TOKEN", "up-tok")
			var buf bytes.Buffer
			logger := obs.New(&buf, slog.LevelWarn, obs.FormatText)
			res := config.ToolResource{Kind: "mcp", URL: ts.URL, CredentialSource: "static_env", TokenEnv: "UP_TOKEN", ReadOnlyTools: []string{"echo"}}
			p := New(config.GatewayConfig{Tools: map[string]config.ToolResource{"up": res}}, "", broker.StaticEnv{}, logger, "")
			agent := config.AgentDef{Name: "fe", Tools: []config.ToolGrant{{Resource: "up", Tools: []string{"*"}, Mode: "read-only"}}}
			proxyURL, runToken, err := p.Start(context.Background(), testBinding(), agent, func(engine.Event) {})
			if err != nil {
				t.Fatal(err)
			}
			defer p.Stop()
			if got := strings.Contains(buf.String(), "reports itself mutating"); got != tc.wantWarn {
				t.Fatalf("hint warn present = %v, want %v:\n%s", got, tc.wantWarn, buf.String())
			}
			ctx := context.Background()
			sess, err := stubAgentSession(ctx, proxyURL, runToken)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = sess.Close() }()
			if got := mirroredToolNames(ctx, t, sess); !reflect.DeepEqual(got, []string{"echo"}) {
				t.Fatalf("mirrored = %v, want [echo]", got)
			}
		})
	}
}

// TestProxyForwardDeniesToolOffAllowlist exercises forward's per-tool
// defense-in-depth gate directly: a resource that IS granted, for a tool
// name the grant does not list, is denied at call time with a refused event.
func TestProxyForwardDeniesToolOffAllowlist(t *testing.T) {
	tools := map[string]config.ToolResource{
		"github": {Kind: "mcp", URL: "http://unused.invalid", CredentialSource: "static_env", TokenEnv: "GITHUB_TOKEN"},
	}
	p := New(config.GatewayConfig{Tools: tools}, "", broker.StaticEnv{}, nil, "")

	var events []engine.Event
	appendEvent := func(e engine.Event) { events = append(events, e) }

	bind := testBinding()
	agent := testAgentDef("github")
	allow := allowedTools{"github": {"echo": {}}} // "other" deliberately absent

	handler := p.forward(context.Background(), bind, agent, "github", allow, nil, appendEvent, obs.Discard())
	req := &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Name: "other", Arguments: json.RawMessage(`{"text":"x"}`)}}

	result, err := handler(context.Background(), req)
	if err != nil {
		t.Fatalf("forward: unexpected transport error %v", err)
	}
	if result == nil || !result.IsError {
		t.Fatalf("expected a deny IsError result for an off-allowlist tool, got %+v", result)
	}
	if len(events) != 1 || events[0].Type != "tool_call" || events[0].Status != "refused" || events[0].Tool != "other" {
		t.Fatalf("expected exactly one refused tool_call for other, got %+v", events)
	}
	if !strings.Contains(events[0].Reason, "not allowlisted") {
		t.Fatalf("Reason = %q, want the allowlist denial", events[0].Reason)
	}
}

func execPost(t *testing.T, base, path, runToken, body string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, base+path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+runToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("exec post: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestExecEndpointRejectsBadRunToken(t *testing.T) {
	base, _, _ := startAgentProxy(t, config.AgentDef{Name: "builder", Execution: "fronted", Endpoint: "https://x/run"}, &eventRecorder{})
	req, _ := http.NewRequest(http.MethodPost, base+"exec/run", strings.NewReader(`{"command":["go"]}`))
	req.Header.Set("Authorization", "Bearer wrong")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != 401 {
		t.Fatalf("bad token exec code=%d, want 401", resp.StatusCode)
	}
}

func TestExecAndToolCallRecordInCallOrder(t *testing.T) {
	const upstreamToken = "up-tok"
	ts, _ := newStubUpstream(t, upstreamToken)
	defer ts.Close()
	t.Setenv("UP_TOKEN", upstreamToken)
	stub := newRefexecStub(t, echoRefexec)

	res := config.ToolResource{Kind: "mcp", URL: ts.URL, CredentialSource: "static_env", TokenEnv: "UP_TOKEN"}
	p := New(config.GatewayConfig{Tools: map[string]config.ToolResource{"up": res}}, "", broker.StaticEnv{}, nil, "")
	agent := config.AgentDef{
		Name: "builder", Execution: "fronted", Endpoint: "https://x/run",
		Tools: []config.ToolGrant{{Resource: "up", Tools: []string{"*"}, Mode: "read-write"}},
		Exec:  config.ExecConfig{Runtime: "refexec", URL: stub.url, Timeout: 5 * time.Second, Allow: []config.ExecEntry{{Exe: "go"}}},
	}
	var mu sync.Mutex
	var ev []engine.Event
	base, token, err := p.Start(context.Background(), testBinding(), agent, func(e engine.Event) {
		mu.Lock()
		ev = append(ev, e)
		mu.Unlock()
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer p.Stop()

	if code, body := execPost(t, base, "exec/run", token, `{"command":["go","test"]}`); code != 200 {
		t.Fatalf("first run: code=%d body=%s", code, body)
	}
	ctx := context.Background()
	sess, err := stubAgentSession(ctx, base, token)
	if err != nil {
		t.Fatalf("agent session: %v", err)
	}
	defer func() { _ = sess.Close() }()
	if _, err := sess.CallTool(ctx, &mcp.CallToolParams{Name: "echo", Arguments: map[string]any{"text": "hi"}}); err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	if code, body := execPost(t, base, "exec/run", token, `{"command":["go","build"]}`); code != 200 {
		t.Fatalf("second run: code=%d body=%s", code, body)
	}

	mu.Lock()
	defer mu.Unlock()
	var kinds []string
	for _, e := range ev {
		if e.Type == "exec" || e.Type == "tool_call" {
			kinds = append(kinds, e.Type)
		}
	}
	want := []string{"exec", "tool_call", "exec"}
	if !reflect.DeepEqual(kinds, want) {
		t.Fatalf("event order = %v, want %v", kinds, want)
	}
}

// modelUpstream is a stub OpenAI-compatible provider. It records the request
// the proxy forwarded and answers in one of a few modes.
type modelUpstream struct {
	mu       sync.Mutex
	calls    int
	auth     string
	model    string
	body     []byte
	headers  http.Header
	mode     string
	path     string
	rawQuery string
}

func (u *modelUpstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	var req map[string]any
	_ = json.Unmarshal(body, &req)
	model, _ := req["model"].(string)
	u.mu.Lock()
	u.calls++
	u.auth = r.Header.Get("Authorization")
	u.model = model
	u.body = body
	u.headers = r.Header.Clone()
	u.path = r.URL.Path
	u.rawQuery = r.URL.RawQuery
	mode := u.mode
	u.mu.Unlock()

	switch mode {
	case "429":
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"error":{"message":"SECRET-UPSTREAM-BODY budget exceeded"}}`))
	case "stream":
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n"))
	case "huge":
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(make([]byte, (10<<20)+1))
	case "gzip":
		// Simulates an upstream that compresses its response regardless of
		// what the forwarded request asked for — this stub always gzips, so
		// the test only passes if the PROXY negotiates decoding correctly
		// (by not forwarding the agent's own Accept-Encoding header), not
		// because the stub happened to leave the body uncompressed.
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Encoding", "gzip")
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		_, _ = gz.Write([]byte(`{"choices":[{"message":{"content":"ok"}}],"usage":{"prompt_tokens":7,"completion_tokens":3}}`))
		_ = gz.Close()
		_, _ = w.Write(buf.Bytes())
	case "hang":
		<-r.Context().Done()
	case "500":
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"SECRET-UPSTREAM-BODY"}`))
	case "truncate":
		// Promise 100 body bytes, send 10, then cut the connection so the
		// proxy's read of the body fails.
		conn, buf, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		_, _ = buf.WriteString("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n0123456789")
		_ = buf.Flush()
		_ = conn.Close()
	case "embed":
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"object":"list","data":[{"object":"embedding","index":0,"embedding":[0.1,0.2,0.3]}],"model":"text-embedding-3-small","usage":{"prompt_tokens":8,"total_tokens":8}}`))
	case "embed-ct":
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"object":"list","data":[{"object":"embedding","index":0,"embedding":[0.1,0.2,0.3]}],"model":"text-embedding-3-small","usage":{"prompt_tokens":8,"completion_tokens":0,"total_tokens":8}}`))
	case "embed-big":
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(paddedEmbedBody(maxChatResponse + 1))
	case "embed-huge":
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(paddedEmbedBody(maxEmbeddingsResponse + 1))
	case "embed-gzip":
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Encoding", "gzip")
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		_, _ = gz.Write([]byte(embedBody))
		_ = gz.Close()
		_, _ = w.Write(buf.Bytes())
	case "embed-nousage":
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"object":"list","data":[{"object":"embedding","index":0,"embedding":[0.1,0.2,0.3]}],"model":"text-embedding-3-small"}`))
	default:
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"ok"}}],"usage":{"prompt_tokens":12,"completion_tokens":0}}`))
	}
}

const embedBody = `{"object":"list","data":[{"object":"embedding","index":0,"embedding":[0.1,0.2,0.3]}],"model":"text-embedding-3-small","usage":{"prompt_tokens":8,"total_tokens":8}}`

// paddedEmbedBody is a valid embeddings answer of exactly n bytes.
func paddedEmbedBody(n int) []byte {
	const head = `{"pad":"`
	const tail = `","usage":{"prompt_tokens":8,"total_tokens":8}}`
	return []byte(head + strings.Repeat("x", n-len(head)-len(tail)) + tail)
}

func (u *modelUpstream) snapshot() (calls int, auth, model string, body []byte, headers http.Header) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.calls, u.auth, u.model, append([]byte(nil), u.body...), u.headers.Clone()
}

func (u *modelUpstream) target() (path, rawQuery string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.path, u.rawQuery
}

func startModelGateway(t *testing.T, up *modelUpstream, agent config.AgentDef, keyRoot string) (*Gateway, string, string, *[]engine.Event) {
	t.Helper()
	ts := httptest.NewServer(up)
	t.Cleanup(ts.Close)
	gw := config.GatewayConfig{
		Models: map[string]config.ModelRoute{
			"planner-model": {Endpoint: ts.URL, Model: "gpt-4o", APIKeyEnv: "MODEL_KEY"},
		},
	}
	p := New(gw, keyRoot, broker.StaticEnv{}, nil, "")
	var mu sync.Mutex
	var events []engine.Event
	base, token, err := p.Start(context.Background(), testBinding(), agent, func(e engine.Event) {
		mu.Lock()
		events = append(events, e)
		mu.Unlock()
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { p.Stop() })
	return p, base, token, &events
}

func postModel(t *testing.T, base, token, body string, extra http.Header) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, base+"v1/chat/completions", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	for k, vs := range extra {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestModelProxyInjectsKeyRewritesModelAndStripsPassthrough(t *testing.T) {
	const marker = "DISTINCTIVE-PROMPT-MARKER-9f3a"
	t.Setenv("MODEL_KEY", "sk-provider")
	up := &modelUpstream{}
	agent := config.AgentDef{Name: "planner", Execution: "fronted", Endpoint: "https://x", Model: "planner-model"}
	_, base, token, events := startModelGateway(t, up, agent, t.TempDir())

	extra := http.Header{}
	extra.Set("X-Agenthof-Foo", "leak")
	extra.Set("Cookie", "session=secret")
	resp := postModel(t, base, token, `{"model":"planner-model","messages":[{"role":"user","content":"`+marker+`"}]}`, extra)
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}

	calls, auth, model, body, hdr := up.snapshot()
	if calls != 1 {
		t.Fatalf("upstream calls = %d", calls)
	}
	if auth != "Bearer sk-provider" || strings.Contains(auth, token) {
		t.Fatalf("upstream auth = %q, want the provider key and not the run token", auth)
	}
	if model != "gpt-4o" {
		t.Fatalf("forwarded model = %q", model)
	}
	if strings.Contains(string(body), "include_usage") || strings.Contains(string(body), "stream_options") {
		t.Fatalf("proxy injected stream_options: %s", body)
	}
	for k := range hdr {
		if strings.HasPrefix(k, "X-Agenthof-") {
			t.Fatalf("upstream saw %s", k)
		}
	}
	if hdr.Get("Cookie") != "" {
		t.Fatalf("upstream saw Cookie: %q", hdr.Get("Cookie"))
	}

	if len(*events) != 1 {
		t.Fatalf("events = %+v", *events)
	}
	ev := (*events)[0]
	if ev.Type != "model_call" || ev.Model != "planner-model" || ev.Status != "succeeded" {
		t.Fatalf("event = %+v", ev)
	}
	if ev.PromptTokens == nil || *ev.PromptTokens != 12 || ev.CompletionTokens == nil || *ev.CompletionTokens != 0 {
		t.Fatalf("usage = %v %v", ev.PromptTokens, ev.CompletionTokens)
	}
	raw, _ := json.Marshal(*events)
	if strings.Contains(string(raw), marker) {
		t.Fatalf("prompt leaked into the ledger: %s", raw)
	}
}

func TestModelProxyRefusesUndeclaredModel(t *testing.T) {
	t.Setenv("MODEL_KEY", "sk-provider")
	up := &modelUpstream{}
	agent := config.AgentDef{Name: "planner", Execution: "fronted", Endpoint: "https://x", Model: "planner-model"}
	_, base, token, events := startModelGateway(t, up, agent, t.TempDir())

	resp := postModel(t, base, token, `{"model":"other","messages":[]}`, nil)
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
	if calls, _, _, _, _ := up.snapshot(); calls != 0 {
		t.Fatalf("upstream was called %d times", calls)
	}
	if len(*events) != 1 || (*events)[0].Status != "refused" || (*events)[0].Model != "other" {
		t.Fatalf("events = %+v", *events)
	}
}

func TestModelProxyBudgetRefusalDoesNotEchoBody(t *testing.T) {
	t.Setenv("MODEL_KEY", "sk-provider")
	up := &modelUpstream{mode: "429"}
	agent := config.AgentDef{Name: "planner", Execution: "fronted", Endpoint: "https://x", Model: "planner-model"}
	_, base, token, events := startModelGateway(t, up, agent, t.TempDir())

	resp := postModel(t, base, token, `{"model":"planner-model","messages":[]}`, nil)
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429 relayed", resp.StatusCode)
	}
	if len(*events) != 1 || (*events)[0].Status != "refused" || (*events)[0].Reason != "budget" {
		t.Fatalf("events = %+v", *events)
	}
	raw, _ := json.Marshal(*events)
	if strings.Contains(string(raw), "SECRET-UPSTREAM-BODY") {
		t.Fatalf("upstream body leaked into the ledger: %s", raw)
	}
}

func TestModelProxyRelaysStreamWithoutUsage(t *testing.T) {
	t.Setenv("MODEL_KEY", "sk-provider")
	up := &modelUpstream{mode: "stream"}
	agent := config.AgentDef{Name: "planner", Execution: "fronted", Endpoint: "https://x", Model: "planner-model"}
	_, base, token, events := startModelGateway(t, up, agent, t.TempDir())

	resp := postModel(t, base, token, `{"model":"planner-model","stream":true,"messages":[{"role":"user","content":"DISTINCTIVE-PROMPT-MARKER-9f3a"}]}`, nil)
	defer func() { _ = resp.Body.Close() }()
	got, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(got), `"content":"hi"`) {
		t.Fatalf("status %d body %s", resp.StatusCode, got)
	}
	if len(*events) != 1 || (*events)[0].Status != "started" || (*events)[0].PromptTokens != nil || (*events)[0].CompletionTokens != nil {
		t.Fatalf("events = %+v", *events)
	}
	raw, _ := json.Marshal(*events)
	if strings.Contains(string(raw), "DISTINCTIVE-PROMPT-MARKER-9f3a") {
		t.Fatalf("prompt leaked: %s", raw)
	}
}

func TestModelProxyPrefersProvisionedRoleKey(t *testing.T) {
	t.Setenv("MODEL_KEY", "sk-provider")
	root := t.TempDir()
	dir := filepath.Join(root, ".agenthof", "keys")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "se.key"), []byte("sk-role\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	up := &modelUpstream{}
	agent := config.AgentDef{Name: "planner", Execution: "fronted", Endpoint: "https://x", Model: "planner-model"}
	_, base, token, _ := startModelGateway(t, up, agent, root)

	resp := postModel(t, base, token, `{"model":"planner-model","messages":[]}`, nil)
	defer func() { _ = resp.Body.Close() }()
	if _, auth, _, _, _ := up.snapshot(); auth != "Bearer sk-role" {
		t.Fatalf("upstream auth = %q, want the provisioned role key", auth)
	}
}

func TestModelProxyOversizedResponseFails(t *testing.T) {
	t.Setenv("MODEL_KEY", "sk-provider")
	up := &modelUpstream{mode: "huge"}
	agent := config.AgentDef{Name: "planner", Execution: "fronted", Endpoint: "https://x", Model: "planner-model"}
	_, base, token, events := startModelGateway(t, up, agent, t.TempDir())

	resp := postModel(t, base, token, `{"model":"planner-model","messages":[]}`, nil)
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", resp.StatusCode)
	}
	if len(*events) != 1 || (*events)[0].Status != "failed" || (*events)[0].Reason != "upstream response too large" {
		t.Fatalf("events = %+v", *events)
	}
}

// TestModelProxyUpstreamUnreachableRecordsFailedEvent exercises the
// transport-failure path (connection refused): ModifyResponse never runs
// because RoundTrip itself errors, so only ErrorHandler sees the call. Before
// the fix, this path recorded nothing — an action with no ledger line. It
// must record exactly one failed model_call and still answer the agent 502.
// The Reason is a generic "didn't complete" string rather than something
// specific to "unreachable", because ErrorHandler also fires for a
// response-copy failure (the agent disconnecting mid-stream) where the
// upstream was reachable and did answer — the same fixed reason has to be
// honest for both.
func TestModelProxyUpstreamUnreachableRecordsFailedEvent(t *testing.T) {
	t.Setenv("MODEL_KEY", "sk-provider")

	// A server that is immediately closed: its address no longer accepts
	// connections, so RoundTrip fails with "connection refused" — the same
	// shape as a real unreachable upstream (DNS failure, timeout, etc).
	closed := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	closedURL := closed.URL
	closed.Close()

	agent := config.AgentDef{Name: "planner", Execution: "fronted", Endpoint: "https://x", Model: "planner-model"}
	gw := config.GatewayConfig{
		Models: map[string]config.ModelRoute{
			"planner-model": {Endpoint: closedURL, Model: "gpt-4o", APIKeyEnv: "MODEL_KEY"},
		},
	}
	p := New(gw, t.TempDir(), broker.StaticEnv{}, nil, "")

	var mu sync.Mutex
	var events []engine.Event
	base, token, err := p.Start(context.Background(), testBinding(), agent, func(e engine.Event) {
		mu.Lock()
		events = append(events, e)
		mu.Unlock()
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer p.Stop()

	resp := postModel(t, base, token, `{"model":"planner-model","messages":[]}`, nil)
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", resp.StatusCode)
	}

	mu.Lock()
	defer mu.Unlock()
	var failed []engine.Event
	for _, e := range events {
		if e.Type == "model_call" && e.Status == "failed" {
			failed = append(failed, e)
		}
	}
	if len(failed) != 1 {
		t.Fatalf("failed model_call events = %d, want exactly 1: %+v", len(failed), events)
	}
	if failed[0].Reason != "model call did not complete" {
		t.Fatalf("Reason = %q, want %q", failed[0].Reason, "model call did not complete")
	}
}

// TestModelProxyDecodesGzippedUpstreamResponse guards against the
// Accept-Encoding passthrough bug: forwarding the agent's own
// "Accept-Encoding: gzip" (set automatically by Go's default HTTP client) to
// the upstream defeats http.Transport's transparent decompression, so
// ModifyResponse would read raw gzip bytes and parseUsage would silently
// fail. It must see the decoded usage counts.
func TestModelProxyDecodesGzippedUpstreamResponse(t *testing.T) {
	t.Setenv("MODEL_KEY", "sk-provider")
	up := &modelUpstream{mode: "gzip"}
	agent := config.AgentDef{Name: "planner", Execution: "fronted", Endpoint: "https://x", Model: "planner-model"}
	_, base, token, events := startModelGateway(t, up, agent, t.TempDir())

	// postModel uses http.DefaultClient, whose Transport automatically sends
	// "Accept-Encoding: gzip" on the wire when the request doesn't already
	// set one — exactly the header the agent's own client would send, which
	// this test relies on the proxy stripping before forwarding upstream.
	resp := postModel(t, base, token, `{"model":"planner-model","messages":[]}`, nil)
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}

	if len(*events) != 1 {
		t.Fatalf("events = %+v", *events)
	}
	ev := (*events)[0]
	if ev.Status != "succeeded" {
		t.Fatalf("status = %q, want succeeded", ev.Status)
	}
	if ev.PromptTokens == nil || *ev.PromptTokens != 7 || ev.CompletionTokens == nil || *ev.CompletionTokens != 3 {
		t.Fatalf("usage = %v %v, want 7 3 (proves the gzip body was decoded before parseUsage)", ev.PromptTokens, ev.CompletionTokens)
	}
}

// TestModelProxyPreservesRequestNumberPrecision guards against the
// map[string]any round-trip losing integer precision above 2^53: a seed (or
// any other numeric field) larger than that must survive the model-field
// rewrite byte-for-byte.
func TestModelProxyPreservesRequestNumberPrecision(t *testing.T) {
	t.Setenv("MODEL_KEY", "sk-provider")
	up := &modelUpstream{}
	agent := config.AgentDef{Name: "planner", Execution: "fronted", Endpoint: "https://x", Model: "planner-model"}
	_, base, token, _ := startModelGateway(t, up, agent, t.TempDir())

	const seedLiteral = `9007199254740993` // 2^53 + 1: not exactly representable as float64
	resp := postModel(t, base, token, `{"model":"planner-model","seed":`+seedLiteral+`,"messages":[]}`, nil)
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}

	_, _, _, body, _ := up.snapshot()
	if !strings.Contains(string(body), `"seed":`+seedLiteral) {
		t.Fatalf("forwarded body lost seed precision: %s", body)
	}
}

func TestModelProxyStopWaitsForInFlightAppend(t *testing.T) {
	t.Setenv("MODEL_KEY", "sk-provider")
	up := &modelUpstream{}
	ts := httptest.NewServer(up)
	defer ts.Close()
	p := New(config.GatewayConfig{
		Models: map[string]config.ModelRoute{
			"planner-model": {Endpoint: ts.URL, Model: "gpt-4o", APIKeyEnv: "MODEL_KEY"},
		},
	}, t.TempDir(), broker.StaticEnv{}, nil, "")
	agent := config.AgentDef{Name: "planner", Execution: "fronted", Endpoint: "https://x", Model: "planner-model"}

	entered := make(chan struct{})
	release := make(chan struct{})
	base, token, err := p.Start(context.Background(), testBinding(), agent, func(engine.Event) {
		select {
		case <-entered:
		default:
			close(entered)
		}
		<-release
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}

	callDone := make(chan struct{})
	go func() {
		defer close(callDone)
		req, err := http.NewRequest(http.MethodPost, base+"v1/chat/completions", strings.NewReader(`{"model":"planner-model","messages":[]}`))
		if err != nil {
			return
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			_ = resp.Body.Close()
		}
	}()

	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("model_call append never started")
	}
	stopDone := make(chan struct{})
	go func() {
		p.Stop()
		close(stopDone)
	}()
	select {
	case <-stopDone:
		t.Fatal("Stop() returned while a model_call append was in flight")
	case <-time.After(200 * time.Millisecond):
	}
	close(release)
	select {
	case <-stopDone:
	case <-time.After(5 * time.Second):
		t.Fatal("Stop() did not return after the in-flight model_call finished")
	}
	<-callDone
}

func TestUpstreamTransportSelectsByScheme(t *testing.T) {
	rt, endpoint, closeIdle := upstreamTransport("unix:///run/agenthof-bridge/tool.sock")
	tr, ok := rt.(*http.Transport)
	if !ok || tr.DialContext == nil {
		t.Fatalf("unix:// must dial through a dedicated *http.Transport with a DialContext, got %T", rt)
	}
	if tr.DisableKeepAlives {
		t.Fatal("unix:// transport must keep keep-alives on: the session's Streamable/SSE stream is long-lived")
	}
	if tr.IdleConnTimeout <= 0 {
		t.Fatal("unix:// transport must bound idle connections as a backstop for a missed close")
	}
	if endpoint != "http://agenthof/" {
		t.Fatalf("endpoint = %q, want the fixed placeholder http://agenthof/", endpoint)
	}
	if closeIdle == nil {
		t.Fatal("unix:// transport must come with a closeIdle that drains its pool")
	}
	closeIdle() // safe on a transport that never dialed
	rt, endpoint, closeIdle = upstreamTransport("https://mcp.example.com/")
	if rt != http.DefaultTransport || endpoint != "https://mcp.example.com/" {
		t.Fatalf("https must use http.DefaultTransport and the url unchanged, got %T %q", rt, endpoint)
	}
	if closeIdle == nil {
		t.Fatal("the default branch must still return a callable (no-op) closeIdle")
	}
	closeIdle()
}

// TestProxyRoundTripOverUnixSocket is the core seam's proof: a tool resource
// whose url is unix://<path> is reached over that socket with the injected
// credential (never the run token), the connection is reused across calls
// rather than re-dialed per request, and nothing is left open once the step
// is torn down.
func TestProxyRoundTripOverUnixSocket(t *testing.T) {
	const upstreamToken = "upstream-secret-uds"
	t.Setenv("BRIDGE_TOKEN", upstreamToken)
	sock, conns, lastAuth, upstreamRequests := newStubUpstreamUnix(t, upstreamToken)

	tools := map[string]config.ToolResource{
		"bridge": {Kind: "mcp", URL: config.UnixScheme + sock, CredentialSource: "static_env", TokenEnv: "BRIDGE_TOKEN"},
	}
	p := New(config.GatewayConfig{Tools: tools}, "", broker.StaticEnv{}, nil, "")
	var mu sync.Mutex
	var events []engine.Event
	appendEvent := func(e engine.Event) {
		mu.Lock()
		defer mu.Unlock()
		events = append(events, e)
	}
	url, runToken, err := p.Start(context.Background(), testBinding(), testAgentDef("bridge"), appendEvent)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer p.Stop()

	ctx := context.Background()
	sess, err := stubAgentSession(ctx, url, runToken)
	if err != nil {
		t.Fatalf("agent connect: %v", err)
	}
	defer func() { _ = sess.Close() }()

	for i := 0; i < 5; i++ {
		result, err := sess.CallTool(ctx, &mcp.CallToolParams{Name: "echo", Arguments: map[string]any{"text": "over uds"}})
		if err != nil {
			t.Fatalf("CallTool %d: %v", i, err)
		}
		if result.IsError {
			t.Fatalf("CallTool %d returned an error result: %+v", i, result.Content)
		}
		if text, ok := result.Content[0].(*mcp.TextContent); !ok || text.Text != "over uds" {
			t.Fatalf("CallTool %d: unexpected result %+v", i, result.Content)
		}
	}
	if got := lastAuth(); got != "Bearer "+upstreamToken {
		t.Fatalf("upstream saw Authorization %q, want the injected credential", got)
	}
	// Reuse, stated as a pigeonhole invariant that does not depend on the
	// SDK's exact request count or timing: the session issues several requests
	// (POSTs for the discover probe, initialize, notifications/initialized,
	// tools/list and the five tools/call, plus one long-lived SSE GET), and
	// fewer accepted connections than requests means at least one connection
	// carried more than one request — i.e. the keep-alive pool was reused
	// rather than re-dialed per request. The exact connection count varies by
	// a few: a POST can land on a fresh connection when the SDK delivers a
	// call's result before that POST's body has drained back to the idle pool,
	// and that race can fire on more than one POST, so a tight constant bound
	// is flaky. With keep-alives off every request dials its own connection and
	// the counts are equal, which this invariant correctly rejects.
	if n, reqs := conns.count(), upstreamRequests(); n >= reqs {
		t.Fatalf("upstream accepted %d connections for %d requests; keep-alive pool was not reused", n, reqs)
	}
	_ = sess.Close()
	p.Stop()
	// Teardown must leave nothing behind on the socket: the session's Close
	// cancels the SSE GET, and the gateway must then drain the transport's
	// idle pool so the connection the final POST/DELETE rode on is closed
	// too — otherwise every step leaks one fd and two transport goroutines
	// for the life of the process.
	waitNoOpenConns(t, conns, "after Stop")
	mu.Lock()
	defer mu.Unlock()
	succeeded := 0
	for _, e := range events {
		if e.Type == "tool_call" && e.Status == "succeeded" {
			succeeded++
		}
	}
	if succeeded != 5 {
		t.Fatalf("recorded %d succeeded tool_call events, want 5", succeeded)
	}
}

// TestUnixUpstreamReleasesConnectionsAcrossSteps runs several steps against
// one unix:// resource and checks the bridge side ends with no open
// connection. It is the leak this guards against, seen from the bridge:
// without the pool drain on session close, each step parks one connection
// on the bridge forever, so the open count would climb by one per step.
func TestUnixUpstreamReleasesConnectionsAcrossSteps(t *testing.T) {
	const upstreamToken = "upstream-secret-uds"
	t.Setenv("BRIDGE_TOKEN", upstreamToken)
	sock, conns, _, _ := newStubUpstreamUnix(t, upstreamToken)
	tools := map[string]config.ToolResource{
		"bridge": {Kind: "mcp", URL: config.UnixScheme + sock, CredentialSource: "static_env", TokenEnv: "BRIDGE_TOKEN"},
	}
	p := New(config.GatewayConfig{Tools: tools}, "", broker.StaticEnv{}, nil, "")

	const steps = 10
	for i := 0; i < steps; i++ {
		url, runToken, err := p.Start(context.Background(), testBinding(), testAgentDef("bridge"), func(engine.Event) {})
		if err != nil {
			t.Fatalf("step %d Start: %v", i, err)
		}
		sess, err := stubAgentSession(context.Background(), url, runToken)
		if err != nil {
			t.Fatalf("step %d agent connect: %v", i, err)
		}
		if _, err := sess.CallTool(context.Background(), &mcp.CallToolParams{Name: "echo", Arguments: map[string]any{"text": "x"}}); err != nil {
			t.Fatalf("step %d CallTool: %v", i, err)
		}
		_ = sess.Close()
		p.Stop()
	}
	if got := conns.count(); got < steps {
		t.Fatalf("upstream accepted %d connections over %d steps; each step must dial at least once", got, steps)
	}
	waitNoOpenConns(t, conns, "after the last Stop")
}

// lockedLogBuffer captures the operational log; the gateway logs from its
// own goroutines, so reads are locked too.
type lockedLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// refRecordingBroker records the ref each resource was resolved with and
// answers a fixed token, so a test can see exactly what the gateway put on
// the ref without any network.
type refRecordingBroker struct {
	mu    sync.Mutex
	refs  map[string]broker.CredentialRef
	token string
}

func (r *refRecordingBroker) Resolve(_ context.Context, ref broker.CredentialRef) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.refs == nil {
		r.refs = map[string]broker.CredentialRef{}
	}
	r.refs[ref.ResourceID] = ref
	return r.token, nil
}

// ref reports the ref this resource was resolved with, and whether the
// broker was ever asked for it at all — so a check on an absent resource
// cannot pass on a zero CredentialRef.
func (r *refRecordingBroker) ref(id string) (broker.CredentialRef, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	got, ok := r.refs[id]
	return got, ok
}

func TestAuthModeFor(t *testing.T) {
	cases := map[string]string{
		"":                   "static_env",
		"client_credentials": "client_credentials",
		"token_exchange":     "token_exchange",
		"device_code":        "device_code", // never mislabeled static_env: recorded as configured
	}
	for grant, want := range cases {
		if got := authModeFor(config.ToolResource{GrantType: grant}); got != want {
			t.Errorf("authModeFor(%q) = %q, want %q", grant, got, want)
		}
	}
}

// TestProxySubjectTokenOnlyOnTokenExchangeRefs: the run's subject token is
// put on the ref of a token_exchange resource and on NO other ref, so no
// other broker can ever see it; audience travels with it.
func TestProxySubjectTokenOnlyOnTokenExchangeRefs(t *testing.T) {
	const subject = "zq9subjecttokenAAAA1111"
	// Distinct tool names: two resources exposing the same name is a Start
	// refusal (a cross-resource collision), which is not what this test is
	// about. newMultiToolUpstream checks no bearer, so the recording
	// broker's fixed answer is fine.
	upStatic := newMultiToolUpstream(t, "plain", "ping")
	upOBO := newMultiToolUpstream(t, "obo", "whoami")
	tools := map[string]config.ToolResource{
		"plain": {Kind: "mcp", URL: upStatic.URL, CredentialSource: "static_env", TokenEnv: "UP_TOKEN"},
		"obo": {Kind: "mcp", URL: upOBO.URL, CredentialSource: "static_env", GrantType: "token_exchange",
			ClientAuth: "client_secret_basic", TokenEndpoint: "http://127.0.0.1:9/token",
			ClientIDEnv: "TE_ID", ClientSecretEnv: "TE_SECRET", Audience: "https://obo.example"},
	}
	rb := &refRecordingBroker{token: "any"}
	p := New(config.GatewayConfig{Tools: tools}, "", rb, nil, subject)
	_, _, err := p.Start(context.Background(), testBinding(), testAgentDef("plain", "obo"), func(engine.Event) {})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer p.Stop()

	plain, resolved := rb.ref("plain")
	if !resolved {
		t.Fatal("the broker was never asked for the static resource, so the check below would prove nothing")
	}
	if plain.SubjectToken != "" || plain.Audience != "" {
		t.Fatalf("static resource's ref must carry neither subject token nor audience: subject token set=%v audience=%q",
			plain.SubjectToken != "", plain.Audience)
	}
	got, resolved := rb.ref("obo")
	if !resolved {
		t.Fatal("the broker was never asked for the token_exchange resource")
	}
	if got.SubjectToken != subject {
		t.Fatal("token_exchange resource's ref must carry the run's subject token")
	}
	if got.Audience != "https://obo.example" || got.Grant != "token_exchange" {
		t.Fatalf("token_exchange ref lost its coordinates: audience=%q grant=%q", got.Audience, got.Grant)
	}
}

// TestProxyTokenExchangeInjectsExchangedToken exercises the token_exchange
// grant end-to-end: the proxy exchanges the run's subject token at a fake
// RFC 8693 endpoint and injects the EXCHANGED token upstream — never the
// subject token, never the run token — records AuthMode "token_exchange",
// and at Debug leaks neither token into the operational log nor into any
// event's reason or preview.
func TestProxyTokenExchangeInjectsExchangedToken(t *testing.T) {
	const subjectToken = "zq9subjecttokenAAAA1111"
	const exchangedToken = "zq9exchangedtokenBBBB2222"
	var mu sync.Mutex
	var form map[string]string
	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		mu.Lock()
		form = map[string]string{
			"grant_type": r.Form.Get("grant_type"), "subject_token": r.Form.Get("subject_token"),
			"subject_token_type": r.Form.Get("subject_token_type"), "audience": r.Form.Get("audience"),
		}
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"` + exchangedToken + `","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"Bearer","expires_in":3600}`))
	}))
	defer tokenSrv.Close()
	t.Setenv("TE_ID", "agenthof-broker")
	t.Setenv("TE_SECRET", "client-secret")

	ts, lastAuth := newStubUpstream(t, exchangedToken)
	defer ts.Close()

	res := config.ToolResource{
		Kind: "mcp", URL: ts.URL, CredentialSource: "static_env",
		GrantType: "token_exchange", ClientAuth: "client_secret_basic",
		TokenEndpoint: tokenSrv.URL, ClientIDEnv: "TE_ID", ClientSecretEnv: "TE_SECRET",
		Audience: "https://up.example",
	}
	b := broker.Dispatch{StaticEnv: broker.StaticEnv{}, TokenExchange: broker.NewTokenExchange(nil, "urn:ietf:params:oauth:token-type:id_token")}
	logBuf := &lockedLogBuffer{}
	logger := slog.New(slog.NewJSONHandler(logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	p := New(config.GatewayConfig{Tools: map[string]config.ToolResource{"up": res}}, "", b, logger, subjectToken)

	var events []engine.Event
	proxyURL, runToken, err := p.Start(context.Background(), testBinding(), testAgentDef("up"), func(e engine.Event) {
		events = append(events, e)
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	ctx := context.Background()
	sess, err := stubAgentSession(ctx, proxyURL, runToken)
	if err != nil {
		t.Fatalf("agent session: %v", err)
	}
	if _, err := sess.CallTool(ctx, &mcp.CallToolParams{Name: "echo", Arguments: map[string]any{"text": "hi"}}); err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	_ = sess.Close()
	p.Stop()

	if got := lastAuth(); got != "Bearer "+exchangedToken {
		t.Fatalf("upstream Authorization = %q, want the exchanged token", got)
	}
	mu.Lock()
	seen := form
	mu.Unlock()
	if seen["grant_type"] != "urn:ietf:params:oauth:grant-type:token-exchange" || seen["subject_token"] != subjectToken ||
		seen["subject_token_type"] != "urn:ietf:params:oauth:token-type:id_token" || seen["audience"] != "https://up.example" {
		t.Fatalf("exchange request shape: grant=%q type=%q audience=%q subject-matches=%v",
			seen["grant_type"], seen["subject_token_type"], seen["audience"], seen["subject_token"] == subjectToken)
	}
	var found bool
	for _, e := range events {
		if e.Type == "tool_call" {
			found = true
			if e.AuthMode != "token_exchange" {
				t.Fatalf("AuthMode = %q, want token_exchange", e.AuthMode)
			}
		}
	}
	if !found {
		t.Fatal("no tool_call event recorded")
	}
	for _, secret := range []string{subjectToken, exchangedToken, runToken} {
		if strings.Contains(logBuf.String(), secret) {
			t.Fatalf("operational log carries a token (prefix %s)", secret[:8])
		}
		for _, e := range events {
			if strings.Contains(e.Reason, secret) || strings.Contains(e.Artifact, secret) {
				t.Fatalf("ledger event carries a token (prefix %s): %+v", secret[:8], e.Type)
			}
		}
	}
}

// TestProxyTokenExchangeStartFailureNoLeak: an exchange the authorization
// server rejects fails Start, and neither the AS's text nor the subject
// token reaches Start's error or the operational log.
func TestProxyTokenExchangeStartFailureNoLeak(t *testing.T) {
	const subjectToken = "zq9subjecttokenAAAA1111"
	const sentinel = "never-in-a-ledger"
	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"` + sentinel + `"}`))
	}))
	defer tokenSrv.Close()
	t.Setenv("TE_ID", "agenthof-broker")
	t.Setenv("TE_SECRET", "client-secret")
	ts, _ := newStubUpstream(t, "never-reached")
	defer ts.Close()

	res := config.ToolResource{
		Kind: "mcp", URL: ts.URL, CredentialSource: "static_env",
		GrantType: "token_exchange", ClientAuth: "client_secret_basic",
		TokenEndpoint: tokenSrv.URL, ClientIDEnv: "TE_ID", ClientSecretEnv: "TE_SECRET",
		Audience: "https://up.example",
	}
	b := broker.Dispatch{StaticEnv: broker.StaticEnv{}, TokenExchange: broker.NewTokenExchange(nil, "")}
	logBuf := &lockedLogBuffer{}
	logger := slog.New(slog.NewJSONHandler(logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	p := New(config.GatewayConfig{Tools: map[string]config.ToolResource{"up": res}}, "", b, logger, subjectToken)

	_, _, err := p.Start(context.Background(), testBinding(), testAgentDef("up"), func(engine.Event) {})
	if err == nil {
		p.Stop()
		t.Fatal("Start must fail when the exchange is rejected")
	}
	for _, forbidden := range []string{sentinel, "invalid_grant", subjectToken} {
		if strings.Contains(err.Error(), forbidden) {
			t.Fatalf("Start's error echoed %q: %v", forbidden, err)
		}
		if strings.Contains(logBuf.String(), forbidden) {
			t.Fatalf("operational log echoed %q", forbidden)
		}
	}
}

// TestModelCallAcrossStopIsRecordedOnce: a model call in flight when Stop
// runs is counted (it was admitted), so it must be recorded — Stop cuts the
// agent's connection, which cancels r.Context(), which cancels the outbound
// request and drives ReverseProxy into ErrorHandler, which records failed;
// Stop returns only then, with the count.
func TestModelCallAcrossStopIsRecordedOnce(t *testing.T) {
	t.Setenv("MODEL_KEY", "sk-provider")
	up := &modelUpstream{mode: "hang"}
	agent := config.AgentDef{Name: "planner", Execution: "fronted", Endpoint: "https://x", Model: "planner-model"}
	p, base, token, events := startModelGateway(t, up, agent, t.TempDir())

	callDone := make(chan struct{})
	go func() {
		defer close(callDone)
		// Stop cuts this connection, so the client is expected to see an
		// error: the request is built here rather than through postModel,
		// which fails the test on one.
		req, err := http.NewRequest(http.MethodPost, base+"v1/chat/completions", strings.NewReader(`{"model":"planner-model","messages":[]}`))
		if err != nil {
			return
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		if resp, err := http.DefaultClient.Do(req); err == nil {
			_ = resp.Body.Close()
		}
	}()
	waitFor(t, "the model call to reach the upstream", func() bool { c, _, _, _, _ := up.snapshot(); return c == 1 })

	stopped := make(chan int, 1)
	go func() { stopped <- p.Stop() }()
	var n int
	select {
	case n = <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("Stop() did not return: the in-flight model call was not cancelled by the connection cut")
	}
	<-callDone
	var failed int
	for _, e := range *events {
		if e.Type == "model_call" && e.Status == "failed" && e.Reason == "model call did not complete" {
			failed++
		}
	}
	if failed != 1 || len(*events) != 1 {
		t.Fatalf("events = %+v, want exactly one failed model_call", *events)
	}
	if n != 1 {
		t.Fatalf("Stop() = %d, want 1", n)
	}
}

// TestModelBadRouteIsRecordedFailed: a route whose endpoint is not a URL
// was authorized and admitted, so the 502 it earns is a recorded failure.
func TestModelBadRouteIsRecordedFailed(t *testing.T) {
	t.Setenv("MODEL_KEY", "sk-provider")
	gw := config.GatewayConfig{Models: map[string]config.ModelRoute{
		"planner-model": {Endpoint: "nourl", Model: "gpt-4o", APIKeyEnv: "MODEL_KEY"},
	}}
	p := New(gw, t.TempDir(), broker.StaticEnv{}, nil, "")
	rec := &eventRecorder{}
	agent := config.AgentDef{Name: "planner", Execution: "fronted", Endpoint: "https://x", Model: "planner-model"}
	base, token, err := p.Start(context.Background(), testBinding(), agent, rec.record)
	if err != nil {
		t.Fatal(err)
	}
	resp := postModel(t, base, token, `{"model":"planner-model","messages":[]}`, nil)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", resp.StatusCode)
	}
	if n := p.Stop(); n != 1 {
		t.Fatalf("Stop() = %d, want 1", n)
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.ev) != 1 || rec.ev[0].Type != "model_call" || rec.ev[0].Status != "failed" || rec.ev[0].Reason != reasonModelRouteMalformed {
		t.Fatalf("events = %+v, want one failed model_call with the fixed reason", rec.ev)
	}
}

// TestModelPreAdmissionAnswersAreNotDoorCalls: 405, a non-object body and a
// bad token are answered before the hold — nothing recorded, Stop() == 0.
func TestModelPreAdmissionAnswersAreNotDoorCalls(t *testing.T) {
	t.Setenv("MODEL_KEY", "sk-provider")
	agent := config.AgentDef{Name: "planner", Execution: "fronted", Endpoint: "https://x", Model: "planner-model"}
	p, base, token, events := startModelGateway(t, &modelUpstream{}, agent, t.TempDir())
	get, _ := http.NewRequest(http.MethodGet, base+"v1/chat/completions", nil)
	get.Header.Set("Authorization", "Bearer "+token)
	if resp, err := http.DefaultClient.Do(get); err != nil || resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET: %v %v", resp, err)
	}
	if resp := postModel(t, base, token, `[1]`, nil); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("array body: %d, want 400", resp.StatusCode)
	}
	if resp := postModel(t, base, "nope", `{"model":"planner-model"}`, nil); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bad token: %d, want 401", resp.StatusCode)
	}
	if n := p.Stop(); n != 0 || len(*events) != 0 {
		t.Fatalf("Stop() = %d, events = %+v; want 0 and none", n, *events)
	}
}

// TestToolCallHoldSpansTheHandler: the tools/call middleware's hold spans
// the mirrored tool handler and its append — the SDK dispatches
// synchronously on the middleware's call stack — so Stop does not return
// while an admitted tool call's append is still running, and the call is
// counted once. The append blocks on a test channel; nothing else holds.
func TestToolCallHoldSpansTheHandler(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "upstream-secret-xyz")
	ts, _ := newStubUpstream(t, "upstream-secret-xyz")
	defer ts.Close()
	p := New(config.GatewayConfig{Tools: map[string]config.ToolResource{
		"github": {Kind: "mcp", URL: ts.URL, CredentialSource: "static_env", TokenEnv: "GITHUB_TOKEN"},
	}}, "", broker.StaticEnv{}, nil, "")
	entered, release := make(chan struct{}), make(chan struct{})
	var appends atomic.Int32
	proxyURL, token, err := p.Start(context.Background(), testBinding(), testAgentDef("github"), func(engine.Event) {
		appends.Add(1)
		close(entered)
		<-release
	})
	if err != nil {
		t.Fatal(err)
	}
	sess, err := stubAgentSession(context.Background(), proxyURL, token)
	if err != nil {
		t.Fatal(err)
	}
	callDone := make(chan struct{})
	go func() {
		defer close(callDone)
		_, _ = sess.CallTool(context.Background(), &mcp.CallToolParams{Name: "echo", Arguments: map[string]any{"text": "x"}})
	}()
	<-entered
	stopped := make(chan int, 1)
	go func() { stopped <- p.Stop() }()
	select {
	case <-stopped:
		t.Fatal("Stop() returned while a tool call's append was in flight")
	case <-time.After(200 * time.Millisecond):
	}
	close(release)
	select {
	case n := <-stopped:
		if n != 1 || appends.Load() != 1 {
			t.Fatalf("Stop() = %d, appends = %d; want 1 and 1", n, appends.Load())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Stop() did not return after the append finished")
	}
	<-callDone
}

// TestToolCallAcrossStopIsCancelledAndRecorded: the SDK hands the handler
// the session's context, not the request's, so cutting the connection does
// not end an upstream call. Stop cancels the gateway's step context before
// it waits, so an upstream call in flight ends, is recorded failed, and
// Stop returns with the count.
//
// Two waits, each pinned to one fact. First: the cancel ends the upstream
// call and the gateway records it — the tool_call lands while the stub is
// still blocked, so nothing but the step-context cancel can have ended the
// call. Then the stub is released and Stop must return. The release is not
// optional: Stop closes the upstream session after its hold wait, and the
// SDK's session close holds the connection's in-flight mutex through a
// synchronous DELETE that the upstream serves only once its handler
// returns — which waits for the cancel notification, which is queued
// behind that same mutex. The SDK bounds the cycle at its own 5 s close
// timeout (see Stop's comment); releasing the stub once the record has
// landed takes it off the path, so the second wait is a hang guard, not a
// race against that bound.
func TestToolCallAcrossStopIsCancelledAndRecorded(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "upstream-secret-xyz")
	entered, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	blocking := mcp.NewServer(&mcp.Implementation{Name: "upstream-blocking-stub", Version: "v0.1.0"}, nil)
	mcp.AddTool(blocking, &mcp.Tool{Name: "block", Description: "blocks until cancelled"}, func(ctx context.Context, req *mcp.CallToolRequest, args EchoArgs) (*mcp.CallToolResult, any, error) {
		close(entered)
		// Two exits: the cancellation under test, and the test's own release —
		// httptest.Server.Close waits for outstanding handlers, so a stub that
		// could only end on ctx would turn a failed assertion into a hang if
		// the SDK did not propagate the client's cancel to this handler.
		select {
		case <-ctx.Done():
		case <-release:
		}
		return nil, nil, ctx.Err()
	})
	ts := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return blocking }, nil))
	defer ts.Close()
	defer unblock() // deferred after ts.Close, so it runs first
	p := New(config.GatewayConfig{Tools: map[string]config.ToolResource{
		"github": {Kind: "mcp", URL: ts.URL, CredentialSource: "static_env", TokenEnv: "GITHUB_TOKEN"},
	}}, "", broker.StaticEnv{}, nil, "")
	rec := &eventRecorder{}
	recorded := make(chan struct{})
	var recordedOnce sync.Once
	proxyURL, token, err := p.Start(context.Background(), testBinding(), testAgentDef("github"), func(e engine.Event) {
		rec.record(e)
		recordedOnce.Do(func() { close(recorded) })
	})
	if err != nil {
		t.Fatal(err)
	}
	sess, err := stubAgentSession(context.Background(), proxyURL, token)
	if err != nil {
		t.Fatal(err)
	}
	callDone := make(chan struct{})
	go func() {
		defer close(callDone)
		_, _ = sess.CallTool(context.Background(), &mcp.CallToolParams{Name: "block", Arguments: map[string]any{"text": "x"}})
	}()
	<-entered
	stopped := make(chan int, 1)
	go func() { stopped <- p.Stop() }()
	select {
	case <-recorded:
	case <-time.After(5 * time.Second):
		t.Fatal("the step-context cancel did not end the upstream call: no tool_call was recorded while the stub was still blocked")
	}
	unblock()
	select {
	case n := <-stopped:
		rec.mu.Lock()
		defer rec.mu.Unlock()
		if n != 1 || len(rec.ev) != 1 || rec.ev[0].Type != "tool_call" || rec.ev[0].Status != "failed" {
			t.Fatalf("Stop() = %d, events = %+v; want 1 and exactly one failed tool_call", n, rec.ev)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Stop() did not return after the cancelled call was recorded and the upstream handler had returned")
	}
	<-callDone
}

// TestToolsListAndPingAreNotDoorCalls: MCP housekeeping on the same route
// is not a door call — Stop reports only tools/call.
func TestToolsListAndPingAreNotDoorCalls(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "upstream-secret-xyz")
	ts, _ := newStubUpstream(t, "upstream-secret-xyz")
	defer ts.Close()
	p := New(config.GatewayConfig{Tools: map[string]config.ToolResource{
		"github": {Kind: "mcp", URL: ts.URL, CredentialSource: "static_env", TokenEnv: "GITHUB_TOKEN"},
	}}, "", broker.StaticEnv{}, nil, "")
	rec := &eventRecorder{}
	proxyURL, token, err := p.Start(context.Background(), testBinding(), testAgentDef("github"), rec.record)
	if err != nil {
		t.Fatal(err)
	}
	sess, err := stubAgentSession(context.Background(), proxyURL, token)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sess.ListTools(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if err := sess.Ping(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := sess.CallTool(context.Background(), &mcp.CallToolParams{Name: "not-mirrored", Arguments: map[string]any{}}); err == nil {
		t.Fatal("an unmirrored tool must fail")
	}
	if _, err := sess.CallTool(context.Background(), &mcp.CallToolParams{Name: "echo", Arguments: map[string]any{"text": "x"}}); err != nil {
		t.Fatal(err)
	}
	if n := p.Stop(); n != 2 {
		t.Fatalf("Stop() = %d, want 2 (one refused, one succeeded tools/call; initialize, tools/list and ping are not door calls)", n)
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.ev) != 2 || rec.ev[0].Status != "refused" || rec.ev[1].Status != "succeeded" {
		t.Fatalf("events = %+v", rec.ev)
	}
}

// TestToolsCallOnClosingIsNeitherCountedNorRecorded: a tools/call arriving
// once the proxy is closing is refused at admission without reaching the
// handler.
func TestToolsCallOnClosingIsNeitherCountedNorRecorded(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "upstream-secret-xyz")
	ts, _ := newStubUpstream(t, "upstream-secret-xyz")
	defer ts.Close()
	p := New(config.GatewayConfig{Tools: map[string]config.ToolResource{
		"github": {Kind: "mcp", URL: ts.URL, CredentialSource: "static_env", TokenEnv: "GITHUB_TOKEN"},
	}}, "", broker.StaticEnv{}, nil, "")
	rec := &eventRecorder{}
	proxyURL, token, err := p.Start(context.Background(), testBinding(), testAgentDef("github"), rec.record)
	if err != nil {
		t.Fatal(err)
	}
	sess, err := stubAgentSession(context.Background(), proxyURL, token)
	if err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	p.closing = true
	p.mu.Unlock()
	if _, err := sess.CallTool(context.Background(), &mcp.CallToolParams{Name: "echo", Arguments: map[string]any{"text": "x"}}); err == nil {
		t.Fatal("a tools/call after closing must be refused")
	}
	p.mu.Lock()
	p.closing = false
	p.mu.Unlock()
	if n := p.Stop(); n != 0 || len(rec.ev) != 0 {
		t.Fatalf("Stop() = %d, events = %+v; want 0 and none", n, rec.ev)
	}
}

// startRoutedGateway is startModelGateway with the whole GatewayConfig
// supplied by the caller.
func startRoutedGateway(t *testing.T, gw config.GatewayConfig, agent config.AgentDef, keyRoot string) (*Gateway, string, string, *[]engine.Event) {
	t.Helper()
	p := New(gw, keyRoot, broker.StaticEnv{}, nil, "")
	var mu sync.Mutex
	var events []engine.Event
	base, token, err := p.Start(context.Background(), testBinding(), agent, func(e engine.Event) {
		mu.Lock()
		events = append(events, e)
		mu.Unlock()
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { p.Stop() })
	return p, base, token, &events
}

func readBody(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// postDoor is postModel with a caller-supplied path (and optional query).
func postDoor(t *testing.T, base, token, pathAndQuery, body string, extra http.Header) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, base+pathAndQuery, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	for k, vs := range extra {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func plannerAgent() config.AgentDef {
	return config.AgentDef{Name: "planner", Execution: "fronted", Endpoint: "https://x", Model: "planner-model"}
}

func TestModelProxyRefusalAnswers(t *testing.T) {
	t.Setenv("MODEL_KEY", "sk-provider")
	const denied = "model not allowed\n"
	notAllowed := func(m string) string { return fmt.Sprintf("model %q is not allowed for this agent", m) }

	cases := []struct {
		name       string
		body       string
		wantReason string
		wantModel  string
	}{
		{"other", `{"model":"other"}`, notAllowed("other"), "other"},
		{"missing", `{"messages":[]}`, notAllowed(""), ""},
		{"empty", `{"model":""}`, notAllowed(""), ""},
		{"non-string", `{"model":42}`, notAllowed(""), ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			up := &modelUpstream{}
			_, base, token, events := startModelGateway(t, up, plannerAgent(), t.TempDir())
			resp := postModel(t, base, token, tc.body, nil)
			code, got := resp.StatusCode, readBody(t, resp)
			if code != http.StatusForbidden || got != denied {
				t.Fatalf("answer = %d %q, want 403 %q", code, got, denied)
			}
			if calls, _, _, _, _ := up.snapshot(); calls != 0 {
				t.Fatalf("upstream was called %d times", calls)
			}
			if len(*events) != 1 {
				t.Fatalf("events = %+v", *events)
			}
			ev := (*events)[0]
			if ev.Type != "model_call" || ev.Status != "refused" || ev.Reason != tc.wantReason || ev.Model != tc.wantModel {
				t.Fatalf("event = %+v", ev)
			}
		})
	}

	t.Run("oversized", func(t *testing.T) {
		up := &modelUpstream{}
		_, base, token, events := startModelGateway(t, up, plannerAgent(), t.TempDir())
		resp := postModel(t, base, token, `{"model":"`+strings.Repeat("é", 300)+`"}`, nil)
		code, got := resp.StatusCode, readBody(t, resp)
		if code != http.StatusForbidden || got != denied {
			t.Fatalf("answer = %d %q, want 403 %q", code, got, denied)
		}
		if len(*events) != 1 {
			t.Fatalf("events = %+v", *events)
		}
		ev := (*events)[0]
		if ev.Type != "model_call" || ev.Status != "refused" {
			t.Fatalf("event = %+v", ev)
		}
		if n := utf8.RuneCountInString(ev.Model); n != 200 {
			t.Fatalf("recorded model has %d runes, want 200", n)
		}
		if ev.Reason != fmt.Sprintf("model %q is not allowed for this agent", ev.Model) {
			t.Fatalf("reason = %q", ev.Reason)
		}
	})

	t.Run("agent names no model", func(t *testing.T) {
		up := &modelUpstream{}
		ts := httptest.NewServer(up)
		t.Cleanup(ts.Close)
		gw := config.GatewayConfig{Models: map[string]config.ModelRoute{
			"planner-model": {Endpoint: ts.URL, Model: "gpt-4o", APIKeyEnv: "MODEL_KEY"},
		}}
		agent := config.AgentDef{Name: "planner", Execution: "fronted", Endpoint: "https://x"}
		_, base, token, events := startRoutedGateway(t, gw, agent, t.TempDir())
		resp := postModel(t, base, token, `{"model":"planner-model"}`, nil)
		code, got := resp.StatusCode, readBody(t, resp)
		if code != http.StatusForbidden || got != denied {
			t.Fatalf("answer = %d %q, want 403 %q", code, got, denied)
		}
		if calls, _, _, _, _ := up.snapshot(); calls != 0 {
			t.Fatalf("upstream was called %d times", calls)
		}
		if len(*events) != 1 {
			t.Fatalf("events = %+v", *events)
		}
		ev := (*events)[0]
		if ev.Type != "model_call" || ev.Status != "refused" || ev.Model != "planner-model" ||
			ev.Reason != notAllowed("planner-model") {
			t.Fatalf("event = %+v", ev)
		}
	})
}

func TestModelProxyUnroutedModelFails(t *testing.T) {
	t.Setenv("MODEL_KEY", "sk-provider")
	up := &modelUpstream{}
	agent := config.AgentDef{Name: "planner", Execution: "fronted", Endpoint: "https://x", Model: "ghost"}
	_, base, token, events := startModelGateway(t, up, agent, t.TempDir())

	resp := postModel(t, base, token, `{"model":"ghost"}`, nil)
	code, got := resp.StatusCode, readBody(t, resp)
	if code != http.StatusBadGateway || got != "model route not resolved\n" {
		t.Fatalf("answer = %d %q", code, got)
	}
	if calls, _, _, _, _ := up.snapshot(); calls != 0 {
		t.Fatalf("upstream was called %d times", calls)
	}
	if len(*events) != 1 {
		t.Fatalf("events = %+v", *events)
	}
	ev := (*events)[0]
	if ev.Type != "model_call" || ev.Status != "failed" || ev.Reason != "model route not resolved" || ev.Model != "ghost" {
		t.Fatalf("event = %+v", ev)
	}
}

func TestModelProxyRecordsLongConfiguredModelWhole(t *testing.T) {
	t.Setenv("MODEL_KEY", "sk-provider")
	long := strings.Repeat("m", 300)
	up := &modelUpstream{}
	ts := httptest.NewServer(up)
	t.Cleanup(ts.Close)
	gw := config.GatewayConfig{Models: map[string]config.ModelRoute{
		long: {Endpoint: ts.URL, Model: "gpt-4o", APIKeyEnv: "MODEL_KEY"},
	}}
	agent := config.AgentDef{Name: "planner", Execution: "fronted", Endpoint: "https://x", Model: long}
	_, base, token, events := startRoutedGateway(t, gw, agent, t.TempDir())

	resp := postModel(t, base, token, `{"model":"`+long+`"}`, nil)
	code := resp.StatusCode
	_ = readBody(t, resp)
	if code != http.StatusOK {
		t.Fatalf("status = %d", code)
	}
	if len(*events) != 1 {
		t.Fatalf("events = %+v", *events)
	}
	ev := (*events)[0]
	if ev.Type != "model_call" || ev.Status != "succeeded" {
		t.Fatalf("event = %+v", ev)
	}
	if utf8.RuneCountInString(ev.Model) != 300 || ev.Model != long {
		t.Fatalf("recorded model has %d runes, want the full 300", utf8.RuneCountInString(ev.Model))
	}
}

func TestModelProxyUpstreamErrorStatus(t *testing.T) {
	t.Setenv("MODEL_KEY", "sk-provider")
	up := &modelUpstream{mode: "500"}
	_, base, token, events := startModelGateway(t, up, plannerAgent(), t.TempDir())

	resp := postModel(t, base, token, `{"model":"planner-model"}`, nil)
	code := resp.StatusCode
	_ = readBody(t, resp)
	if code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500 relayed", code)
	}
	if len(*events) != 1 {
		t.Fatalf("events = %+v", *events)
	}
	ev := (*events)[0]
	if ev.Type != "model_call" || ev.Status != "refused" || ev.Reason != "upstream 500 Internal Server Error" {
		t.Fatalf("event = %+v", ev)
	}
	raw, _ := json.Marshal(*events)
	if strings.Contains(string(raw), "SECRET-UPSTREAM-BODY") {
		t.Fatalf("upstream body leaked into the ledger: %s", raw)
	}
}

func TestModelProxyTruncatedUpstreamBodyFails(t *testing.T) {
	t.Setenv("MODEL_KEY", "sk-provider")
	up := &modelUpstream{mode: "truncate"}
	_, base, token, events := startModelGateway(t, up, plannerAgent(), t.TempDir())

	resp := postModel(t, base, token, `{"model":"planner-model"}`, nil)
	code, got := resp.StatusCode, readBody(t, resp)
	if code != http.StatusBadGateway || got != "upstream error\n" {
		t.Fatalf("answer = %d %q", code, got)
	}
	if len(*events) != 1 {
		t.Fatalf("events = %+v", *events)
	}
	ev := (*events)[0]
	if ev.Type != "model_call" || ev.Status != "failed" || ev.Reason != "upstream read failed" {
		t.Fatalf("event = %+v", ev)
	}
}

func TestModelProxyJoinsEndpointPathAndDropsQuery(t *testing.T) {
	t.Setenv("MODEL_KEY", "sk-provider")
	up := &modelUpstream{}
	ts := httptest.NewServer(up)
	t.Cleanup(ts.Close)
	gw := config.GatewayConfig{Models: map[string]config.ModelRoute{
		"planner-model": {Endpoint: ts.URL + "/base", Model: "gpt-4o", APIKeyEnv: "MODEL_KEY"},
	}}
	_, base, token, events := startRoutedGateway(t, gw, plannerAgent(), t.TempDir())

	resp := postDoor(t, base, token, "v1/chat/completions?api-version=1&key=q-secret", `{"model":"planner-model"}`, nil)
	code := resp.StatusCode
	_ = readBody(t, resp)
	if code != http.StatusOK {
		t.Fatalf("status = %d", code)
	}
	if path, query := up.target(); path != "/base/v1/chat/completions" || query != "" {
		t.Fatalf("upstream target = %q, %q; want /base/v1/chat/completions and no query", path, query)
	}
	if len(*events) != 1 || (*events)[0].Type != "model_call" {
		t.Fatalf("events = %+v", *events)
	}
}

func TestModelProxyDropsAgentAcceptEncoding(t *testing.T) {
	t.Setenv("MODEL_KEY", "sk-provider")
	up := &modelUpstream{}
	_, base, token, events := startModelGateway(t, up, plannerAgent(), t.TempDir())

	extra := http.Header{}
	extra.Set("Accept-Encoding", "br")
	resp := postModel(t, base, token, `{"model":"planner-model"}`, extra)
	_ = readBody(t, resp)
	_, _, _, _, hdr := up.snapshot()
	if got := hdr.Get("Accept-Encoding"); got == "br" {
		t.Fatalf("upstream saw the agent's Accept-Encoding %q", got)
	}
	if len(*events) != 1 || (*events)[0].Type != "model_call" {
		t.Fatalf("events = %+v", *events)
	}
}
