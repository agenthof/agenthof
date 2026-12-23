package agentrt

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/agenthof/agenthof/internal/config"
	"github.com/agenthof/agenthof/internal/engine"
	"github.com/agenthof/agenthof/internal/identity"
	"github.com/agenthof/agenthof/internal/registry"
)

// TestAdapterExecutor_Execute_Success proves the happy-path wire contract:
// the adapter POSTs {"input", "artifacts", "agent"} with the
// X-Agenthof-Agent header and JSON content type, and a 200 response with
// success:true maps verbatim onto StepResult.
func TestAdapterExecutor_Execute_Success(t *testing.T) {
	var (
		gotMethod      string
		gotContentType string
		gotAgentHeader string
		gotBody        map[string]any
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotContentType = r.Header.Get("Content-Type")
		gotAgentHeader = r.Header.Get("X-Agenthof-Agent")
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &gotBody)

		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"artifact":"out","success":true}`))
	}))
	defer srv.Close()

	x := AdapterExecutor{}
	agentDef := config.AgentDef{Name: "fronted_agent", Execution: "fronted", Endpoint: srv.URL}

	res, err := x.Execute(context.Background(), engine.Binding{}, agentDef, "hello", map[string]string{})
	if err != nil {
		t.Fatalf("Execute: unexpected error: %v", err)
	}
	if !res.Success {
		t.Fatalf("Execute: Success = false, Reason = %q", res.Reason)
	}
	if res.Artifact != "out" {
		t.Errorf("Artifact = %q, want %q", res.Artifact, "out")
	}

	if gotMethod != http.MethodPost {
		t.Errorf("method = %q, want POST", gotMethod)
	}
	if gotContentType != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", gotContentType)
	}
	if gotAgentHeader != "fronted_agent" {
		t.Errorf("X-Agenthof-Agent = %q, want %q", gotAgentHeader, "fronted_agent")
	}
	if _, ok := gotBody["input"]; !ok {
		t.Errorf("request body missing %q field: %+v", "input", gotBody)
	}
	if _, ok := gotBody["artifacts"]; !ok {
		t.Errorf("request body missing %q field: %+v", "artifacts", gotBody)
	}
	if gotBody["agent"] != "fronted_agent" {
		t.Errorf("request body agent = %v, want %q", gotBody["agent"], "fronted_agent")
	}
	if gotBody["input"] != "hello" {
		t.Errorf("request body input = %v, want %q", gotBody["input"], "hello")
	}
}

// TestAdapterExecutor_Execute_SuccessFalse proves success:false plus a
// reason string is propagated verbatim onto StepResult.
func TestAdapterExecutor_Execute_SuccessFalse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"success":false,"reason":"agent declined"}`))
	}))
	defer srv.Close()

	x := AdapterExecutor{}
	agentDef := config.AgentDef{Name: "fronted_agent", Execution: "fronted", Endpoint: srv.URL}

	res, err := x.Execute(context.Background(), engine.Binding{}, agentDef, "hello", nil)
	if err != nil {
		t.Fatalf("Execute: unexpected error: %v", err)
	}
	if res.Success {
		t.Fatalf("Execute: Success = true, want false")
	}
	if res.Reason != "agent declined" {
		t.Errorf("Reason = %q, want %q", res.Reason, "agent declined")
	}
}

// TestAdapterExecutor_Execute_NonOK proves a non-200 response is reported
// as a failed step (not an engine error) naming the status code.
func TestAdapterExecutor_Execute_NonOK(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	x := AdapterExecutor{}
	agentDef := config.AgentDef{Name: "fronted_agent", Execution: "fronted", Endpoint: srv.URL}

	res, err := x.Execute(context.Background(), engine.Binding{}, agentDef, "hello", nil)
	if err != nil {
		t.Fatalf("Execute: unexpected error: %v", err)
	}
	if res.Success {
		t.Fatalf("Execute: Success = true, want false")
	}
	if res.Reason != "adapter returned 500" {
		t.Errorf("Reason = %q, want %q", res.Reason, "adapter returned 500")
	}
}

// TestAdapterExecutor_Execute_Timeout proves a slow adapter is reported as
// a failed step whose reason mentions the timeout/deadline, not an engine
// error.
func TestAdapterExecutor_Execute_Timeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"success":true,"artifact":"too late"}`))
	}))
	defer srv.Close()

	x := AdapterExecutor{Timeout: 100 * time.Millisecond}
	agentDef := config.AgentDef{Name: "fronted_agent", Execution: "fronted", Endpoint: srv.URL}

	res, err := x.Execute(context.Background(), engine.Binding{}, agentDef, "hello", nil)
	if err != nil {
		t.Fatalf("Execute: unexpected error: %v", err)
	}
	if res.Success {
		t.Fatalf("Execute: Success = true, want false (timeout)")
	}
	reason := res.Reason
	if !strings.Contains(strings.ToLower(reason), "deadline") && !strings.Contains(strings.ToLower(reason), "timeout") {
		t.Errorf("Reason = %q, want it to mention deadline/timeout", res.Reason)
	}
}

// TestAdapterExecutor_Execute_ArtifactsTransmitted proves the artifacts map
// is transmitted intact to the adapter endpoint.
func TestAdapterExecutor_Execute_ArtifactsTransmitted(t *testing.T) {
	var gotBody struct {
		Artifacts map[string]string `json:"artifacts"`
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &gotBody)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"success":true,"artifact":"ok"}`))
	}))
	defer srv.Close()

	x := AdapterExecutor{}
	agentDef := config.AgentDef{Name: "fronted_agent", Execution: "fronted", Endpoint: srv.URL}
	artifacts := map[string]string{"prior_step": "prior value"}

	_, err := x.Execute(context.Background(), engine.Binding{}, agentDef, "hello", artifacts)
	if err != nil {
		t.Fatalf("Execute: unexpected error: %v", err)
	}
	if gotBody.Artifacts["prior_step"] != "prior value" {
		t.Errorf("artifacts[prior_step] = %q, want %q", gotBody.Artifacts["prior_step"], "prior value")
	}
}

// TestAdapterExecutor_Execute_OversizedResponse proves a fronted-agent
// response body larger than the 1 MiB cap is reported as a failed step
// naming the limit, not read into memory without bound and not surfaced as
// an engine error. The adapter is a trust boundary: a misbehaving or
// compromised fronted agent must not be able to exhaust platform memory by
// returning an unbounded body.
func TestAdapterExecutor_Execute_OversizedResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		// One byte over the 1 MiB cap, wrapped in a JSON string so a
		// hypothetical unbounded implementation would still parse it.
		big := strings.Repeat("a", maxAdapterResponseBytes+1)
		_, _ = w.Write([]byte(`{"success":true,"artifact":"` + big + `"}`))
	}))
	defer srv.Close()

	x := AdapterExecutor{}
	agentDef := config.AgentDef{Name: "fronted_agent", Execution: "fronted", Endpoint: srv.URL}

	res, err := x.Execute(context.Background(), engine.Binding{}, agentDef, "hello", nil)
	if err != nil {
		t.Fatalf("Execute: unexpected error: %v", err)
	}
	if res.Success {
		t.Fatalf("Execute: Success = true, want false (oversized response)")
	}
	if !strings.Contains(res.Reason, "1 MiB") {
		t.Errorf("Reason = %q, want it to mention the 1 MiB limit", res.Reason)
	}
}

// TestAdapterExecutor_Execute_MalformedJSON proves a 200 response whose
// body isn't valid JSON is reported as a failed step with a non-empty
// reason, not an engine error.
func TestAdapterExecutor_Execute_MalformedJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{not valid json`))
	}))
	defer srv.Close()

	x := AdapterExecutor{}
	agentDef := config.AgentDef{Name: "fronted_agent", Execution: "fronted", Endpoint: srv.URL}

	res, err := x.Execute(context.Background(), engine.Binding{}, agentDef, "hello", nil)
	if err != nil {
		t.Fatalf("Execute: unexpected error: %v", err)
	}
	if res.Success {
		t.Fatalf("Execute: Success = true, want false (malformed JSON)")
	}
	if res.Reason == "" {
		t.Errorf("Reason = %q, want a non-empty reason", res.Reason)
	}
}

// TestAdapterExecutor_Execute_DoesNotFollowRedirects proves the adapter
// treats a 3xx response as a failed step naming the status code, rather than
// following the redirect to whatever Location the fronted agent names. The
// adapter is a trust boundary: a misbehaving or compromised fronted agent
// must not be able to redirect the platform's outbound request to an
// arbitrary third party.
func TestAdapterExecutor_Execute_DoesNotFollowRedirects(t *testing.T) {
	var secondHits int32
	second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&secondHits, 1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"success":true,"artifact":"should never be reached"}`))
	}))
	defer second.Close()

	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, second.URL, http.StatusFound)
	}))
	defer first.Close()

	x := AdapterExecutor{}
	agentDef := config.AgentDef{Name: "fronted_agent", Execution: "fronted", Endpoint: first.URL}

	res, err := x.Execute(context.Background(), engine.Binding{}, agentDef, "hello", nil)
	if err != nil {
		t.Fatalf("Execute: unexpected error: %v", err)
	}
	if res.Success {
		t.Fatalf("Execute: Success = true, want false (redirect must not be followed)")
	}
	if res.Reason != "adapter returned 302" {
		t.Errorf("Reason = %q, want %q", res.Reason, "adapter returned 302")
	}
	if hits := atomic.LoadInt32(&secondHits); hits != 0 {
		t.Errorf("second server hit %d time(s), want 0 — the adapter followed the redirect", hits)
	}
}

// TestAdapterExecutor_Execute_ReasonTruncated proves an oversized
// endpoint-supplied reason (success:false path) is capped, so a
// misbehaving fronted agent can't bloat the ledger/audit output with an
// unbounded string.
func TestAdapterExecutor_Execute_ReasonTruncated(t *testing.T) {
	longReason := strings.Repeat("a", 10000)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := json.Marshal(map[string]any{"success": false, "reason": longReason})
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}))
	defer srv.Close()

	x := AdapterExecutor{}
	agentDef := config.AgentDef{Name: "fronted_agent", Execution: "fronted", Endpoint: srv.URL}

	res, err := x.Execute(context.Background(), engine.Binding{}, agentDef, "hello", nil)
	if err != nil {
		t.Fatalf("Execute: unexpected error: %v", err)
	}
	if res.Success {
		t.Fatalf("Execute: Success = true, want false")
	}
	if len(res.Reason) > 320 {
		t.Errorf("Reason length = %d, want bounded (~313)", len(res.Reason))
	}
	if !strings.Contains(res.Reason, "truncated") {
		t.Errorf("Reason = %q, want a truncation marker", res.Reason)
	}
}

// TestAdapterExecutor_ForwardsIdentityHeaders proves the adapter forwards
// the run's delegation binding to the fronted agent as X-Agenthof-* identity
// headers.
func TestAdapterExecutor_ForwardsIdentityHeaders(t *testing.T) {
	var h http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h = r.Header.Clone()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"artifact":"out","success":true}`))
	}))
	defer srv.Close()

	x := AdapterExecutor{}
	agentDef := config.AgentDef{Name: "fronted_agent", Execution: "fronted", Endpoint: srv.URL}
	bind := engine.Binding{
		Invoker:  identity.Invoker{Subject: "dana@example.com", Issuer: "https://idp.example", Method: "oidc"},
		Role:     "se",
		Workflow: "fix-bug",
		RunID:    "run-xyz",
	}

	if _, err := x.Execute(context.Background(), bind, agentDef, "hello", map[string]string{}); err != nil {
		t.Fatalf("Execute: %v", err)
	}

	cases := map[string]string{
		"X-Agenthof-Invoker":        "dana@example.com",
		"X-Agenthof-Invoker-Issuer": "https://idp.example",
		"X-Agenthof-Invoker-Method": "oidc",
		"X-Agenthof-Role":           "se",
		"X-Agenthof-Workflow":       "fix-bug",
		"X-Agenthof-Run-Id":         "run-xyz",
	}
	for k, want := range cases {
		if got := h.Get(k); got != want {
			t.Errorf("header %s = %q, want %q", k, got, want)
		}
	}
}

// TestAdapterExecutor_EmptyIdentityHeadersPresent proves an empty binding
// still sends the identity headers, present with empty values, rather than
// omitting them.
func TestAdapterExecutor_EmptyIdentityHeadersPresent(t *testing.T) {
	var h http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h = r.Header.Clone()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"artifact":"out","success":true}`))
	}))
	defer srv.Close()

	x := AdapterExecutor{}
	agentDef := config.AgentDef{Name: "a", Execution: "fronted", Endpoint: srv.URL}
	if _, err := x.Execute(context.Background(), engine.Binding{}, agentDef, "hi", nil); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	// An empty binding still sends the headers, present with empty values.
	if _, ok := h["X-Agenthof-Role"]; !ok {
		t.Errorf("X-Agenthof-Role header missing; empty identity must still send a present header")
	}
	if got := h.Get("X-Agenthof-Role"); got != "" {
		t.Errorf("X-Agenthof-Role = %q, want empty", got)
	}
}

// TestAdapterForwardsProxyCoordinatesWhenPresent proves the adapter reads
// the tool-proxy URL and run token from ctx (engine.WithProxyCoordinates)
// and forwards them to the fronted agent as X-Agenthof-Proxy-URL and
// X-Agenthof-Run-Token headers.
func TestAdapterForwardsProxyCoordinatesWhenPresent(t *testing.T) {
	var h http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h = r.Header.Clone()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"artifact":"out","success":true}`))
	}))
	defer srv.Close()

	x := AdapterExecutor{}
	a := config.AgentDef{Name: "fe", Execution: "fronted", Endpoint: srv.URL}
	ctx := engine.WithProxyCoordinates(context.Background(), "http://127.0.0.1:9/mcp", "tok-xyz")
	if _, err := x.Execute(ctx, engine.Binding{}, a, "hi", nil); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if h.Get("X-Agenthof-Proxy-URL") != "http://127.0.0.1:9/mcp" || h.Get("X-Agenthof-Run-Token") != "tok-xyz" {
		t.Fatalf("proxy headers = %q / %q", h.Get("X-Agenthof-Proxy-URL"), h.Get("X-Agenthof-Run-Token"))
	}
}

// TestAdapterOmitsProxyCoordinatesWhenAbsent proves the proxy headers are
// absent (not sent as empty strings) when the ctx carries no coordinates.
func TestAdapterOmitsProxyCoordinatesWhenAbsent(t *testing.T) {
	var h http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h = r.Header.Clone()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"artifact":"out","success":true}`))
	}))
	defer srv.Close()
	x := AdapterExecutor{}
	a := config.AgentDef{Name: "fe", Execution: "fronted", Endpoint: srv.URL}
	if _, err := x.Execute(context.Background(), engine.Binding{}, a, "hi", nil); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if _, ok := h["X-Agenthof-Proxy-Url"]; ok { // canonicalized form
		t.Fatal("proxy URL header must be absent when no coordinates in ctx")
	}
}

// TestAdapterExecutor_Execute_EmptyEndpoint proves a missing endpoint (a
// configuration problem that validation should have already caught) is
// reported as an engine.ErrStepConfig-wrapping error.
func TestAdapterExecutor_Execute_EmptyEndpoint(t *testing.T) {
	x := AdapterExecutor{}
	agentDef := config.AgentDef{Name: "fronted_agent", Execution: "fronted", Endpoint: ""}

	_, err := x.Execute(context.Background(), engine.Binding{}, agentDef, "hello", nil)
	if err == nil {
		t.Fatalf("Execute: want error for empty endpoint, got nil")
	}
	if !errors.Is(err, engine.ErrStepConfig) {
		t.Errorf("Execute error = %v, want it to wrap engine.ErrStepConfig", err)
	}
}

func TestExecuteDialsUnixEndpoint(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "ah")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "agent.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Agenthof-Agent") != "a" {
			t.Errorf("missing agent header")
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "artifact": "ok"})
	})}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()

	x := AdapterExecutor{}
	res, err := x.Execute(context.Background(), engine.Binding{RunID: "r1"},
		config.AgentDef{Name: "a", Endpoint: config.UnixScheme + sock}, "hi", nil)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if !res.Success {
		t.Fatalf("Success = false, reason=%q", res.Reason)
	}
}

func TestClientAndURLUnixDisablesKeepAlives(t *testing.T) {
	// The per-call unix transport is built and discarded per Execute, so it
	// must not keep idle connections alive (nothing would ever close the pool).
	c, url := clientAndURL(config.UnixScheme + "/run/agenthof/agent.sock")
	if url != "http://agenthof/" {
		t.Fatalf("url = %q, want http://agenthof/", url)
	}
	tr, ok := c.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("unix client Transport = %T, want *http.Transport", c.Transport)
	}
	if !tr.DisableKeepAlives {
		t.Fatal("unix transport must set DisableKeepAlives to avoid leaking idle connections")
	}
}

func TestClientAndURLHTTPUsesSharedClient(t *testing.T) {
	// The http(s) path must be unchanged: the shared adapterClient, endpoint verbatim.
	c, url := clientAndURL("https://agent.example/")
	if c != adapterClient {
		t.Fatal("http(s) endpoint must use the shared adapterClient")
	}
	if url != "https://agent.example/" {
		t.Fatalf("url = %q, want the endpoint unchanged", url)
	}
}

// TestExecuteDialFaultRecordsFixedReason pins that a transport fault dialing
// the child's unix socket yields a fixed reason plus the error class, never
// the dial error naming the socket path.
func TestExecuteDialFaultRecordsFixedReason(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "ah")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "gone.sock")

	x := AdapterExecutor{}
	res, err := x.Execute(context.Background(), engine.Binding{RunID: "r1"},
		config.AgentDef{Name: "a", Endpoint: config.UnixScheme + sock}, "hi", nil)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if res.Success {
		t.Fatal("Success = true, want false")
	}
	if res.Reason != "adapter request failed: other" {
		t.Fatalf("Reason = %q, want the fixed message plus class", res.Reason)
	}
	if res.Cause == nil || !strings.Contains(res.Cause.Error(), sock) {
		t.Fatalf("Cause must keep the dial detail for the operator, got %v", res.Cause)
	}
}

// TestExecuteReadFaultRecordsFixedReason pins a body read fault: the response
// promises more bytes than it sends before closing, so io.ReadAll fails. The
// reason is fixed plus class; the cause is kept for the operator log only.
func TestExecuteReadFaultRecordsFixedReason(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "ah")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "agent.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		buf := make([]byte, 4096)
		_, _ = c.Read(buf)
		_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npartial"))
	}()

	x := AdapterExecutor{}
	res, err := x.Execute(context.Background(), engine.Binding{RunID: "r1"},
		config.AgentDef{Name: "a", Endpoint: config.UnixScheme + sock}, "hi", nil)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if res.Success || res.Reason != "adapter response read failed: other" {
		t.Fatalf("Success=%v Reason=%q, want the fixed read-failure reason", res.Success, res.Reason)
	}
	if res.Class != "other" {
		t.Fatalf("Class = %q, want other", res.Class)
	}
}

// runAdapterEngine runs a one-step workflow whose agent is fronted at
// endpoint, with a captured operator log, and returns the run's ledger events
// and that log.
func runAdapterEngine(t *testing.T, endpoint string) ([]engine.Event, string) {
	t.Helper()
	cfg := config.Config{
		Agents:    []config.AgentDef{{Name: "a", Endpoint: endpoint, SourceFile: "a"}},
		Workflows: []config.WorkflowDef{{Name: "w", SourceFile: "w", Steps: []config.Step{{Name: "s", Agent: "a"}}}},
		Roles:     []config.RoleDef{{Name: "r", Workflows: []string{"w"}, AllowedGroups: []string{"*"}, SourceFile: "r"}},
	}
	reg, errs := registry.Build(cfg)
	if reg == nil {
		t.Fatal(errs)
	}
	logDir := t.TempDir()
	var logBuf bytes.Buffer
	res, _ := engine.Run(context.Background(), reg, "r", "w", "x", identity.Static("dev@x"), AdapterExecutor{},
		engine.Options{LogDir: logDir, ArtifactDir: filepath.Join(logDir, "arts"), Logger: slog.New(slog.NewTextHandler(&logBuf, nil))})
	events, _, rerr := engine.ReadLog(logDir, res.RunID)
	if rerr != nil {
		t.Fatal(rerr)
	}
	return events, logBuf.String()
}

func stepFailedReason(t *testing.T, events []engine.Event) string {
	t.Helper()
	for _, e := range events {
		if e.Type == "step_failed" {
			return e.Reason
		}
	}
	t.Fatalf("no step_failed event in %+v", events)
	return ""
}

// TestRunLogsAdapterTransportCauseNotLedger runs the real engine against a
// gone child socket: the ledger records only the fixed reason plus class,
// while the operator log carries the dial detail naming the socket.
func TestRunLogsAdapterTransportCauseNotLedger(t *testing.T) {
	sockDir, err := os.MkdirTemp("/tmp", "ahsock")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	events, log := runAdapterEngine(t, config.UnixScheme+filepath.Join(sockDir, "gone.sock"))
	for _, e := range events {
		if strings.Contains(e.Reason, sockDir) {
			t.Fatalf("ledger event %s names the socket dir: %q", e.Type, e.Reason)
		}
	}
	if r := stepFailedReason(t, events); r != "adapter request failed: other" {
		t.Fatalf("step_failed reason = %q", r)
	}
	if !strings.Contains(log, sockDir) || !strings.Contains(log, "class=other") {
		t.Fatalf("operator log must carry the class and the dial detail, got %q", log)
	}
}

// TestRunDoesNotLogAgentBytes pins that a fronted agent's malformed response,
// whose bytes the http client quotes in its error, reaches neither the ledger
// nor the operator log: only the class is logged.
func TestRunDoesNotLogAgentBytes(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "ahsock")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "agent.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			buf := make([]byte, 8192)
			_, _ = c.Read(buf)
			_, _ = c.Write([]byte("AGENTBYTES-" + strings.Repeat("Z", 2000) + "\r\n\r\n"))
			_ = c.Close()
		}
	}()
	events, log := runAdapterEngine(t, config.UnixScheme+sock)
	if r := stepFailedReason(t, events); r != "adapter request failed: other" {
		t.Fatalf("step_failed reason = %q", r)
	}
	if strings.Contains(log, "AGENTBYTES") || strings.Contains(log, "ZZZZ") {
		t.Fatalf("operator log carries agent-supplied bytes: %.300q", log)
	}
	if !strings.Contains(log, "class=other") {
		t.Fatalf("operator log must still carry the class, got %q", log)
	}
}

// TestHTTPDialFaultNeverCarriesEndpointURL pins that a dial failure to an
// http endpoint exposes no URL, query or userinfo through the Cause or the
// operator log; the host and port the host itself dialed may remain.
func TestHTTPDialFaultNeverCarriesEndpointURL(t *testing.T) {
	const endpoint = "http://user:hunter2@127.0.0.1:1/run?token=SECRETQ"
	res, err := AdapterExecutor{}.Execute(context.Background(), engine.Binding{}, config.AgentDef{Name: "a", Endpoint: endpoint}, "hi", nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Cause == nil {
		t.Fatal("a refused dial should yield a host-side cause")
	}
	for _, bad := range []string{"hunter2", "SECRETQ", "/run", "user:"} {
		if strings.Contains(res.Cause.Error(), bad) || strings.Contains(res.Reason, bad) {
			t.Fatalf("%q leaked: cause=%q reason=%q", bad, res.Cause, res.Reason)
		}
	}
	if res.Class != "connection_refused" {
		t.Fatalf("Class = %q", res.Class)
	}
}
