package serve

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/agenthof/agenthof/internal/apiclient"
	"github.com/agenthof/agenthof/internal/artifact"
	"github.com/agenthof/agenthof/internal/completeness"
	"github.com/agenthof/agenthof/internal/engine"
	"github.com/agenthof/agenthof/internal/investigate"
	"github.com/agenthof/agenthof/internal/ledger"
)

func mustRead(t *testing.T, resp *http.Response) []byte {
	t.Helper()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

var runReq = apiclient.RunRequest{Role: "se", Workflow: "fix-bug", Input: "x"}

// waitStatus polls GET /v1/runs/{id} until the run is over: neither running
// nor paused (or the test deadline).
func (ts *testServer) waitStatus(t *testing.T, id string) apiclient.RunStatus {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		_, body := ts.do(t, http.MethodGet, "/v1/runs/"+id, goodToken, nil)
		st := decode[apiclient.RunStatus](t, body)
		if !apiclient.Active(st.Status) {
			return st
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("run %s never left running", id)
	return apiclient.RunStatus{}
}

// waitPaused polls GET /v1/runs/{id} until the run is approval_required.
func (ts *testServer) waitPaused(t *testing.T, id string) apiclient.RunStatus {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		_, body := ts.do(t, http.MethodGet, "/v1/runs/"+id, goodToken, nil)
		st := decode[apiclient.RunStatus](t, body)
		if st.Status == apiclient.StatusApprovalRequired {
			return st
		}
		if !apiclient.Active(st.Status) {
			t.Fatalf("run %s ended without pausing: %+v", id, st)
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("run %s never paused", id)
	return apiclient.RunStatus{}
}

// startPausingAsk POSTs /v1/ask against a host whose ask drives the consent
// seam, and returns the run id.
func (ts *testServer) startPausingAsk(t *testing.T) string {
	t.Helper()
	ts.host.ask = askRun(t, ts.logDir, true)
	resp, body := ts.do(t, http.MethodPost, "/v1/ask", goodToken, map[string]string{"prompt": "update the doc"})
	acc := decode[apiclient.RunAccepted](t, body)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	return acc.RunID
}

// consentEvents returns a run's approval_requested and approval_resolved.
func consentEvents(t *testing.T, logDir, id string) (req, res engine.Event) {
	t.Helper()
	events, _, err := engine.ReadLog(logDir, id)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range events {
		switch e.Type {
		case "approval_requested":
			req = e
		case "approval_resolved":
			res = e
		}
	}
	return req, res
}

func TestStartRunIs202WithLocationAndFinishesSucceeded(t *testing.T) {
	host := &fakeHost{}
	ts := newTestServer(t, host, fakeAuth{}, 2)
	host.run = engineRun(t, ts.logDir, gateExec{release: closedChan()})
	resp, body := ts.do(t, http.MethodPost, "/v1/runs", goodToken, runReq)
	acc := decode[apiclient.RunAccepted](t, body)
	if resp.StatusCode != http.StatusAccepted || acc.Status != apiclient.StatusRunning || !runIDPattern.MatchString(acc.RunID) {
		t.Fatalf("%d %+v", resp.StatusCode, acc)
	}
	if loc := resp.Header.Get("Location"); loc != "/v1/runs/"+acc.RunID {
		t.Fatalf("Location = %q", loc)
	}
	st := ts.waitStatus(t, acc.RunID)
	if st.Status != "succeeded" || st.Finished == nil || st.OutputPreview != "plan-text" || st.OutputSHA == "" {
		t.Fatalf("%+v", st)
	}
	events, _, err := engine.ReadLog(ts.logDir, acc.RunID)
	if err != nil {
		t.Fatal(err)
	}
	if o := events[0].Origin; o == nil || o.Via != "api" || o.RemoteAddr == "" || o.ServerHost != "127.0.0.1:0" {
		t.Fatalf("workflow_started origin = %+v", o)
	}
}

func closedChan() chan struct{} { c := make(chan struct{}); close(c); return c }

func TestStartRunUnauthenticatedNeverPrepares(t *testing.T) {
	host := &fakeHost{}
	ts := newTestServer(t, host, fakeAuth{}, 1)
	resp, body := ts.do(t, http.MethodPost, "/v1/runs", "bad", runReq)
	if resp.StatusCode != http.StatusUnauthorized || string(body) != "unauthorized\n" || host.prepared.Load() != 0 {
		t.Fatalf("%d %q prepared=%d", resp.StatusCode, body, host.prepared.Load())
	}
	if entries, _ := os.ReadDir(ts.logDir); len(entries) != 0 {
		t.Fatalf("401 must write nothing: %v", entries)
	}
}

func TestStartRunAdmitRefusalIs403AndLedgered(t *testing.T) {
	reason := `role "se" requires membership in one of its allowed groups (finance); the invoker's groups don't qualify`
	ts := newTestServer(t, &fakeHost{admitReason: reason}, fakeAuth{}, 1)
	req, _ := http.NewRequest(http.MethodPost, ts.http.URL+"/v1/runs", strings.NewReader(`{"role":"se","workflow":"fix-bug","input":"x"}`))
	req.Header.Set("Authorization", "Bearer "+goodToken)
	// A tab is the one control byte Go's transport lets through in a header
	// value (ESC and friends are rejected client-side); unicode.IsPrint
	// rejects it, so it proves strip + cap through the real HTTP path. The
	// ESC case is pinned by the unit tests.
	req.Header.Set("User-Agent", "probe\t"+strings.Repeat("A", 500))
	req.Header.Set("X-Forwarded-For", "203.0.113.9")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	acc := decode[apiclient.RunAccepted](t, mustRead(t, resp))
	if resp.StatusCode != http.StatusForbidden || acc.Status != apiclient.StatusRefused || acc.Reason != reason {
		t.Fatalf("%d %+v", resp.StatusCode, acc)
	}
	events, _, err := engine.ReadLog(ts.logDir, acc.RunID)
	if err != nil || len(events) != 1 || events[0].Type != "run_refused" || events[0].Reason != reason {
		t.Fatalf("events=%+v err=%v", events, err)
	}
	o := events[0].Origin
	if o == nil || o.Via != "api" || o.ForwardedFor != "203.0.113.9" || strings.Contains(o.UserAgent, "\t") || len([]rune(o.UserAgent)) != 200 {
		t.Fatalf("origin = %+v: must be stamped, forwarded_for verbatim, user_agent stripped and capped", o)
	}
	if inv := events[0].Binding.Invoker; inv.Subject != testInvoker.Subject || inv.Method != "oidc" {
		t.Fatalf("binding invoker = %+v, want the verified token's", inv)
	}
	// The refusal is a run: GET finds it on disk.
	st := ts.waitStatus(t, acc.RunID)
	if st.Status != apiclient.StatusRefused || st.Reason != reason {
		t.Fatalf("%+v", st)
	}
}

func TestStartRunConfigInvalidIs422WithFixedBodyAndFullLedgerReason(t *testing.T) {
	ts := newTestServer(t, &fakeHost{prepErr: fmt.Errorf("%w: agents/x.yaml: fronted agent needs an endpoint", ErrConfigInvalid)}, fakeAuth{}, 1)
	resp, body := ts.do(t, http.MethodPost, "/v1/runs", goodToken, runReq)
	acc := decode[apiclient.RunAccepted](t, body)
	if resp.StatusCode != http.StatusUnprocessableEntity || acc.Status != apiclient.StatusRefused || acc.Reason != "configuration invalid" {
		t.Fatalf("%d %+v", resp.StatusCode, acc)
	}
	events, _, _ := engine.ReadLog(ts.logDir, acc.RunID)
	if events[0].Reason != "configuration invalid: agents/x.yaml: fronted agent needs an endpoint" {
		t.Fatalf("ledger reason = %q", events[0].Reason)
	}
}

// TestStartRunNoConfigInstalledIs422WithFixedReason: a Prepare that finds
// nothing installed is a recorded refusal with the same fixed reason the
// CLI ledgers, so a served refusal and a CLI refusal differ only by origin.
func TestStartRunNoConfigInstalledIs422WithFixedReason(t *testing.T) {
	ts := newTestServer(t, &fakeHost{prepErr: ErrNoConfigInstalled}, fakeAuth{}, 1)
	resp, body := ts.do(t, http.MethodPost, "/v1/runs", goodToken, runReq)
	acc := decode[apiclient.RunAccepted](t, body)
	if resp.StatusCode != http.StatusUnprocessableEntity || acc.Status != apiclient.StatusRefused || acc.Reason != "no configuration installed" {
		t.Fatalf("%d %+v", resp.StatusCode, acc)
	}
	events, _, _ := engine.ReadLog(ts.logDir, acc.RunID)
	if len(events) != 1 || events[0].Type != "run_refused" || events[0].Reason != "no configuration installed" {
		t.Fatalf("ledger = %+v", events)
	}
}

func TestStartRunBadBodies(t *testing.T) {
	host := &fakeHost{}
	ts := newTestServer(t, host, fakeAuth{}, 1)
	for name, body := range map[string]string{"not json": "{", "missing fields": `{"role":"se"}`} {
		req, _ := http.NewRequest(http.MethodPost, ts.http.URL+"/v1/runs", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+goodToken)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", name, resp.StatusCode)
		}
	}
	big := `{"role":"se","workflow":"fix-bug","input":"` + strings.Repeat("x", maxRunBody+1) + `"}`
	req, _ := http.NewRequest(http.MethodPost, ts.http.URL+"/v1/runs", strings.NewReader(big))
	req.Header.Set("Authorization", "Bearer "+goodToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Errorf("over-cap body: %d, want 413", resp.StatusCode)
	}
	if host.prepared.Load() != 0 {
		t.Fatal("a bad body must never reach Prepare")
	}
	// Every failed POST gave its slot back.
	if _, code := ts.srv.reserve(); code != 0 {
		t.Fatalf("slot leaked: reserve code %d", code)
	}
}

func TestStartRunCapIs429AndSlotReturns(t *testing.T) {
	host := &fakeHost{}
	ts := newTestServer(t, host, fakeAuth{}, 1)
	release := make(chan struct{})
	host.run = engineRun(t, ts.logDir, gateExec{release: release})
	resp, body := ts.do(t, http.MethodPost, "/v1/runs", goodToken, runReq)
	first := decode[apiclient.RunAccepted](t, body)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("%d", resp.StatusCode)
	}
	resp, _ = ts.do(t, http.MethodPost, "/v1/runs", goodToken, runReq)
	if resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("second POST = %d (Retry-After %q), want 429 with Retry-After", resp.StatusCode, resp.Header.Get("Retry-After"))
	}
	if host.prepared.Load() != 1 {
		t.Fatalf("the slot must be reserved BEFORE the config load; Prepare ran %d times", host.prepared.Load())
	}
	close(release)
	ts.waitStatus(t, first.RunID)
	// The table flips to terminal a hair before the goroutine's deferred
	// release gives the slot back, so the next 202 is polled, not assumed.
	deadline := time.Now().Add(2 * time.Second)
	for {
		resp, body = ts.do(t, http.MethodPost, "/v1/runs", goodToken, runReq)
		if resp.StatusCode == http.StatusAccepted {
			// Let the run this POST started finish: a detached run still
			// writing its ledger would race the temp dir's removal.
			ts.waitStatus(t, decode[apiclient.RunAccepted](t, body).RunID)
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("after the first run finished: %d, want 202", resp.StatusCode)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestRunSurvivesClientDisconnect(t *testing.T) {
	host := &fakeHost{}
	ts := newTestServer(t, host, fakeAuth{}, 1)
	seen := make(chan context.Context, 1)
	release := make(chan struct{})
	host.run = func(ctx context.Context, runID string, _ *engine.Origin) (engine.Result, error) {
		seen <- ctx
		<-release
		return engine.Result{RunID: runID, Status: "succeeded"}, nil
	}
	reqCtx, cancelReq := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(reqCtx, http.MethodPost, ts.http.URL+"/v1/runs", strings.NewReader(`{"role":"se","workflow":"fix-bug","input":"x"}`))
	req.Header.Set("Authorization", "Bearer "+goodToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	cancelReq() // the client is gone
	runCtx := <-seen
	time.Sleep(50 * time.Millisecond)
	if runCtx.Err() != nil {
		t.Fatal("the run's context died with the request; it must derive from the server, not r.Context()")
	}
	close(release)
}

func TestCancelEndpointRecordsCancelled(t *testing.T) {
	host := &fakeHost{}
	ts := newTestServer(t, host, fakeAuth{}, 1)
	host.run = engineRun(t, ts.logDir, gateExec{release: make(chan struct{})}) // never released: only cancel ends it
	_, body := ts.do(t, http.MethodPost, "/v1/runs", goodToken, runReq)
	acc := decode[apiclient.RunAccepted](t, body)
	resp, _ := ts.do(t, http.MethodPost, "/v1/runs/"+acc.RunID+"/cancel", goodToken, nil)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("cancel = %d", resp.StatusCode)
	}
	st := ts.waitStatus(t, acc.RunID)
	if st.Status != "cancelled" || st.Reason != "run cancelled" {
		t.Fatalf("%+v, want cancelled / run cancelled", st)
	}
}

func TestShutdownIs503ForPostAndCancelsRuns(t *testing.T) {
	host := &fakeHost{}
	ts := newTestServer(t, host, fakeAuth{}, 2)
	host.run = engineRun(t, ts.logDir, gateExec{release: make(chan struct{})})
	_, body := ts.do(t, http.MethodPost, "/v1/runs", goodToken, runReq)
	acc := decode[apiclient.RunAccepted](t, body)
	done := make(chan error, 1)
	go func() { done <- ts.srv.Shutdown(context.Background()) }()
	deadline := time.Now().Add(2 * time.Second)
	for {
		resp, _ := ts.do(t, http.MethodPost, "/v1/runs", goodToken, runReq)
		if resp.StatusCode == http.StatusServiceUnavailable {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("POST during shutdown = %d, want 503", resp.StatusCode)
		}
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	// Reads keep working after the drain; the run was cancelled, honestly.
	_, body = ts.do(t, http.MethodGet, "/v1/runs/"+acc.RunID, goodToken, nil)
	if st := decode[apiclient.RunStatus](t, body); st.Status != "cancelled" {
		t.Fatalf("%+v, want cancelled after shutdown", st)
	}
}

func TestRunErrorIsFixedReason(t *testing.T) {
	host := &fakeHost{}
	ts := newTestServer(t, host, fakeAuth{}, 1)
	host.run = func(_ context.Context, runID string, _ *engine.Origin) (engine.Result, error) {
		return engine.Result{RunID: runID, Status: "failed"}, errors.New("open /srv/secret/path: permission denied")
	}
	_, body := ts.do(t, http.MethodPost, "/v1/runs", goodToken, runReq)
	acc := decode[apiclient.RunAccepted](t, body)
	st := ts.waitStatus(t, acc.RunID)
	if st.Status != "failed" || st.Reason != "run error" {
		t.Fatalf("%+v: an engine error names a path and must not reach the API", st)
	}
}

// TestStartRunRejectsCraftedRoleWorkflow: role/workflow are attacker-controlled
// and land in Binding, which audit.Render prints verbatim; a crafted name
// (terminal escapes, megabyte padding) must be rejected 400 at the handler,
// before Prepare, writing nothing — not recorded and later re-emitted at a
// reader's terminal.
func TestStartRunRejectsCraftedRoleWorkflow(t *testing.T) {
	host := &fakeHost{}
	ts := newTestServer(t, host, fakeAuth{}, 1)
	cases := map[string]apiclient.RunRequest{
		"esc in role":    {Role: "se\x1b[2J", Workflow: "fix-bug", Input: "x"},
		"cr/lf workflow": {Role: "se", Workflow: "fix-bug\r\n", Input: "x"},
		"over-long role": {Role: strings.Repeat("A", maxNameLen+1), Workflow: "fix-bug", Input: "x"},
		"empty workflow": {Role: "se", Workflow: "", Input: "x"},
	}
	for name, req := range cases {
		resp, _ := ts.do(t, http.MethodPost, "/v1/runs", goodToken, req)
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", name, resp.StatusCode)
		}
	}
	if host.prepared.Load() != 0 {
		t.Fatal("a crafted role/workflow must never reach Prepare")
	}
	if entries, _ := os.ReadDir(ts.logDir); len(entries) != 0 {
		t.Fatalf("a rejected name must write nothing: %v", entries)
	}
	if _, code := ts.srv.reserve(); code != 0 {
		t.Fatalf("slot leaked: reserve code %d", code)
	}
}

func TestValidName(t *testing.T) {
	for _, bad := range []string{"", "x\x1b[2J", "line\nbreak", "tab\there", strings.Repeat("A", maxNameLen+1)} {
		if validName(bad) {
			t.Errorf("validName(%q) = true, want false", bad)
		}
	}
	for _, ok := range []string{"se", "fix-bug", "software_engineer", strings.Repeat("A", maxNameLen)} {
		if !validName(ok) {
			t.Errorf("validName(%q) = false, want true", ok)
		}
	}
}

// TestStartRunConfigNotVerifiedIs422WithHeadlineBodyAndFullLedgerReason: a
// Prepare that returns *ConfigNotVerifiedError is a recorded refusal like
// "configuration invalid" — 422, the headline in the body, the whole reason
// in the ledger, one Warn.
func TestStartRunConfigNotVerifiedIs422WithHeadlineBodyAndFullLedgerReason(t *testing.T) {
	reason := "configuration not verified: unknown key: signature is by key aaaa; configured key is bbbb"
	ts := newTestServer(t, &fakeHost{prepErr: &ConfigNotVerifiedError{Headline: "configuration not verified: unknown key", Reason: reason}}, fakeAuth{}, 1)
	resp, body := ts.do(t, http.MethodPost, "/v1/runs", goodToken, runReq)
	acc := decode[apiclient.RunAccepted](t, body)
	if resp.StatusCode != http.StatusUnprocessableEntity || acc.Status != apiclient.StatusRefused || acc.Reason != "configuration not verified: unknown key" {
		t.Fatalf("%d %+v", resp.StatusCode, acc)
	}
	events, _, err := engine.ReadLog(ts.logDir, acc.RunID)
	if err != nil || len(events) != 1 || events[0].Type != "run_refused" || events[0].Reason != reason {
		t.Fatalf("ledger = %+v err=%v", events, err)
	}
	if l := ts.logs.String(); !strings.Contains(l, "level=WARN") || !strings.Contains(l, "run refused") || !strings.Contains(l, "unknown key") {
		t.Fatalf("one Warn with the reason:\n%s", l)
	}
}

// TestStartRunConfigBusyIs503RetryAfterAndUnrecorded: a Prepare that returns
// ErrConfigBusy is availability, not a verdict — 503 with Retry-After: 1, the
// sentinel's text as the body, NO run_refused, logged at Info.
func TestStartRunConfigBusyIs503RetryAfterAndUnrecorded(t *testing.T) {
	ts := newTestServer(t, &fakeHost{prepErr: ErrConfigBusy}, fakeAuth{}, 1)
	resp, body := ts.do(t, http.MethodPost, "/v1/runs", goodToken, runReq)
	if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") != "1" || string(body) != ErrConfigBusy.Error()+"\n" {
		t.Fatalf("%d %q retry-after=%q", resp.StatusCode, body, resp.Header.Get("Retry-After"))
	}
	if entries, _ := os.ReadDir(ts.logDir); len(entries) != 0 {
		t.Fatalf("busy must record nothing: %v", entries)
	}
	if l := ts.logs.String(); !strings.Contains(l, "level=INFO") || !strings.Contains(l, "status=busy") || strings.Contains(l, "level=WARN") || strings.Contains(l, "level=ERROR") {
		t.Fatalf("busy is an Info, never a Warn or Error:\n%s", l)
	}
	// The slot was released: the next POST is not a 429.
	ts.host.prepErr = nil
	if resp, _ := ts.do(t, http.MethodPost, "/v1/runs", goodToken, runReq); resp.StatusCode == http.StatusTooManyRequests {
		t.Fatal("the busy answer must release its slot")
	}
}

// TestStartRunUnknownPrepareErrorIs500AndUnrecorded pins the fallthrough the
// two new branches sit above: anything Prepare returns that is neither of the
// typed outcomes is the host's own failure — 500, nothing recorded.
func TestStartRunUnknownPrepareErrorIs500AndUnrecorded(t *testing.T) {
	ts := newTestServer(t, &fakeHost{prepErr: errors.New("supervisor unreachable")}, fakeAuth{}, 1)
	resp, body := ts.do(t, http.MethodPost, "/v1/runs", goodToken, runReq)
	if resp.StatusCode != http.StatusInternalServerError || string(body) != "run could not be prepared\n" {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
	if entries, _ := os.ReadDir(ts.logDir); len(entries) != 0 {
		t.Fatalf("an unknown Prepare error records nothing: %v", entries)
	}
}

// askRun is a fakeHost.ask that writes a real ask-shaped ledger under logDir:
// workflow_started (origin stamped), a step window, and the terminal. consent,
// when set, drives the pause seam the way the real orchestration does — an
// approval_requested, the pause, then approval_resolved keyed on its hash.
func askRun(t *testing.T, logDir string, consent bool) func(context.Context, string, string, *engine.Origin, AskPause) (engine.Result, error) {
	return func(ctx context.Context, runID, _ string, origin *engine.Origin, pause AskPause) (engine.Result, error) {
		log, err := engine.OpenLog(logDir, runID)
		if err != nil {
			return engine.Result{}, err
		}
		defer func() { _ = log.Close() }()
		bind := engine.Binding{Invoker: testInvoker, Role: "orchestrator", Workflow: "ask", RunID: runID}
		app := func(e engine.Event) {
			e.Time = time.Now().UTC()
			e.Binding = bind
			if err := log.Append(e); err != nil {
				t.Error(err)
			}
		}
		app(engine.Event{Type: "workflow_started", Origin: origin, DoorAccounting: engine.DoorAccountingAdmission})
		app(engine.Event{Type: "step_started", Step: "orchestrate", Agent: "orchestrator"})
		status, reason := "succeeded", ""
		if consent {
			app(engine.Event{Type: "approval_requested", ConsentKind: "computed_risk", ConsentSubject: "dev/write"})
			reqID := log.Head()
			granted, mode, approver := pause.Pause(ctx, runID, reqID, "dev/write", "writes")
			decision := "denied"
			if granted {
				decision = "granted"
			}
			app(engine.Event{Type: "approval_resolved", ConsentSubject: "dev/write", Decision: decision, DecisionMode: mode, Approver: approver, RequestID: reqID})
			if !granted {
				status, reason = "failed", "consent not given"
			}
		}
		term := "step_succeeded"
		if status != "succeeded" {
			term = "step_failed"
		}
		zero := 0
		app(engine.Event{Type: term, Step: "orchestrate", DoorCalls: &zero})
		app(engine.Event{Type: "workflow_finished", Status: status, Reason: reason})
		return engine.Result{RunID: runID, Status: status}, nil
	}
}

func eventTypes(events []engine.Event) []string {
	var out []string
	for _, e := range events {
		out = append(out, e.Type)
	}
	return out
}

func TestPostAskGroundedRunsToSucceeded(t *testing.T) {
	host := &fakeHost{}
	ts := newTestServer(t, host, fakeAuth{}, 2)
	host.ask = askRun(t, ts.logDir, false)
	resp, body := ts.do(t, http.MethodPost, "/v1/ask", goodToken, map[string]string{"prompt": "what is our refund policy"})
	acc := decode[apiclient.RunAccepted](t, body)
	if resp.StatusCode != http.StatusAccepted || acc.Status != apiclient.StatusRunning || !runIDPattern.MatchString(acc.RunID) {
		t.Fatalf("%d %+v", resp.StatusCode, acc)
	}
	if loc := resp.Header.Get("Location"); loc != "/v1/runs/"+acc.RunID {
		t.Fatalf("Location = %q", loc)
	}
	if st := ts.waitStatus(t, acc.RunID); st.Status != "succeeded" || st.Finished == nil {
		t.Fatalf("%+v", st)
	}
	events, _, err := engine.ReadLog(ts.logDir, acc.RunID)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range events {
		if e.Type == "approval_requested" {
			t.Fatalf("grounded pick must not ask for consent: %v", eventTypes(events))
		}
	}
	if o := events[0].Origin; o == nil || o.Via != "api" || o.ServerHost != "127.0.0.1:0" {
		t.Fatalf("workflow_started origin = %+v", o)
	}
	if got := host.admitted; len(got) != 1 || got[0] != [2]string{"orchestrator", "ask"} {
		t.Fatalf("admitted = %v, want the orchestrator's own role/workflow", got)
	}
}

func TestPostAskUnadmittedRefused(t *testing.T) {
	reason := `role "orchestrator" requires membership in one of its allowed groups (finance)`
	host := &fakeHost{admitReason: reason}
	ts := newTestServer(t, host, fakeAuth{}, 1)
	resp, body := ts.do(t, http.MethodPost, "/v1/ask", goodToken, map[string]string{"prompt": "hi"})
	acc := decode[apiclient.RunAccepted](t, body)
	if resp.StatusCode != http.StatusForbidden || acc.Status != apiclient.StatusRefused || acc.Reason != reason {
		t.Fatalf("%d %+v", resp.StatusCode, acc)
	}
	events, _, err := engine.ReadLog(ts.logDir, acc.RunID)
	if err != nil || len(events) != 1 || events[0].Type != "run_refused" || events[0].Reason != reason {
		t.Fatalf("events=%+v err=%v", events, err)
	}
	if b := events[0].Binding; b.Role != "orchestrator" || b.Workflow != "ask" {
		t.Fatalf("binding = %+v", b)
	}
	if o := events[0].Origin; o == nil || o.Via != "api" {
		t.Fatalf("origin = %+v", o)
	}
	if host.askCalls.Load() != 0 {
		t.Fatal("a refused ask must not run")
	}
	if entries, _ := os.ReadDir(ts.logDir); len(entries) != 1 {
		t.Fatalf("only the refusal may be on disk: %v", entries)
	}
}

func TestPostAskBadBodies(t *testing.T) {
	host := &fakeHost{}
	ts := newTestServer(t, host, fakeAuth{}, 1)
	for name, body := range map[string]any{"empty prompt": map[string]string{"prompt": ""}, "malformed": "not-an-object"} {
		resp, _ := ts.do(t, http.MethodPost, "/v1/ask", goodToken, body)
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400", name, resp.StatusCode)
		}
	}
	if host.prepared.Load() != 0 || host.askCalls.Load() != 0 {
		t.Fatal("a bad body must not prepare or run")
	}
}

// shortApproval sets a short pause timeout (and optionally the cap).
func shortApproval(timeout time.Duration, maxPending int) func(*Config) {
	return func(c *Config) { c.ApprovalTimeout, c.MaxPendingPerInvoker = timeout, maxPending }
}

func TestPauseSurfacesPendingThenTimeoutDenies(t *testing.T) {
	host := &fakeHost{}
	ts := newTestServerCfg(t, host, fakeAuth{}, 1, investigate.Options{}, shortApproval(400*time.Millisecond, 0))
	id := ts.startPausingAsk(t)
	paused := ts.waitPaused(t, id)
	p := paused.Pending
	if p == nil || p.Subject != "dev/write" || p.Reason != "writes" || p.RequestID == "" {
		t.Fatalf("pending = %+v", p)
	}
	if st := ts.waitStatus(t, id); st.Status != "failed" || st.Pending != nil {
		t.Fatalf("%+v", st)
	}
	req, res := consentEvents(t, ts.logDir, id)
	if req.Type == "" || res.Type == "" {
		t.Fatal("want approval_requested then approval_resolved")
	}
	if res.Decision != "denied" || res.DecisionMode != ModeTimeout || res.Approver != nil || res.RequestID != p.RequestID {
		t.Fatalf("approval_resolved = %+v (pending request %s)", res, p.RequestID)
	}
}

// TestCancelReachesPausedRun: cancelling a run parked on an approval is
// accepted (the run is active), the pause resolves itself as a recorded
// cancelled denial, and the run's own terminal follows — both in the ledger.
func TestCancelReachesPausedRun(t *testing.T) {
	host := &fakeHost{}
	ts := newTestServerCfg(t, host, fakeAuth{}, 1, investigate.Options{}, shortApproval(time.Minute, 0))
	id := ts.startPausingAsk(t)
	pending := ts.waitPaused(t, id).Pending

	// A paused run is in flight: its unterminated ledger and torn tail are
	// in_flight, not damage.
	if got := ts.srv.completenessOf(id, completeness.Report{Verdict: completeness.Unterminated}); got != apiclient.CompletenessInFlight {
		t.Fatalf("completenessOf(paused) = %q", got)
	}
	if got, _ := ts.srv.integrityOf(id, &ledger.TornError{}); got != apiclient.IntegrityInFlight {
		t.Fatalf("integrityOf(paused) = %q", got)
	}

	resp, body := ts.do(t, http.MethodPost, "/v1/runs/"+id+"/cancel", goodToken, nil)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("cancel of a paused run = %d (%s), want 202", resp.StatusCode, body)
	}
	if st := ts.waitStatus(t, id); st.Status != "failed" {
		t.Fatalf("%+v", st)
	}
	events, _, err := engine.ReadLog(ts.logDir, id)
	if err != nil {
		t.Fatal(err)
	}
	_, res := consentEvents(t, ts.logDir, id)
	if res.Decision != "denied" || res.DecisionMode != ModeCancelled || res.RequestID != pending.RequestID ||
		res.Approver == nil || res.Approver.Subject != testInvoker.Subject || res.Approver.Issuer != testInvoker.Issuer {
		t.Fatalf("approval_resolved = %+v (pending request %s)", res, pending.RequestID)
	}
	assertResolvedBeforeTerminal(t, events)
}

// TestCancelPausedWrongIdentity403NoWrite: a paused run's cancel is the run's
// invoker's alone. Another subject, or the same subject under another issuer,
// gets 403 and an operational-log line; nothing is consumed or recorded and
// the run stays paused (the invoker can still resolve it).
func TestCancelPausedWrongIdentity403NoWrite(t *testing.T) {
	ts := newResumeServer(t, time.Minute)
	id := ts.startPausingAsk(t)
	p := ts.waitPaused(t, id).Pending
	for _, tok := range []string{otherToken, otherIssuerToken} {
		resp, _ := ts.do(t, http.MethodPost, "/v1/runs/"+id+"/cancel", tok, nil)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("cancel by another identity = %d, want 403", resp.StatusCode)
		}
	}
	if !strings.Contains(ts.logs.String(), "cancel refused") {
		t.Fatalf("want an operational-log line:\n%s", ts.logs.String())
	}
	if st := ts.waitPaused(t, id); st.Pending == nil || st.Pending.RequestID != p.RequestID {
		t.Fatalf("a refused cancel must leave the run paused: %+v", st)
	}
	if _, res := consentEvents(t, ts.logDir, id); res.Type != "" {
		t.Fatalf("a refused cancel must write nothing: %+v", res)
	}
	if code := ts.resume(t, id, goodToken, resumeBody{p.RequestID, "grant"}); code != http.StatusAccepted {
		t.Fatalf("invoker resume after refused cancels = %d", code)
	}
	// The refused cancels neither resolved nor cancelled the run: it proceeds
	// to success and records exactly one resolution, the invoker's grant.
	if st := ts.waitStatus(t, id); st.Status != "succeeded" {
		t.Fatalf("%+v", st)
	}
	events, _, err := engine.ReadLog(ts.logDir, id)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range events {
		if e.Type == "approval_resolved" {
			n++
		}
	}
	_, res := consentEvents(t, ts.logDir, id)
	if n != 1 || res.Decision != "granted" || res.DecisionMode != ModeResume {
		t.Fatalf("want one granted/resume resolution, got %d: %+v", n, res)
	}
}

// TestCancelPausedByInvokerAttributed: the run's own invoker cancelling a
// paused run is a recorded denial attributed to them, before the terminal.
func TestCancelPausedByInvokerAttributed(t *testing.T) {
	ts := newResumeServer(t, time.Minute)
	id := ts.startPausingAsk(t)
	p := ts.waitPaused(t, id).Pending
	resp, body := ts.do(t, http.MethodPost, "/v1/runs/"+id+"/cancel", goodToken, nil)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("cancel = %d (%s), want 202", resp.StatusCode, body)
	}
	if st := ts.waitStatus(t, id); st.Status != "failed" {
		t.Fatalf("%+v", st)
	}
	events, _, err := engine.ReadLog(ts.logDir, id)
	if err != nil {
		t.Fatal(err)
	}
	_, res := consentEvents(t, ts.logDir, id)
	if res.Decision != "denied" || res.DecisionMode != ModeCancelled || res.RequestID != p.RequestID ||
		res.Approver == nil || res.Approver.Subject != testInvoker.Subject || res.Approver.Issuer != testInvoker.Issuer {
		t.Fatalf("approval_resolved = %+v", res)
	}
	assertResolvedBeforeTerminal(t, events)
}

// TestCancelRunningUnchanged: a run that is not paused cancels as before,
// whoever asks (any authenticated invoker, 202).
func TestCancelRunningUnchanged(t *testing.T) {
	host := &fakeHost{}
	ts := newTestServerCfg(t, host, twoUserAuth{}, 1, investigate.Options{}, shortApproval(time.Minute, 0))
	release := make(chan struct{})
	host.run = engineRun(t, ts.logDir, gateExec{release: release})
	_, body := ts.do(t, http.MethodPost, "/v1/runs", goodToken, runReq)
	acc := decode[apiclient.RunAccepted](t, body)
	resp, _ := ts.do(t, http.MethodPost, "/v1/runs/"+acc.RunID+"/cancel", otherToken, nil)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("cancel of a running run by another identity = %d, want 202", resp.StatusCode)
	}
	if st := ts.waitStatus(t, acc.RunID); st.Status != "cancelled" {
		t.Fatalf("%+v, want cancelled", st)
	}
	close(release)
}

// assertResolvedBeforeTerminal: approval_resolved is recorded, and before the
// run's own workflow_finished, which is the last event.
func assertResolvedBeforeTerminal(t *testing.T, events []engine.Event) {
	t.Helper()
	resolved, finished := -1, -1
	for i, e := range events {
		switch e.Type {
		case "approval_resolved":
			resolved = i
		case "workflow_finished":
			finished = i
		}
	}
	if resolved < 0 || finished != len(events)-1 || resolved > finished {
		t.Fatalf("want approval_resolved before the final workflow_finished: %v", eventTypes(events))
	}
}

// TestShutdownDuringPauseRecordsCancelledDenial: draining the server cancels
// the run's context, which resolves a parked request as a cancelled denial
// (the same branch as an API cancel), then the run's terminal follows.
func TestShutdownDuringPauseRecordsCancelledDenial(t *testing.T) {
	host := &fakeHost{}
	ts := newTestServerCfg(t, host, fakeAuth{}, 1, investigate.Options{}, shortApproval(time.Minute, 0))
	id := ts.startPausingAsk(t)
	pending := ts.waitPaused(t, id).Pending
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := ts.srv.Shutdown(sctx); err != nil {
		t.Fatal(err)
	}
	events, _, err := engine.ReadLog(ts.logDir, id)
	if err != nil {
		t.Fatal(err)
	}
	_, res := consentEvents(t, ts.logDir, id)
	if res.Decision != "denied" || res.DecisionMode != ModeCancelled || res.RequestID != pending.RequestID {
		t.Fatalf("approval_resolved = %+v", res)
	}
	assertResolvedBeforeTerminal(t, events)
}

func TestNegativePauseBoundsAreRefused(t *testing.T) {
	for name, mutate := range map[string]func(*Config){
		"timeout": func(c *Config) { c.ApprovalTimeout = -time.Second },
		"cap":     func(c *Config) { c.MaxPendingPerInvoker = -1 },
	} {
		cfg := Config{Auth: fakeAuth{}, Host: &fakeHost{}, Config: &fakeConfigHost{}, LogDir: t.TempDir(), MaxConcurrentRuns: 1}
		mutate(&cfg)
		if _, err := New(cfg); err == nil {
			t.Errorf("%s: a negative bound must fail New", name)
		}
	}
}

// TestPendingCapDenies: an invoker already holding the cap of paused runs
// gets a recorded denial for the next one, with no pause — and the ledger
// pairs the request with its resolution (nothing dangling).
func TestPendingCapDenies(t *testing.T) {
	host := &fakeHost{}
	ts := newTestServerCfg(t, host, fakeAuth{}, 3, investigate.Options{}, shortApproval(time.Minute, 1))
	first := ts.startPausingAsk(t)
	ts.waitPaused(t, first)

	second := ts.startPausingAsk(t)
	st := ts.waitStatus(t, second)
	if st.Status != "failed" {
		t.Fatalf("second = %+v", st)
	}
	req, res := consentEvents(t, ts.logDir, second)
	if req.Type == "" || res.Decision != "denied" || res.DecisionMode != ModeNoConsent || res.RequestID == "" {
		t.Fatalf("second: req=%+v res=%+v", req, res)
	}
	// The first is still parked.
	if got, _ := ts.srv.runs.get(first); got.status != apiclient.StatusApprovalRequired {
		t.Fatalf("first = %q, want still paused", got.status)
	}
	ts.do(t, http.MethodPost, "/v1/runs/"+first+"/cancel", goodToken, nil)
	ts.waitStatus(t, first)
}

// TestServedAskCompletenessComplete: a served ask that paused and resolved
// still reads complete, the approval events counted as non-door records.
func TestServedAskCompletenessComplete(t *testing.T) {
	host := &fakeHost{}
	ts := newTestServerCfg(t, host, fakeAuth{}, 1, investigate.Options{}, shortApproval(100*time.Millisecond, 0))
	id := ts.startPausingAsk(t)
	ts.waitStatus(t, id)
	events, _, err := engine.ReadLog(ts.logDir, id)
	if err != nil {
		t.Fatal(err)
	}
	if req, res := consentEvents(t, ts.logDir, id); req.Type == "" || res.DecisionMode != ModeTimeout {
		t.Fatalf("the run must have paused and resolved: %v", eventTypes(events))
	}
	if rep := completeness.Check(events); rep.Verdict != completeness.Complete || rep.DoorCalls != 0 {
		t.Fatalf("completeness = %+v over %v", rep, eventTypes(events))
	}
}

// TestCancelRacesResumeExactlyOnce: the invoker's cancel and resume fire at
// once at one paused run; the arbiter lets exactly one consume the request,
// so the ledger records exactly one approval_resolved.
func TestCancelRacesResumeExactlyOnce(t *testing.T) {
	for range 10 {
		ts := newResumeServer(t, time.Minute)
		id := ts.startPausingAsk(t)
		p := ts.waitPaused(t, id).Pending
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			_, _ = ts.resumeErr(id, goodToken, resumeBody{p.RequestID, "grant"})
		}()
		go func() {
			defer wg.Done()
			<-start
			ts.doErr(http.MethodPost, "/v1/runs/"+id+"/cancel", goodToken)
		}()
		close(start)
		wg.Wait()
		ts.waitStatus(t, id)
		events, _, err := engine.ReadLog(ts.logDir, id)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, e := range events {
			if e.Type == "approval_resolved" {
				n++
			}
		}
		if n != 1 {
			t.Fatalf("approval_resolved recorded %d times: %v", n, eventTypes(events))
		}
		// Exactly one of the two legal outcomes, never a blend of them.
		_, res := consentEvents(t, ts.logDir, id)
		granted := res.Decision == "granted" && res.DecisionMode == ModeResume
		cancelled := res.Decision == "denied" && res.DecisionMode == ModeCancelled &&
			res.Approver != nil && res.Approver.Subject == testInvoker.Subject && res.Approver.Issuer == testInvoker.Issuer
		if granted == cancelled {
			t.Fatalf("approval_resolved is not exactly one legal shape: %+v", res)
		}
	}
}

// TestCancelPausedWithoutPendingFailsClosed pins the defensive branch: a run
// in approval_required with no pending request is a defect, so even its
// invoker's cancel is refused (cancelInconsistent) with no ctx cancel and no
// state change. (Racing the timer too is impractical at the 1-minute timeout.)
func TestCancelPausedWithoutPendingFailsClosed(t *testing.T) {
	tbl := newRunTable()
	cancelled := false
	id, err := tbl.mint(t.TempDir(), testInvoker, func() { cancelled = true }, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	tbl.m[id].status = apiclient.StatusApprovalRequired // pending left nil
	st, out := tbl.cancelRun(id, testInvoker)
	if out != cancelInconsistent || cancelled || st.status != apiclient.StatusApprovalRequired || tbl.m[id].status != apiclient.StatusApprovalRequired {
		t.Fatalf("out=%v cancelled=%v status=%q", out, cancelled, st.status)
	}
}

// Shapes of a served ask's ledger for the answer tests: the classifier always
// spawns (and always has an output digest); a leaf spawns only on a match.
const (
	askMatched = "matched" // classifier spawn, then the leaf's, and the leaf answered
	askNoMatch = "nomatch" // classifier spawn only; the run still ends succeeded
	askFailed  = "failed"  // classifier spawn, leaf spawn failed; run ends failed
)

const classifierPick = `{"role":"nobody","workflow":"none"}`

// answerAsk is an askRun shaped like the real orchestration's ledger: the
// answer body goes to the artifact store and each spawn event carries only a
// sha256. Only a matched ask reports its leaf's digest through pause.Answered.
func answerAsk(t *testing.T, logDir, artDir, shape, body string) func(context.Context, string, string, *engine.Origin, AskPause) (engine.Result, error) {
	return func(_ context.Context, runID, _ string, origin *engine.Origin, pause AskPause) (engine.Result, error) {
		log, err := engine.OpenLog(logDir, runID)
		if err != nil {
			return engine.Result{}, err
		}
		defer func() { _ = log.Close() }()
		bind := engine.Binding{Invoker: testInvoker, Role: "orchestrator", Workflow: "ask", RunID: runID}
		app := func(e engine.Event) {
			e.Time = time.Now().UTC()
			e.Binding = bind
			if err := log.Append(e); err != nil {
				t.Error(err)
			}
		}
		store, err := artifact.NewStore(artDir)
		if err != nil {
			t.Error(err)
		}
		put := func(b string) string {
			sha, _, err := store.Put(b)
			if err != nil {
				t.Error(err)
			}
			return sha
		}
		app(engine.Event{Type: "workflow_started", Origin: origin, DoorAccounting: engine.DoorAccountingAdmission})
		app(engine.Event{Type: "step_started", Step: "orchestrate", Agent: "orchestrator"})
		app(engine.Event{Type: "spawn", Agent: "orchestrator", Status: "succeeded", ChildRunID: "classifier", OutputSHA: put(classifierPick)})
		status := "succeeded"
		switch shape {
		case askMatched:
			sha := put(body)
			app(engine.Event{Type: "spawn", Agent: "orchestrator", Status: "succeeded", ChildRunID: "leaf", OutputSHA: sha})
			pause.Answered(runID, sha)
		case askFailed:
			app(engine.Event{Type: "spawn", Agent: "orchestrator", Status: "failed", ChildRunID: "leaf"})
			status = "failed"
		}
		zero := 0
		app(engine.Event{Type: "step_succeeded", Step: "orchestrate", DoorCalls: &zero})
		app(engine.Event{Type: "workflow_finished", Status: status})
		return engine.Result{RunID: runID, Status: status}, nil
	}
}

func newAnswerServer(t *testing.T) *testServer {
	t.Helper()
	artDir := filepath.Join(t.TempDir(), "arts")
	return newTestServerCfg(t, &fakeHost{}, twoUserAuth{}, 3, investigate.Options{}, func(c *Config) { c.ArtifactDir = artDir })
}

func (ts *testServer) askAnswer(t *testing.T, shape, body string) string {
	t.Helper()
	ts.host.ask = answerAsk(t, ts.logDir, ts.srv.cfg.ArtifactDir, shape, body)
	resp, b := ts.do(t, http.MethodPost, "/v1/ask", goodToken, map[string]string{"prompt": "q"})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("%d %s", resp.StatusCode, b)
	}
	id := decode[apiclient.RunAccepted](t, b).RunID
	ts.waitStatus(t, id)
	return id
}

// A matched ask returns the LEAF's bytes, never the classifier's pick, and the
// any-invoker status view carries neither the body nor its digest.
func TestGetAnswerInvokerGetsLeafBytesNotClassifier(t *testing.T) {
	ts := newAnswerServer(t)
	want := "Refunds take 14 days.\n\n  Trailing  \n"
	id := ts.askAnswer(t, askMatched, want)
	resp, body := ts.do(t, http.MethodGet, "/v1/runs/"+id+"/answer", goodToken, nil)
	if resp.StatusCode != http.StatusOK || string(body) != want {
		t.Fatalf("%d %q, want 200 %q", resp.StatusCode, body, want)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Fatalf("Content-Type = %q", ct)
	}
	sum := sha256.Sum256([]byte(want))
	_, sb := ts.do(t, http.MethodGet, "/v1/runs/"+id, goodToken, nil)
	if st := decode[apiclient.RunStatus](t, sb); st.Status != "succeeded" || strings.Contains(string(sb), "Refunds take") || strings.Contains(string(sb), hex.EncodeToString(sum[:])) {
		t.Fatalf("status view must carry neither the answer nor its digest: %s", sb)
	}
}

// A null or off-menu pick ends the ask succeeded with no leaf: the only
// succeeded spawn is the classifier's, and it must never be served as an answer.
func TestGetAnswerNoMatchIs409NotTheClassifierPick(t *testing.T) {
	ts := newAnswerServer(t)
	id := ts.askAnswer(t, askNoMatch, "")
	resp, body := ts.do(t, http.MethodGet, "/v1/runs/"+id+"/answer", goodToken, nil)
	if resp.StatusCode != http.StatusConflict || string(body) != "run has no answer\n" {
		t.Fatalf("%d %q, want 409 fixed", resp.StatusCode, body)
	}
}

func TestGetAnswerOtherInvokerForbiddenNoBody(t *testing.T) {
	ts := newAnswerServer(t)
	id := ts.askAnswer(t, askMatched, "secret answer")
	for _, tok := range []string{otherToken, otherIssuerToken} {
		resp, body := ts.do(t, http.MethodGet, "/v1/runs/"+id+"/answer", tok, nil)
		if resp.StatusCode != http.StatusForbidden || strings.Contains(string(body), "secret") {
			t.Fatalf("%d %q, want 403 with no answer", resp.StatusCode, body)
		}
	}
	if !strings.Contains(ts.logs.String(), "answer refused") {
		t.Fatalf("want an operational-log line:\n%s", ts.logs.String())
	}
	if resp, _ := ts.do(t, http.MethodGet, "/v1/runs/"+id+"/answer", goodToken, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("invoker after refused reads = %d", resp.StatusCode)
	}
}

func TestGetAnswerUnknownRunIs404(t *testing.T) {
	ts := newAnswerServer(t)
	resp, _ := ts.do(t, http.MethodGet, "/v1/runs/r-deadbeef/answer", goodToken, nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("= %d, want 404", resp.StatusCode)
	}
}

func TestGetAnswerUnauthenticatedIs401(t *testing.T) {
	ts := newAnswerServer(t)
	id := ts.askAnswer(t, askMatched, "a")
	if resp, _ := ts.do(t, http.MethodGet, "/v1/runs/"+id+"/answer", "", nil); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("= %d, want 401", resp.StatusCode)
	}
}

// In flight (paused) reads "yet"; terminal without an answer reads plainly.
func TestGetAnswerYetVersusNone(t *testing.T) {
	ts := newAnswerServer(t)
	pid := ts.startPausingAsk(t)
	ts.waitPaused(t, pid)
	resp, body := ts.do(t, http.MethodGet, "/v1/runs/"+pid+"/answer", goodToken, nil)
	if resp.StatusCode != http.StatusConflict || string(body) != "run has no answer yet\n" {
		t.Fatalf("paused: %d %q", resp.StatusCode, body)
	}
	id := ts.askAnswer(t, askFailed, "")
	resp, body = ts.do(t, http.MethodGet, "/v1/runs/"+id+"/answer", goodToken, nil)
	if resp.StatusCode != http.StatusConflict || string(body) != "run has no answer\n" {
		t.Fatalf("failed: %d %q", resp.StatusCode, body)
	}
}

// A plain run that spawned children has spawn events but is not an ask: no
// answer is ever recorded for it.
func TestGetAnswerNonAskRunIs409(t *testing.T) {
	ts := newAnswerServer(t)
	resp, b := ts.do(t, http.MethodPost, "/v1/runs", goodToken, runReq)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("%d %s", resp.StatusCode, b)
	}
	id := decode[apiclient.RunAccepted](t, b).RunID
	ts.waitStatus(t, id)
	resp, body := ts.do(t, http.MethodGet, "/v1/runs/"+id+"/answer", goodToken, nil)
	if resp.StatusCode != http.StatusConflict || string(body) != "run has no answer\n" {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
}

func TestGetAnswerStoreErrors(t *testing.T) {
	ts := newAnswerServer(t)
	id := ts.askAnswer(t, askMatched, "gone soon")
	dir := ts.srv.cfg.ArtifactDir
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("gone soon"))
	path := filepath.Join(dir, hex.EncodeToString(sum[:]))
	// An unreadable file is an IO error, not "gone".
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	resp, body := ts.do(t, http.MethodGet, "/v1/runs/"+id+"/answer", goodToken, nil)
	if os.Geteuid() != 0 && (resp.StatusCode != http.StatusInternalServerError || strings.Contains(string(body), dir)) {
		t.Fatalf("unreadable: %d %q, want 500 with no path", resp.StatusCode, body)
	}
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	resp, body = ts.do(t, http.MethodGet, "/v1/runs/"+id+"/answer", goodToken, nil)
	if resp.StatusCode != http.StatusGone || strings.Contains(string(body), dir) {
		t.Fatalf("%d %q, want 410 with no path", resp.StatusCode, body)
	}
	if _, err := os.Stat(dir); err == nil {
		t.Fatalf("a GET must not recreate the store directory (%d entries before)", len(entries))
	}
}

// The ask-only gate after Admit refuses synchronously, like Admit: 403, a
// recorded run_refused, nothing run.
func TestPostAskAskGateRefusedSynchronously(t *testing.T) {
	reason := "workflow ask depends on agent orchestrator, which is disabled"
	host := &fakeHost{askAdmitReason: reason, askAdmitKind: engine.RefuseConfigState}
	ts := newTestServer(t, host, fakeAuth{}, 1)
	resp, body := ts.do(t, http.MethodPost, "/v1/ask", goodToken, map[string]string{"prompt": "hi"})
	acc := decode[apiclient.RunAccepted](t, body)
	if resp.StatusCode != http.StatusUnprocessableEntity || acc.Status != apiclient.StatusRefused || acc.Reason != reason {
		t.Fatalf("%d %+v", resp.StatusCode, acc)
	}
	events, _, err := engine.ReadLog(ts.logDir, acc.RunID)
	if err != nil || len(events) != 1 || events[0].Type != "run_refused" || events[0].Reason != reason {
		t.Fatalf("events=%+v err=%v", events, err)
	}
	if host.askCalls.Load() != 0 {
		t.Fatal("a refused ask must not run")
	}
}

// TestStartRunConfigStateRefusalIs422AndLedgered: a config-state refusal (a
// disabled agent) is 422 with the real reason and one recorded run_refused,
// while an authorization refusal on the same door stays 403.
func TestStartRunConfigStateRefusalIs422AndLedgered(t *testing.T) {
	reason := `workflow "fix-bug" depends on agent "planner", which is disabled in the registry`
	ts := newTestServer(t, &fakeHost{admitReason: reason, admitKind: engine.RefuseConfigState}, fakeAuth{}, 1)
	resp, body := ts.do(t, http.MethodPost, "/v1/runs", goodToken, map[string]string{"role": "se", "workflow": "fix-bug", "input": "x"})
	acc := decode[apiclient.RunAccepted](t, body)
	if resp.StatusCode != http.StatusUnprocessableEntity || acc.Status != apiclient.StatusRefused || acc.Reason != reason {
		t.Fatalf("%d %+v", resp.StatusCode, acc)
	}
	events, _, err := engine.ReadLog(ts.logDir, acc.RunID)
	if err != nil || len(events) != 1 || events[0].Type != "run_refused" || events[0].Reason != reason {
		t.Fatalf("events=%+v err=%v", events, err)
	}
	// The ask door's first gate maps the same way.
	ts2 := newTestServer(t, &fakeHost{admitReason: reason, admitKind: engine.RefuseConfigState}, fakeAuth{}, 1)
	if resp, _ := ts2.do(t, http.MethodPost, "/v1/ask", goodToken, map[string]string{"prompt": "hi"}); resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("ask door: %d", resp.StatusCode)
	}
}

// TestStartAskAuthorizationRefusalBeatsConfigState: the ask door asks Admit
// before AdmitAsk, so a caller refused for authorization gets 403 with the
// groups reason and exactly one recorded refusal carrying it — never the
// orchestrator's 422, even when the ask-only gate would also refuse.
func TestStartAskAuthorizationRefusalBeatsConfigState(t *testing.T) {
	groups := `role "orchestrator" requires membership in one of its allowed groups (eng); the invoker's groups don't qualify`
	host := &fakeHost{admitReason: groups, askAdmitReason: "workflow ask depends on agent orchestrator, which is disabled", askAdmitKind: engine.RefuseConfigState}
	ts := newTestServer(t, host, fakeAuth{}, 1)
	resp, body := ts.do(t, http.MethodPost, "/v1/ask", goodToken, map[string]string{"prompt": "hi"})
	acc := decode[apiclient.RunAccepted](t, body)
	if resp.StatusCode != http.StatusForbidden || acc.Status != apiclient.StatusRefused || acc.Reason != groups {
		t.Fatalf("%d %+v", resp.StatusCode, acc)
	}
	events, _, err := engine.ReadLog(ts.logDir, acc.RunID)
	if err != nil || len(events) != 1 || events[0].Type != "run_refused" || events[0].Reason != groups {
		t.Fatalf("events=%+v err=%v", events, err)
	}
}
