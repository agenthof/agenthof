package serve

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/agenthof/agenthof/internal/apiclient"
	"github.com/agenthof/agenthof/internal/engine"
	"github.com/agenthof/agenthof/internal/identity"
	"github.com/agenthof/agenthof/internal/investigate"
)

const otherToken = "other-token-0123456789"

var otherInvoker = identity.Invoker{Subject: "eve@example.com", Issuer: testInvoker.Issuer, Method: "oidc"}

// twoUserAuth accepts goodToken (the run's invoker) and otherToken (a
// different verified identity).
type twoUserAuth struct{}

func (twoUserAuth) Authenticate(_ context.Context, raw string) (identity.Invoker, error) {
	switch raw {
	case goodToken:
		return testInvoker, nil
	case otherToken:
		return otherInvoker, nil
	}
	return identity.Invoker{}, errors.New("bad token")
}

type resumeBody struct {
	RequestID string `json:"request_id"`
	Decision  string `json:"decision"`
}

func (ts *testServer) resume(t *testing.T, id, token string, b any) int {
	t.Helper()
	resp, _ := ts.do(t, http.MethodPost, "/v1/runs/"+id+"/resume", token, b)
	return resp.StatusCode
}

func newResumeServer(t *testing.T, timeout time.Duration) *testServer {
	t.Helper()
	return newTestServerCfg(t, &fakeHost{}, twoUserAuth{}, 3, investigate.Options{}, shortApproval(timeout, 0))
}

func TestResumeGrantProceeds(t *testing.T) {
	ts := newResumeServer(t, time.Minute)
	id := ts.startPausingAsk(t)
	p := ts.waitPaused(t, id).Pending
	if code := ts.resume(t, id, goodToken, resumeBody{p.RequestID, "grant"}); code != http.StatusAccepted {
		t.Fatalf("resume = %d, want 202", code)
	}
	if st := ts.waitStatus(t, id); st.Status != "succeeded" {
		t.Fatalf("%+v", st)
	}
	_, res := consentEvents(t, ts.logDir, id)
	if res.Decision != "granted" || res.DecisionMode != ModeResume || res.RequestID != p.RequestID ||
		res.Approver == nil || res.Approver.Subject != testInvoker.Subject || res.Approver.Issuer != testInvoker.Issuer {
		t.Fatalf("approval_resolved = %+v", res)
	}
}

func TestResumeDenyIsRecordedDenied(t *testing.T) {
	ts := newResumeServer(t, time.Minute)
	id := ts.startPausingAsk(t)
	p := ts.waitPaused(t, id).Pending
	if code := ts.resume(t, id, goodToken, resumeBody{p.RequestID, "deny"}); code != http.StatusAccepted {
		t.Fatalf("resume = %d", code)
	}
	if st := ts.waitStatus(t, id); st.Status != "failed" {
		t.Fatalf("%+v", st)
	}
	_, res := consentEvents(t, ts.logDir, id)
	if res.Decision != "denied" || res.DecisionMode != ModeResume || res.Approver == nil {
		t.Fatalf("approval_resolved = %+v", res)
	}
}

func TestResumeWrongIdentity403NoWrite(t *testing.T) {
	ts := newResumeServer(t, time.Minute)
	id := ts.startPausingAsk(t)
	p := ts.waitPaused(t, id).Pending
	for _, d := range []string{"grant", "deny"} {
		if code := ts.resume(t, id, otherToken, resumeBody{p.RequestID, d}); code != http.StatusForbidden {
			t.Fatalf("%s by another identity = %d, want 403", d, code)
		}
	}
	if !strings.Contains(ts.logs.String(), "resume refused") {
		t.Fatalf("want an operational-log line:\n%s", ts.logs.String())
	}
	// Nothing was consumed or recorded: still paused, no approval_resolved.
	if st := ts.waitPaused(t, id); st.Pending == nil || st.Pending.RequestID != p.RequestID {
		t.Fatalf("a refused resume must leave the run paused: %+v", st)
	}
	if _, res := consentEvents(t, ts.logDir, id); res.Type != "" {
		t.Fatalf("a refused resume must write nothing: %+v", res)
	}
	// The invoker can still resolve it: knowing the id was never a capability,
	// and the refusal did not burn it.
	if code := ts.resume(t, id, goodToken, resumeBody{p.RequestID, "grant"}); code != http.StatusAccepted {
		t.Fatalf("invoker resume = %d", code)
	}
	ts.waitStatus(t, id)
}

func TestResumeExactlyOnce(t *testing.T) {
	ts := newResumeServer(t, time.Minute)
	id := ts.startPausingAsk(t)
	p := ts.waitPaused(t, id).Pending
	codes := make([]int, 2)
	var wg sync.WaitGroup
	for i := range codes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes[i] = ts.resume(t, id, goodToken, resumeBody{p.RequestID, "grant"})
		}()
	}
	wg.Wait()
	if codes[0]+codes[1] != 202+409 || codes[0] == codes[1] {
		t.Fatalf("codes = %v, want one 202 and one 409", codes)
	}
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
}

func TestResumeVsTimeout(t *testing.T) {
	ts := newResumeServer(t, 150*time.Millisecond)
	id := ts.startPausingAsk(t)
	p := ts.waitPaused(t, id).Pending
	ts.waitStatus(t, id) // the timer fired and the run ended
	if code := ts.resume(t, id, goodToken, resumeBody{p.RequestID, "grant"}); code != http.StatusConflict {
		t.Fatalf("resume after timeout = %d, want 409", code)
	}
	if _, res := consentEvents(t, ts.logDir, id); res.DecisionMode != ModeTimeout || res.Decision != "denied" || res.Approver != nil {
		t.Fatalf("recorded resolution = %+v, want the timeout", res)
	}
}

func TestResumeAbsentAndNotPaused(t *testing.T) {
	host := &fakeHost{}
	ts := newTestServerCfg(t, host, twoUserAuth{}, 2, investigate.Options{}, nil)
	if code := ts.resume(t, "r-deadbeef", goodToken, resumeBody{"x", "grant"}); code != http.StatusNotFound {
		t.Fatalf("absent = %d, want 404", code)
	}
	release := make(chan struct{})
	host.run = engineRun(t, ts.logDir, gateExec{release: release})
	_, body := ts.do(t, http.MethodPost, "/v1/runs", goodToken, runReq)
	id := decode[apiclient.RunAccepted](t, body).RunID
	if code := ts.resume(t, id, goodToken, resumeBody{"x", "grant"}); code != http.StatusConflict {
		t.Fatalf("running (not paused) = %d, want 409", code)
	}
	close(release)
	ts.waitStatus(t, id)
}

func TestResumeBadDecisionAndStaleRequest(t *testing.T) {
	ts := newResumeServer(t, time.Minute)
	id := ts.startPausingAsk(t)
	p := ts.waitPaused(t, id).Pending
	for name, b := range map[string]any{
		"unknown decision": resumeBody{p.RequestID, "maybe"},
		"empty decision":   resumeBody{p.RequestID, ""},
		"empty request id": resumeBody{"", "grant"},
		"malformed":        "not-an-object",
	} {
		if code := ts.resume(t, id, goodToken, b); code != http.StatusBadRequest {
			t.Errorf("%s = %d, want 400", name, code)
		}
	}
	if code := ts.resume(t, id, goodToken, resumeBody{"not-the-pending-id", "grant"}); code != http.StatusConflict {
		t.Fatalf("stale request id = %d, want 409", code)
	}
	if code := ts.resume(t, "r-nothex!", goodToken, resumeBody{p.RequestID, "grant"}); code != http.StatusBadRequest {
		t.Fatalf("bad run id = %d, want 400", code)
	}
	if code := ts.resume(t, id, "", resumeBody{p.RequestID, "grant"}); code != http.StatusUnauthorized {
		t.Fatalf("no bearer = %d, want 401", code)
	}
	// None of that resolved it.
	if code := ts.resume(t, id, goodToken, resumeBody{p.RequestID, "deny"}); code != http.StatusAccepted {
		t.Fatalf("real resume = %d", code)
	}
	ts.waitStatus(t, id)
}
