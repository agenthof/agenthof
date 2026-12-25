package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/agenthof/agenthof/internal/apiclient"
)

func auditServer(t *testing.T, s *admitStack, id, token string) (int, string) {
	t.Helper()
	var out bytes.Buffer
	code := cmdAudit([]string{id, "--server", s.ts.URL, "--token", token}, &out)
	return code, out.String()
}

func TestAuditServerReadsAPointRunAsItsAdmittedInvoker(t *testing.T) {
	s := newAdmitStack(t, audPoint)
	res := s.admitOK(t, s.invokerToken(subInvoker), s.pointToken(subOrg), "p-org", "org-operated")

	code, out := auditServer(t, s, res.RunID, s.invokerToken(subInvoker))
	// An admitted, not-yet-closed run is unterminated on the witnessed side,
	// the same exit the plain audit gives a run with no final event.
	if code != exitUnterminated {
		t.Fatalf("exit %d\n%s", code, out)
	}
	for _, want := range []string{
		"witnessed (recorded by the control plane):", "witness ledger: intact",
		"role worker", "workflow main", "class org-operated", "config " + res.ConfigHash,
		"reported (the point's own ledger; not verified as true):",
		"not yet reported",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("output missing %q:\n%s", want, out)
		}
	}
	s.noPathLeak(t, out)

	// A different person's token: refused, and the refusal names neither the
	// point nor the config hash.
	code, out = auditServer(t, s, res.RunID, s.invokerToken(subOther))
	if code == 0 {
		t.Fatalf("another invoker was shown the run:\n%s", out)
	}
	if strings.Contains(out, "p-org") || strings.Contains(out, res.ConfigHash) || !strings.Contains(out, "another invoker") {
		t.Fatalf("refusal %q", out)
	}
	s.noPathLeak(t, out)
}

func TestAuditServerFallsBackToThePlainRunPath(t *testing.T) {
	s := newAdmitStack(t, audPoint)
	// An id that is no point run: the plain route answers (here: no such run).
	code, out := auditServer(t, s, "r-0000000000000000", s.invokerToken(subInvoker))
	if code == 0 || !strings.Contains(out, "audit: ") || !strings.Contains(out, "not found") || strings.Contains(out, "another invoker") {
		t.Fatalf("exit %d %q", code, out)
	}

	// A plain run still audits as before.
	body := map[string]any{"role": "worker", "workflow": "main", "input": "hi"}
	st, raw := s.do(t, http.MethodPost, "/v1/runs", s.invokerToken(subInvoker), "", body)
	if st >= 300 && st != http.StatusUnprocessableEntity {
		t.Fatalf("plain run: %d %s", st, raw)
	}
	var started struct {
		RunID string `json:"run_id"`
	}
	if err := json.Unmarshal(raw, &started); err != nil || started.RunID == "" {
		t.Fatalf("run start %s: %v", raw, err)
	}
	id := started.RunID
	// The run is asynchronous: poll the audit until its ledger reads whole.
	var plain string
	for i := 0; i < 200; i++ {
		_, plain = auditServer(t, s, id, s.invokerToken(subInvoker))
		if strings.Contains(plain, "ledger integrity: verified") {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !strings.Contains(plain, "ledger integrity: verified") {
		t.Fatalf("plain audit output:\n%s", plain)
	}
}

func TestRenderPointRunNeverCallsAnEmptyReportedClassOK(t *testing.T) {
	v := apiclient.PointRunView{Point: "p", RunID: "r-1"}
	v.Witnessed = apiclient.PointWitnessedView{Label: "witnessed", Integrity: "intact"}
	v.Reported = apiclient.PointReportedRunView{Label: "reported", Status: apiclient.PointReportedNotYet}
	var b bytes.Buffer
	renderPointRun(&b, v)
	if !strings.Contains(b.String(), "not yet reported") || strings.Contains(b.String(), "finished") {
		t.Fatalf("%s", b.String())
	}
}

// pointStub answers GET /v1/points/runs/{id} with a fixed status and body.
func pointStub(t *testing.T, status int, retryAfter string, v any) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if retryAfter != "" {
			w.Header().Set("Retry-After", retryAfter)
		}
		if v == nil {
			http.Error(w, "x", status)
			return
		}
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func pointView(integrity, witnessVerdict, reportedVerdict string) apiclient.PointRunView {
	return apiclient.PointRunView{
		Point: "p", RunID: "r-1",
		Witnessed: apiclient.PointWitnessedView{Label: "witnessed", Integrity: integrity, Verdict: witnessVerdict, Role: "worker", Workflow: "main"},
		Reported:  apiclient.PointReportedRunView{Label: "reported", Status: apiclient.PointReportedPresent, Verdict: reportedVerdict},
	}
}

func TestAuditServerPointRunExitCodesMatchThePlainAudit(t *testing.T) {
	cases := []struct {
		name string
		view apiclient.PointRunView
		want int
	}{
		{"complete", pointView("intact", "complete", ""), 0},
		{"witnessed gap", pointView("intact", "gap", ""), exitGap},
		{"witnessed unterminated", pointView("intact", "unterminated", ""), exitUnterminated},
		{"broken chain", pointView("broken", "", ""), 1},
		{"intact with no verdict", pointView("intact", "", ""), exitUnterminated},
		{"intact with an unknown verdict", pointView("intact", "mystery", ""), exitUnterminated},
		// The point's own claim never drives the exit code.
		{"reported gap alone", pointView("intact", "complete", "gap"), 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			url := pointStub(t, http.StatusOK, "", c.view)
			var out bytes.Buffer
			if code := cmdAudit([]string{"r-1", "--server", url, "--token", "t"}, &out); code != c.want {
				t.Fatalf("exit %d want %d\n%s", code, c.want, out.String())
			}
		})
	}
}

func TestAuditServerPointRunTransportRefusals(t *testing.T) {
	cases := []struct {
		name       string
		status     int
		retryAfter string
		want       string
	}{
		{"unauthorized", http.StatusUnauthorized, "", "--token"},
		{"retry", http.StatusServiceUnavailable, "2", "try again"},
		{"forbidden", http.StatusForbidden, "", "another invoker"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			url := pointStub(t, c.status, c.retryAfter, nil)
			var out bytes.Buffer
			if code := cmdAudit([]string{"r-1", "--server", url, "--token", "t"}, &out); code != 1 || !strings.Contains(out.String(), c.want) {
				t.Fatalf("exit %d %q", code, out.String())
			}
		})
	}
}

func TestAuditServerPointRunPrintsTheServersReasonFor503(t *testing.T) {
	for _, c := range []struct{ body, want, notWant string }{
		{"identity provider unavailable", "identity provider unavailable", "being written"},
		{"run is being written; retry", "being written", "identity provider"},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, c.body, http.StatusServiceUnavailable)
		}))
		var out bytes.Buffer
		code := cmdAudit([]string{"r-1", "--server", srv.URL, "--token", "t"}, &out)
		srv.Close()
		if code != 1 || !strings.Contains(out.String(), c.want) || strings.Contains(out.String(), c.notWant) || !strings.Contains(out.String(), "try again") {
			t.Errorf("body %q: exit %d %q", c.body, code, out.String())
		}
	}
}
