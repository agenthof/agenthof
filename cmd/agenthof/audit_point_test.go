package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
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
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	for _, want := range []string{
		"witnessed (recorded by the control plane):",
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
	if code == 0 || !strings.Contains(out, "audit:") || strings.Contains(out, "another invoker") {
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
	// The run is asynchronous: wait for its ledger to settle.
	for i := 0; i < 100; i++ {
		if _, err := os.Stat(filepath.Join(s.logDir, id+".jsonl")); err == nil {
			time.Sleep(200 * time.Millisecond)
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	_, out = auditServer(t, s, id, s.invokerToken(subInvoker))
	if !strings.Contains(out, "ledger integrity: verified") {
		t.Fatalf("plain audit output:\n%s", out)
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
