package serve

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/agenthof/agenthof/internal/apiclient"
	"github.com/agenthof/agenthof/internal/engine"
	"github.com/agenthof/agenthof/internal/identity"
	"github.com/agenthof/agenthof/internal/investigate"
	"github.com/agenthof/agenthof/internal/points"
)

const pointRunID = "r-0a1b2c"

// pointsFixture is a serve with the admit routes on and a real points root
// holding one witnessed run admitted for testInvoker.
type pointsFixture struct {
	*admitFixture
	root string
}

func newPointsFixture(t *testing.T, auth Authenticator) *pointsFixture {
	t.Helper()
	f := &admitFixture{
		point: &stubPoint{w: identity.Workload{Issuer: "https://iss", Subject: "pt-1"}},
		admit: &stubAdmit{},
	}
	f.ts = newTestServerCfg(t, &fakeHost{}, auth, 4, investigate.Options{}, func(c *Config) {
		c.PointAuth, c.PointAudience, c.Admit = f.point, "aud", f.admit
	})
	return &pointsFixture{admitFixture: f, root: filepath.Dir(f.ts.srv.cfg.ControlLog)}
}

func (p *pointsFixture) admitRun(t *testing.T, runID string, inv identity.Invoker) *points.WitnessLog {
	t.Helper()
	w, err := points.OpenWitness(p.root, "p1", engine.Binding{Invoker: inv, Role: "analyst", Workflow: "report", RunID: runID})
	if err != nil {
		t.Fatal(err)
	}
	exp := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	if err := w.AppendAdmitted("cfg1", "standard", "inst1", exp, exp.Add(time.Minute), false); err != nil {
		t.Fatal(err)
	}
	return w
}

func (p *pointsFixture) get(t *testing.T, id string) (*http.Response, []byte) {
	t.Helper()
	return p.ts.do(t, http.MethodGet, "/v1/points/runs/"+id, goodToken, nil)
}

func TestPointRunAdmittedInvokerReadsWitnessed(t *testing.T) {
	p := newPointsFixture(t, fakeAuth{})
	w := p.admitRun(t, pointRunID, testInvoker)
	if _, err := w.AppendChildRefused("auditor", "deep", points.ReasonChildAgentDisabled, "inst1", "ghost"); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()

	resp, body := p.get(t, pointRunID)
	if resp.StatusCode != 200 {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	var v apiclient.PointRunView
	if err := json.Unmarshal(body, &v); err != nil {
		t.Fatal(err)
	}
	if v.Point != "p1" || v.RunID != pointRunID || v.Witnessed.Label != "witnessed" || v.Witnessed.Integrity != points.IntegrityIntact ||
		v.Witnessed.Role != "analyst" || v.Witnessed.Workflow != "report" || v.Witnessed.ChildRefusals != 1 || v.Witnessed.ConfigHash != "cfg1" {
		t.Errorf("witnessed = %+v", v)
	}
	if v.Witnessed.Verdict == "" {
		t.Errorf("no witness verdict: %+v", v.Witnessed)
	}
	if strings.Contains(string(body), "/Users") || strings.Contains(string(body), p.root) {
		t.Errorf("host path in body: %s", body)
	}
}

func TestPointRunReportedIsNotYetReportedNotAnError(t *testing.T) {
	p := newPointsFixture(t, fakeAuth{})
	_ = p.admitRun(t, pointRunID, testInvoker).Close()
	resp, body := p.get(t, pointRunID)
	var v apiclient.PointRunView
	if resp.StatusCode != 200 || json.Unmarshal(body, &v) != nil {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	if v.Reported.Label != "reported" || v.Reported.Status != apiclient.PointReportedNotYet {
		t.Errorf("reported = %+v", v.Reported)
	}
}

type fixedAuth struct{ inv identity.Invoker }

func (f fixedAuth) Authenticate(context.Context, string) (identity.Invoker, error) { return f.inv, nil }

func TestPointRunOtherInvokerForbidden(t *testing.T) {
	owner := identity.Invoker{Subject: "sub-owner", Issuer: "https://idp.test", Email: "dana@example.com"}
	for name, caller := range map[string]identity.Invoker{
		"same email, different subject":  {Subject: "sub-other", Issuer: "https://idp.test", Email: "dana@example.com"},
		"same subject, different issuer": {Subject: "sub-owner", Issuer: "https://other.test", Email: "dana@example.com"},
	} {
		t.Run(name, func(t *testing.T) {
			p := newPointsFixture(t, fixedAuth{caller})
			w := p.admitRun(t, pointRunID, owner)
			_, _ = w.AppendChildRefused("auditor", "secret-flow", points.ReasonChildAgentDisabled, "inst1", "ghost")
			_ = w.Close()
			resp, body := p.get(t, pointRunID)
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("status %d: %s", resp.StatusCode, body)
			}
			for _, leak := range []string{"analyst", "secret-flow", "cfg1", "p1", "sub-owner", pointRunID} {
				if strings.Contains(string(body), leak) {
					t.Errorf("403 body leaks %q: %s", leak, body)
				}
			}
		})
	}
}

func TestPointRunChildRefusalOnlyForParentsInvoker(t *testing.T) {
	owner := identity.Invoker{Subject: "sub-owner", Issuer: "https://idp.test"}
	p := newPointsFixture(t, fixedAuth{owner})
	w := p.admitRun(t, pointRunID, owner)
	_, _ = w.AppendChildRefused("auditor", "deep", points.ReasonChildAgentDisabled, "inst1", "ghost")
	_ = w.Close()
	resp, body := p.get(t, pointRunID)
	var v apiclient.PointRunView
	if resp.StatusCode != 200 || json.Unmarshal(body, &v) != nil || v.Witnessed.ChildRefusals != 1 {
		t.Fatalf("owner: %d %s", resp.StatusCode, body)
	}
	// A different invoker, same server and same run, is refused.
	q := newPointsFixture(t, fixedAuth{identity.Invoker{Subject: "sub-other", Issuer: "https://idp.test"}})
	wq := q.admitRun(t, pointRunID, owner)
	_, _ = wq.AppendChildRefused("auditor", "deep", points.ReasonChildAgentDisabled, "inst1", "ghost")
	_ = wq.Close()
	if resp, body := q.get(t, pointRunID); resp.StatusCode != http.StatusForbidden || strings.Contains(string(body), "child") {
		t.Fatalf("non-parent: %d %s", resp.StatusCode, body)
	}
}

func TestPointRunUnknownIs404(t *testing.T) {
	p := newPointsFixture(t, fakeAuth{})
	if resp, body := p.get(t, "r-ffff"); resp.StatusCode != 404 {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
}

func TestPointRunBadIDIs400(t *testing.T) {
	p := newPointsFixture(t, fakeAuth{})
	if resp, _ := p.get(t, "r-zz"); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("r-zz: %d", resp.StatusCode)
	}
	if resp, _ := p.get(t, "r-"+strings.Repeat("a", 200)); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("long id: %d", resp.StatusCode)
	}
	if resp, _ := p.get(t, "%2e%2e"); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("dotdot: %d", resp.StatusCode)
	}
	if resp, _ := p.get(t, "x"); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("x: %d", resp.StatusCode)
	}
}

func TestPointRunRequiresBearer(t *testing.T) {
	p := newPointsFixture(t, fakeAuth{})
	_ = p.admitRun(t, pointRunID, testInvoker).Close()
	if resp, _ := p.ts.do(t, http.MethodGet, "/v1/points/runs/"+pointRunID, "", nil); resp.StatusCode != 401 {
		t.Errorf("no bearer: %d", resp.StatusCode)
	}
}

// A read racing appends sees a consistent snapshot or a retryable 503 —
// never a broken verdict.
func TestPointRunConcurrentAppendNeverBroken(t *testing.T) {
	p := newPointsFixture(t, fakeAuth{})
	w := p.admitRun(t, pointRunID, testInvoker)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer func() { _ = w.Close() }()
		for i := 0; i < 150; i++ {
			_, _ = w.AppendChildRefused("auditor", "deep", points.ReasonChildAgentDisabled, "inst1", "ghost")
		}
		_ = w.AppendClosed(0, "", "succeeded")
	}()
	for i := 0; i < 150; i++ {
		resp, body := p.get(t, pointRunID)
		switch resp.StatusCode {
		case 200:
			var v apiclient.PointRunView
			if err := json.Unmarshal(body, &v); err != nil {
				t.Fatal(err)
			}
			if v.Witnessed.Integrity == points.IntegrityBroken {
				t.Fatalf("broken verdict on a live append: %s", body)
			}
			if v.Witnessed.Verdict == "" {
				t.Fatalf("200 with an empty verdict: %s", body)
			}
			if v.Witnessed.Closed != (v.Witnessed.Verdict == "complete") {
				t.Fatalf("verdict disagrees with counts: %s", body)
			}
		case 503:
		default:
			t.Fatalf("status %d: %s", resp.StatusCode, body)
		}
	}
	wg.Wait()
}

func TestPointRunRoutesAbsentWithoutAdmit(t *testing.T) {
	ts := newTestServerCfg(t, &fakeHost{}, fakeAuth{}, 4, investigate.Options{}, nil)
	if resp, _ := ts.do(t, http.MethodGet, "/v1/points/runs/"+pointRunID, goodToken, nil); resp.StatusCode != 404 {
		t.Errorf("status %d", resp.StatusCode)
	}
	// Existing reads are unchanged.
	if resp, _ := ts.do(t, http.MethodGet, "/v1/runs", goodToken, nil); resp.StatusCode != 200 {
		t.Errorf("GET /v1/runs: %d", resp.StatusCode)
	}
}

// tamperWitness rewrites old to new in the run's witness file.
func tamperWitness(t *testing.T, p *pointsFixture, old, repl string) {
	t.Helper()
	path := points.WitnessPath(p.root, "p1", pointRunID)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(data, []byte(old)) {
		t.Fatalf("%q not in witness", old)
	}
	if err := os.WriteFile(path, bytes.Replace(data, []byte(old), []byte(repl), 1), 0o600); err != nil {
		t.Fatal(err)
	}
}

// appendTwoReceipts adds two receipts and closes the log, so the admission is
// followed by two further records.
func appendTwoReceipts(t *testing.T, w *points.WitnessLog) {
	t.Helper()
	for i, h := range []string{"h-second", "h-third"} {
		if err := w.AppendReportReceived(i+1, h, time.Now(), false, false); err != nil {
			t.Fatal(err)
		}
	}
	_ = w.Close()
}

func TestPointRunBrokenChainAfterAdmissionIsReportedBrokenToItsInvoker(t *testing.T) {
	p := newPointsFixture(t, fakeAuth{})
	w := p.admitRun(t, pointRunID, testInvoker)
	appendTwoReceipts(t, w)
	tamperWitness(t, p, "h-second", "h-forged")

	resp, body := p.get(t, pointRunID)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	var v apiclient.PointRunView
	if err := json.Unmarshal(body, &v); err != nil {
		t.Fatal(err)
	}
	if v.Witnessed.Integrity != points.IntegrityBroken || v.Witnessed.Class != "standard" {
		t.Errorf("witnessed = %+v", v.Witnessed)
	}
}

func TestPointRunBrokenChainStaysForbiddenToAnotherInvoker(t *testing.T) {
	other := identity.Invoker{Subject: "sub-other", Issuer: testInvoker.Issuer}
	p := newPointsFixture(t, fixedAuth{other})
	w := p.admitRun(t, pointRunID, testInvoker)
	appendTwoReceipts(t, w)
	tamperWitness(t, p, "h-second", "h-forged")
	if resp, body := p.get(t, pointRunID); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
}

func TestPointRunBrokenFirstRecordIsNeverShown(t *testing.T) {
	p := newPointsFixture(t, fakeAuth{})
	w := p.admitRun(t, pointRunID, testInvoker)
	appendTwoReceipts(t, w)
	tamperWitness(t, p, "cfg1", "cfg9")
	resp, body := p.get(t, pointRunID)
	if resp.StatusCode == http.StatusOK || strings.Contains(string(body), "analyst") || strings.Contains(string(body), "cfg") {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
}
