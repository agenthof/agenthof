package serve

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/agenthof/agenthof/internal/apiclient"
	"github.com/agenthof/agenthof/internal/engine"
	"github.com/agenthof/agenthof/internal/identity"
	"github.com/agenthof/agenthof/internal/investigate"
	"github.com/agenthof/agenthof/internal/points"
)

type stubAdmit struct {
	calls int
	got   AdmitRootRequest
	res   AdmitRootResult
}

func (s *stubAdmit) AdmitRoot(req AdmitRootRequest) AdmitRootResult {
	s.calls++
	s.got = req
	return s.res
}

const admitHash = "sha256:3a2f6d0c0df4546527ad1ba5c5ae63cc803851f99614247fcbf38b16b4a5d885"

type admitFixture struct {
	ts    *testServer
	point *stubPoint
	admit *stubAdmit
}

func newAdmitFixture(t *testing.T, audience string, mutate func(*Config)) *admitFixture {
	t.Helper()
	f := &admitFixture{
		point: &stubPoint{w: identity.Workload{Issuer: "https://iss", Subject: "pt-1"}},
		admit: &stubAdmit{},
	}
	f.ts = newTestServerCfg(t, &fakeHost{}, fakeAuth{}, 4, investigate.Options{}, func(c *Config) {
		c.PointAuth, c.PointAudience, c.Admit = f.point, audience, f.admit
		if mutate != nil {
			mutate(c)
		}
	})
	return f
}

func (f *admitFixture) post(t *testing.T, pointHdr string, body any) (*http.Response, string) {
	t.Helper()
	b, _ := json.Marshal(body)
	req, err := http.NewRequest(http.MethodPost, f.ts.http.URL+"/v1/admit", bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+goodToken)
	if pointHdr != "" {
		req.Header.Set("X-Agenthof-Point-Authorization", pointHdr)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, _ := io.ReadAll(resp.Body)
	return resp, string(data)
}

func okReq() apiclient.AdmitRequest {
	return apiclient.AdmitRequest{Role: "analyst", Workflow: "report", ConfigHash: admitHash}
}

func TestAdmitOKStoresWitnessAndReturns202(t *testing.T) {
	f := newAdmitFixture(t, "aud-pt", nil)
	exp := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	f.admit.res = AdmitRootResult{
		OK: true, RunID: "run-1", ConfigHash: "feedface", PointName: "pt-a", ExpiresAt: exp,
		Binding: engine.Binding{Invoker: testInvoker, Role: "analyst", Workflow: "report", RunID: "run-1"},
	}
	resp, body := f.post(t, "Bearer ptok", okReq())
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("status = %d body=%s", resp.StatusCode, body)
	}
	got := decode[apiclient.AdmitResult](t, []byte(body))
	if got.RunID != "run-1" || got.ConfigHash != "feedface" || got.Point != "pt-a" || !got.ExpiresAt.Equal(exp) ||
		got.Binding.RunID != "run-1" || got.Binding.Role != "analyst" {
		t.Fatalf("result = %+v", got)
	}
	if f.ts.srv.admits.size() != 1 {
		t.Fatalf("table size = %d, want 1", f.ts.srv.admits.size())
	}
	r := f.admit.got
	if r.Role != "analyst" || r.Workflow != "report" || r.StatedConfigHash != admitHash ||
		r.Point.Subject != "pt-1" || r.Invoker.Subject != testInvoker.Subject || r.SubjectToken != goodToken || r.Origin == nil {
		t.Fatalf("AdmitRootRequest = %+v", r)
	}
	if f.point.gotAud != "aud-pt" || f.point.gotRaw != "ptok" {
		t.Fatalf("point verified with raw=%q aud=%q", f.point.gotRaw, f.point.gotAud)
	}
}

func TestAdmitRefusedMapsStatusAndReleases(t *testing.T) {
	f := newAdmitFixture(t, "aud", nil)
	f.admit.res = AdmitRootResult{Refused: true, Reason: "role may not run workflow", Kind: engine.RefuseConfigState, Status: http.StatusForbidden}
	resp, body := f.post(t, "Bearer ptok", okReq())
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "role may not run workflow") {
		t.Fatalf("status=%d body=%q", resp.StatusCode, body)
	}
	if f.ts.srv.admits.size() != 0 || f.ts.srv.admits.reserved() != 0 {
		t.Fatal("a refusal must store nothing and release its reservation")
	}
}

func TestAdmitAuthRefusedMapsStatusAndHidesReason(t *testing.T) {
	f := newAdmitFixture(t, "aud", nil)
	f.admit.res = AdmitRootResult{AuthRefused: true, Status: http.StatusForbidden, LogReason: "point pt-1 is revoked"}
	resp, body := f.post(t, "Bearer ptok", okReq())
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if strings.Contains(body, "revoked") {
		t.Fatalf("log reason leaked to the client: %q", body)
	}
	if !strings.Contains(f.ts.logs.String(), "point pt-1 is revoked") {
		t.Fatalf("log reason not logged: %s", f.ts.logs.String())
	}
	if f.ts.srv.admits.size() != 0 || f.ts.srv.admits.reserved() != 0 {
		t.Fatal("nothing stored, reservation released")
	}
}

func TestAdmitNotConfiguredIs503AndHostNotCalled(t *testing.T) {
	f := newAdmitFixture(t, "", nil)
	resp, body := f.post(t, "Bearer ptok", okReq())
	if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(body, "admission is not available") {
		t.Fatalf("status=%d body=%q", resp.StatusCode, body)
	}
	if f.admit.calls != 0 || f.ts.srv.admits.reserved() != 0 {
		t.Fatal("host called or slot leaked")
	}
}

func TestAdmitMissingPointTokenIs401(t *testing.T) {
	f := newAdmitFixture(t, "aud", nil)
	resp, body := f.post(t, "", okReq())
	if resp.StatusCode != http.StatusUnauthorized || strings.TrimSpace(body) != "unauthorized" {
		t.Fatalf("status=%d body=%q", resp.StatusCode, body)
	}
	if f.admit.calls != 0 || f.ts.srv.admits.reserved() != 0 {
		t.Fatal("host called or slot leaked")
	}
}

func TestAdmitPointVerifyFailureIs401FixedBody(t *testing.T) {
	f := newAdmitFixture(t, "aud", nil)
	f.point.err = io.ErrUnexpectedEOF
	resp, body := f.post(t, "Bearer ptok", okReq())
	if resp.StatusCode != http.StatusUnauthorized || strings.Contains(body, "EOF") || strings.Contains(body, "ptok") {
		t.Fatalf("status=%d body=%q", resp.StatusCode, body)
	}
	if f.admit.calls != 0 {
		t.Fatal("host called")
	}
}

func TestAdmitBadShapeIs400BeforeAuthPoint(t *testing.T) {
	long := strings.Repeat("a", 129)
	for name, req := range map[string]apiclient.AdmitRequest{
		"empty role":      {Role: "", Workflow: "w", ConfigHash: admitHash},
		"escape role":     {Role: "r\x1b[31m", Workflow: "w", ConfigHash: admitHash},
		"empty workflow":  {Role: "r", Workflow: "", ConfigHash: admitHash},
		"escape workflow": {Role: "r", Workflow: "w\x1b[2J", ConfigHash: admitHash},
		"empty hash":      {Role: "r", Workflow: "w", ConfigHash: ""},
		"upper hash":      {Role: "r", Workflow: "w", ConfigHash: "ABCDEF"},
		"non-hex hash":    {Role: "r", Workflow: "w", ConfigHash: "xyz"},
		"escape hash":     {Role: "r", Workflow: "w", ConfigHash: "ab\x1b[0m"},
		"huge hash":       {Role: "r", Workflow: "w", ConfigHash: long},
	} {
		f := newAdmitFixture(t, "aud", nil)
		resp, _ := f.post(t, "Bearer ptok", req)
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400", name, resp.StatusCode)
		}
		if f.point.calls != 0 || f.admit.calls != 0 {
			t.Errorf("%s: authPoint/host reached", name)
		}
	}
}

func TestAdmitTableFullIs429AndHostNotCalled(t *testing.T) {
	f := newAdmitFixture(t, "aud", nil)
	f.ts.srv.admits = newAdmitRuns(1)
	if !f.ts.srv.admits.reserve() {
		t.Fatal("setup")
	}
	resp, body := f.post(t, "Bearer ptok", okReq())
	if resp.StatusCode != http.StatusTooManyRequests || !strings.Contains(body, "too many admitted runs") {
		t.Fatalf("status=%d body=%q", resp.StatusCode, body)
	}
	if f.admit.calls != 0 {
		t.Fatal("host called while the table is full")
	}
}

func TestShutdownClosesHeldWitness(t *testing.T) {
	f := newAdmitFixture(t, "aud", nil)
	b := engine.Binding{Invoker: testInvoker, Role: "r", Workflow: "w", RunID: "run-77"}
	wl, err := points.OpenWitness(t.TempDir(), "pt-b", b)
	if err != nil {
		t.Fatal(err)
	}
	if !f.ts.srv.admits.reserve() {
		t.Fatal("reserve")
	}
	f.ts.srv.admits.store("run-78", wl)
	if err := wl.AppendClosed(0, strings.Repeat("a", 64), "ok"); err != nil {
		t.Fatalf("append before shutdown: %v", err)
	}
	if err := f.ts.srv.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := wl.AppendClosed(0, strings.Repeat("a", 64), "ok"); err == nil {
		t.Fatal("append after Shutdown succeeded: the witness handle was not closed")
	}
}

func TestAdmitRouteAbsentWithoutHost(t *testing.T) {
	f := newAdmitFixture(t, "aud", func(c *Config) { c.Admit = nil })
	resp, _ := f.post(t, "Bearer ptok", okReq())
	if resp.StatusCode != http.StatusNotFound && resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want the route to be absent", resp.StatusCode)
	}
}

func TestAdmitDuringAndAfterShutdownIs503(t *testing.T) {
	f := newAdmitFixture(t, "aud", nil)
	if err := f.ts.srv.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	resp, body := f.post(t, "Bearer ptok", okReq())
	if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(body, "shutting down") {
		t.Fatalf("status=%d body=%q", resp.StatusCode, body)
	}
	if f.admit.calls != 0 || f.point.calls != 0 {
		t.Fatal("authPoint/host reached while draining")
	}
	if f.ts.srv.admits.size() != 0 || f.ts.srv.admits.reserved() != 0 {
		t.Fatal("nothing may be stored or reserved while draining")
	}
}

func TestAdmitUntaggedResultIs500AndReleases(t *testing.T) {
	f := newAdmitFixture(t, "aud", nil)
	resp, _ := f.post(t, "Bearer ptok", okReq())
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", resp.StatusCode)
	}
	if f.ts.srv.admits.size() != 0 || f.ts.srv.admits.reserved() != 0 {
		t.Fatal("slot leaked")
	}
}

func TestAdmitOversizedBodyIs413(t *testing.T) {
	f := newAdmitFixture(t, "aud", nil)
	big := okReq()
	big.Role = strings.Repeat("a", maxRunBody+1)
	resp, _ := f.post(t, "Bearer ptok", big)
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413", resp.StatusCode)
	}
	if f.point.calls != 0 || f.admit.calls != 0 {
		t.Fatal("reached past the body limit")
	}
}
