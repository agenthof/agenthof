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
)

// postChild posts to the child door. withBearer controls whether an invoker
// bearer rides along: the door is point-only, so it must work without one.
func (f *admitFixture) postChild(t *testing.T, pointHdr string, withBearer bool, body any) (*http.Response, string) {
	t.Helper()
	var rdr io.Reader
	if s, ok := body.(string); ok {
		rdr = strings.NewReader(s)
	} else {
		b, _ := json.Marshal(body)
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(http.MethodPost, f.ts.http.URL+"/v1/admit/child", rdr)
	if err != nil {
		t.Fatal(err)
	}
	if withBearer {
		req.Header.Set("Authorization", "Bearer "+goodToken)
	}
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

func childReq() apiclient.AdmitChildRequest {
	return apiclient.AdmitChildRequest{ParentRunID: "r-abc123", Role: "kid", Workflow: "kid-wf"}
}

func TestAdmitChildOKNeedsOnlyThePointToken(t *testing.T) {
	f := newAdmitFixture(t, "aud-pt", nil)
	exp := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	f.admit.childRes = AdmitChildResult{
		OK: true, ChildRunID: "r-c1", ConfigHash: "feedface", InstallHash: "cafe", Depth: 1, ExpiresAt: exp,
		Binding: engine.Binding{Role: "kid", Workflow: "kid-wf", RunID: "r-c1", ParentRunID: "r-abc123", Depth: 1},
	}
	resp, body := f.postChild(t, "Bearer ptok", false, childReq())
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("status = %d body=%s", resp.StatusCode, body)
	}
	got := decode[apiclient.AdmitResponse](t, []byte(body))
	if got.RunID != "r-c1" || got.ConfigHash != "feedface" || got.InstallHash != "cafe" || got.Depth != 1 ||
		got.Binding.ParentRunID != "r-abc123" || !got.ExpiresAt.Equal(exp) {
		t.Fatalf("result = %+v", got)
	}
	r := f.admit.childGot
	if r.ParentRunID != "r-abc123" || r.ChildRole != "kid" || r.ChildWorkflow != "kid-wf" || r.Point.Subject != "pt-1" || r.Origin == nil {
		t.Fatalf("AdmitChildRequest = %+v", r)
	}
	if f.point.gotRaw != "ptok" {
		t.Fatalf("point token = %q", f.point.gotRaw)
	}
}

func TestAdmitChildRouteAbsentWithoutHost(t *testing.T) {
	f := newAdmitFixture(t, "aud", func(c *Config) { c.Admit = nil })
	resp, _ := f.postChild(t, "Bearer ptok", false, childReq())
	if resp.StatusCode != http.StatusNotFound && resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want the route absent", resp.StatusCode)
	}
}

func TestAdmitChildBadShapeIs400AndHostNotCalled(t *testing.T) {
	for name, body := range map[string]any{
		"traversal parent": apiclient.AdmitChildRequest{ParentRunID: "../../x", Role: "kid", Workflow: "kid-wf"},
		"encoded parent":   apiclient.AdmitChildRequest{ParentRunID: "r-%2e%2e", Role: "kid", Workflow: "kid-wf"},
		"empty parent":     apiclient.AdmitChildRequest{Role: "kid", Workflow: "kid-wf"},
		"no role":          apiclient.AdmitChildRequest{ParentRunID: "r-ab", Workflow: "kid-wf"},
		"control in wf":    apiclient.AdmitChildRequest{ParentRunID: "r-ab", Role: "kid", Workflow: "a\x1bb"},
		"not json":         "{",
		"overlong parent":  apiclient.AdmitChildRequest{ParentRunID: "r-" + strings.Repeat("a", 200), Role: "kid", Workflow: "kid-wf"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newAdmitFixture(t, "aud", nil)
			resp, _ := f.postChild(t, "Bearer ptok", false, body)
			if resp.StatusCode != http.StatusBadRequest || f.admit.childCalls != 0 {
				t.Fatalf("status=%d calls=%d", resp.StatusCode, f.admit.childCalls)
			}
		})
	}
}

func TestAdmitChildPointAuthFailuresAreEnvelopes(t *testing.T) {
	f := newAdmitFixture(t, "aud", nil)
	resp, body := f.postChild(t, "", false, childReq())
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(body, apiclient.AdmitOutcomeUnauthorized) || f.admit.childCalls != 0 {
		t.Fatalf("status=%d body=%s calls=%d", resp.StatusCode, body, f.admit.childCalls)
	}
	g := newAdmitFixture(t, "", nil)
	resp, body = g.postChild(t, "Bearer ptok", false, childReq())
	if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(body, apiclient.AdmitOutcomeUnavailable) {
		t.Fatalf("unconfigured: status=%d body=%s", resp.StatusCode, body)
	}
}

func TestAdmitChildOutcomesMapToEnvelopes(t *testing.T) {
	cases := []struct {
		name       string
		res        AdmitChildResult
		status     int
		outcome    string
		wantRec    string
		retryAfter bool
	}{
		{"recorded refusal", AdmitChildResult{Refused: true, Status: http.StatusForbidden, Reason: "child spawn not allowed", RecordedOnParent: true},
			http.StatusForbidden, apiclient.AdmitOutcomeRefused, "r-abc123", false},
		{"unrecorded refusal", AdmitChildResult{Refused: true, Status: http.StatusUnprocessableEntity, Reason: "x"},
			http.StatusUnprocessableEntity, apiclient.AdmitOutcomeRefused, "", false},
		{"auth refused", AdmitChildResult{AuthRefused: true, Status: http.StatusUnauthorized, LogReason: "secret detail"},
			http.StatusUnauthorized, apiclient.AdmitOutcomeUnauthorized, "", false},
		{"busy", AdmitChildResult{AuthRefused: true, Status: http.StatusServiceUnavailable, LogReason: "busy"},
			http.StatusServiceUnavailable, apiclient.AdmitOutcomeUnavailable, "", true},
		{"auth refused 500 is unavailable", AdmitChildResult{AuthRefused: true, Status: http.StatusInternalServerError, LogReason: "secret detail"},
			http.StatusInternalServerError, apiclient.AdmitOutcomeUnavailable, "", false},
		{"untagged", AdmitChildResult{}, http.StatusInternalServerError, apiclient.AdmitOutcomeUnavailable, "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newAdmitFixture(t, "aud", nil)
			f.admit.childRes = c.res
			resp, body := f.postChild(t, "Bearer ptok", false, childReq())
			if resp.StatusCode != c.status {
				t.Fatalf("status = %d body=%s", resp.StatusCode, body)
			}
			var out apiclient.AdmitResponse
			if err := json.Unmarshal([]byte(body), &out); err != nil || out.Outcome != c.outcome || out.RecordedRunID != c.wantRec {
				t.Fatalf("body=%s err=%v", body, err)
			}
			if strings.Contains(body, "secret detail") {
				t.Fatalf("log reason leaked: %s", body)
			}
			if c.retryAfter && resp.Header.Get("Retry-After") == "" {
				t.Fatal("no Retry-After on a busy answer")
			}
		})
	}
}

func TestAdmitChildInvokerBearerAloneIs401(t *testing.T) {
	f := newAdmitFixture(t, "aud", nil)
	resp, body := f.postChild(t, "", true, childReq())
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(body, apiclient.AdmitOutcomeUnauthorized) {
		t.Fatalf("status=%d body=%s", resp.StatusCode, body)
	}
	if f.admit.childCalls != 0 || f.point.calls != 0 {
		t.Fatal("an invoker bearer reached the point check or the host")
	}
}

func TestAdmitChildDuringAndAfterShutdownIs503(t *testing.T) {
	f := newAdmitFixture(t, "aud", nil)
	if err := f.ts.srv.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	resp, body := f.postChild(t, "Bearer ptok", false, childReq())
	if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(body, "shutting down") {
		t.Fatalf("status=%d body=%q", resp.StatusCode, body)
	}
	if f.admit.childCalls != 0 || f.point.calls != 0 {
		t.Fatal("authPoint/host reached while draining")
	}
}
