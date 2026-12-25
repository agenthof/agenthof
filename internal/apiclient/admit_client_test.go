package apiclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func admitStub(t *testing.T, status int, body string, seen *http.Request) *Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if seen != nil {
			*seen = *r.Clone(r.Context())
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return New(srv.URL, "inv-tok", nil)
}

func TestClientAdmitSendsBothTokensAndDecodesAdmitted(t *testing.T) {
	var seen http.Request
	var got AdmitRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = *r.Clone(r.Context())
		_ = json.NewDecoder(r.Body).Decode(&got)
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"outcome":"admitted","run_id":"r-01","config_hash":"abc","point":"pt-a"}`))
	}))
	t.Cleanup(srv.Close)
	c := New(srv.URL, "inv-tok", nil)
	resp, err := c.Admit(context.Background(), AdmitRequest{Role: "r", Workflow: "w", ConfigHash: "abc"}, "pt-tok")
	if err != nil {
		t.Fatal(err)
	}
	if seen.Method != "POST" || seen.URL.Path != "/v1/admit" ||
		seen.Header.Get("Authorization") != "Bearer inv-tok" ||
		seen.Header.Get("X-Agenthof-Point-Authorization") != "Bearer pt-tok" {
		t.Fatalf("request = %s %s %v", seen.Method, seen.URL.Path, seen.Header)
	}
	if got.Role != "r" || got.Workflow != "w" || got.ConfigHash != "abc" {
		t.Fatalf("body = %+v", got)
	}
	if resp.Outcome != "admitted" || resp.RunID != "r-01" || resp.Point != "pt-a" || resp.ConfigHash != "abc" {
		t.Fatalf("resp = %+v", resp)
	}
}

func TestClientAdmitSurfacesRefusalsDistinctly(t *testing.T) {
	cases := []struct {
		status  int
		body    string
		outcome string
	}{
		{http.StatusConflict, `{"outcome":"refused","reason":"nope","recorded_run_id":"rec-1"}`, "refused"},
		{http.StatusForbidden, `{"outcome":"unauthorized","reason":"denied"}`, "unauthorized"},
		{http.StatusForbidden, `{"outcome":"refused","reason":"policy","recorded_run_id":"rec-2"}`, "refused"},
		{http.StatusUnprocessableEntity, `{"outcome":"refused","reason":"policy"}`, "refused"},
		{http.StatusInternalServerError, `{"outcome":"unavailable","reason":"fault"}`, "unavailable"},
		{http.StatusUnauthorized, `{"outcome":"unauthorized","reason":"denied"}`, "unauthorized"},
		{http.StatusServiceUnavailable, `{"outcome":"unavailable","reason":"later"}`, "unavailable"},
	}
	for _, tc := range cases {
		c := admitStub(t, tc.status, tc.body, nil)
		resp, err := c.Admit(context.Background(), AdmitRequest{}, "pt")
		if err != nil || resp.Outcome != tc.outcome {
			t.Fatalf("status %d: resp=%+v err=%v", tc.status, resp, err)
		}
	}
	c := admitStub(t, http.StatusConflict, cases[0].body, nil)
	if resp, _ := c.Admit(context.Background(), AdmitRequest{}, "pt"); resp.RecordedRunID != "rec-1" || resp.Reason != "nope" {
		t.Fatalf("resp = %+v", resp)
	}
}

func TestClientAdmitFailsClosedOnUnparseableAnswers(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
	}{
		{"garbage 202", http.StatusAccepted, "not json"},
		{"garbage 409", http.StatusConflict, "role may not run (recorded as x)"},
		{"empty 202", http.StatusAccepted, ""},
		{"no outcome", http.StatusAccepted, `{"run_id":"r"}`},
		{"unknown outcome", http.StatusAccepted, `{"outcome":"maybe"}`},
		{"admitted on refusal status", http.StatusConflict, `{"outcome":"admitted","run_id":"r","config_hash":"abc"}`},
		{"refused on 202", http.StatusAccepted, `{"outcome":"refused"}`},
		{"admitted without run id", http.StatusAccepted, `{"outcome":"admitted","config_hash":"abc"}`},
		{"admitted without config hash", http.StatusAccepted, `{"outcome":"admitted","run_id":"r"}`},
		{"unauthorized on 409", http.StatusConflict, `{"outcome":"unauthorized"}`},
		{"refused on 401", http.StatusUnauthorized, `{"outcome":"refused"}`},
		{"refused on 503", http.StatusServiceUnavailable, `{"outcome":"refused"}`},
		{"500 plain text", http.StatusInternalServerError, "admission failed"},
		{"400 plain text", http.StatusBadRequest, "malformed"},
	} {
		c := admitStub(t, tc.status, tc.body, nil)
		resp, err := c.Admit(context.Background(), AdmitRequest{}, "pt")
		if err == nil || resp.Outcome != "" {
			t.Fatalf("%s: resp=%+v err=%v, want fail-closed error", tc.name, resp, err)
		}
	}
}

func TestClientAdmitPlainInvoker401IsErrUnauthorized(t *testing.T) {
	c := admitStub(t, http.StatusUnauthorized, "unauthorized\n", nil)
	if _, err := c.Admit(context.Background(), AdmitRequest{}, "pt"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("err = %v", err)
	}
}

// An admitted run id becomes a ledger file name at the point, so only the
// canonical shape is accepted: a path, or an oversized id, is a malformed
// answer, not an admission.
func TestClientAdmitRejectsANonCanonicalRunID(t *testing.T) {
	bad := map[string]string{
		"traversal": "../../x",
		"slash":     "r-ab/cd",
		"no prefix": "ab12",
		"uppercase": "r-AB12",
		"too long":  "r-" + strings.Repeat("a", 127),
	}
	for name, id := range bad {
		t.Run(name, func(t *testing.T) {
			c := admitStub(t, http.StatusAccepted, `{"outcome":"admitted","run_id":"`+id+`","config_hash":"abc"}`, nil)
			if resp, err := c.Admit(context.Background(), AdmitRequest{}, "pt"); err == nil {
				t.Fatalf("accepted %q: %+v", id, resp)
			}
			cc := admitStub(t, http.StatusAccepted, `{"outcome":"admitted","run_id":"`+id+`","config_hash":"abc"}`, nil)
			if resp, err := cc.AdmitChild(context.Background(), AdmitChildRequest{}, "pt"); err == nil {
				t.Fatalf("child accepted %q: %+v", id, resp)
			}
		})
	}
	c := admitStub(t, http.StatusAccepted, `{"outcome":"admitted","run_id":"r-0123abcdef","config_hash":"abc"}`, nil)
	if resp, err := c.Admit(context.Background(), AdmitRequest{}, "pt"); err != nil || resp.RunID != "r-0123abcdef" {
		t.Fatalf("valid id: %+v %v", resp, err)
	}
}
