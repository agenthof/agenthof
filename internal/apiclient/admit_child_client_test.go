package apiclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestClientAdmitChildSendsOnlyThePointTokenAndDecodesAdmitted(t *testing.T) {
	var seen http.Request
	var got AdmitChildRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = *r.Clone(r.Context())
		_ = json.NewDecoder(r.Body).Decode(&got)
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"outcome":"admitted","run_id":"run-child","config_hash":"abc","point":"pt-a","depth":1}`))
	}))
	t.Cleanup(srv.Close)
	c := New(srv.URL, "inv-tok", nil)
	resp, err := c.AdmitChild(context.Background(), AdmitChildRequest{ParentRunID: "run-p", Role: "kid", Workflow: "kid-wf"}, "pt-tok")
	if err != nil {
		t.Fatal(err)
	}
	if seen.Method != "POST" || seen.URL.Path != "/v1/admit/child" ||
		seen.Header.Get("X-Agenthof-Point-Authorization") != "Bearer pt-tok" {
		t.Fatalf("request = %s %s %v", seen.Method, seen.URL.Path, seen.Header)
	}
	if _, ok := seen.Header["Authorization"]; ok {
		t.Fatalf("child admission must not send an invoker bearer: %v", seen.Header)
	}
	if got.ParentRunID != "run-p" || got.Role != "kid" || got.Workflow != "kid-wf" {
		t.Fatalf("body = %+v", got)
	}
	if resp.Outcome != "admitted" || resp.RunID != "run-child" || resp.Depth != 1 {
		t.Fatalf("resp = %+v", resp)
	}
}

func TestClientAdmitChildSurfacesOutcomesDistinctly(t *testing.T) {
	cases := []struct {
		status  int
		body    string
		outcome string
	}{
		{http.StatusConflict, `{"outcome":"refused","reason":"nope","recorded_run_id":"rec-1"}`, "refused"},
		{http.StatusForbidden, `{"outcome":"unauthorized","reason":"denied"}`, "unauthorized"},
		{http.StatusForbidden, `{"outcome":"refused","reason":"policy","recorded_run_id":"rec-2"}`, "refused"},
		{http.StatusUnauthorized, `{"outcome":"unauthorized","reason":"denied"}`, "unauthorized"},
		{http.StatusUnprocessableEntity, `{"outcome":"refused","reason":"policy"}`, "refused"},
		{http.StatusServiceUnavailable, `{"outcome":"unavailable","reason":"later"}`, "unavailable"},
		{http.StatusInternalServerError, `{"outcome":"unavailable","reason":"fault"}`, "unavailable"},
	}
	for _, tc := range cases {
		c := admitStub(t, tc.status, tc.body, nil)
		resp, err := c.AdmitChild(context.Background(), AdmitChildRequest{}, "pt")
		if err != nil || resp.Outcome != tc.outcome {
			t.Fatalf("status %d: resp=%+v err=%v", tc.status, resp, err)
		}
	}
	c := admitStub(t, http.StatusConflict, cases[0].body, nil)
	if resp, _ := c.AdmitChild(context.Background(), AdmitChildRequest{}, "pt"); resp.RecordedRunID != "rec-1" || resp.Reason != "nope" {
		t.Fatalf("resp = %+v", resp)
	}
}

func TestClientAdmitChildFailsClosedOnUnfitAnswers(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
	}{
		{"garbage 202", http.StatusAccepted, "not json"},
		{"garbage 409", http.StatusConflict, "refused"},
		{"empty 202", http.StatusAccepted, ""},
		{"unknown outcome", http.StatusAccepted, `{"outcome":"maybe"}`},
		{"admitted without run id", http.StatusAccepted, `{"outcome":"admitted","config_hash":"abc"}`},
		{"admitted on refusal status", http.StatusConflict, `{"outcome":"admitted","run_id":"r","config_hash":"abc"}`},
		{"refused on 202", http.StatusAccepted, `{"outcome":"refused"}`},
		{"500 plain text", http.StatusInternalServerError, "failed"},
		{"400 plain text", http.StatusBadRequest, "malformed"},
	} {
		c := admitStub(t, tc.status, tc.body, nil)
		resp, err := c.AdmitChild(context.Background(), AdmitChildRequest{}, "pt")
		if err == nil || resp.Outcome != "" {
			t.Fatalf("%s: resp=%+v err=%v, want fail-closed error", tc.name, resp, err)
		}
	}
}

func TestClientAdmitChildPlain401IsErrUnauthorized(t *testing.T) {
	c := admitStub(t, http.StatusUnauthorized, "unauthorized\n", nil)
	if _, err := c.AdmitChild(context.Background(), AdmitChildRequest{}, "pt"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("err = %v", err)
	}
}
