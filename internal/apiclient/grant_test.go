package apiclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestGrantResultRoundTrip(t *testing.T) {
	head := &Head{Hash: "h", Count: 3}
	for _, in := range []GrantResult{
		{Outcome: GrantDisclosure, Change: &GrantChange{Verb: "grant", Kind: "tool", Agent: "a", Target: "r", Tools: []string{"x"}, Mode: "read-only", Effect: "added"},
			Before: "b", After: "a", Digest: "sha256:ab", InstalledHash: "sha256:cd"},
		{Outcome: GrantNoop, InstalledHash: "sha256:cd", Digest: "sha256:ab"},
		{Outcome: GrantInstalled, ConfigHash: "sha256:ef", Head: head},
		{Outcome: GrantRefused, Reason: "not_authorized", Message: "no", Errors: []string{"e1"}},
	} {
		roundTrip(t, in)
	}
}

func TestGrantClient(t *testing.T) {
	type seen struct {
		path, ifMatch, auth string
		body                map[string]any
	}
	var got seen
	var status int
	var respBody string
	hdr := map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = seen{path: r.URL.Path, ifMatch: r.Header.Get("If-Match"), auth: r.Header.Get("Authorization")}
		got.body = map[string]any{}
		_ = json.NewDecoder(r.Body).Decode(&got.body)
		for k, v := range hdr {
			w.Header().Set(k, v)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(respBody))
	}))
	t.Cleanup(srv.Close)
	c := New(srv.URL, "tok", srv.Client())
	req := GrantRequest{Kind: "model", Agent: "a", Model: "m"}
	ctx := context.Background()

	// dry run: no If-Match, no accept
	status, respBody = 200, `{"outcome":"disclosure","digest":"sha256:ab","installed_hash":"sha256:cd","after":"x"}`
	res, err := c.Grant(ctx, "grant", req, "", "")
	if err != nil || res.Outcome != GrantDisclosure || res.Digest != "sha256:ab" || res.HTTPStatus != 200 {
		t.Fatalf("disclose: %+v %v", res, err)
	}
	if got.path != "/v1/config/grant" || got.ifMatch != "" || got.auth != "Bearer tok" {
		t.Fatalf("disclose request: %+v", got)
	}
	if _, ok := got.body["accept"]; ok {
		t.Fatalf("dry run sent accept: %v", got.body)
	}
	if got.body["kind"] != "model" || got.body["model"] != "m" || got.body["agent"] != "a" {
		t.Fatalf("body not flattened: %v", got.body)
	}

	// commit
	status, respBody = 200, `{"outcome":"installed","config_hash":"sha256:ef","head":{"hash":"h","count":2}}`
	res, err = c.Grant(ctx, "revoke", req, "sha256:ab", "sha256:cd")
	if err != nil || res.Outcome != GrantInstalled || res.Head == nil || res.Head.Count != 2 {
		t.Fatalf("commit: %+v %v", res, err)
	}
	if got.path != "/v1/config/revoke" || got.ifMatch != "sha256:cd" || got.body["accept"] != "sha256:ab" {
		t.Fatalf("commit request: %+v", got)
	}

	// status mapping; a hostile body outcome must not override the status
	cases := []struct {
		code int
		body string
		hdr  map[string]string
		want string
	}{
		{412, ``, map[string]string{"ETag": `"sha256:new"`}, GrantPreconditionFailed},
		{409, ``, map[string]string{"Retry-After": "3"}, GrantBusy},
		{403, `{"reason":"not_authorized","message":"no"}`, nil, GrantRefused},
		{422, `{"outcome":"refused","reason":"invalid","errors":["bad"]}`, nil, GrantRefused},
		{400, `{"message":"malformed"}`, nil, GrantBadRequest},
		{412, `{"outcome":"installed"}`, nil, GrantPreconditionFailed},
	}
	seenOutcomes := map[string]bool{}
	for _, tc := range cases {
		status, respBody, hdr = tc.code, tc.body, tc.hdr
		res, err := c.Grant(ctx, "grant", req, "sha256:ab", "sha256:cd")
		if err != nil || res.Outcome != tc.want || res.HTTPStatus != tc.code {
			t.Fatalf("%d: %+v %v", tc.code, res, err)
		}
		seenOutcomes[res.Outcome] = true
	}
	if GrantPreconditionFailed == GrantBusy {
		t.Fatal("412 and 409 must be distinct")
	}
	status, respBody, hdr = 412, ``, map[string]string{"ETag": `"sha256:new"`}
	if res, _ := c.Grant(ctx, "grant", req, "a", "b"); res.CurrentHash != "sha256:new" {
		t.Fatalf("ETag not surfaced: %+v", res)
	}
	status, respBody, hdr = 409, ``, map[string]string{"Retry-After": "3"}
	if res, _ := c.Grant(ctx, "grant", req, "a", "b"); res.RetryAfter != 3 {
		t.Fatalf("Retry-After not surfaced: %+v", res)
	}
	reason := map[string]string{}
	status, respBody, hdr = 403, `{"reason":"not_authorized"}`, nil
	r403, _ := c.Grant(ctx, "grant", req, "", "")
	reason["403"] = r403.Reason
	if reason["403"] != "not_authorized" {
		t.Fatalf("reason: %v", reason)
	}

	// 401 and other statuses
	status, respBody = 401, `x`
	if _, err := c.Grant(ctx, "grant", req, "", ""); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("401: %v", err)
	}
	status, respBody = 500, `boom`
	var se *StatusError
	if _, err := c.Grant(ctx, "grant", req, "", ""); !errors.As(err, &se) || se.Code != 500 {
		t.Fatalf("500: %v", err)
	}
	status, respBody = 200, `{not json`
	if _, err := c.Grant(ctx, "grant", req, "", ""); err == nil {
		t.Fatal("malformed body accepted")
	}
	if _, err := c.Grant(ctx, "bogus", req, "", ""); err == nil {
		t.Fatal("bad verb accepted")
	}
}
