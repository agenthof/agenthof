package serve

import (
	"bytes"
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/agenthof/agenthof/internal/apiclient"
	"github.com/agenthof/agenthof/internal/control"
)

func (ts *testServer) postGrant(t *testing.T, verb, token string, body []byte, hdr map[string]string) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, ts.http.URL+"/v1/config/"+verb, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(resp.Body)
	return resp, buf.Bytes()
}

func (ts *testServer) grantCalls() []fakeGrantCall {
	ts.config.mu.Lock()
	defer ts.config.mu.Unlock()
	return append([]fakeGrantCall(nil), ts.config.grants...)
}

const toolBody = `{"kind":"tool","agent":"a","resource":"r","tools":["x"]}`

func TestGrantStatusMatrix(t *testing.T) {
	head := &apiclient.Head{Hash: "h", Count: 3}
	cases := []struct {
		name    string
		res     apiclient.GrantResult
		code    int
		etag    string
		retry   string
		outcome string
	}{
		{"disclosure", apiclient.GrantResult{Outcome: apiclient.GrantDisclosure, Digest: "sha256:d"}, 200, "", "", apiclient.GrantDisclosure},
		{"noop", apiclient.GrantResult{Outcome: apiclient.GrantNoop}, 200, "", "", apiclient.GrantNoop},
		{"installed", apiclient.GrantResult{Outcome: apiclient.GrantInstalled, ConfigHash: otherHash, Head: head}, 200, `"` + otherHash + `"`, "", apiclient.GrantInstalled},
		{"412", apiclient.GrantResult{Outcome: apiclient.GrantPreconditionFailed, CurrentHash: otherHash}, 412, `"` + otherHash + `"`, "", apiclient.GrantPreconditionFailed},
		{"409", apiclient.GrantResult{Outcome: apiclient.GrantBusy, RetryAfter: 7}, 409, "", "7", apiclient.GrantBusy},
		{"403 not_authorized", apiclient.GrantResult{Outcome: apiclient.GrantRefused, Reason: control.CodeNotAuthorized, Head: head}, 403, "", "", apiclient.GrantRefused},
		{"403 not_on_record", apiclient.GrantResult{Outcome: apiclient.GrantRefused, Reason: control.CodeNotOnRecord}, 403, "", "", apiclient.GrantRefused},
		{"422", apiclient.GrantResult{Outcome: apiclient.GrantRefused, Reason: "unknown-agent"}, 422, "", "", apiclient.GrantRefused},
		{"400", apiclient.GrantResult{Outcome: apiclient.GrantBadRequest, Message: "no"}, 400, "", "", apiclient.GrantBadRequest},
		{"500 error", apiclient.GrantResult{Outcome: apiclient.GrantError, Message: "open /secret/path: boom"}, 500, "", "", apiclient.GrantError},
		{"500 not recorded", apiclient.GrantResult{Outcome: apiclient.GrantInstalledNotRecorded, ConfigHash: otherHash, Head: head, Digest: "sha256:leakdigest", Change: &apiclient.GrantChange{Verb: "grant", Agent: "leakagent"}, CurrentHash: "leakcurrent", Reason: "leakreason", Message: "open /secret/path: boom", Before: "leakbefore", After: "leakafter", InstalledHash: "leakinstalled", Errors: []string{"leakerr"}}, 500, `"` + otherHash + `"`, "", apiclient.GrantInstalledNotRecorded},
		{"500 unknown outcome", apiclient.GrantResult{Outcome: "weird"}, 500, "", "", apiclient.GrantError},
	}
	for _, c := range cases {
		for _, verb := range []string{"grant", "revoke"} {
			t.Run(verb+"/"+c.name, func(t *testing.T) {
				ts := newTestServer(t, &fakeHost{}, fakeAuth{}, 1)
				ts.config.grant = c.res
				resp, body := ts.postGrant(t, verb, goodToken, []byte(toolBody), nil)
				if resp.StatusCode != c.code || resp.Header.Get("ETag") != c.etag || resp.Header.Get("Retry-After") != c.retry {
					t.Fatalf("%d etag %q retry %q: %s", resp.StatusCode, resp.Header.Get("ETag"), resp.Header.Get("Retry-After"), body)
				}
				got := decode[apiclient.GrantResult](t, body)
				if got.Outcome != c.outcome {
					t.Fatalf("outcome %q: %s", got.Outcome, body)
				}
				if strings.Contains(string(body), "/secret/path") {
					t.Fatalf("internal text leaked: %s", body)
				}
				if c.name == "500 not recorded" && (got.ConfigHash != otherHash || got.Head == nil || got.Head.Count != 3) {
					t.Fatalf("hash/head lost: %s", body)
				}
				if c.code == 412 && got.CurrentHash != otherHash {
					t.Fatalf("412 body lost current_hash: %s", body)
				}
				if c.name == "500 not recorded" && (got.Message != apiclient.ReasonNotRecorded || got.Change != nil || got.Digest != "" || got.CurrentHash != "" || got.Reason != "" || got.Before != "" || got.After != "" || got.InstalledHash != "" || len(got.Errors) != 0 || strings.Contains(string(body), "leak")) {
					t.Fatalf("not-recorded shape: %s", body)
				}
			})
		}
	}
}

func TestGrant400Cases(t *testing.T) {
	cases := []struct {
		name string
		body string
		hdr  map[string]string
		msg  string
	}{
		{"invalid utf8", "{\"kind\":\"tool\",\"agent\":\"a\xff\"}", nil, "not valid UTF-8"},
		{"unknown field", `{"kind":"tool","agent":"a","verb":"revoke"}`, nil, "unknown or mis-cased"},
		{"malformed", `{"kind":`, nil, "malformed request body"},
		{"trailing object", toolBody + ` {}`, nil, "after the JSON object"},
		{"trailing bracket", toolBody + `]` + toolBody, nil, "after the JSON object"},
		{"trailing brace", toolBody + `}`, nil, "after the JSON object"},
		{"null body", `null`, nil, "must be a JSON object"},
		{"array body", `[]`, nil, "must be a JSON object"},
		{"duplicate key", `{"kind":"tool","agent":"a","agent":"b"}`, nil, "duplicate field"},
		{"case-variant key", `{"kind":"tool","KIND":"model","agent":"a"}`, nil, "unknown or mis-cased"},
		{"empty kind", `{"agent":"a"}`, nil, "kind is required"},
		{"unknown kind", `{"kind":"banana","agent":"a"}`, nil, "kind must be"},
		{"empty agent", `{"kind":"tool"}`, nil, "agent is required"},
		{"tools on model", `{"kind":"model","agent":"a","model":"m","tools":["x"]}`, nil, "tools does not apply to kind model"},
		{"mode on model", `{"kind":"model","agent":"a","model":"m","mode":"read-only"}`, nil, "mode does not apply to kind model"},
		{"resource on exec", `{"kind":"exec","agent":"a","resource":"r"}`, nil, "resource does not apply to kind exec"},
		{"exec_exe on tool", `{"kind":"tool","agent":"a","exec_exe":"x"}`, nil, "exec_exe does not apply to kind tool"},
		{"exec_args on tool", `{"kind":"tool","agent":"a","exec_args":["x"]}`, nil, "exec_args does not apply to kind tool"},
		{"model on exec", `{"kind":"exec","agent":"a","model":"m"}`, nil, "model does not apply to kind exec"},
		{"spawn_role on tool", `{"kind":"tool","agent":"a","spawn_role":"r"}`, nil, "spawn_role does not apply to kind tool"},
		{"spawn_workflow on tool", `{"kind":"tool","agent":"a","spawn_workflow":"w"}`, nil, "spawn_workflow does not apply to kind tool"},
		{"tools on embedding", `{"kind":"embedding","agent":"a","model":"m","tools":["x"]}`, nil, "tools does not apply to kind embedding"},
		{"exec_exe on embedding", `{"kind":"embedding","agent":"a","exec_exe":"x"}`, nil, "exec_exe does not apply to kind embedding"},
		{"spawn_role on embedding", `{"kind":"embedding","agent":"a","spawn_role":"r"}`, nil, "spawn_role does not apply to kind embedding"},
		{"spawn_role with slash", `{"kind":"spawn","agent":"a","spawn_role":"x/y"}`, nil, "must not contain /"},
		{"bad if-match", toolBody, map[string]string{"If-Match": "nope"}, "If-Match must be"},
		{"empty if-match", toolBody, map[string]string{"If-Match": ""}, "If-Match must be"},
		{"uppercase if-match", toolBody, map[string]string{"If-Match": "sha256:" + strings.Repeat("A", 64)}, "If-Match must be"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ts := newTestServer(t, &fakeHost{}, fakeAuth{}, 1)
			resp, body := ts.postGrant(t, "grant", goodToken, []byte(c.body), c.hdr)
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("%d: %s", resp.StatusCode, body)
			}
			if !strings.Contains(string(body), c.msg) {
				t.Fatalf("want message containing %q, got %q", c.msg, body)
			}
			if strings.Contains(string(body), "--") || strings.Contains(string(body), "usage:") {
				t.Fatalf("CLI wording leaked: %s", body)
			}
			if len(ts.grantCalls()) != 0 {
				t.Fatal("host must not be called")
			}
		})
	}
}

func TestGrantMultiValueIfMatch400(t *testing.T) {
	ts := newTestServer(t, &fakeHost{}, fakeAuth{}, 1)
	req, _ := http.NewRequest(http.MethodPost, ts.http.URL+"/v1/config/grant", strings.NewReader(toolBody))
	req.Header.Set("Authorization", "Bearer "+goodToken)
	req.Header.Add("If-Match", goodHash)
	req.Header.Add("If-Match", otherHash)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || len(ts.grantCalls()) != 0 {
		t.Fatalf("%d", resp.StatusCode)
	}
}

func TestGrant503WhileDraining(t *testing.T) {
	ts := newTestServer(t, &fakeHost{}, fakeAuth{}, 1)
	if err := ts.srv.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, verb := range []string{"grant", "revoke"} {
		resp, _ := ts.postGrant(t, verb, goodToken, []byte(toolBody), nil)
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("%s: %d", verb, resp.StatusCode)
		}
	}
	if len(ts.grantCalls()) != 0 {
		t.Fatal("host must not be called")
	}
}

func TestGrant401And413(t *testing.T) {
	ts := newTestServer(t, &fakeHost{}, fakeAuth{}, 1)
	if resp, _ := ts.postGrant(t, "revoke", "bad", []byte(toolBody), nil); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("%d", resp.StatusCode)
	}
	big := []byte(`{"kind":"tool","agent":"` + strings.Repeat("a", apiclient.MaxApplyBody) + `"}`)
	if resp, _ := ts.postGrant(t, "grant", goodToken, big, nil); resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("%d", resp.StatusCode)
	}
	if len(ts.grantCalls()) != 0 {
		t.Fatal("host must not be called")
	}
}

func TestGrantPassesVerbPhaseAndRequestToHost(t *testing.T) {
	ts := newTestServer(t, &fakeHost{}, fakeAuth{}, 1)
	// disclose: neither accept nor If-Match; verb from the path; absent mode stays nil
	resp, body := ts.postGrant(t, "revoke", goodToken, []byte(`{"kind":"tool","agent":"a","resource":"r","tools":["x"]}`), map[string]string{"User-Agent": "cli/1"})
	if resp.StatusCode != 200 {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	c := ts.grantCalls()[0]
	if c.verb != "revoke" || c.accept != "" || c.ifMatch != "" || c.req.Mode != nil || c.req.Agent != "a" || len(c.req.Tools) != 1 ||
		c.inv.Subject != testInvoker.Subject || c.via == nil || c.via.Via != "api" || c.via.UserAgent != "cli/1" {
		t.Fatalf("disclose call %+v", c)
	}
	// commit: accept from the body, baseline from If-Match (quoted form unwrapped); explicit mode survives
	resp, body = ts.postGrant(t, "grant", goodToken,
		[]byte(`{"kind":"tool","agent":"a","resource":"r","mode":"read-only","accept":"sha256:`+strings.Repeat("b", 64)+`"}`),
		map[string]string{"If-Match": `"` + goodHash + `"`})
	if resp.StatusCode != 200 {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	c = ts.grantCalls()[1]
	if c.verb != "grant" || c.ifMatch != goodHash || c.accept != "sha256:"+strings.Repeat("b", 64) || c.req.Mode == nil || *c.req.Mode != "read-only" {
		t.Fatalf("commit call %+v", c)
	}
	// exactly one of the two reaches the host as-is; it decides (bad_request there)
	ts.postGrant(t, "grant", goodToken, []byte(toolBody), map[string]string{"If-Match": goodHash})
	if c = ts.grantCalls()[2]; c.ifMatch != goodHash || c.accept != "" {
		t.Fatalf("half-commit call %+v", c)
	}
}

func TestGrantAcceptsEmptyListsForNonToolKinds(t *testing.T) {
	// the client marshals nil Tools/ExecArgs as null: not a stray field
	ts := newTestServer(t, &fakeHost{}, fakeAuth{}, 1)
	resp, body := ts.postGrant(t, "grant", goodToken, []byte(`{"kind":"model","agent":"a","model":"m","tools":null,"exec_args":[]}`), nil)
	if resp.StatusCode != 200 {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
}
