package oidctest_test

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/agenthof/agenthof/internal/identity/oidctest"
)

func TestServerServesDiscoveryForItself(t *testing.T) {
	key := oidctest.NewKey(t)
	srv := oidctest.NewServer(t, key)
	resp, err := http.Get(srv.URL + "/.well-known/openid-configuration")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var doc struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		t.Fatal(err)
	}
	if doc.Issuer != srv.URL || doc.JWKSURI != srv.URL+"/keys" {
		t.Fatalf("discovery = %+v, want issuer %s", doc, srv.URL)
	}
	tok := oidctest.MintToken(t, key, map[string]any{"iss": srv.URL, "sub": "u"})
	if strings.Count(tok, ".") != 2 {
		t.Fatalf("not a compact JWT: %q", tok)
	}
}

func tokenRequest(t *testing.T, url, id, secret string) (*http.Response, map[string]any) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url+"/token", strings.NewReader("grant_type=client_credentials"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(id, secret)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var body map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&body)
	return resp, body
}

func claimsOf(t *testing.T, tok string) map[string]any {
	t.Helper()
	parts := strings.Split(tok, ".")
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var c map[string]any
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestClientCredentialsGrantMintsAnEmaillessWorkloadToken(t *testing.T) {
	key := oidctest.NewKey(t)
	srv := oidctest.NewServerWithClient(t, key, oidctest.ClientCredentials{
		ID: "pt", Secret: "s3cret", Audience: "agenthof-admission", Subject: "point-p1", ExpiresIn: 120,
	})
	resp, body := tokenRequest(t, srv.URL, "pt", "s3cret")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if body["token_type"] != "Bearer" || body["expires_in"] != float64(120) {
		t.Fatalf("body = %v", body)
	}
	c := claimsOf(t, body["access_token"].(string))
	if c["iss"] != srv.URL || c["sub"] != "point-p1" {
		t.Fatalf("claims = %v", c)
	}
	if aud, _ := c["aud"].([]any); len(aud) != 1 || aud[0] != "agenthof-admission" {
		t.Fatalf("aud = %v", c["aud"])
	}
	if _, has := c["email"]; has {
		t.Fatalf("token carries an email: %v", c)
	}
}

func TestClientCredentialsGrantRejectsBadCredentials(t *testing.T) {
	key := oidctest.NewKey(t)
	srv := oidctest.NewServerWithClient(t, key, oidctest.ClientCredentials{ID: "pt", Secret: "s3cret", Audience: "a", Subject: "p", ExpiresIn: 60})
	resp, body := tokenRequest(t, srv.URL, "pt", "wrong")
	if resp.StatusCode != http.StatusUnauthorized || body["error"] != "invalid_client" {
		t.Fatalf("status=%d body=%v", resp.StatusCode, body)
	}
}

func TestPlainServerHasNoClientCredentialsGrant(t *testing.T) {
	srv := oidctest.NewServer(t, oidctest.NewKey(t))
	resp, _ := tokenRequest(t, srv.URL, "pt", "s3cret")
	if resp.StatusCode == http.StatusOK {
		t.Fatalf("a server with no client minted a token")
	}
}
