// Package oidctest is a hermetic OpenID Connect issuer for tests: an
// httptest server that serves discovery and a JWKS for one RSA key, and a
// minter for RS256 tokens signed by that key. It imports nothing from
// internal/identity, so identity's own tests can use it too.
package oidctest

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"
)

// NewKey generates the RSA key an issuer signs with.
func NewKey(t testing.TB) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return key
}

// ClientCredentials configures the machine client an issuer accepts at its
// token endpoint: the client authenticates with HTTP Basic (client_secret_basic)
// and receives a signed JWT for Audience whose subject is Subject, valid for
// ExpiresIn seconds, and which carries no email.
type ClientCredentials struct {
	ID, Secret, Audience, Subject string
	ExpiresIn                     int
}

// NewServer serves OIDC discovery and a JWKS backed by key. Its URL is the
// issuer. It is closed with the test. Its token endpoint grants nothing.
func NewServer(t testing.TB, key *rsa.PrivateKey) *httptest.Server {
	t.Helper()
	return newServer(t, key, nil)
}

// NewServerWithClient is NewServer whose token endpoint also honors the
// client_credentials grant for the one client cc describes.
func NewServerWithClient(t testing.TB, key *rsa.PrivateKey, cc ClientCredentials) *httptest.Server {
	t.Helper()
	return newServer(t, key, &cc)
}

func newServer(t testing.TB, key *rsa.PrivateKey, cc *ClientCredentials) *httptest.Server {
	t.Helper()

	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                srv.URL,
			"jwks_uri":                              srv.URL + "/keys",
			"authorization_endpoint":                srv.URL + "/auth",
			"token_endpoint":                        srv.URL + "/token",
			"response_types_supported":              []string{"id_token"},
			"subject_types_supported":               []string{"public"},
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})

	mux.HandleFunc("/keys", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		n := base64.RawURLEncoding.EncodeToString(key.N.Bytes())
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{
				{"kty": "RSA", "kid": "test", "alg": "RS256", "use": "sig", "n": n, "e": "AQAB"},
			},
		})
	})

	var minted atomic.Int64
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fail := func(status int, code string) {
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": code})
		}
		if cc == nil || r.Method != http.MethodPost {
			fail(http.StatusBadRequest, "unsupported_grant_type")
			return
		}
		if err := r.ParseForm(); err != nil || r.PostForm.Get("grant_type") != "client_credentials" {
			fail(http.StatusBadRequest, "unsupported_grant_type")
			return
		}
		// RFC 6749 §2.3.1: the client form-urlencodes both before Basic.
		id, secret, ok := r.BasicAuth()
		if ok {
			id, _ = url.QueryUnescape(id)
			secret, _ = url.QueryUnescape(secret)
		}
		if !ok || id != cc.ID || secret != cc.Secret {
			fail(http.StatusUnauthorized, "invalid_client")
			return
		}
		now := time.Now()
		tok := sign(t, key, map[string]any{
			"iss": srv.URL,
			"aud": []string{cc.Audience},
			"sub": cc.Subject,
			"iat": now.Unix(),
			"exp": now.Add(time.Duration(cc.ExpiresIn) * time.Second).Unix(),
			// Each token is distinct, so a re-mint is observable.
			"jti": minted.Add(1),
		})
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": tok, "token_type": "Bearer", "expires_in": cc.ExpiresIn,
		})
	})

	return srv
}

// DefaultEmail is the verified email MintToken adds to a token whose claims
// do not mention one.
const DefaultEmail = "verified@example.com"

// MintToken hand-builds an RS256-signed JWT with the given claims. A claim
// the caller does not set gets a default so a token verifies as a person:
// "email" is DefaultEmail and "email_verified" is true. A caller that sets
// either claim, even to "" or false, keeps its value — that is how a test
// mints an unverified or email-less token. "sub" is never defaulted.
func MintToken(t testing.TB, key *rsa.PrivateKey, claims map[string]any) string {
	t.Helper()

	withDefaults := make(map[string]any, len(claims)+2)
	for k, v := range claims {
		withDefaults[k] = v
	}
	if _, ok := withDefaults["email"]; !ok {
		withDefaults["email"] = DefaultEmail
	}
	if _, ok := withDefaults["email_verified"]; !ok {
		withDefaults["email_verified"] = true
	}
	return sign(t, key, withDefaults)
}

// sign signs claims exactly as given, with no person defaults.
func sign(t testing.TB, key *rsa.PrivateKey, claims map[string]any) string {
	t.Helper()
	header := map[string]any{"alg": "RS256", "kid": "test", "typ": "JWT"}
	headerJSON, err := json.Marshal(header)
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}
	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}

	signingInput := base64.RawURLEncoding.EncodeToString(headerJSON) + "." + base64.RawURLEncoding.EncodeToString(claimsJSON)
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}
