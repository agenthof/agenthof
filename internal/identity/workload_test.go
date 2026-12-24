package identity

import (
	"context"
	"crypto/rsa"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/agenthof/agenthof/internal/identity/oidctest"
)

const testWorkloadAudience = "agenthof-admission"

func workloadFixture(t *testing.T) (*CachedOIDC, *rsa.PrivateKey, string) {
	t.Helper()
	key := oidctest.NewKey(t)
	srv := oidctest.NewServer(t, key)
	c := NewCachedOIDC(context.Background(), OIDC{IssuerURL: srv.URL, ClientID: "agenthof"})
	return c, key, srv.URL
}

func workloadClaims(iss string, over map[string]any) map[string]any {
	claims := map[string]any{
		"iss":            iss,
		"aud":            []string{testWorkloadAudience},
		"sub":            "point-p1",
		"exp":            time.Now().Add(time.Hour).Unix(),
		"email":          "",
		"email_verified": false,
	}
	for k, v := range over {
		claims[k] = v
	}
	return claims
}

func TestVerifyWorkloadAcceptsAnEmaillessTokenForTheAudience(t *testing.T) {
	c, key, iss := workloadFixture(t)
	tok := oidctest.MintToken(t, key, workloadClaims(iss, nil))

	w, err := c.VerifyWorkload(context.Background(), tok, testWorkloadAudience)
	if err != nil {
		t.Fatalf("VerifyWorkload: %v", err)
	}
	if want := (Workload{Issuer: iss, Subject: "point-p1"}); w != want {
		t.Fatalf("workload = %+v, want %+v", w, want)
	}

	// The same token is not a person: the invoker path still demands an email.
	c2 := NewCachedOIDC(context.Background(), OIDC{IssuerURL: iss, ClientID: "agenthof", Audience: testWorkloadAudience})
	if _, err := c2.Authenticate(context.Background(), tok); !errors.Is(err, ErrNoVerifiedEmail) {
		t.Fatalf("Authenticate err = %v, want ErrNoVerifiedEmail", err)
	}
}

func TestVerifyWorkloadRequiresAConfiguredAudience(t *testing.T) {
	c, key, iss := workloadFixture(t)
	tok := oidctest.MintToken(t, key, workloadClaims(iss, nil))

	_, err := c.VerifyWorkload(context.Background(), tok, "")
	if !errors.Is(err, ErrNoConfiguredAudience) {
		t.Fatalf("err = %v, want ErrNoConfiguredAudience", err)
	}
}

func TestVerifyWorkloadRefusals(t *testing.T) {
	c, key, iss := workloadFixture(t)
	otherKey := oidctest.NewKey(t)

	good := oidctest.MintToken(t, key, workloadClaims(iss, nil))
	parts := strings.Split(good, ".")
	tampered := parts[0] + "." + parts[1] + "." + strings.Repeat("A", len(parts[2]))

	cases := map[string]string{
		"client-id-only audience": oidctest.MintToken(t, key, workloadClaims(iss, map[string]any{"aud": []string{"agenthof"}})),
		"no audience":             oidctest.MintToken(t, key, workloadClaims(iss, map[string]any{"aud": []string{}})),
		"expired":                 oidctest.MintToken(t, key, workloadClaims(iss, map[string]any{"exp": time.Now().Add(-time.Hour).Unix()})),
		"wrong issuer":            oidctest.MintToken(t, key, workloadClaims("https://elsewhere.example", nil)),
		"foreign key":             oidctest.MintToken(t, otherKey, workloadClaims(iss, nil)),
		"tampered signature":      tampered,
		"empty subject":           oidctest.MintToken(t, key, workloadClaims(iss, map[string]any{"sub": ""})),
		"missing subject":         oidctest.MintToken(t, key, func() map[string]any { m := workloadClaims(iss, nil); delete(m, "sub"); return m }()),
	}
	for name, tok := range cases {
		t.Run(name, func(t *testing.T) {
			w, err := c.VerifyWorkload(context.Background(), tok, testWorkloadAudience)
			if err == nil {
				t.Fatalf("accepted: %+v", w)
			}
			if w != (Workload{}) {
				t.Fatalf("workload = %+v on error, want zero", w)
			}
		})
	}
}

func TestVerifyWorkloadProviderDownIsUnavailable(t *testing.T) {
	c := NewCachedOIDC(context.Background(), OIDC{IssuerURL: "http://127.0.0.1:1", ClientID: "agenthof"})
	_, err := c.VerifyWorkload(context.Background(), "x.y.z", testWorkloadAudience)
	if !errors.Is(err, ErrProviderUnavailable) {
		t.Fatalf("err = %v, want ErrProviderUnavailable", err)
	}
}

func TestVerifyWorkloadEmptyAudienceIsRefusedBeforeDiscovery(t *testing.T) {
	c := NewCachedOIDC(context.Background(), OIDC{IssuerURL: "http://127.0.0.1:1", ClientID: "agenthof"})
	_, err := c.VerifyWorkload(context.Background(), "x.y.z", "")
	if !errors.Is(err, ErrNoConfiguredAudience) {
		t.Fatalf("err = %v, want ErrNoConfiguredAudience", err)
	}
	if errors.Is(err, ErrProviderUnavailable) {
		t.Fatalf("err = %v, must not be ErrProviderUnavailable", err)
	}
}
