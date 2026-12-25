package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/agenthof/agenthof/internal/identity"
	"github.com/agenthof/agenthof/internal/identity/oidctest"
)

const pointTestAudience = "agenthof-admission"

// pointIssuer starts a test issuer with one machine client and points the
// AGENTHOF_POINT_* environment at it.
func pointIssuer(t *testing.T, expiresIn int) string {
	t.Helper()
	key := oidctest.NewKey(t)
	srv := oidctest.NewServerWithClient(t, key, oidctest.ClientCredentials{
		ID: "point-client", Secret: "point secret", Audience: pointTestAudience, Subject: "point-p1", ExpiresIn: expiresIn,
	})
	t.Setenv("AGENTHOF_POINT_ISSUER", srv.URL)
	t.Setenv("AGENTHOF_POINT_TOKEN_URL", srv.URL+"/token")
	t.Setenv("AGENTHOF_POINT_SCOPE", "")
	t.Setenv("AGENTHOF_POINT_CLIENT_ID", "point-client")
	t.Setenv("AGENTHOF_POINT_CLIENT_SECRET", "point secret")
	t.Setenv("AGENTHOF_TOKEN", "")
	return srv.URL
}

func TestPointBearerResolvesATokenTheDoorVerifiesAsAWorkload(t *testing.T) {
	iss := pointIssuer(t, 3600)
	tok, err := pointBearer(nil)(context.Background())
	if err != nil {
		t.Fatalf("pointBearer: %v", err)
	}
	v := identity.NewCachedOIDC(context.Background(), identity.OIDC{IssuerURL: iss, ClientID: "agenthof", Audience: pointTestAudience})
	w, err := v.VerifyWorkload(context.Background(), tok, pointTestAudience)
	if err != nil {
		t.Fatalf("VerifyWorkload: %v", err)
	}
	if w.Issuer != iss || w.Subject != "point-p1" {
		t.Fatalf("workload = %+v", w)
	}
	if _, err := v.Authenticate(context.Background(), tok); !errors.Is(err, identity.ErrNoVerifiedEmail) {
		t.Fatalf("invoker path accepted the point token: err = %v", err)
	}
}

func TestPointBearerResolvesAgainAfterExpiry(t *testing.T) {
	pointIssuer(t, 60)
	now := time.Now()
	bearer := pointBearerAt(nil, func() time.Time { return now })
	first, err := bearer(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	again, err := bearer(context.Background())
	if err != nil || again != first {
		t.Fatalf("a live token was not reused: %v", err)
	}
	now = now.Add(2 * time.Minute) // past the 60s lifetime
	fresh, err := bearer(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if fresh == first {
		t.Fatalf("token after expiry equals the first one")
	}
}

func TestPointBearerFailsClosedOnMissingConfig(t *testing.T) {
	for _, name := range []string{
		"AGENTHOF_POINT_ISSUER", "AGENTHOF_POINT_TOKEN_URL",
		"AGENTHOF_POINT_CLIENT_ID", "AGENTHOF_POINT_CLIENT_SECRET",
	} {
		t.Run(name, func(t *testing.T) {
			pointIssuer(t, 60)
			t.Setenv(name, "")
			tok, err := pointBearer(nil)(context.Background())
			if err == nil || tok != "" {
				t.Fatalf("tok=%q err=%v, want a refusal", tok, err)
			}
			if !strings.Contains(err.Error(), name) {
				t.Fatalf("error %q does not name %s", err, name)
			}
			if strings.Contains(err.Error(), "/") && !strings.Contains(err.Error(), "://") {
				t.Fatalf("error carries a path: %q", err)
			}
		})
	}
}

func TestPointBearerNeverReadsTheInvokerToken(t *testing.T) {
	pointIssuer(t, 60)
	t.Setenv("AGENTHOF_POINT_CLIENT_SECRET", "")
	t.Setenv("AGENTHOF_TOKEN", "an-invoker-jwt")
	if tok, err := pointBearer(nil)(context.Background()); err == nil || strings.Contains(tok, "an-invoker-jwt") {
		t.Fatalf("tok=%q err=%v: fell back to the invoker credential", tok, err)
	}
}
