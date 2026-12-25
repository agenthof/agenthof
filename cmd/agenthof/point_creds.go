package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/agenthof/agenthof/internal/broker"
)

// The environment an execution point is configured with to authenticate to a
// remote control plane. It is the point's own machine identity and is kept
// apart from AGENTHOF_TOKEN, which is the invoking person's credential.
const (
	pointIssuerEnv       = "AGENTHOF_POINT_ISSUER"
	pointTokenURLEnv     = "AGENTHOF_POINT_TOKEN_URL"
	pointScopeEnv        = "AGENTHOF_POINT_SCOPE"
	pointClientIDEnv     = "AGENTHOF_POINT_CLIENT_ID"
	pointClientSecretEnv = "AGENTHOF_POINT_CLIENT_SECRET"
)

// pointBearer is the resolver an execution point presents its machine token
// with. Each call asks the broker for the token, so a long-lived process gets
// a fresh one once the cached one nears expiry rather than holding a single
// string. The point never uses the invoking person's token: a missing
// setting is a refusal, not a fallback.
func pointBearer(client *http.Client) func(context.Context) (string, error) {
	return pointBearerAt(client, nil)
}

// pointBearerAt is pointBearer over a given clock (nil is the wall clock).
func pointBearerAt(client *http.Client, now func() time.Time) func(context.Context) (string, error) {
	cc := broker.NewClientCredentials(client)
	cc.Now = now
	d := broker.Dispatch{StaticEnv: broker.StaticEnv{}, ClientCredentials: cc}
	return func(ctx context.Context) (string, error) {
		for _, name := range []string{pointIssuerEnv, pointTokenURLEnv} {
			if os.Getenv(name) == "" {
				return "", fmt.Errorf("point credential: %s is not set", name)
			}
		}
		ref := broker.CredentialRef{
			ResourceID: "agenthof-point", Grant: "client_credentials", ClientAuth: "client_secret_basic",
			Issuer: os.Getenv(pointIssuerEnv), TokenURL: os.Getenv(pointTokenURLEnv), Scope: os.Getenv(pointScopeEnv),
			ClientIDEnv: pointClientIDEnv, ClientSecretEnv: pointClientSecretEnv,
		}
		tok, err := d.Resolve(ctx, ref)
		if err != nil {
			return "", fmt.Errorf("point credential: %w", err)
		}
		return tok, nil
	}
}
