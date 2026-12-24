package identity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"

	"github.com/coreos/go-oidc/v3/oidc"
)

// OIDC authenticates raw ID tokens against an OpenID Connect provider,
// producing an Invoker from the verified claims.
type OIDC struct {
	IssuerURL string
	ClientID  string
	// Audience is the resource-server audience Agenthof also accepts, next
	// to ClientID (an access token minted for the API rather than for the
	// login client). Empty means only ClientID is accepted — exactly the
	// behaviour before this field existed.
	Audience string
	// HTTP is the client used for discovery and verification requests. If
	// nil, http.DefaultClient is used. Exposed so tests can inject an
	// httptest server's client without touching the network.
	HTTP *http.Client
}

func (o OIDC) httpClient() *http.Client {
	if o.HTTP != nil {
		return o.HTTP
	}
	return http.DefaultClient
}

// Authenticate verifies rawToken as an OIDC token issued by o.IssuerURL for
// o.ClientID — or, when o.Audience is set, for either o.ClientID or
// o.Audience — returning the resulting Invoker. Discovery runs on every
// call; a long-lived process uses CachedOIDC instead.
func (o OIDC) Authenticate(ctx context.Context, rawToken string) (Invoker, error) {
	clientCtx := oidc.ClientContext(ctx, o.httpClient())

	provider, err := oidc.NewProvider(clientCtx, o.IssuerURL)
	if err != nil {
		return Invoker{}, fmt.Errorf("oidc discovery: %w", err)
	}
	return o.verify(clientCtx, provider, rawToken)
}

// verify checks rawToken against provider's keys and o's audience rule and
// builds the Invoker. It is the half of Authenticate that is per-token;
// the provider is the per-issuer half.
func (o OIDC) verify(clientCtx context.Context, provider *oidc.Provider, rawToken string) (Invoker, error) {
	var idToken *oidc.IDToken
	var err error
	if o.Audience == "" {
		idToken, err = provider.Verifier(&oidc.Config{ClientID: o.ClientID}).Verify(clientCtx, rawToken)
		if err != nil {
			return Invoker{}, fmt.Errorf("oidc verify: %w", err)
		}
	} else {
		// go-oidc checks exactly one audience (ClientID). Accepting EITHER
		// the client id OR the resource-server audience means skipping that
		// check and replacing it here — before any claim is read, so a token
		// audienced to neither can never yield an Invoker. The message is
		// fixed: the token's own aud values are unverified input.
		idToken, err = provider.Verifier(&oidc.Config{SkipClientIDCheck: true}).Verify(clientCtx, rawToken)
		if err != nil {
			return Invoker{}, fmt.Errorf("oidc verify: %w", err)
		}
		// An unset client id matches nothing: without the guard, a token
		// whose aud is the empty string would satisfy the check.
		clientIDMatch := o.ClientID != "" && slices.Contains(idToken.Audience, o.ClientID)
		if !clientIDMatch && !slices.Contains(idToken.Audience, o.Audience) {
			return Invoker{}, errors.New("oidc verify: token audience does not include the client id or the configured audience")
		}
	}

	var claims struct {
		Email         string       `json:"email"`
		EmailVerified flexVerified `json:"email_verified"`
		Groups        []string     `json:"groups"`
	}
	if err := idToken.Claims(&claims); err != nil {
		return Invoker{}, fmt.Errorf("oidc claims: %w", err)
	}
	// The invoker is a person the issuer vouches for by email. The reason is
	// fixed: the claim values are token input and are never echoed.
	if claims.Email == "" || !bool(claims.EmailVerified) {
		return Invoker{}, ErrNoVerifiedEmail
	}
	// sub is the authorization anchor: an issuer that omits it would make
	// every such token the same identity.
	if idToken.Subject == "" {
		return Invoker{}, errors.New("oidc: token has no subject")
	}

	// Subject is the issuer-scoped sub, not the email: an email is mutable
	// and a provider may let a user pick one, so per-object authorization
	// must not rest on it. The email is carried for display only.
	return Invoker{
		Subject: idToken.Subject,
		Email:   claims.Email,
		Issuer:  o.IssuerURL,
		Method:  "oidc",
		Groups:  claims.Groups,
	}, nil
}

// ErrNoVerifiedEmail marks a token rejected for lacking a verified email
// (no email claim, or email_verified not true). Its text is fixed and carries
// no claim value, so a server may log it; it is never relayed to a client.
var ErrNoVerifiedEmail = errors.New("oidc: token has no verified email")

// flexVerified decodes the email_verified claim tolerantly: JSON true or the
// exact string "true" is verified (some providers send a string); every other
// value, of any type, is unverified. It never errors, so a malformed claim
// reaches the single fixed "no verified email" rejection.
type flexVerified bool

func (f *flexVerified) UnmarshalJSON(b []byte) error {
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		*f = false
		return nil
	}
	switch x := v.(type) {
	case bool:
		*f = flexVerified(x)
	case string:
		*f = x == "true"
	default:
		*f = false
	}
	return nil
}

// Workload is a machine identity — an execution point — that the configured
// issuer vouches for: the issuer-scoped sub of a verified token. It carries
// no person fields and no expiry; how long an admission lasts is the control
// plane's decision, never read from a token.
type Workload struct {
	Issuer  string
	Subject string
}

// ErrNoConfiguredAudience marks a workload verification attempted with no
// audience configured. A machine token is accepted only for an audience the
// operator named, so the absence is refused rather than defaulted.
var ErrNoConfiguredAudience = errors.New("oidc: no workload audience is configured")

// verifyWorkload checks rawToken against provider's keys and requires its aud
// to contain audience, then reads the subject. Unlike verify it never reads
// the email claims: a workload is not a person. Messages are fixed; the
// token's own aud values are unverified input and are never echoed.
func (o OIDC) verifyWorkload(clientCtx context.Context, provider *oidc.Provider, raw, audience string) (Workload, error) {
	if audience == "" {
		return Workload{}, ErrNoConfiguredAudience
	}
	idToken, err := provider.Verifier(&oidc.Config{SkipClientIDCheck: true}).Verify(clientCtx, raw)
	if err != nil {
		return Workload{}, fmt.Errorf("oidc verify: %w", err)
	}
	if !slices.Contains(idToken.Audience, audience) {
		return Workload{}, errors.New("oidc verify: token audience does not include the configured audience")
	}
	if idToken.Subject == "" {
		return Workload{}, errors.New("oidc: token has no subject")
	}
	return Workload{Issuer: o.IssuerURL, Subject: idToken.Subject}, nil
}
