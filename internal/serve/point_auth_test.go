package serve

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/agenthof/agenthof/internal/identity"
)

// The production verifier satisfies the interface serve depends on.
var _ PointAuthenticator = (*identity.CachedOIDC)(nil)

type stubPoint struct {
	gotRaw, gotAud string
	calls          int
	w              identity.Workload
	err            error
}

func (s *stubPoint) VerifyWorkload(_ context.Context, raw, audience string) (identity.Workload, error) {
	s.calls++
	s.gotRaw, s.gotAud = raw, audience
	return s.w, s.err
}

func pointReq(header string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/v1/admit", nil)
	if header != "" {
		r.Header.Set("X-Agenthof-Point-Authorization", header)
	}
	return r
}

func TestAuthPointValid(t *testing.T) {
	stub := &stubPoint{w: identity.Workload{Issuer: "https://iss", Subject: "pt-1"}}
	s := &Server{cfg: Config{PointAuth: stub, PointAudience: "agenthof-admit"}}
	w, err := s.authPoint(pointReq("Bearer tok.en"))
	if err != nil {
		t.Fatal(err)
	}
	if w != stub.w {
		t.Fatalf("workload = %+v, want %+v", w, stub.w)
	}
	if stub.gotAud != "agenthof-admit" || stub.gotRaw != "tok.en" {
		t.Fatalf("stub called with raw=%q aud=%q", stub.gotRaw, stub.gotAud)
	}
}

func TestAuthPointNoToken(t *testing.T) {
	for _, h := range []string{"", "tok.en", "Basic abc", "Bearer "} {
		stub := &stubPoint{}
		s := &Server{cfg: Config{PointAuth: stub, PointAudience: "a"}}
		if _, err := s.authPoint(pointReq(h)); !errors.Is(err, errNoPointToken) {
			t.Errorf("header %q: err = %v, want errNoPointToken", h, err)
		}
		if stub.calls != 0 {
			t.Errorf("header %q: verifier called", h)
		}
	}
}

func TestAuthPointNotConfigured(t *testing.T) {
	stub := &stubPoint{}
	for name, cfg := range map[string]Config{
		"nil authenticator": {PointAudience: "a"},
		"empty audience":    {PointAuth: stub},
	} {
		s := &Server{cfg: cfg}
		if _, err := s.authPoint(pointReq("Bearer tok")); !errors.Is(err, errPointNotConfigured) {
			t.Errorf("%s: err = %v, want errPointNotConfigured", name, err)
		}
	}
	if stub.calls != 0 {
		t.Error("verifier called while unconfigured")
	}
}

func TestAuthPointVerifyError(t *testing.T) {
	boom := errors.New("bad signature")
	s := &Server{cfg: Config{PointAuth: &stubPoint{err: boom}, PointAudience: "a"}}
	w, err := s.authPoint(pointReq("Bearer tok"))
	if err != boom { //nolint:errorlint // the exact error must come back unwrapped
		t.Fatalf("err = %v, want the verifier's error returned as is", err)
	}
	if w != (identity.Workload{}) {
		t.Fatalf("workload = %+v on error, want zero", w)
	}
}
