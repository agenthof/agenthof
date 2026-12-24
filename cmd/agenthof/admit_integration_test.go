package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agenthof/agenthof/internal/apiclient"
	"github.com/agenthof/agenthof/internal/engine"
	"github.com/agenthof/agenthof/internal/identity"
	"github.com/agenthof/agenthof/internal/identity/oidctest"
	"github.com/agenthof/agenthof/internal/obs"
	"github.com/agenthof/agenthof/internal/points"
	"github.com/agenthof/agenthof/internal/serve"
)

const (
	audInvoker  = "agenthof-invoker"
	audPoint    = "agenthof-point"
	subOrg      = "client-org"
	subUser     = "client-user"
	subInvoker  = "person-1"
	subOther    = "person-2"
	pointHeader = "X-Agenthof-Point-Authorization"
)

// admitStack is the real server (real runHost + admitHost over a temp control
// root) behind an httptest listener, with one in-process issuer minting both
// the invoker's and the points' tokens.
type admitStack struct {
	issuer string
	ctl    string
	logDir string
	ts     *httptest.Server
	mint   func(claims map[string]any) string
}

func (s *admitStack) invokerToken(sub string) string {
	return s.mint(map[string]any{"sub": sub, "aud": []string{audInvoker}, "groups": []string{"eng"}})
}

// pointToken is a machine token: no email, the point audience.
func (s *admitStack) pointToken(sub string) string {
	return s.mint(map[string]any{"sub": sub, "aud": []string{audPoint}, "email": "", "email_verified": false})
}

func (s *admitStack) do(t *testing.T, method, path, invoker, point string, body any) (int, []byte) {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, s.ts.URL+path, rdr)
	if err != nil {
		t.Fatal(err)
	}
	if invoker != "" {
		req.Header.Set("Authorization", "Bearer "+invoker)
	}
	if point != "" {
		req.Header.Set(pointHeader, "Bearer "+point)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, out
}

func (s *admitStack) configHash(t *testing.T) string {
	t.Helper()
	code, body := s.do(t, http.MethodGet, "/v1/config/hash", s.invokerToken(subInvoker), "", nil)
	if code != http.StatusOK {
		t.Fatalf("config hash: %d %s", code, body)
	}
	var snap struct {
		Hash string `json:"hash"`
	}
	if err := json.Unmarshal(body, &snap); err != nil || snap.Hash == "" {
		t.Fatalf("config hash body %q: %v", body, err)
	}
	return snap.Hash
}

func (s *admitStack) root() string { return filepath.Dir(s.ctl) }

func (s *admitStack) witnesses(t *testing.T) []string {
	t.Helper()
	m, err := filepath.Glob(filepath.Join(s.root(), "points", "*", "witness", "*"))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func (s *admitStack) runLogs(t *testing.T) []engine.Event {
	t.Helper()
	ents, err := os.ReadDir(s.logDir)
	if err != nil {
		return nil
	}
	var evs []engine.Event
	for _, ent := range ents {
		got, _, err := engine.ReadLog(s.logDir, strings.TrimSuffix(ent.Name(), ".jsonl"))
		if err != nil {
			t.Fatal(err)
		}
		evs = append(evs, got...)
	}
	return evs
}

func (s *admitStack) nothingRecorded(t *testing.T) {
	t.Helper()
	if w := s.witnesses(t); len(w) != 0 {
		t.Fatalf("a witness was written: %v", w)
	}
	if evs := s.runLogs(t); len(evs) != 0 {
		t.Fatalf("a run ledger was written: %+v", evs)
	}
}

func newAdmitStack(t *testing.T, pointAudience string) *admitStack {
	t.Helper()
	t.Setenv("AGENTHOF_TOKEN", "")
	key := oidctest.NewKey(t)
	iss := oidctest.NewServer(t, key)

	cfgDir := t.TempDir()
	writeTree(t, cfgDir, map[string]string{
		"agents/orch.yaml":    "name: orch\nendpoint: http://localhost:9\n",
		"workflows/main.yaml": "name: main\nsteps:\n  - {name: s, agent: orch}\n",
		"roles/admin.yaml":    "name: admin\nworkflows: [main]\nallowed_groups: [ops]\ncontrol: [apply, point-enroll, point-revoke]\n",
		"roles/worker.yaml":   "name: worker\nworkflows: [main]\nallowed_groups: [eng]\ncontrol: [pull]\n",
		"gateway.yaml":        mcpGateway,
	})
	ctl := filepath.Join(t.TempDir(), "control.jsonl")
	var out bytes.Buffer
	if code := cmdApply([]string{"--config", cfgDir, "--control-log", ctl, "--as", pointInvoker, "--groups", "ops"}, &out); code != 0 {
		t.Fatalf("apply: %d\n%s", code, out.String())
	}
	for _, args := range [][]string{
		{"enroll", "--name", "p-org", "--issuer", iss.URL, "--subject", subOrg, "--class", "org-operated"},
		{"enroll", "--name", "p-user", "--issuer", iss.URL, "--subject", subUser, "--class", "user-operated", "--invoker-issuer", iss.URL, "--invoker-subject", subInvoker},
	} {
		if code, _, stderr := runPoint(ctl, "ops", args...); code != 0 {
			t.Fatalf("enroll %v: %d %s", args, code, stderr)
		}
	}

	logDir := filepath.Join(t.TempDir(), "runs")
	logger := obs.New(io.Discard, slog.LevelDebug, obs.FormatText)
	host := &runHost{controlLog: ctl, logDir: logDir, artifactDir: filepath.Join(filepath.Dir(logDir), "arts"), logger: logger}
	cached := identity.NewCachedOIDC(context.Background(), identity.OIDC{IssuerURL: iss.URL, ClientID: audInvoker, HTTP: iss.Client()})
	srv, err := serve.New(serve.Config{
		Auth: cached, Host: host, Config: &configHost{controlLog: ctl, logger: logger}, LogDir: logDir, ControlLog: ctl,
		PointAuth: cached, PointAudience: pointAudience, Admit: &admitHost{host: host},
		MaxConcurrentRuns: 4, ServerHost: "agenthof.test", Logger: logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(func() {
		ts.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})
	mint := func(claims map[string]any) string {
		c := map[string]any{"iss": iss.URL, "iat": time.Now().Add(-time.Minute).Unix(), "exp": time.Now().Add(time.Hour).Unix()}
		for k, v := range claims {
			c[k] = v
		}
		return oidctest.MintToken(t, key, c)
	}
	return &admitStack{issuer: iss.URL, ctl: ctl, logDir: logDir, ts: ts, mint: mint}
}

func admitBody(hash string) apiclient.AdmitRequest {
	return apiclient.AdmitRequest{Role: "worker", Workflow: "main", ConfigHash: hash}
}

func (s *admitStack) admitOK(t *testing.T, invoker, point, pointName, class string) apiclient.AdmitResult {
	t.Helper()
	hash := s.configHash(t)
	code, body := s.do(t, http.MethodPost, "/v1/admit", invoker, point, admitBody(hash))
	if code != http.StatusAccepted {
		t.Fatalf("admit: %d %s", code, body)
	}
	var res apiclient.AdmitResult
	if err := json.Unmarshal(body, &res); err != nil {
		t.Fatal(err)
	}
	if res.Point != pointName || res.ConfigHash != hash || !strings.HasPrefix(res.RunID, "r-") || res.ExpiresAt.IsZero() {
		t.Fatalf("result %+v", res)
	}
	evs, _, err := points.ReadWitness(s.root(), pointName, res.RunID)
	if err != nil || len(evs) != 1 {
		t.Fatalf("witness: %+v %v", evs, err)
	}
	a := evs[0]
	if a.Kind != points.KindRunAdmitted || a.ConfigHash != hash || a.Point != pointName || a.Class != class || a.Binding.RunID != res.RunID {
		t.Fatalf("run_admitted %+v", a)
	}
	return res
}

func TestAdmitJourneyOrgOperatedPointAdmits(t *testing.T) {
	s := newAdmitStack(t, audPoint)
	res := s.admitOK(t, s.invokerToken(subInvoker), s.pointToken(subOrg), "p-org", "org-operated")
	if res.Binding.Invoker.Subject != subInvoker {
		t.Fatalf("binding %+v", res.Binding)
	}
	// An org-operated point is not bound to one invoker.
	s.admitOK(t, s.invokerToken(subOther), s.pointToken(subOrg), "p-org", "org-operated")
	if evs := s.runLogs(t); len(evs) != 0 {
		t.Fatalf("an admission writes no run ledger: %+v", evs)
	}
}

func TestAdmitJourneyUserOperatedPointBindsItsInvoker(t *testing.T) {
	s := newAdmitStack(t, audPoint)
	s.admitOK(t, s.invokerToken(subInvoker), s.pointToken(subUser), "p-user", "user-operated")

	// A different person: a recorded refusal naming the point, no witness.
	before := len(s.witnesses(t))
	hash := s.configHash(t)
	code, body := s.do(t, http.MethodPost, "/v1/admit", s.invokerToken(subOther), s.pointToken(subUser), admitBody(hash))
	if code != http.StatusForbidden {
		t.Fatalf("status %d %s", code, body)
	}
	if len(s.witnesses(t)) != before {
		t.Fatal("a refused admission opened a witness")
	}
	evs := s.runLogs(t)
	if len(evs) != 1 || evs[0].Type != "run_refused" || evs[0].Point != "p-user" {
		t.Fatalf("run log %+v", evs)
	}
	s.noPathLeak(t, string(body), evs[0].Reason)
}

func TestAdmitJourneyInvokerTokenAsPointIsRefused(t *testing.T) {
	s := newAdmitStack(t, audPoint)
	hash := s.configHash(t)
	inv := s.invokerToken(subInvoker)
	code, body := s.do(t, http.MethodPost, "/v1/admit", inv, inv, admitBody(hash))
	if code != http.StatusUnauthorized {
		t.Fatalf("status %d %s", code, body)
	}
	s.nothingRecorded(t)
}

func TestAdmitJourneyPointCredentialRefusals(t *testing.T) {
	s := newAdmitStack(t, audPoint)
	hash := s.configHash(t)
	inv := s.invokerToken(subInvoker)
	cases := map[string]string{
		"no point token":   "",
		"unenrolled point": s.pointToken("nobody"),
		"garbage token":    "not.a.jwt",
		// A validly signed token for an enrolled subject, minted for another
		// audience: only the point audience verifies.
		"enrolled subject, wrong audience": s.mint(map[string]any{"sub": subOrg, "aud": []string{"someone-else"}, "email": "", "email_verified": false}),
	}
	for name, tok := range cases {
		t.Run(name, func(t *testing.T) {
			code, body := s.do(t, http.MethodPost, "/v1/admit", inv, tok, admitBody(hash))
			if code != http.StatusUnauthorized {
				t.Fatalf("status %d %s", code, body)
			}
			s.nothingRecorded(t)
		})
	}
	t.Run("no invoker token", func(t *testing.T) {
		code, _ := s.do(t, http.MethodPost, "/v1/admit", "", s.pointToken(subOrg), admitBody(hash))
		if code != http.StatusUnauthorized {
			t.Fatalf("status %d", code)
		}
		s.nothingRecorded(t)
	})
}

// The audience, not enrollment, is the discriminator: a validly signed token
// for the ENROLLED point's own subject, but audienced to the invoker path,
// does not verify on the point leg. The same subject with the point audience
// is admitted, so the refusal is not vacuous.
func TestAdmitJourneyEnrolledSubjectWithInvokerAudienceIsRefusedAsPoint(t *testing.T) {
	s := newAdmitStack(t, audPoint)
	hash := s.configHash(t)
	asInvokerAud := s.invokerToken(subOrg) // sub enrolled, aud = invoker audience
	code, body := s.do(t, http.MethodPost, "/v1/admit", s.invokerToken(subInvoker), asInvokerAud, admitBody(hash))
	if code != http.StatusUnauthorized {
		t.Fatalf("status %d %s", code, body)
	}
	s.nothingRecorded(t)
	s.admitOK(t, s.invokerToken(subInvoker), s.pointToken(subOrg), "p-org", "org-operated")
}

// A token whose aud holds BOTH audiences and that carries a verified email is
// accepted on both legs: that is the designed behaviour (machine-ness is
// enrollment plus the point audience, never the absence of an email). It
// gains nothing: as the invoker, an enrolled point's own identity is still
// refused by the invoker-is-a-point check, and as the point it is just a
// point token.
func TestAdmitJourneyDualAudienceTokenIsGatedByEnrollment(t *testing.T) {
	s := newAdmitStack(t, audPoint)
	hash := s.configHash(t)
	dual := func(sub string) string {
		return s.mint(map[string]any{"sub": sub, "aud": []string{audInvoker, audPoint}, "groups": []string{"eng"}})
	}
	// As the point token (enrolled subject): verifies, admits.
	s.admitOK(t, s.invokerToken(subInvoker), dual(subOrg), "p-org", "org-operated")
	// As the invoker, with the enrolled subject: the invoker leg accepts the
	// token (the same call with a non-point point token would pass), but the
	// invoker-is-a-point check refuses it.
	code, body := s.do(t, http.MethodPost, "/v1/admit", dual(subOrg), s.pointToken(subUser), admitBody(hash))
	if code != http.StatusForbidden {
		t.Fatalf("enrolled subject as invoker: status %d %s", code, body)
	}
	if code, _ := s.do(t, http.MethodGet, "/v1/config/hash", dual(subOrg), "", nil); code != http.StatusOK {
		t.Fatalf("a dual-audience token authenticates as an invoker: status %d", code)
	}
}

// The reverse direction over real HTTP: a point token (point audience, no
// email) presented as the invoker bearer is refused everywhere.
func TestAdmitJourneyPointTokenAsInvokerBearerIs401(t *testing.T) {
	s := newAdmitStack(t, audPoint)
	hash := s.configHash(t)
	pt := s.pointToken(subOrg)
	if code, body := s.do(t, http.MethodGet, "/v1/config/hash", pt, "", nil); code != http.StatusUnauthorized {
		t.Fatalf("authed route: status %d %s", code, body)
	}
	code, body := s.do(t, http.MethodPost, "/v1/admit", pt, pt, admitBody(hash))
	if code != http.StatusUnauthorized {
		t.Fatalf("admit invoker leg: status %d %s", code, body)
	}
	s.nothingRecorded(t)
}

func TestAdmitJourneyRevokedPointIsRefused(t *testing.T) {
	s := newAdmitStack(t, audPoint)
	if code, _, stderr := runPoint(s.ctl, "ops", "revoke", "--name", "p-org"); code != 0 {
		t.Fatalf("revoke: %s", stderr)
	}
	hash := s.configHash(t)
	code, _ := s.do(t, http.MethodPost, "/v1/admit", s.invokerToken(subInvoker), s.pointToken(subOrg), admitBody(hash))
	if code != http.StatusUnauthorized {
		t.Fatalf("status %d", code)
	}
	s.nothingRecorded(t)
}

func TestAdmitJourneyStaleConfigHashIsRecorded409(t *testing.T) {
	s := newAdmitStack(t, audPoint)
	code, body := s.do(t, http.MethodPost, "/v1/admit", s.invokerToken(subInvoker), s.pointToken(subOrg), admitBody(strings.Repeat("a", 64)))
	if code != http.StatusConflict {
		t.Fatalf("status %d %s", code, body)
	}
	if w := s.witnesses(t); len(w) != 0 {
		t.Fatalf("a refusal opened a witness: %v", w)
	}
	evs := s.runLogs(t)
	if len(evs) != 1 || evs[0].Type != "run_refused" || evs[0].Point != "p-org" {
		t.Fatalf("run log %+v", evs)
	}
	s.noPathLeak(t, string(body), evs[0].Reason)
}

func TestAdmitJourneyNoPointAudienceIsUnavailable(t *testing.T) {
	s := newAdmitStack(t, "")
	hash := s.configHash(t)
	code, body := s.do(t, http.MethodPost, "/v1/admit", s.invokerToken(subInvoker), s.pointToken(subOrg), admitBody(hash))
	if code != http.StatusServiceUnavailable {
		t.Fatalf("status %d %s", code, body)
	}
	s.nothingRecorded(t)
}

func TestAdmitJourneyMalformedBodyIs400(t *testing.T) {
	s := newAdmitStack(t, audPoint)
	code, _ := s.do(t, http.MethodPost, "/v1/admit", s.invokerToken(subInvoker), s.pointToken(subOrg), admitBody("not a hash"))
	if code != http.StatusBadRequest {
		t.Fatalf("status %d", code)
	}
	s.nothingRecorded(t)
}

// noPathLeak asserts no control-root or log path reached a client body or a
// recorded reason.
func (s *admitStack) noPathLeak(t *testing.T, texts ...string) {
	t.Helper()
	for _, txt := range texts {
		for _, p := range []string{s.root(), s.logDir, s.ctl} {
			if strings.Contains(txt, p) {
				t.Fatalf("%q leaks host path %q", txt, p)
			}
		}
	}
}
