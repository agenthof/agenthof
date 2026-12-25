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
	"sync/atomic"
	"testing"
	"time"

	"github.com/agenthof/agenthof/internal/apiclient"
	"github.com/agenthof/agenthof/internal/config"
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
	cfgDir string
	// skew moves the host's clock forward, in nanoseconds.
	skew *atomic.Int64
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
	return newAdmitStackWith(t, pointAudience, nil)
}

// newAdmitStackWith is newAdmitStack with extra configuration files layered
// over the base tree.
func newAdmitStackWith(t *testing.T, pointAudience string, extra map[string]string) *admitStack {
	t.Helper()
	t.Setenv("AGENTHOF_TOKEN", "")
	key := oidctest.NewKey(t)
	iss := oidctest.NewServer(t, key)

	cfgDir := t.TempDir()
	files := map[string]string{
		"agents/orch.yaml":    "name: orch\nendpoint: http://localhost:9\n",
		"workflows/main.yaml": "name: main\nsteps:\n  - {name: s, agent: orch}\n",
		"roles/admin.yaml":    "name: admin\nworkflows: [main]\nallowed_groups: [ops]\ncontrol: [apply, point-enroll, point-revoke]\n",
		"roles/worker.yaml":   "name: worker\nworkflows: [main]\nallowed_groups: [eng]\ncontrol: [pull]\n",
		"gateway.yaml":        mcpGateway,
	}
	for k, v := range extra {
		files[k] = v
	}
	writeTree(t, cfgDir, files)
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
	var skew atomic.Int64
	admit := &admitHost{host: host, now: func() time.Time { return time.Now().Add(time.Duration(skew.Load())) }}
	srv, err := serve.New(serve.Config{
		Auth: cached, Host: host, Config: &configHost{controlLog: ctl, logger: logger}, LogDir: logDir, ControlLog: ctl,
		PointAuth: cached, PointAudience: pointAudience, Admit: admit,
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
	return &admitStack{issuer: iss.URL, ctl: ctl, logDir: logDir, ts: ts, mint: mint, cfgDir: cfgDir, skew: &skew}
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

// --- child admission, end to end over HTTP -------------------------------

// childStack is the admit stack with a spawn policy, a lead root agent, kid
// children, and an admin role that may also enable and disable agents.
func newChildStack(t *testing.T) *admitStack {
	t.Helper()
	extra := childExtra()
	extra["roles/admin.yaml"] = "name: admin\nworkflows: [main]\nallowed_groups: [ops]\ncontrol: [apply, enable, disable, point-enroll, point-revoke]\n"
	return newAdmitStackWith(t, audPoint, extra)
}

func (s *admitStack) client(token string) *apiclient.Client {
	return apiclient.New(s.ts.URL, token, s.ts.Client())
}

// admitRoot admits a lead-wf root for p-org through the real root door.
func (s *admitStack) admitRoot(t *testing.T) apiclient.AdmitResponse {
	t.Helper()
	got, err := s.client(s.invokerToken(subInvoker)).Admit(context.Background(),
		apiclient.AdmitRequest{Role: "lead-role", Workflow: "lead-wf", ConfigHash: s.configHash(t)}, s.pointToken(subOrg))
	if err != nil {
		t.Fatal(err)
	}
	if got.Outcome != apiclient.AdmitOutcomeAdmitted {
		t.Fatalf("root admission: %+v", got)
	}
	return got
}

// admitChild asks for a child with the point token only: no invoker bearer.
func (s *admitStack) admitChild(t *testing.T, parent, role, wf string) apiclient.AdmitResponse {
	t.Helper()
	got, err := s.client("").AdmitChild(context.Background(),
		apiclient.AdmitChildRequest{ParentRunID: parent, Role: role, Workflow: wf}, s.pointToken(subOrg))
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func (s *admitStack) witnessOf(t *testing.T, run string) []points.WitnessEvent {
	t.Helper()
	evs, _, err := points.ReadWitness(s.root(), "p-org", run)
	if err != nil {
		t.Fatalf("witness %s: %v", run, err)
	}
	return evs
}

// wantRefusedOnParent asserts a recorded policy refusal: the HTTP-level
// outcome, and the parent witness's last record.
func (s *admitStack) wantRefusedOnParent(t *testing.T, got apiclient.AdmitResponse, parent, reason string) points.WitnessEvent {
	t.Helper()
	if got.Outcome != apiclient.AdmitOutcomeRefused || got.Reason != reason || got.RunID != "" {
		t.Fatalf("want refused %q, got %+v", reason, got)
	}
	evs := s.witnessOf(t, parent)
	last := evs[len(evs)-1]
	if last.Kind != points.KindChildRefused || last.Reason != reason {
		t.Fatalf("parent witness tail %+v, want child_refused %q", last, reason)
	}
	body, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(points.WitnessPath(s.root(), "p-org", parent))
	if err != nil {
		t.Fatal(err)
	}
	s.noPathLeak(t, string(body), string(raw))
	return last
}

func (s *admitStack) cmdRegistry(t *testing.T, verb, agent string) {
	t.Helper()
	var out bytes.Buffer
	if code := cmdRegistry([]string{verb, agent, "--config", s.cfgDir, "--control-log", s.ctl, "--as", pointInvoker, "--groups", "ops"}, &out); code != 0 {
		t.Fatalf("%s %s: %d\n%s", verb, agent, code, out.String())
	}
}

func TestAdmitChildJourneyAdmitsUnderTheRootWithoutAnInvokerToken(t *testing.T) {
	s := newChildStack(t)
	root := s.admitRoot(t)

	got := s.admitChild(t, root.RunID, "kid", "kid-wf")
	if got.Outcome != apiclient.AdmitOutcomeAdmitted || !strings.HasPrefix(got.RunID, "r-") || got.RunID == root.RunID {
		t.Fatalf("child admission: %+v", got)
	}
	if got.Depth != 1 || got.ConfigHash != root.ConfigHash || got.Binding.ParentRunID != root.RunID || got.Binding.Invoker.Subject != subInvoker {
		t.Fatalf("child result %+v, root %+v", got, root)
	}
	evs := s.witnessOf(t, got.RunID)
	if len(evs) != 1 {
		t.Fatalf("child witness: %+v", evs)
	}
	a := evs[0]
	if a.Kind != points.KindRunAdmitted || a.ConfigHash != root.ConfigHash || a.Point != "p-org" || a.Class != "org-operated" ||
		a.Binding.RunID != got.RunID || a.Binding.ParentRunID != root.RunID || a.Binding.Depth != 1 ||
		a.Binding.Role != "kid" || a.Binding.Workflow != "kid-wf" || a.Binding.Invoker.Subject != subInvoker {
		t.Fatalf("child run_admitted %+v", a)
	}
	// The parent is untouched by an admitted child.
	if pe := s.witnessOf(t, root.RunID); len(pe) != 1 || pe[0].Kind != points.KindRunAdmitted {
		t.Fatalf("parent witness %+v", pe)
	}

	// The invoker's token is irrelevant to a child: an EXPIRED one on the
	// request changes nothing, because only the point is authenticated.
	expired := s.mint(map[string]any{
		"sub": subInvoker, "aud": []string{audInvoker}, "groups": []string{"eng"},
		"iat": time.Now().Add(-2 * time.Hour).Unix(), "exp": time.Now().Add(-time.Hour).Unix(),
	})
	if code, _ := s.do(t, http.MethodGet, "/v1/config/hash", expired, "", nil); code != http.StatusUnauthorized {
		t.Fatalf("the expired invoker token must be unusable on an authed route: %d", code)
	}
	code, body := s.do(t, http.MethodPost, "/v1/admit/child", expired, s.pointToken(subOrg),
		apiclient.AdmitChildRequest{ParentRunID: root.RunID, Role: "kid", Workflow: "kid-wf"})
	if code != http.StatusAccepted {
		t.Fatalf("child with an expired invoker token: %d %s", code, body)
	}
	s.noPathLeak(t, string(body))
}

func TestAdmitChildJourneyCredentialRefusalsRecordNothing(t *testing.T) {
	s := newChildStack(t)
	root := s.admitRoot(t)
	before := len(s.witnesses(t))
	body := apiclient.AdmitChildRequest{ParentRunID: root.RunID, Role: "kid", Workflow: "kid-wf"}
	for name, tok := range map[string]string{
		"no point token": "",
		"garbage":        "not.a.jwt",
		"not enrolled":   s.pointToken("nobody"),
		"invoker token":  s.invokerToken(subInvoker),
	} {
		t.Run(name, func(t *testing.T) {
			if code, b := s.do(t, http.MethodPost, "/v1/admit/child", "", tok, body); code != http.StatusUnauthorized {
				t.Fatalf("status %d %s", code, b)
			}
		})
	}
	if len(s.witnesses(t)) != before || len(s.witnessOf(t, root.RunID)) != 1 {
		t.Fatal("a credential refusal wrote to a witness")
	}
}

func TestAdmitChildJourneyRevokedPointIsUnauthorizedAndNothingIsRecorded(t *testing.T) {
	s := newChildStack(t)
	root := s.admitRoot(t)
	if code, _, stderr := runPoint(s.ctl, "ops", "revoke", "--name", "p-org"); code != 0 {
		t.Fatalf("revoke: %s", stderr)
	}
	code, body := s.do(t, http.MethodPost, "/v1/admit/child", "", s.pointToken(subOrg),
		apiclient.AdmitChildRequest{ParentRunID: root.RunID, Role: "kid", Workflow: "kid-wf"})
	if code != http.StatusUnauthorized {
		t.Fatalf("status %d %s", code, body)
	}
	if len(s.witnesses(t)) != 1 || len(s.witnessOf(t, root.RunID)) != 1 {
		t.Fatal("a revoked point's request was recorded")
	}
}

func TestAdmitChildJourneyUnknownAndMalformedParents(t *testing.T) {
	s := newChildStack(t)
	root := s.admitRoot(t)
	got := s.admitChild(t, engine.NewRunID(), "kid", "kid-wf")
	if got.Outcome != apiclient.AdmitOutcomeUnauthorized || got.RunID != "" {
		t.Fatalf("unknown parent: %+v", got)
	}
	code, body := s.do(t, http.MethodPost, "/v1/admit/child", "", s.pointToken(subOrg),
		apiclient.AdmitChildRequest{ParentRunID: "../../etc", Role: "kid", Workflow: "kid-wf"})
	if code != http.StatusBadRequest {
		t.Fatalf("malformed parent id: %d %s", code, body)
	}
	if len(s.witnesses(t)) != 1 || len(s.witnessOf(t, root.RunID)) != 1 {
		t.Fatal("a refusal with no parent witness wrote a record")
	}
	s.noPathLeak(t, string(body))
}

func TestAdmitChildJourneyDeadlinePassedIsRefused(t *testing.T) {
	s := newChildStack(t)
	root := s.admitRoot(t)
	s.skew.Store(int64(childWindow + time.Minute))
	got := s.admitChild(t, root.RunID, "kid", "kid-wf")
	s.wantRefusedOnParent(t, got, root.RunID, points.ReasonChildDeadline)
	if len(s.witnesses(t)) != 1 {
		t.Fatal("a child witness was created after the deadline")
	}
	// Non-vacuous: inside the window the same request is admitted.
	s.skew.Store(int64(childWindow - time.Minute))
	if got := s.admitChild(t, root.RunID, "kid", "kid-wf"); got.Outcome != apiclient.AdmitOutcomeAdmitted {
		t.Fatalf("inside the window: %+v", got)
	}
}

func TestAdmitChildJourneyTotalSpawnCapNeverRefunds(t *testing.T) {
	s := newChildStack(t)
	root := s.admitRoot(t)
	for i := range 4 { // max_total_spawns in childExtra
		if got := s.admitChild(t, root.RunID, "kid", "kid-wf"); got.Outcome != apiclient.AdmitOutcomeAdmitted {
			t.Fatalf("child %d: %+v", i, got)
		}
	}
	got := s.admitChild(t, root.RunID, "kid", "kid-wf")
	s.wantRefusedOnParent(t, got, root.RunID, points.ReasonChildTotalSpawns)
	if n := len(s.witnesses(t)); n != 5 {
		t.Fatalf("want the root and four children, found %d witnesses", n)
	}
	// Asking again is refused again and no slot appears.
	s.wantRefusedOnParent(t, s.admitChild(t, root.RunID, "kid", "kid-wf"), root.RunID, points.ReasonChildTotalSpawns)
}

func TestAdmitChildJourneyDisabledAgentIsRefusedButAStructuralEditIsNot(t *testing.T) {
	s := newChildStack(t)
	root := s.admitRoot(t)

	// A benign structural edit to an unrelated agent changes the install but
	// not the tree's structure, which is the root's frozen snapshot.
	writeTree(t, s.cfgDir, map[string]string{"agents/solo.yaml": "name: solo\nendpoint: http://localhost:9/changed\n"})
	var out bytes.Buffer
	if code := cmdApply([]string{"--config", s.cfgDir, "--control-log", s.ctl, "--as", pointInvoker, "--groups", "ops"}, &out); code != 0 {
		t.Fatalf("apply: %d\n%s", code, out.String())
	}
	if s.configHash(t) == root.ConfigHash {
		t.Fatal("the edit did not change the install")
	}
	got := s.admitChild(t, root.RunID, "kid", "kid-wf")
	if got.Outcome != apiclient.AdmitOutcomeAdmitted || got.ConfigHash != root.ConfigHash || got.InstallHash == root.ConfigHash {
		t.Fatalf("after a structural edit: %+v", got)
	}

	// Disabling the child's agent in the live install refuses at once.
	s.cmdRegistry(t, "disable", "kid")
	got = s.admitChild(t, root.RunID, "kid", "kid-wf")
	last := s.wantRefusedOnParent(t, got, root.RunID, points.ReasonChildAgentDisabled)
	if last.Agent != "kid" || last.InstallHash != s.configHash(t) {
		t.Fatalf("child_refused %+v", last)
	}
	if len(s.witnesses(t)) != 2 {
		t.Fatal("a child witness was created for a disabled agent")
	}
	// Re-enabling admits again: the state read is live.
	s.cmdRegistry(t, "enable", "kid")
	if got := s.admitChild(t, root.RunID, "kid", "kid-wf"); got.Outcome != apiclient.AdmitOutcomeAdmitted {
		t.Fatalf("after enable: %+v", got)
	}
}

func TestAdmitChildJourneyRootSnapshotGoneIsRefusedWithoutAHostPath(t *testing.T) {
	s := newChildStack(t)
	root := s.admitRoot(t)
	writeTree(t, s.cfgDir, map[string]string{"agents/solo.yaml": "name: solo\nendpoint: http://localhost:9/changed\n"})
	var out bytes.Buffer
	if code := cmdApply([]string{"--config", s.cfgDir, "--control-log", s.ctl, "--as", pointInvoker, "--groups", "ops"}, &out); code != 0 {
		t.Fatalf("apply: %d\n%s", code, out.String())
	}
	if err := os.RemoveAll(config.SnapshotDir(installedStore(s.ctl), root.ConfigHash)); err != nil {
		t.Fatal(err)
	}
	got := s.admitChild(t, root.RunID, "kid", "kid-wf")
	s.wantRefusedOnParent(t, got, root.RunID, points.ReasonChildSnapshotGone)
	if len(s.witnesses(t)) != 1 {
		t.Fatal("a child witness was created without a root snapshot")
	}
}

// A child whose agent the ROOT's snapshot disabled stays refused over HTTP even
// after the agent is re-enabled in the live install.
func TestAdmitChildJourneyDisabledAtRootStaysRefusedAfterReEnable(t *testing.T) {
	s := newChildStack(t)
	s.cmdRegistry(t, "disable", "kid")
	root := s.admitRoot(t)
	s.cmdRegistry(t, "enable", "kid")
	got := s.admitChild(t, root.RunID, "kid", "kid-wf")
	last := s.wantRefusedOnParent(t, got, root.RunID, points.ReasonChildAgentDisabled)
	if last.Agent != "kid" || last.InstallHash != root.ConfigHash {
		t.Fatalf("child_refused %+v, want agent kid under the root snapshot", last)
	}
	if len(s.witnesses(t)) != 1 {
		t.Fatal("a child witness was created for an agent the root snapshot disabled")
	}
}

// The total-spawn cap counts one run's direct children, end to end: a child
// admits its own children up to the cap while its parent's count is untouched.
func TestAdmitChildJourneyTotalSpawnCapIsPerRun(t *testing.T) {
	extra := childExtra()
	extra["gateway.yaml"] = strings.Replace(extra["gateway.yaml"], "max_depth: 1", "max_depth: 2", 1)
	extra["gateway.yaml"] = strings.Replace(extra["gateway.yaml"], "max_total_spawns: 4", "max_total_spawns: 2", 1)
	extra["roles/admin.yaml"] = "name: admin\nworkflows: [main]\nallowed_groups: [ops]\ncontrol: [apply, enable, disable, point-enroll, point-revoke]\n"
	s := newAdmitStackWith(t, audPoint, extra)
	root := s.admitRoot(t)

	a := s.admitChild(t, root.RunID, "kid", "kid-wf")
	if a.Outcome != apiclient.AdmitOutcomeAdmitted {
		t.Fatalf("first child: %+v", a)
	}
	for i := range 2 {
		if g := s.admitChild(t, a.RunID, "kid", "kid-wf"); g.Outcome != apiclient.AdmitOutcomeAdmitted {
			t.Fatalf("grandchild %d: %+v", i, g)
		}
	}
	// The child's own cap is reached and recorded on the child...
	s.wantRefusedOnParent(t, s.admitChild(t, a.RunID, "kid", "kid-wf"), a.RunID, points.ReasonChildTotalSpawns)
	// ...while the root has used one of its two, so grandchildren did not
	// count against it.
	if b := s.admitChild(t, root.RunID, "kid", "kid-wf"); b.Outcome != apiclient.AdmitOutcomeAdmitted {
		t.Fatalf("second root child: %+v", b)
	}
	s.wantRefusedOnParent(t, s.admitChild(t, root.RunID, "kid", "kid-wf"), root.RunID, points.ReasonChildTotalSpawns)
	if n := len(s.witnesses(t)); n != 5 {
		t.Fatalf("want root, two children and two grandchildren, found %d witnesses", n)
	}
}
