package main

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/agenthof/agenthof/internal/completeness"
	"github.com/agenthof/agenthof/internal/engine"
	"github.com/agenthof/agenthof/internal/identity"
	"github.com/agenthof/agenthof/internal/identity/oidctest"
	"github.com/agenthof/agenthof/internal/obs"
	"github.com/agenthof/agenthof/internal/points"
	"github.com/agenthof/agenthof/internal/serve"
)

// cpStack is an execution point running under a REAL control plane: the real
// admitHost behind serve over httptest, one issuer that mints the invoker's
// token (email, invoker audience) and the point's machine token (client
// credentials, point audience, no email), an enrolled point, and an adopted
// and pinned point host. Nothing is stubbed between the point and the door.
type cpStack struct {
	url      string // the control plane
	cpCtl    string // the control plane's ledger
	ptCtl    string // the point host's ledger (adopted)
	hash     string
	invoker  string // a verifiable invoker token
	issuer   string
	failKids *atomic.Bool
}

const cpPointName = "p-org"

func (s *cpStack) root() string { return filepath.Dir(s.cpCtl) }

func newCPStack(t *testing.T, cfgRoot string) *cpStack {
	t.Helper()
	t.Chdir(t.TempDir())
	// The control plane's admin role may enroll execution points.
	writeFileIn(t, cfgRoot, "roles/ops.yaml", "name: platform-admin\nallowed_groups: [platform-eng]\ncontrol: [apply, enable, disable, repair, provision, prune, point-enroll, point-revoke]\n")
	h := adoptedRootFrom(t, cfgRoot)

	key := oidctest.NewKey(t)
	iss := oidctest.NewServerWithClient(t, key, oidctest.ClientCredentials{
		ID: "point-client", Secret: "point secret", Audience: audPoint, Subject: "point-p1", ExpiresIn: 3600,
	})
	if code, _, stderr := runPoint(h.CPCtl, "platform-eng", "enroll", "--name", cpPointName, "--issuer", iss.URL, "--subject", "point-p1", "--class", "org-operated"); code != 0 {
		t.Fatalf("enroll: %d %s", code, stderr)
	}

	logger := obs.New(io.Discard, slog.LevelDebug, obs.FormatText)
	cpLogs := filepath.Join(t.TempDir(), "runs")
	host := &runHost{controlLog: h.CPCtl, logDir: cpLogs, artifactDir: filepath.Join(filepath.Dir(cpLogs), "arts"), logger: logger}
	cached := identity.NewCachedOIDC(context.Background(), identity.OIDC{IssuerURL: iss.URL, ClientID: audInvoker, HTTP: iss.Client()})
	var skew atomic.Int64
	failKids := &atomic.Bool{}
	admit := &admitHost{host: host, now: func() time.Time { return time.Now().Add(time.Duration(skew.Load())) }}
	srv, err := serve.New(serve.Config{
		Auth: cached, Host: host, Config: &configHost{controlLog: h.CPCtl, logger: logger}, LogDir: cpLogs, ControlLog: h.CPCtl,
		PointAuth: cached, PointAudience: audPoint, Admit: admit,
		MaxConcurrentRuns: 4, ServerHost: "agenthof.test", Logger: logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	inner := srv.Handler()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// When asked, move the control plane's clock past the child window
		// just before a child admission, so the real door refuses it.
		if failKids.Load() && r.URL.Path == "/v1/admit/child" {
			skew.Store(int64(childWindow + time.Minute))
		}
		inner.ServeHTTP(w, r)
	}))
	t.Cleanup(func() {
		ts.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})

	t.Setenv("AGENTHOF_TOKEN", "")
	t.Setenv("AGENTHOF_OIDC_ISSUER", iss.URL)
	t.Setenv("AGENTHOF_OIDC_CLIENT_ID", audInvoker)
	t.Setenv("AGENTHOF_POINT_ISSUER", iss.URL)
	t.Setenv("AGENTHOF_POINT_TOKEN_URL", iss.URL+"/token")
	t.Setenv("AGENTHOF_POINT_SCOPE", "")
	t.Setenv("AGENTHOF_POINT_CLIENT_ID", "point-client")
	t.Setenv("AGENTHOF_POINT_CLIENT_SECRET", "point secret")
	tok := oidctest.MintToken(t, key, map[string]any{
		"iss": iss.URL, "aud": audInvoker, "sub": subInvoker, "groups": []string{"eng"},
		"iat": time.Now().Add(-time.Minute).Unix(), "exp": time.Now().Add(time.Hour).Unix(),
	})
	return &cpStack{url: ts.URL, cpCtl: h.CPCtl, ptCtl: h.Ctl, hash: h.Hash, invoker: tok, issuer: iss.URL, failKids: failKids}
}

var runFinishedRE = regexp.MustCompile(`run (r-[0-9a-f]{16}) finished: succeeded`)

func (s *cpStack) run(t *testing.T, logs, input string, extra ...string) (int, string) {
	t.Helper()
	args := append([]string{"lead-role", "lead-wf", "--input", input, "--token", s.invoker, "--control-plane", s.url,
		"--control-log", s.ptCtl, "--log-dir", logs, "--artifact-dir", t.TempDir()}, extra...)
	var out bytes.Buffer
	code := cmdRun(args, &out, io.Discard)
	return code, out.String()
}

// withoutReportEvents drops the report_received and run_closed entries the door
// adds as the point streams its ledger, leaving the admission-side events.
func withoutReportEvents(evs []points.WitnessEvent) []points.WitnessEvent {
	var out []points.WitnessEvent
	for _, e := range evs {
		if e.Kind != points.KindReportReceived && e.Kind != points.KindRunClosed {
			out = append(out, e)
		}
	}
	return out
}

func (s *cpStack) witness(t *testing.T, id string) []points.WitnessEvent {
	t.Helper()
	evs, _, err := points.ReadWitness(s.root(), cpPointName, id)
	if err != nil {
		t.Fatalf("witness %s: %v", id, err)
	}
	return evs
}

func TestControlPlaneRunAdmitsRootAndNestedSpawnThroughTheRealDoor(t *testing.T) {
	cfg, _ := writeSpawnSample(t)
	s := newCPStack(t, cfg)
	logs := t.TempDir()
	code, out := s.run(t, logs, "spawn:worker/child-wf:x")
	m := runFinishedRE.FindStringSubmatch(out)
	if code != 0 || m == nil {
		t.Fatalf("exit %d\n%s", code, out)
	}
	rootID := m[1]

	// The control plane's witness holds the admission under the id the engine
	// then ran under; the engine ran at the point, not at the control plane.
	w := withoutReportEvents(s.witness(t, rootID))
	if len(w) != 1 || w[0].Kind != points.KindRunAdmitted || w[0].ConfigHash != s.hash || w[0].Point != cpPointName || w[0].Binding.Invoker.Subject != subInvoker {
		t.Fatalf("root witness %+v", w)
	}
	events, _, err := engine.ReadLog(logs, rootID)
	if err != nil || len(events) == 0 {
		t.Fatalf("no run ledger under the admitted id: %v", err)
	}
	if events[0].Binding.RunID != rootID {
		t.Fatalf("first event binding %+v", events[0].Binding)
	}

	// The nested spawn was admitted by the real child door and ran under its
	// own admitted id, which the parent's spawn event names.
	sp := onlySpawn(t, events)
	if sp.Status != "succeeded" || !strings.HasPrefix(sp.ChildRunID, "r-") || sp.ChildRunID == rootID {
		t.Fatalf("spawn event %+v", sp)
	}
	cw := withoutReportEvents(s.witness(t, sp.ChildRunID))
	if len(cw) != 1 || cw[0].Kind != points.KindRunAdmitted || cw[0].Binding.ParentRunID != rootID || cw[0].Binding.Depth != 1 || cw[0].ConfigHash != s.hash {
		t.Fatalf("child witness %+v", cw)
	}
	if cev, _, err := engine.ReadLog(logs, sp.ChildRunID); err != nil || len(cev) == 0 {
		t.Fatalf("no child ledger under its admitted id: %v", err)
	}
	if _, _, err := engine.ReadLog(s.root(), rootID); err == nil {
		t.Fatal("the control plane must not hold the run's ledger")
	}
	tree := completeness.VerifyTree(logs, rootID, events, nil)
	if tree.Root.Report.Verdict != completeness.Complete || len(tree.Children) != 1 || tree.Children[0].RunID != sp.ChildRunID {
		t.Fatalf("run tree %q: %s (children %+v)", tree.Root.Report.Verdict, tree.Root.Report.Detail, tree.Children)
	}
}

func TestControlPlaneRefusedChildIsAFailedSpawnWithTheFixedReason(t *testing.T) {
	cfg, _ := writeSpawnSample(t)
	s := newCPStack(t, cfg)
	s.failKids.Store(true)
	logs := t.TempDir()
	code, out := s.run(t, logs, "spawn:worker/child-wf:x")
	m := runFinishedRE.FindStringSubmatch(out)
	if code != 0 || m == nil {
		t.Fatalf("exit %d\n%s", code, out)
	}
	rootID := m[1]
	events, _, err := engine.ReadLog(logs, rootID)
	if err != nil {
		t.Fatal(err)
	}
	sp := onlySpawn(t, events)
	if sp.Status != "refused" || sp.Reason != reasonChildNotAdmitted || sp.ChildRunID != "" {
		t.Fatalf("spawn event %+v", sp)
	}
	// The refusal is recorded on the parent's witness, and no child ran.
	w := withoutReportEvents(s.witness(t, rootID))
	if last := w[len(w)-1]; last.Kind != points.KindChildRefused || last.Reason != points.ReasonChildDeadline {
		t.Fatalf("parent witness tail %+v", last)
	}
	if ents, _ := os.ReadDir(logs); len(ents) != 1 {
		t.Fatalf("only the root may have a ledger, found %d", len(ents))
	}
	if strings.Contains(out, s.root()) {
		t.Fatal("a control-plane path leaked to the point")
	}
}

func TestControlPlaneAskAdmitsAsAnAskRootThroughTheRealDoor(t *testing.T) {
	cfg := pullSample(t)
	for name, body := range askDisableFiles {
		if strings.HasPrefix(name, "roles/admin") {
			continue
		}
		writeFileIn(t, cfg, name, body)
	}
	writeFileIn(t, cfg, "roles/orchestrator.yaml", "name: orchestrator\nworkflows: [ask]\nallowed_groups: [\"*\"]\n")
	s := newCPStack(t, cfg)
	logs := t.TempDir()
	args := []string{"--token", s.invoker, "--control-plane", s.url, "--approve", "dev/generic-chat",
		"--control-log", s.ptCtl, "--log-dir", logs, "--artifact-dir", t.TempDir(), "what is a mutex"}
	var out, errb bytes.Buffer
	code := cmdAsk(args, &out, &errb)
	// The point has no compartment supervisor, so the pick is admitted by the
	// control plane and then fails to start locally: the ask itself fails.
	if code != 1 || !strings.Contains(errb.String(), reasonCompartmentUnavailable) {
		t.Fatalf("ask exit %d\n%s", code, errb.String())
	}
	ws, err := filepath.Glob(filepath.Join(s.root(), "points", cpPointName, "witness", "*"))
	if err != nil || len(ws) != 2 {
		t.Fatalf("witnesses %v (%v), want the ask root and the admitted pick", ws, err)
	}
	var askID string
	ents, _ := os.ReadDir(logs)
	for _, e := range ents {
		id := strings.TrimSuffix(e.Name(), ".jsonl")
		evs, _, err := engine.ReadLog(logs, id)
		if err != nil {
			t.Fatal(err)
		}
		if len(evs) == 0 {
			t.Fatalf("ledger %s is empty", id)
		}
		if evs[0].Binding.Role == orchestratorRole {
			askID = id
		}
	}
	if askID == "" {
		t.Fatalf("no ask ledger among %d ledgers", len(ents))
	}
	w := s.witness(t, askID)
	if len(w) == 0 || w[0].Kind != points.KindRunAdmitted || w[0].Binding.Role != serve.OrchestratorRole || w[0].Binding.Workflow != serve.AskWorkflow || w[0].ConfigHash != s.hash {
		t.Fatalf("ask root witness %+v", w)
	}
	if len(ents) != 2 {
		t.Fatalf("ledgers: want the ask and its refused pick, found %d", len(ents))
	}
}

func TestControlPlaneRunRefusesAsAndServerAndAnUnadoptedHost(t *testing.T) {
	cfg, _ := writeSpawnSample(t)
	s := newCPStack(t, cfg)
	logs := t.TempDir()
	before := len(mustGlob(t, filepath.Join(s.root(), "points", "*", "witness", "*")))

	if code, out := s.run(t, logs, "x", "--as", "dana@example.com"); code != 2 || !strings.Contains(out, "--as") {
		t.Fatalf("--as: exit %d\n%s", code, out)
	}
	if code, out := s.run(t, logs, "x", "--server", s.url); code != 2 || !strings.Contains(out, "--server") {
		t.Fatalf("--server: exit %d\n%s", code, out)
	}

	// No pinned key: the point cannot prove its configuration came from the
	// control plane, so it refuses to start.
	if err := os.Remove(verifyPubPath(s.ptCtl)); err != nil {
		t.Fatal(err)
	}
	if code, out := s.run(t, logs, "x"); code != 1 || !strings.Contains(out, "pinned") {
		t.Fatalf("no pinned key: exit %d\n%s", code, out)
	}
	// The control plane's own ledger is a locally applied install: pinning its
	// key does not make it an adopted one.
	local := s.cpCtl
	if err := os.WriteFile(verifyPubPath(local), mustRead(t, signingPubPath(local)), 0o600); err != nil {
		t.Fatal(err)
	}
	s.ptCtl = local
	if code, out := s.run(t, logs, "x"); code != 1 || !strings.Contains(out, "adopted") {
		t.Fatalf("locally applied install: exit %d\n%s", code, out)
	}

	if ents, _ := os.ReadDir(logs); len(ents) != 0 {
		t.Fatalf("a refused start wrote %d ledger(s)", len(ents))
	}
	if after := len(mustGlob(t, filepath.Join(s.root(), "points", "*", "witness", "*"))); after != before {
		t.Fatalf("a refused start reached the door: %d witnesses, was %d", after, before)
	}
}

func mustGlob(t *testing.T, pattern string) []string {
	t.Helper()
	m, err := filepath.Glob(pattern)
	if err != nil {
		t.Fatal(err)
	}
	return m
}
