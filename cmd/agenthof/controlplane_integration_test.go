package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/agenthof/agenthof/internal/apiclient"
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
	// downReports makes the report and cursor doors answer 503, as an outage
	// would; admission and reads are unaffected.
	downReports *atomic.Bool
	seen        *seenAuth
	// stderr is everything the last run wrote to stderr, operator log included.
	stderr string
}

// seenAuth records the credential headers of every report-door request: the
// ordinary Authorization header and the point's own header.
type seenAuth struct {
	mu    sync.Mutex
	list  []string
	plain []string
}

func (a *seenAuth) add(plain, point string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.list = append(a.list, point)
	a.plain = append(a.plain, plain)
}

func (a *seenAuth) withInvokerHeader() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	n := 0
	for _, p := range a.plain {
		if p != "" {
			n++
		}
	}
	return n
}

func (a *seenAuth) all() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.list...)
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
	downReports := &atomic.Bool{}
	seen := &seenAuth{}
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
		if strings.HasPrefix(r.URL.Path, "/v1/points/runs/") && (strings.HasSuffix(r.URL.Path, "/report") || strings.HasSuffix(r.URL.Path, "/cursor")) {
			seen.add(r.Header.Get("Authorization"), r.Header.Get("X-Agenthof-Point-Authorization"))
			if downReports.Load() {
				http.Error(w, "down", http.StatusServiceUnavailable)
				return
			}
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
	return &cpStack{url: ts.URL, cpCtl: h.CPCtl, ptCtl: h.Ctl, hash: h.Hash, invoker: tok, issuer: iss.URL, failKids: failKids, downReports: downReports, seen: seen}
}

var runFinishedRE = regexp.MustCompile(`run (r-[0-9a-f]{16}) finished: succeeded`)

func (s *cpStack) run(t *testing.T, logs, input string, extra ...string) (int, string) {
	t.Helper()
	args := append([]string{"lead-role", "lead-wf", "--input", input, "--token", s.invoker, "--control-plane", s.url,
		"--control-log", s.ptCtl, "--log-dir", logs, "--artifact-dir", t.TempDir()}, extra...)
	var out, errb bytes.Buffer
	code := cmdRun(args, &out, &errb)
	s.stderr = errb.String()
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

// The point's report path needs a machine token minted by client credentials,
// which the testscript harness cannot do, so the report stack is exercised
// here, in process, against the real doors.

// runSpawning runs the spawning sample through the control plane and returns
// the root run id and the point host's log directory.
func (s *cpStack) runSpawning(t *testing.T) (string, string) {
	t.Helper()
	logs := t.TempDir()
	code, out := s.run(t, logs, "spawn:worker/child-wf:x")
	m := runFinishedRE.FindStringSubmatch(out)
	if code != 0 || m == nil {
		t.Fatalf("exit %d\n%s", code, out)
	}
	return m[1], logs
}

func (s *cpStack) readRun(t *testing.T, id string) apiclient.PointRunView {
	t.Helper()
	v, err := apiclient.New(s.url, s.invoker, nil).ReadPointRun(context.Background(), id)
	if err != nil {
		t.Fatalf("read back %s: %v", id, err)
	}
	return v
}

func (s *cpStack) audit(t *testing.T, id string) (int, string) {
	t.Helper()
	var out bytes.Buffer
	code := cmdAudit([]string{id, "--server", s.url, "--token", s.invoker}, &out)
	return code, out.String()
}

func (s *cpStack) pointReport(t *testing.T, id, logs string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := cmdPointReport([]string{id, "--control-plane", s.url, "--log-dir", logs}, &out, &errb)
	return code, out.String(), errb.String()
}

func (s *cpStack) reportedBytes(t *testing.T, id string) string {
	t.Helper()
	return string(mustRead(t, points.ReportedPath(s.root(), cpPointName, id)))
}

func TestControlPlaneReportedRunReadsBackCompleteThroughTheGatedPath(t *testing.T) {
	fastReporting(t)
	cfg, _ := writeSpawnSample(t)
	s := newCPStack(t, cfg)
	id, logs := s.runSpawning(t)

	// The door holds exactly the bytes of the local ledger.
	local := string(mustRead(t, filepath.Join(logs, id+".jsonl")))
	if held := s.reportedBytes(t, id); held != local {
		t.Fatalf("held %d bytes, local ledger %d", len(held), len(local))
	}
	v := s.readRun(t, id)
	if v.Reported.Status != apiclient.PointReportedPresent || v.Reported.Verdict != apiclient.CompletenessComplete || v.Reported.Integrity != points.IntegrityIntact {
		t.Fatalf("reported class %+v", v.Reported)
	}
	if !v.Witnessed.Closed || v.Witnessed.Verdict != apiclient.CompletenessComplete || v.Witnessed.TerminalStatus != "succeeded" {
		t.Fatalf("witnessed class %+v", v.Witnessed)
	}
	if code, out := s.audit(t, id); code != 0 {
		t.Fatalf("audit exit %d\n%s", code, out)
	}
	// A healthy run reports without a warning or a pause notice on stderr.
	if strings.Contains(s.stderr, "could not be fully reported") || strings.Contains(s.stderr, "reporting its ledger") {
		t.Fatalf("a healthy run warned about reporting:\n%s", s.stderr)
	}
}

// A crash (or a failed answer) after the last line was held but before its
// receipt and the close leaves the control plane holding every line while the
// run stays open. The cursor then equals the local ledger, so the drain has no
// line to send; it must still drive the door's receipt and close.
func TestControlPlaneHeldButUnreceiptedRunIsClosedByPointReport(t *testing.T) {
	fastReporting(t)
	reportFinalTimeout = 300 * time.Millisecond
	cfg, _ := writeSpawnSample(t)
	s := newCPStack(t, cfg)
	s.downReports.Store(true)
	id, logs := s.runSpawning(t)
	s.downReports.Store(false)

	local := mustRead(t, filepath.Join(logs, id+".jsonl"))
	held := points.ReportedPath(s.root(), cpPointName, id)
	if err := os.MkdirAll(filepath.Dir(held), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(held, local, 0o600); err != nil {
		t.Fatal(err)
	}
	if v := s.readRun(t, id); v.Witnessed.Closed {
		t.Fatalf("the run must be open before recovery: %+v", v.Witnessed)
	}
	if code, _ := s.audit(t, id); code == 0 {
		t.Fatal("an open run must not audit clean")
	}

	code, out, errb := s.pointReport(t, id, logs)
	if code != 0 {
		t.Fatalf("point report exit %d\n%s%s", code, out, errb)
	}
	if v := s.readRun(t, id); !v.Witnessed.Closed || v.Witnessed.Verdict != apiclient.CompletenessComplete {
		t.Fatalf("after point report: %+v", v.Witnessed)
	}
	if code, out := s.audit(t, id); code != 0 {
		t.Fatalf("audit after point report: exit %d\n%s", code, out)
	}
	if s.reportedBytes(t, id) != string(local) {
		t.Fatal("closing the run altered the held ledger")
	}
}

func TestControlPlaneUnreportedRunReadsUnterminatedUntilRecovered(t *testing.T) {
	fastReporting(t)
	reportFinalTimeout = 300 * time.Millisecond
	cfg, _ := writeSpawnSample(t)
	s := newCPStack(t, cfg)
	s.downReports.Store(true)
	id, logs := s.runSpawning(t)

	// The run survived the outage; the door holds nothing of it yet.
	if _, err := os.Stat(points.ReportedPath(s.root(), cpPointName, id)); err == nil {
		t.Fatal("nothing can have been reported during the outage")
	}
	if v := s.readRun(t, id); v.Reported.Status != apiclient.PointReportedNotYet || v.Witnessed.Closed {
		t.Fatalf("before recovery: reported %+v closed %v", v.Reported, v.Witnessed.Closed)
	}
	if code, out := s.audit(t, id); code != exitUnterminated {
		t.Fatalf("audit before recovery: exit %d, want %d\n%s", code, exitUnterminated, out)
	}

	// The local ledger is the buffer: once the door is back, the native command
	// carries what the exited process could not.
	s.downReports.Store(false)
	code, out, errb := s.pointReport(t, id, logs)
	if code != 0 || !strings.Contains(out, "reported ") {
		t.Fatalf("point report exit %d\n%s%s", code, out, errb)
	}
	local := string(mustRead(t, filepath.Join(logs, id+".jsonl")))
	if held := s.reportedBytes(t, id); held != local {
		t.Fatalf("after recovery held %d bytes, local ledger %d", len(held), len(local))
	}
	if v := s.readRun(t, id); v.Reported.Status != apiclient.PointReportedPresent || v.Reported.Verdict != apiclient.CompletenessComplete || !v.Witnessed.Closed {
		t.Fatalf("after recovery: reported %+v witnessed %+v", v.Reported, v.Witnessed)
	}
	if code, out := s.audit(t, id); code != 0 {
		t.Fatalf("audit after recovery: exit %d\n%s", code, out)
	}
	// A second pass has nothing left to send and changes nothing.
	if code, _, errb := s.pointReport(t, id, logs); code != 0 {
		t.Fatalf("second point report exit %d\n%s", code, errb)
	}
	if held := s.reportedBytes(t, id); held != local {
		t.Fatal("a second pass altered the held ledger")
	}
}

func TestControlPlaneCrashTornReportedTailHealsOnTheNextReport(t *testing.T) {
	fastReporting(t)
	reportFinalTimeout = 300 * time.Millisecond
	cfg, _ := writeSpawnSample(t)
	s := newCPStack(t, cfg)
	s.downReports.Store(true)
	id, logs := s.runSpawning(t)
	s.downReports.Store(false)

	lines := localLines(t, logs, id)
	if len(lines) < 3 {
		t.Fatalf("local ledger has %d line(s)", len(lines))
	}
	// First pass: only a whole-line prefix of the ledger, which earns a receipt.
	prefixDir := t.TempDir()
	prefix := strings.Join(lines[:len(lines)-1], "\n") + "\n"
	if err := os.WriteFile(filepath.Join(prefixDir, id+".jsonl"), []byte(prefix), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errb := s.pointReport(t, id, prefixDir); code != 0 {
		t.Fatalf("prefix report exit %d\n%s", code, errb)
	}
	if held := s.reportedBytes(t, id); held != prefix {
		t.Fatalf("prefix held as %d bytes, want %d", len(held), len(prefix))
	}

	// A crash mid-append leaves an unterminated fragment on the held ledger.
	f, err := os.OpenFile(points.ReportedPath(s.root(), cpPointName, id), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`{"seq":9,"typ`); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	// The read door treats a torn tail as a write in flight: a retryable 503,
	// never a verdict on the run.
	var retry *apiclient.RetryableError
	if _, err := apiclient.New(s.url, s.invoker, nil).ReadPointRun(context.Background(), id); !errors.As(err, &retry) {
		t.Fatalf("a torn held tail must read as retryable, got %v", err)
	}

	// The next report heals it and completes the ledger.
	if code, out, errb := s.pointReport(t, id, logs); code != 0 {
		t.Fatalf("report over a torn tail: exit %d\n%s%s", code, out, errb)
	}
	local := string(mustRead(t, filepath.Join(logs, id+".jsonl")))
	if held := s.reportedBytes(t, id); held != local {
		t.Fatalf("after healing held %d bytes, local ledger %d", len(held), len(local))
	}
	if v := s.readRun(t, id); v.Reported.Integrity != points.IntegrityIntact || v.Reported.Verdict != apiclient.CompletenessComplete {
		t.Fatalf("after healing: %+v", v.Reported)
	}
	if code, out := s.audit(t, id); code != 0 {
		t.Fatalf("audit after healing: exit %d\n%s", code, out)
	}
}

func TestControlPlaneReportsAuthenticateWithThePointsToken(t *testing.T) {
	fastReporting(t)
	cfg, _ := writeSpawnSample(t)
	s := newCPStack(t, cfg)
	if _, _ = s.runSpawning(t); len(s.seen.all()) == 0 {
		t.Fatal("no report-door request was made")
	}
	if n := s.seen.withInvokerHeader(); n != 0 {
		t.Fatalf("%d report request(s) carried the ordinary Authorization header", n)
	}
	for _, h := range s.seen.all() {
		tok, ok := strings.CutPrefix(h, "Bearer ")
		if !ok || tok == "" {
			t.Fatalf("report request carried point credential %q", h)
		}
		if tok == s.invoker {
			t.Fatal("a report request carried the invoker's token")
		}
		parts := strings.Split(tok, ".")
		if len(parts) != 3 {
			t.Fatalf("not a JWT: %q", tok)
		}
		raw, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil {
			t.Fatal(err)
		}
		var claims struct {
			Aud   []string `json:"aud"`
			Sub   string   `json:"sub"`
			Email string   `json:"email"`
		}
		if err := json.Unmarshal(raw, &claims); err != nil {
			t.Fatal(err)
		}
		if len(claims.Aud) != 1 || claims.Aud[0] != audPoint || claims.Sub != "point-p1" || claims.Email != "" {
			t.Fatalf("report token claims %s", raw)
		}
	}
}

func TestControlPlaneRootAndSpawnedChildBothReported(t *testing.T) {
	fastReporting(t)
	cfg, _ := writeSpawnSample(t)
	s := newCPStack(t, cfg)
	id, logs := s.runSpawning(t)

	var childID string
	ents, _ := os.ReadDir(logs)
	for _, e := range ents {
		if c := strings.TrimSuffix(e.Name(), ".jsonl"); c != id {
			childID = c
		}
	}
	if childID == "" || len(ents) != 2 {
		t.Fatalf("want a root and one child ledger, found %d", len(ents))
	}
	count := func(run string) int {
		n := 0
		for _, e := range s.witness(t, run) {
			if e.Kind == points.KindReportReceived {
				n++
			}
		}
		return n
	}
	if count(id) == 0 {
		t.Fatal("the root's witness records no report")
	}
	if count(childID) == 0 {
		t.Fatalf("the child's witness records no report")
	}
	if held, local := s.reportedBytes(t, childID), string(mustRead(t, filepath.Join(logs, childID+".jsonl"))); held != local {
		t.Fatalf("child held %d bytes, local ledger %d", len(held), len(local))
	}
}
