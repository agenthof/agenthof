package main

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agenthof/agenthof/internal/config"
	"github.com/agenthof/agenthof/internal/control"
	"github.com/agenthof/agenthof/internal/engine"
	"github.com/agenthof/agenthof/internal/identity"
	"github.com/agenthof/agenthof/internal/ledger"
	"github.com/agenthof/agenthof/internal/obs"
	"github.com/agenthof/agenthof/internal/points"
	"github.com/agenthof/agenthof/internal/serve"
)

const (
	admitIssuer = "https://idp.example.test"
	userInvoker = "dana"
)

type admitEnv struct {
	ctl, cfgDir, logDir string
	h                   *admitHost
	now                 time.Time
}

func newAdmitHost(ctl, logDir string, now time.Time) *admitHost {
	logger := obs.New(io.Discard, slog.LevelDebug, obs.FormatText)
	return &admitHost{
		host: &runHost{controlLog: ctl, logDir: logDir, artifactDir: filepath.Join(filepath.Dir(logDir), "arts"), logger: logger},
		now:  func() time.Time { return now },
	}
}

// admitSetup installs a configuration (admin role: ops group; worker role:
// eng group) and enrolls an org-operated point "p-org" and a user-operated
// point "p-user" bound to invoker dana.
func admitSetup(t *testing.T) *admitEnv { return admitSetupWith(t, nil) }

// admitSetupWith is admitSetup with extra (or replacement) config files.
func admitSetupWith(t *testing.T, extra map[string]string) *admitEnv {
	t.Helper()
	t.Setenv("AGENTHOF_TOKEN", "")
	cfgDir := t.TempDir()
	files := map[string]string{
		"agents/orch.yaml":    "name: orch\nendpoint: http://localhost:9\n",
		"workflows/main.yaml": "name: main\nsteps:\n  - {name: s, agent: orch}\n",
		"roles/admin.yaml":    "name: admin\nworkflows: [main]\nallowed_groups: [ops]\ncontrol: [apply, enable, disable, point-enroll, point-revoke]\n",
		"roles/worker.yaml":   "name: worker\nworkflows: [main]\nallowed_groups: [eng]\n",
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
		{"enroll", "--name", "p-org", "--issuer", admitIssuer, "--subject", "client-org", "--class", "org-operated"},
		{"enroll", "--name", "p-user", "--issuer", admitIssuer, "--subject", "client-user", "--class", "user-operated", "--invoker-issuer", admitIssuer, "--invoker-subject", userInvoker},
	} {
		if code, _, stderr := runPoint(ctl, "ops", args...); code != 0 {
			t.Fatalf("enroll %v: %d %s", args, code, stderr)
		}
	}
	logDir := filepath.Join(t.TempDir(), "runs")
	now := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	return &admitEnv{ctl: ctl, cfgDir: cfgDir, logDir: logDir, h: newAdmitHost(ctl, logDir, now), now: now}
}

func (e *admitEnv) hash(t *testing.T) string { t.Helper(); return readPointer(t, e.ctl) }

func (e *admitEnv) req(t *testing.T) serve.AdmitRootRequest {
	return serve.AdmitRootRequest{
		Invoker:          identity.Invoker{Subject: userInvoker, Issuer: admitIssuer, Method: "oidc", Groups: []string{"eng"}},
		Point:            identity.Workload{Issuer: admitIssuer, Subject: "client-org"},
		Role:             "worker",
		Workflow:         "main",
		StatedConfigHash: e.hash(t),
	}
}

// nothingWritten asserts the call left no run ledger and no witness anywhere.
func (e *admitEnv) nothingWritten(t *testing.T) {
	t.Helper()
	if ents, err := os.ReadDir(e.logDir); err == nil && len(ents) != 0 {
		t.Fatalf("a run ledger was written: %v", ents)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(e.ctl), "points")); err == nil {
		matches, _ := filepath.Glob(filepath.Join(filepath.Dir(e.ctl), "points", "*", "witness", "*"))
		if len(matches) != 0 {
			t.Fatalf("a witness was written: %v", matches)
		}
	}
}

func (e *admitEnv) refusedEvents(t *testing.T) []engine.Event {
	t.Helper()
	ents, err := os.ReadDir(e.logDir)
	if err != nil {
		return nil
	}
	var evs []engine.Event
	for _, ent := range ents {
		id := strings.TrimSuffix(ent.Name(), ".jsonl")
		got, _, err := engine.ReadLog(e.logDir, id)
		if err != nil {
			t.Fatal(err)
		}
		evs = append(evs, got...)
	}
	return evs
}

func wantAuthRefused(t *testing.T, got serve.AdmitRootResult, status int) {
	t.Helper()
	if got.OK || got.Refused || !got.AuthRefused || got.Status != status || got.LogReason == "" {
		t.Fatalf("want auth-level %d, got %+v", status, got)
	}
}

func wantRefused(t *testing.T, e *admitEnv, got serve.AdmitRootResult, kind engine.RefusalKind, point string) engine.Event {
	t.Helper()
	if got.OK || got.AuthRefused || !got.Refused || got.Kind != kind || got.Reason == "" || got.RecordedRunID == "" {
		t.Fatalf("want a recorded refusal of kind %v, got %+v", kind, got)
	}
	evs, _, err := engine.ReadLog(e.logDir, got.RecordedRunID)
	if err != nil || len(evs) != 1 || evs[0].Type != "run_refused" || evs[0].Point != point || evs[0].Reason != got.Reason {
		t.Fatalf("recorded ledger: %+v %v", evs, err)
	}
	if len(e.refusedEvents(t)) != 1 {
		t.Fatalf("exactly one run_refused expected: %+v", e.refusedEvents(t))
	}
	return evs[0]
}

func TestAdmitRootHappyOrgOperatedAdmitsAnyInvoker(t *testing.T) {
	e := admitSetup(t)
	req := e.req(t)
	req.Invoker.Subject = "someone-else" // org-operated is not bound to one invoker
	got := e.h.AdmitRoot(req)
	if !got.OK || got.AuthRefused || got.Refused {
		t.Fatalf("want admitted, got %+v", got)
	}
	hash := e.hash(t)
	if got.ConfigHash != hash || got.PointName != "p-org" || !strings.HasPrefix(got.RunID, "r-") {
		t.Fatalf("result %+v", got)
	}
	wantBinding := engine.Binding{Invoker: req.Invoker, Role: "worker", Workflow: "main", RunID: got.RunID}
	if got.Binding.RunID != got.RunID || got.Binding.Role != wantBinding.Role || got.Binding.Workflow != "main" || got.Binding.Invoker.Subject != "someone-else" {
		t.Fatalf("binding %+v", got.Binding)
	}
	if !got.ExpiresAt.Equal(e.now.Add(admissionWindow)) {
		t.Fatalf("expires %v", got.ExpiresAt)
	}
	evs, _, err := points.ReadWitness(filepath.Dir(e.ctl), "p-org", got.RunID)
	if err != nil || len(evs) != 1 {
		t.Fatalf("witness: %+v %v", evs, err)
	}
	a := evs[0]
	if a.Kind != points.KindRunAdmitted || a.ConfigHash != hash || a.InstallHash != hash || a.Point != "p-org" || a.Class != "org-operated" ||
		!a.ExpiresAt.Equal(e.now.Add(admissionWindow)) || !a.ChildDeadline.Equal(e.now.Add(childWindow)) || a.IsAsk ||
		a.Binding.RunID != got.RunID || a.Binding.Role != "worker" || a.Binding.Workflow != "main" || a.Binding.Invoker.Subject != "someone-else" {
		t.Fatalf("run_admitted %+v", a)
	}
	e.noRunLedger(t)
}

func (e *admitEnv) noRunLedger(t *testing.T) {
	t.Helper()
	if len(e.refusedEvents(t)) != 0 {
		t.Fatal("an admission writes no run ledger")
	}
}

func TestAdmitRootUserOperatedBoundInvokerAdmits(t *testing.T) {
	e := admitSetup(t)
	req := e.req(t)
	req.Point.Subject = "client-user"
	got := e.h.AdmitRoot(req)
	if !got.OK || got.PointName != "p-user" {
		t.Fatalf("%+v", got)
	}
	evs, _, err := points.ReadWitness(filepath.Dir(e.ctl), "p-user", got.RunID)
	if err != nil || len(evs) != 1 || evs[0].Class != "user-operated" {
		t.Fatalf("%+v %v", evs, err)
	}
}

func TestAdmitRootUserOperatedWrongInvokerIsRecorded(t *testing.T) {
	for _, c := range []struct {
		name string
		mut  func(*identity.Invoker)
	}{
		{"wrong subject", func(i *identity.Invoker) { i.Subject = "mallory" }},
		{"wrong issuer", func(i *identity.Invoker) { i.Issuer = "https://other.example.test" }},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := admitSetup(t)
			req := e.req(t)
			req.Point.Subject = "client-user"
			c.mut(&req.Invoker)
			got := e.h.AdmitRoot(req)
			if got.Refused && got.Kind != engine.RefuseAuthorization {
				t.Fatalf("kind %v", got.Kind)
			}
			ev := wantRefused(t, e, got, engine.RefuseAuthorization, "p-user")
			if strings.Contains(ev.Reason, "mallory") || strings.Contains(ev.Reason, "other.example") {
				t.Fatalf("reason echoes the request: %q", ev.Reason)
			}
			if _, err := os.Stat(points.WitnessPath(filepath.Dir(e.ctl), "p-user", got.RecordedRunID)); err == nil {
				t.Fatal("a refusal opens no witness")
			}
		})
	}
}

func TestAdmitRootInvokerThatIsAPointClientIsAuthRefused(t *testing.T) {
	e := admitSetup(t)
	req := e.req(t)
	req.Invoker = identity.Invoker{Subject: "client-user", Issuer: admitIssuer, Method: "oidc", Groups: []string{"eng"}}
	wantAuthRefused(t, e.h.AdmitRoot(req), http.StatusForbidden)
	e.nothingWritten(t)
}

func TestAdmitRootUnknownPointIsAuthRefused(t *testing.T) {
	e := admitSetup(t)
	for _, p := range []identity.Workload{
		{Issuer: admitIssuer, Subject: "nobody"},
		{Issuer: "https://other.example.test", Subject: "client-org"},
	} {
		req := e.req(t)
		req.Point = p
		wantAuthRefused(t, e.h.AdmitRoot(req), http.StatusUnauthorized)
	}
	e.nothingWritten(t)
}

// A revoked point is removed by the fold, so it is indistinguishable from
// one never enrolled: logged at the auth level, never ledgered.
func TestAdmitRootRevokedPointIsAuthRefusedAndNotRecorded(t *testing.T) {
	e := admitSetup(t)
	if code, _, stderr := runPoint(e.ctl, "ops", "revoke", "--name", "p-org"); code != 0 {
		t.Fatalf("revoke: %s", stderr)
	}
	wantAuthRefused(t, e.h.AdmitRoot(e.req(t)), http.StatusUnauthorized)
	e.nothingWritten(t)
}

func TestAdmitRootAdoptedLineageIsAuthRefused(t *testing.T) {
	h := adoptedRoot(t)
	logDir := filepath.Join(t.TempDir(), "runs")
	host := newAdmitHost(h.Ctl, logDir, time.Now())
	req := serve.AdmitRootRequest{
		Invoker: identity.Invoker{Subject: userInvoker, Issuer: admitIssuer, Method: "oidc", Groups: []string{"eng"}},
		Point:   identity.Workload{Issuer: admitIssuer, Subject: "client-org"},
		Role:    "worker", Workflow: "main", StatedConfigHash: readPointer(t, h.Ctl),
	}
	got := host.AdmitRoot(req)
	wantAuthRefused(t, got, http.StatusForbidden)
	if !strings.Contains(got.LogReason, "adopted") {
		t.Fatalf("reason %q", got.LogReason)
	}
	if _, err := os.Stat(logDir); err == nil {
		t.Fatal("a run ledger dir was created")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(h.Ctl), "points")); err == nil {
		t.Fatal("a points dir was created")
	}
}

func TestAdmitRootStatedHashMismatchIsRecorded409(t *testing.T) {
	e := admitSetup(t)
	req := e.req(t)
	req.StatedConfigHash = strings.Repeat("a", 64)
	got := e.h.AdmitRoot(req)
	ev := wantRefused(t, e, got, engine.RefuseAuthorization, "p-org")
	if got.Status != http.StatusConflict {
		t.Fatalf("a hash mismatch must answer 409, got %d", got.Status)
	}
	if strings.Contains(ev.Reason, req.StatedConfigHash) || strings.Contains(ev.Reason, e.hash(t)) {
		t.Fatalf("reason echoes a hash: %q", ev.Reason)
	}
	if _, err := os.Stat(points.WitnessPath(filepath.Dir(e.ctl), "p-org", got.RecordedRunID)); err == nil {
		t.Fatal("a refusal opens no witness")
	}
}

func TestAdmitRootGateRefusalsAreRecordedWithTheirKind(t *testing.T) {
	t.Run("groups do not qualify", func(t *testing.T) {
		e := admitSetup(t)
		req := e.req(t)
		req.Invoker.Groups = []string{"nope"}
		got := e.h.AdmitRoot(req)
		wantRefused(t, e, got, engine.RefuseAuthorization, "p-org")
		if got.Status != http.StatusForbidden {
			t.Fatalf("status %d", got.Status)
		}
	})
	t.Run("unknown role", func(t *testing.T) {
		e := admitSetup(t)
		req := e.req(t)
		req.Role = "ghost"
		got := e.h.AdmitRoot(req)
		wantRefused(t, e, got, engine.RefuseAuthorization, "p-org")
	})
	t.Run("disabled agent is a config-state refusal", func(t *testing.T) {
		e := admitSetup(t)
		var out bytes.Buffer
		if code := cmdRegistry([]string{"disable", "orch", "--config", e.cfgDir, "--control-log", e.ctl, "--as", pointInvoker, "--groups", "ops"}, &out); code != 0 {
			t.Fatalf("disable: %d\n%s", code, out.String())
		}
		got := e.h.AdmitRoot(e.req(t))
		wantRefused(t, e, got, engine.RefuseConfigState, "p-org")
		if got.Status != http.StatusUnprocessableEntity {
			t.Fatalf("status %d", got.Status)
		}
	})
}

func TestAdmitRootNothingInstalledIsAuthRefused(t *testing.T) {
	t.Setenv("AGENTHOF_TOKEN", "")
	ctl := filepath.Join(t.TempDir(), "control.jsonl")
	logDir := filepath.Join(t.TempDir(), "runs")
	host := newAdmitHost(ctl, logDir, time.Now())
	got := host.AdmitRoot(serve.AdmitRootRequest{
		Invoker: identity.Invoker{Subject: userInvoker, Issuer: admitIssuer},
		Point:   identity.Workload{Issuer: admitIssuer, Subject: "client-org"}, Role: "worker", Workflow: "main",
	})
	wantAuthRefused(t, got, http.StatusUnauthorized)
}

// A control root whose snapshot is gone after enrollment is a recorded
// configuration refusal (422), never an admission.
func TestAdmitRootBrokenInstallIsRecorded422(t *testing.T) {
	e := admitSetup(t)
	if err := os.RemoveAll(config.SnapshotDir(installedStore(e.ctl), e.hash(t))); err != nil {
		t.Fatal(err)
	}
	got := e.h.AdmitRoot(e.req(t))
	wantRefused(t, e, got, engine.RefuseConfigState, "p-org")
	if got.Status != http.StatusUnprocessableEntity {
		t.Fatalf("status %d", got.Status)
	}
	if strings.Contains(got.Reason, filepath.Dir(e.ctl)) {
		t.Fatalf("reason leaks a host path: %q", got.Reason)
	}
}

// An on-behalf-of workflow needs a verified token: an asserted invoker is
// refused by the same pre-run gate the run door applies, recorded naming the
// point, and nothing is witnessed.
func TestAdmitRootOnBehalfOfWorkflowRefusesAnAssertedInvoker(t *testing.T) {
	e := admitSetupWith(t, map[string]string{
		"agents/planner.yaml": "name: planner\nendpoint: http://localhost:9\ntools:\n  - resource: crm\n    tools: [\"*\"]\n    mode: read-write\n",
		"workflows/crm.yaml":  "name: crm\nsteps:\n  - name: plan\n    agent: planner\n",
		"roles/obo.yaml":      "name: obo\nworkflows: [crm]\nallowed_groups: [eng]\n",
		"gateway.yaml": "tools:\n  crm:\n    kind: mcp\n    url: https://mcp.example.com/\n    credential_source: static_env\n    grant_type: token_exchange\n" +
			"    client_auth: client_secret_basic\n    token_endpoint: https://idp.example.com/token\n    audience: https://mcp.example.com\n" +
			"    client_id_env: TE_ID\n    client_secret_env: TE_SECRET\n",
	})
	req := e.req(t)
	req.Role, req.Workflow = "obo", "crm"
	req.Invoker = identity.Static(userInvoker)
	req.Invoker.Groups = []string{"eng"}
	got := e.h.AdmitRoot(req)
	ev := wantRefused(t, e, got, engine.RefuseAuthorization, "p-org")
	if got.Status != http.StatusForbidden || got.Reason != oboRefusalReason || ev.Reason != oboRefusalReason {
		t.Fatalf("status %d reason %q", got.Status, got.Reason)
	}
	e.nothingWitnessed(t)
}

func TestAdmitRootEmptyStatedHashIsRecorded409(t *testing.T) {
	e := admitSetup(t)
	req := e.req(t)
	req.StatedConfigHash = ""
	got := e.h.AdmitRoot(req)
	wantRefused(t, e, got, engine.RefuseAuthorization, "p-org")
	if got.Status != http.StatusConflict {
		t.Fatalf("status %d", got.Status)
	}
	e.nothingWitnessed(t)
}

func (e *admitEnv) nothingWitnessed(t *testing.T) {
	t.Helper()
	if m, _ := filepath.Glob(filepath.Join(filepath.Dir(e.ctl), "points", "*", "witness", "*")); len(m) != 0 {
		t.Fatalf("a witness was written: %v", m)
	}
}

// An unknown operator class must never fall through to the least restrictive
// treatment: only the two known classes admit.
func TestClassVerdictFailsClosedOnUnknownClass(t *testing.T) {
	inv := identity.Invoker{Issuer: admitIssuer, Subject: userInvoker}
	for _, c := range []struct {
		name string
		pt   control.EnrollPoint
		want classResult
	}{
		{"org-operated", control.EnrollPoint{Class: "org-operated"}, classOK},
		{"user-operated bound", control.EnrollPoint{Class: "user-operated", InvokerIssuer: admitIssuer, InvokerSubject: userInvoker}, classOK},
		{"user-operated other subject", control.EnrollPoint{Class: "user-operated", InvokerIssuer: admitIssuer, InvokerSubject: "x"}, classWrongInvoker},
		{"user-operated other issuer", control.EnrollPoint{Class: "user-operated", InvokerIssuer: "https://o", InvokerSubject: userInvoker}, classWrongInvoker},
		{"empty", control.EnrollPoint{}, classUnknown},
		{"unknown", control.EnrollPoint{Class: "partner-operated"}, classUnknown},
		{"case variant", control.EnrollPoint{Class: "Org-Operated"}, classUnknown},
	} {
		if got := classVerdict(c.pt, inv); got != c.want {
			t.Errorf("%s: verdict %v, want %v", c.name, got, c.want)
		}
	}
}

// The witness handle is not held after admission: the record is on disk and
// the file is closed, so a stream of admissions pins no descriptors.
func TestAdmitRootLeavesNoOpenWitnessHandle(t *testing.T) {
	e := admitSetup(t)
	for range 20 {
		if got := e.h.AdmitRoot(e.req(t)); !got.OK {
			t.Fatalf("%+v", got)
		}
	}
	ents, err := os.ReadDir(filepath.Join(filepath.Dir(e.ctl), "points", "p-org", "witness"))
	if err != nil || len(ents) != 20 {
		t.Fatalf("witnesses: %d %v", len(ents), err)
	}
}

func TestPointAudienceConflict(t *testing.T) {
	for _, c := range []struct {
		name                   string
		point, client, oidcAud string
		want                   bool
	}{
		{"equals client id", "agenthof", "agenthof", "", true},
		{"equals oidc audience", "api", "agenthof", "api", true},
		{"equals client id though oidc audience differs", "agenthof", "agenthof", "api", true},
		{"distinct from both", "pt", "agenthof", "api", false},
		{"distinct, no oidc audience", "pt", "agenthof", "", false},
		{"unset point audience", "", "agenthof", "", false},
		{"unset point audience, set others", "", "agenthof", "api", false},
	} {
		msg, got := pointAudienceConflict(c.point, c.client, c.oidcAud)
		if got != c.want {
			t.Errorf("%s: conflict=%v want %v", c.name, got, c.want)
		}
		if got && !strings.Contains(msg, "a shared audience lets an invoker token verify as a point") {
			t.Errorf("%s: message %q does not name the rule", c.name, msg)
		}
	}
}

// askExtra adds the orchestrator agent, the ask workflow and the orchestrator
// role to the admitSetup configuration.
var askExtra = map[string]string{
	// The ask workflow's step is a different, enabled agent: the orchestrator
	// is present but not a step, so only the ask-only gate can catch it.
	"agents/orchestrator.yaml": "name: orchestrator\nendpoint: http://localhost:9\n",
	"agents/front.yaml":        "name: front\nendpoint: http://localhost:9\n",
	"workflows/ask.yaml":       "name: ask\nsteps:\n  - {name: s, agent: front}\n",
	"roles/orchestrator.yaml":  "name: orchestrator\nworkflows: [ask]\nallowed_groups: [eng]\n",
}

func TestAdmitRootAskRootRunsTheOrchestratorGate(t *testing.T) {
	t.Run("healthy orchestrator is admitted as an ask under the fixed role and workflow", func(t *testing.T) {
		e := admitSetupWith(t, askExtra)
		req := e.req(t)
		req.IsAsk = true
		req.Role, req.Workflow = "worker", "main" // ignored for an ask
		got := e.h.AdmitRoot(req)
		if !got.OK {
			t.Fatalf("want admitted, got %+v", got)
		}
		if got.Binding.Role != serve.OrchestratorRole || got.Binding.Workflow != serve.AskWorkflow {
			t.Fatalf("binding %+v", got.Binding)
		}
		evs, _, err := points.ReadWitness(filepath.Dir(e.ctl), "p-org", got.RunID)
		if err != nil || len(evs) != 1 {
			t.Fatalf("witness: %+v %v", evs, err)
		}
		a := evs[0]
		if !a.IsAsk || a.Binding.Role != serve.OrchestratorRole || a.Binding.Workflow != serve.AskWorkflow {
			t.Fatalf("run_admitted %+v", a)
		}
	})
	t.Run("disabled orchestrator is a recorded config-state refusal and no witness", func(t *testing.T) {
		e := admitSetupWith(t, askExtra)
		var out bytes.Buffer
		if code := cmdRegistry([]string{"disable", "orchestrator", "--config", e.cfgDir, "--control-log", e.ctl, "--as", pointInvoker, "--groups", "ops"}, &out); code != 0 {
			t.Fatalf("disable: %d\n%s", code, out.String())
		}
		req := e.req(t)
		req.IsAsk = true
		got := e.h.AdmitRoot(req)
		wantRefused(t, e, got, engine.RefuseConfigState, "p-org")
		if got.Status != http.StatusUnprocessableEntity {
			t.Fatalf("status %d", got.Status)
		}
		e.nothingWitnessed(t)
	})
	t.Run("a plain run is unaffected by a disabled orchestrator", func(t *testing.T) {
		e := admitSetupWith(t, askExtra)
		var out bytes.Buffer
		if code := cmdRegistry([]string{"disable", "orchestrator", "--config", e.cfgDir, "--control-log", e.ctl, "--as", pointInvoker, "--groups", "ops"}, &out); code != 0 {
			t.Fatalf("disable: %d\n%s", code, out.String())
		}
		got := e.h.AdmitRoot(e.req(t))
		if !got.OK {
			t.Fatalf("want admitted, got %+v", got)
		}
		evs, _, err := points.ReadWitness(filepath.Dir(e.ctl), "p-org", got.RunID)
		if err != nil || len(evs) != 1 || evs[0].IsAsk || evs[0].Binding.Role != "worker" {
			t.Fatalf("witness %+v %v", evs, err)
		}
	})
}

func TestAdmitRootAskRootGroupRefusalIsRecordedAsOrchestratorAsk(t *testing.T) {
	e := admitSetupWith(t, askExtra)
	req := e.req(t)
	req.IsAsk = true
	req.Invoker.Groups = []string{"nope"}
	got := e.h.AdmitRoot(req)
	wantRefused(t, e, got, engine.RefuseAuthorization, "p-org")
	evs := e.refusedEvents(t)
	if evs[0].Binding.Role != serve.OrchestratorRole || evs[0].Binding.Workflow != serve.AskWorkflow {
		t.Fatalf("recorded binding %+v", evs[0].Binding)
	}
}

// witnessFor writes a witness for runID under the named point, as an
// admission would have.
func (e *admitEnv) witnessFor(t *testing.T, point, runID string) {
	t.Helper()
	b := engine.Binding{Invoker: identity.Invoker{Subject: userInvoker, Issuer: admitIssuer, Method: "oidc"}, Role: "worker", Workflow: "main", RunID: runID}
	w, err := points.OpenWitness(filepath.Dir(e.ctl), point, b)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.AppendAdmitted("sha256:"+strings.Repeat("a", 64), "org-operated", "sha256:"+strings.Repeat("a", 64), e.now.Add(time.Hour), e.now.Add(time.Minute), false); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
}

func TestResolvePoint(t *testing.T) {
	e := admitSetup(t)
	org := identity.Workload{Issuer: admitIssuer, Subject: "client-org"}
	const run = "r-0a1b2c"
	e.witnessFor(t, "p-org", run)

	name, revoked, status := e.h.ResolvePoint(org, run)
	if status != serve.ResolveOK || revoked || name != "p-org" {
		t.Fatalf("enrolled: got %q revoked=%v status=%v", name, revoked, status)
	}

	name, revoked, status = e.h.ResolvePoint(identity.Workload{Issuer: admitIssuer, Subject: "nobody"}, run)
	if status != serve.ResolveUnknown || revoked || name != "" {
		t.Fatalf("unknown: got %q status=%v", name, status)
	}

	if code, _, stderr := runPoint(e.ctl, "ops", "revoke", "--name", "p-org"); code != 0 {
		t.Fatalf("revoke: %s", stderr)
	}
	name, revoked, status = e.h.ResolvePoint(org, run)
	if status != serve.ResolveOK || !revoked || name != "p-org" {
		t.Fatalf("revoked: got %q revoked=%v status=%v", name, revoked, status)
	}
}

// After a rename (the old name revoked, the same client enrolled under a new
// one) a run resolves to the name that holds its witness, whichever it is.
func TestResolvePointFollowsTheRunsWitnessAcrossARename(t *testing.T) {
	e := admitSetup(t)
	org := identity.Workload{Issuer: admitIssuer, Subject: "client-org"}
	const oldRun, newRun, strayRun = "r-0a0001", "r-0a0002", "r-0a0003"
	e.witnessFor(t, "p-org", oldRun)
	if code, _, stderr := runPoint(e.ctl, "ops", "revoke", "--name", "p-org"); code != 0 {
		t.Fatalf("revoke: %s", stderr)
	}
	if code, _, stderr := runPoint(e.ctl, "ops", "enroll", "--name", "p-new", "--issuer", admitIssuer, "--subject", "client-org", "--class", "org-operated"); code != 0 {
		t.Fatalf("enroll: %s", stderr)
	}
	e.witnessFor(t, "p-new", newRun)

	for _, c := range []struct {
		run         string
		name        string
		wantRevoked bool
	}{
		{oldRun, "p-org", true},
		{newRun, "p-new", false},
		// No witness anywhere: the client's current name, so the refusal is
		// recorded against the point that is enrolled now.
		{strayRun, "p-new", false},
	} {
		name, revoked, status := e.h.ResolvePoint(org, c.run)
		if status != serve.ResolveOK || name != c.name || revoked != c.wantRevoked {
			t.Errorf("run %s: got %q revoked=%v status=%v, want %q revoked=%v", c.run, name, revoked, status, c.name, c.wantRevoked)
		}
	}
}

// A revoked name with no replacement still resolves for the run it admitted,
// and for an unknown run falls back to the revoked name.
func TestResolvePointRevokedNotReenrolled(t *testing.T) {
	e := admitSetup(t)
	org := identity.Workload{Issuer: admitIssuer, Subject: "client-org"}
	e.witnessFor(t, "p-org", "r-0a0001")
	if code, _, stderr := runPoint(e.ctl, "ops", "revoke", "--name", "p-org"); code != 0 {
		t.Fatalf("revoke: %s", stderr)
	}
	for _, run := range []string{"r-0a0001", "r-0a0009"} {
		name, revoked, status := e.h.ResolvePoint(org, run)
		if status != serve.ResolveOK || name != "p-org" || !revoked {
			t.Errorf("run %s: got %q revoked=%v status=%v", run, name, revoked, status)
		}
	}
}

// A name enrolled again for a DIFFERENT client is that client's: the first
// client no longer resolves to it, so it cannot reach the run it was admitted.
func TestResolvePointNameReownedByAnotherClientIsUnknown(t *testing.T) {
	e := admitSetup(t)
	const run = "r-0a0001"
	e.witnessFor(t, "p-org", run)
	if code, _, stderr := runPoint(e.ctl, "ops", "revoke", "--name", "p-org"); code != 0 {
		t.Fatalf("revoke: %s", stderr)
	}
	if code, _, stderr := runPoint(e.ctl, "ops", "enroll", "--name", "p-org", "--issuer", admitIssuer, "--subject", "client-other", "--class", "org-operated"); code != 0 {
		t.Fatalf("enroll: %s", stderr)
	}
	name, revoked, status := e.h.ResolvePoint(identity.Workload{Issuer: admitIssuer, Subject: "client-org"}, run)
	if status != serve.ResolveUnknown || name != "" || revoked {
		t.Fatalf("got %q revoked=%v status=%v, want unknown", name, revoked, status)
	}
}

func TestResolvePointFaultStatuses(t *testing.T) {
	org := identity.Workload{Issuer: admitIssuer, Subject: "client-org"}
	t.Run("busy", func(t *testing.T) {
		e := admitSetup(t)
		f, err := os.OpenFile(e.ctl, os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		if err := ledger.LockExclusive(f); err != nil {
			t.Fatal(err)
		}
		defer ledger.Unlock(f)
		if _, _, status := e.h.ResolvePoint(org, "r-0a0001"); status != serve.ResolveBusy {
			t.Fatalf("status %v, want busy", status)
		}
	})
	t.Run("unreadable", func(t *testing.T) {
		e := admitSetup(t)
		f, err := os.OpenFile(e.ctl, os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.WriteString(`{"torn":`)
		_ = f.Close()
		if _, _, status := e.h.ResolvePoint(org, "r-0a0001"); status != serve.ResolveUnreadable {
			t.Fatalf("status %v, want unreadable", status)
		}
	})
}

// A witness path that cannot be examined (not merely absent) is a fault, not a
// miss: the run may be held under that name.
func TestResolvePointWitnessStatFaultIsUnreadable(t *testing.T) {
	e := admitSetup(t)
	org := identity.Workload{Issuer: admitIssuer, Subject: "client-org"}
	const run = "r-0a0001"
	e.witnessFor(t, "p-org", run)
	if code, _, stderr := runPoint(e.ctl, "ops", "revoke", "--name", "p-org"); code != 0 {
		t.Fatalf("revoke: %s", stderr)
	}
	if code, _, stderr := runPoint(e.ctl, "ops", "enroll", "--name", "p-new", "--issuer", admitIssuer, "--subject", "client-org", "--class", "org-operated"); code != 0 {
		t.Fatalf("enroll: %s", stderr)
	}
	dir := filepath.Dir(points.WitnessPath(filepath.Dir(e.ctl), "p-org", run))
	if err := os.Chmod(dir, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if _, err := os.Stat(points.WitnessPath(filepath.Dir(e.ctl), "p-org", run)); err == nil || errors.Is(err, fs.ErrNotExist) {
		t.Skip("cannot make a witness path unreadable here (running as a privileged user?)")
	}
	if name, _, status := e.h.ResolvePoint(org, run); status != serve.ResolveUnreadable || name != "" {
		t.Fatalf("got %q status=%v, want unreadable", name, status)
	}
}

func TestResolvePointRefusesAPathShapedRunID(t *testing.T) {
	e := admitSetup(t)
	org := identity.Workload{Issuer: admitIssuer, Subject: "client-org"}
	for _, run := range []string{"", ".", "..", "../x", "a/b"} {
		if _, _, status := e.h.ResolvePoint(org, run); status != serve.ResolveUnknown {
			t.Errorf("run %q: status %v, want unknown", run, status)
		}
	}
}

func TestResolvePointAdoptedLineageIsNotAuthoritative(t *testing.T) {
	h := newAdmitHost(adoptedRoot(t).Ctl, filepath.Join(t.TempDir(), "runs"), time.Now())
	name, _, status := h.ResolvePoint(identity.Workload{Issuer: admitIssuer, Subject: "client-org"}, "r-0a0001")
	if status != serve.ResolveAdopted || name != "" {
		t.Fatalf("adopted: got %q status=%v", name, status)
	}
}
