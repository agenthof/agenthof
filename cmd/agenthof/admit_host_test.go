package main

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agenthof/agenthof/internal/config"
	"github.com/agenthof/agenthof/internal/engine"
	"github.com/agenthof/agenthof/internal/identity"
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
func admitSetup(t *testing.T) *admitEnv {
	t.Helper()
	t.Setenv("AGENTHOF_TOKEN", "")
	cfgDir := t.TempDir()
	writeTree(t, cfgDir, map[string]string{
		"agents/orch.yaml":    "name: orch\nendpoint: http://localhost:9\n",
		"workflows/main.yaml": "name: main\nsteps:\n  - {name: s, agent: orch}\n",
		"roles/admin.yaml":    "name: admin\nworkflows: [main]\nallowed_groups: [ops]\ncontrol: [apply, enable, disable, point-enroll, point-revoke]\n",
		"roles/worker.yaml":   "name: worker\nworkflows: [main]\nallowed_groups: [eng]\n",
		"gateway.yaml":        mcpGateway,
	})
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
	if !got.OK || got.AuthRefused || got.Refused || got.Witness == nil {
		t.Fatalf("want admitted, got %+v", got)
	}
	defer func() { _ = got.Witness.Close() }()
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

func TestAdmitRootWitnessCarriesVouchedHashNotTheStatedOne(t *testing.T) {
	e := admitSetup(t)
	got := e.h.AdmitRoot(e.req(t))
	if !got.OK {
		t.Fatalf("%+v", got)
	}
	defer func() { _ = got.Witness.Close() }()
	if got.ConfigHash != e.hash(t) {
		t.Fatal("result hash must be the vouched one")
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
	_ = got.Witness.Close()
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
