package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/agenthof/agenthof/internal/apiclient"
	"github.com/agenthof/agenthof/internal/config"
	"github.com/agenthof/agenthof/internal/engine"
	"github.com/agenthof/agenthof/internal/refspawn"
)

// fakeChildAdmit stands in for the control plane's child-admission door.
type fakeChildAdmit struct {
	*httptest.Server
	mu    sync.Mutex
	hits  int
	req   apiclient.AdmitChildRequest
	point string
	auth  string
	code  int
	resp  apiclient.AdmitResponse
	// busy is how many leading requests are answered 503 with Retry-After: 1.
	busy int
}

func newFakeChildAdmit(t *testing.T) *fakeChildAdmit {
	t.Helper()
	f := &fakeChildAdmit{code: http.StatusAccepted,
		resp: apiclient.AdmitResponse{Outcome: apiclient.AdmitOutcomeAdmitted, RunID: cpAdmittedRunID, ConfigHash: "sha256:test"}}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.hits++
		_ = json.NewDecoder(r.Body).Decode(&f.req)
		f.point = r.Header.Get("X-Agenthof-Point-Authorization")
		f.auth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		if f.hits <= f.busy {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(apiclient.AdmitResponse{Outcome: apiclient.AdmitOutcomeUnavailable, Reason: "service unavailable"})
			return
		}
		w.WriteHeader(f.code)
		_ = json.NewEncoder(w).Encode(f.resp)
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *fakeChildAdmit) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.hits
}

// underControlPlane marks deps as running under cp with a fixed point token.
func underControlPlane(deps *runDeps, cp *fakeChildAdmit) {
	deps.controlPlane = cp.URL
	deps.point = func(context.Context) (string, error) { return "point-tok", nil }
}

func onlyRefused(t *testing.T, logDir, id, reason string) {
	t.Helper()
	events, _, err := engine.ReadLog(logDir, id)
	if err != nil || len(events) != 1 || events[0].Type != "run_refused" || events[0].Reason != reason {
		t.Fatalf("ledger under %s = %+v (%v), want exactly one run_refused %q", id, events, err, reason)
	}
	if events[0].Binding.ParentRunID != "r-parent" || events[0].Binding.RunID != id || events[0].Binding.Depth != parentBinding().Depth+1 {
		t.Fatalf("refusal binding = %+v", events[0].Binding)
	}
}

func TestSpawnControlPlaneAdmitsBeforeProvisioningAndRunsUnderTheAdmittedID(t *testing.T) {
	dir := t.TempDir()
	deps, fake := liveDeps(t, spawnTestConfig(), dir)
	cp := newFakeChildAdmit(t)
	underControlPlane(deps, cp)
	res, err := deps.Spawn(context.Background(), "worker", "child-wf", "hello", parentBinding())
	if err != nil || res.Status != "succeeded" || res.ChildRunID != cpAdmittedRunID {
		t.Fatalf("res=%+v err=%v, want the child run under the admitted id", res, err)
	}
	if cp.count() != 1 || cp.req.ParentRunID != "r-parent" || cp.req.Role != "worker" || cp.req.Workflow != "child-wf" {
		t.Fatalf("admit hits=%d req=%+v", cp.count(), cp.req)
	}
	if cp.point != "Bearer point-tok" || cp.auth != "" {
		t.Fatalf("child admission must carry only the point credential: point=%q auth=%q", cp.point, cp.auth)
	}
	_, ids, _ := fake.seen()
	if len(ids) != 1 || ids[0] != cpAdmittedRunID {
		t.Fatalf("the supervisor provisioned %v, want the admitted id", ids)
	}
	if events, _, err := engine.ReadLog(dir+"/runs", cpAdmittedRunID); err != nil || len(events) == 0 {
		t.Fatalf("no child ledger under the admitted id: %v", err)
	}
}

func TestSpawnControlPlaneRetriesABusyAdmissionHonoringRetryAfter(t *testing.T) {
	var waits []time.Duration
	old := admitWait
	admitWait = func(_ context.Context, d time.Duration) error { waits = append(waits, d); return nil }
	t.Cleanup(func() { admitWait = old })

	deps, _ := liveDeps(t, spawnTestConfig(), t.TempDir())
	cp := newFakeChildAdmit(t)
	cp.busy = 2
	underControlPlane(deps, cp)
	res, err := deps.Spawn(context.Background(), "worker", "child-wf", "hello", parentBinding())
	if err != nil || res.Status != "succeeded" || res.ChildRunID != cpAdmittedRunID {
		t.Fatalf("res=%+v err=%v, want the child admitted after the busy answers", res, err)
	}
	if cp.count() != 3 || len(waits) != 2 || waits[0] < time.Second || waits[1] < time.Second {
		t.Fatalf("admit hits=%d waits=%v", cp.count(), waits)
	}

	// Busy past the bound is a refused spawn, without a wait after the last try.
	waits = nil
	stub := &stubProvisioner{err: errors.New("must not be called")}
	deps = buildDeps(t, spawnTestConfig(), t.TempDir(), stub)
	cp2 := newFakeChildAdmit(t)
	cp2.busy = 100
	underControlPlane(deps, cp2)
	res, err = deps.Spawn(context.Background(), "worker", "child-wf", "x", parentBinding())
	if err != nil || res.Status != "refused" || res.Reason != reasonChildNotAdmitted || stub.count() != 0 {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if cp2.count() != admitAttempts || len(waits) != admitAttempts-1 {
		t.Fatalf("admit hits=%d waits=%v, want %d tries", cp2.count(), waits, admitAttempts)
	}
}

func TestSpawnControlPlaneNotAdmittedProvisionsNothing(t *testing.T) {
	for name, tc := range map[string]struct {
		code int
		resp apiclient.AdmitResponse
	}{
		"refused":      {http.StatusForbidden, apiclient.AdmitResponse{Outcome: apiclient.AdmitOutcomeRefused, Reason: "x"}},
		"unauthorized": {http.StatusUnauthorized, apiclient.AdmitResponse{Outcome: apiclient.AdmitOutcomeUnauthorized}},
		"unavailable":  {http.StatusServiceUnavailable, apiclient.AdmitResponse{Outcome: apiclient.AdmitOutcomeUnavailable}},
	} {
		t.Run(name, func(t *testing.T) {
			stub := &stubProvisioner{err: errors.New("must not be called")}
			dir := t.TempDir()
			deps := buildDeps(t, spawnTestConfig(), dir, stub)
			cp := newFakeChildAdmit(t)
			cp.code, cp.resp = tc.code, tc.resp
			underControlPlane(deps, cp)
			res, err := deps.Spawn(context.Background(), "worker", "child-wf", "x", parentBinding())
			if err != nil || res.Status != "refused" || res.Reason != reasonChildNotAdmitted || res.ChildRunID != "" || res.Provisioned {
				t.Fatalf("res=%+v err=%v", res, err)
			}
			if stub.count() != 0 || cp.count() != 1 {
				t.Fatalf("provisions=%d admits=%d", stub.count(), cp.count())
			}
			if entries, _ := os.ReadDir(dir + "/runs"); len(entries) != 0 {
				t.Fatal("a child that was not admitted writes no ledger")
			}
		})
	}
}

func TestSpawnControlPlaneUnreachableAndPointTokenFailure(t *testing.T) {
	stub := &stubProvisioner{err: errors.New("must not be called")}
	deps := buildDeps(t, spawnTestConfig(), t.TempDir(), stub)
	cp := newFakeChildAdmit(t)
	underControlPlane(deps, cp)
	cp.Close() // nothing answers
	res, err := deps.Spawn(context.Background(), "worker", "child-wf", "x", parentBinding())
	if err != nil || res.Status != "refused" || res.Reason != reasonControlPlaneUnreachable || res.ChildRunID != "" {
		t.Fatalf("unreachable: res=%+v err=%v", res, err)
	}
	cp2 := newFakeChildAdmit(t)
	underControlPlane(deps, cp2)
	deps.point = func(context.Context) (string, error) { return "", errors.New("no credential at /nonexistent/secret") }
	res, err = deps.Spawn(context.Background(), "worker", "child-wf", "x", parentBinding())
	if err != nil || res.Reason != reasonControlPlaneUnreachable || res.ChildRunID != "" || strings.Contains(res.Reason, "/nonexistent") {
		t.Fatalf("token failure: res=%+v err=%v", res, err)
	}
	if cp2.count() != 0 || stub.count() != 0 {
		t.Fatal("no point token means nothing is sent")
	}
}

func TestSpawnWithoutControlPlaneMintsLocally(t *testing.T) {
	dir := t.TempDir()
	deps, _ := liveDeps(t, spawnTestConfig(), dir)
	res, err := deps.Spawn(context.Background(), "worker", "child-wf", "hello", parentBinding())
	if err != nil || res.Status != "succeeded" || res.ChildRunID == "" || res.ChildRunID == cpAdmittedRunID {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if deps.controlPlane != "" || deps.point != nil {
		t.Fatal("no control plane configured")
	}
}

func TestSpawnControlPlaneNoProvisionExitsRecordOneRefusalUnderTheAdmittedID(t *testing.T) {
	cases := []struct {
		name   string
		stub   func(t *testing.T) refspawn.Provisioner
		reason string
		noSup  bool
	}{
		{name: "no supervisor", noSup: true, reason: reasonCompartmentUnavailable},
		{name: "artifact refused", reason: reasonArtifactRefused,
			stub: func(*testing.T) refspawn.Provisioner { return &stubProvisioner{err: refspawn.ErrArtifactRefused} }},
		{name: "provision error", reason: reasonCompartmentUnavailable,
			stub: func(*testing.T) refspawn.Provisioner { return &stubProvisioner{err: refspawn.ErrUnavailable} }},
		{name: "placement", reason: reasonCompartmentUnavailable, stub: func(t *testing.T) refspawn.Provisioner {
			l := admissionLease(t, []string{"child"}, nil)
			// The exec socket sits inside the child's mounted directory.
			return &stubProvisioner{lease: refspawn.NewLease(l.ChildDir, l.AgentSockets, filepath.Join(l.ChildDir, "refexec.sock"), "", nil, nil, io.NopCloser(strings.NewReader("")))}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			var sup refspawn.Provisioner
			if !tc.noSup {
				sup = tc.stub(t)
			}
			deps := buildDeps(t, spawnTestConfig(), dir, sup)
			cp := newFakeChildAdmit(t)
			underControlPlane(deps, cp)
			res, err := deps.Spawn(context.Background(), "worker", "child-wf", "x", parentBinding())
			if err != nil || res.Status != "refused" || res.Reason != tc.reason || res.ChildRunID != cpAdmittedRunID || res.Provisioned {
				t.Fatalf("res=%+v err=%v", res, err)
			}
			onlyRefused(t, dir+"/runs", cpAdmittedRunID, tc.reason)
		})
	}
}

func TestSpawnControlPlaneArtifactNotConsentedRecordsRefusalAndStaysProvisioned(t *testing.T) {
	dir := t.TempDir()
	stub := &recordingProvisioner{stubProvisioner: stubProvisioner{lease: admissionLease(t, []string{"enrolled"}, map[string]refspawn.RanArtifact{"enrolled": {Kind: "oci-image", Values: []string{otherDigest}}})}}
	deps := buildDeps(t, admissionConfig(), dir, stub)
	cp := newFakeChildAdmit(t)
	underControlPlane(deps, cp)
	res, err := deps.Spawn(context.Background(), "worker", "enrolled-wf", "x", parentBinding())
	if err != nil || res.Status != "refused" || res.Reason != reasonArtifactNotConsented || res.ChildRunID != cpAdmittedRunID || !res.Provisioned {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if len(res.ChildArtifact) != 1 || res.ChildConfiner != "podman" {
		t.Fatalf("the lease's confiner must survive the refusal: %+v", res)
	}
	onlyRefused(t, dir+"/runs", cpAdmittedRunID, reasonArtifactNotConsented)
}

func TestSpawnControlPlanePausedChildRecordsUnderTheAdmittedID(t *testing.T) {
	dir := t.TempDir()
	cfg := spawnTestConfig()
	f := false
	for i := range cfg.Agents {
		if cfg.Agents[i].Name == "child" {
			cfg.Agents[i].Enabled = &f
		}
	}
	stub := &stubProvisioner{err: errors.New("must not be called")}
	deps := buildDeps(t, cfg, dir, stub)
	cp := newFakeChildAdmit(t)
	underControlPlane(deps, cp)
	res, err := deps.Spawn(context.Background(), "worker", "child-wf", "x", parentBinding())
	if err != nil || res.Status != "refused" || res.ChildRunID != cpAdmittedRunID || stub.count() != 0 {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	onlyRefused(t, dir+"/runs", cpAdmittedRunID, engine.DisabledAgentReason("child-wf", "child"))
}

func TestSpawnControlPlanePreRunRefusalRecordsUnderTheAdmittedID(t *testing.T) {
	cfg := oboTestConfig("obo")
	cfg.Agents[0].MaySpawn = []config.SpawnTarget{{Role: "se", Workflow: "with-planner"}}
	cfg.Gateway.Spawn = config.SpawnPolicy{MaxDepth: 2, MaxParallel: 2, MaxTotalSpawns: 4}
	cfg.Gateway.SpawnSupervisor = "unix:///run/agenthof-spawn/refspawn.sock"
	dir := t.TempDir()
	deps := buildDeps(t, cfg, dir, nil)
	cp := newFakeChildAdmit(t)
	underControlPlane(deps, cp)
	parent := parentBinding()
	parent.Role, parent.Workflow = "se", "coder-only"
	res, err := deps.Spawn(context.Background(), "se", "with-planner", "x", parent)
	if err != nil || res.Reason != oboRefusalReason || res.ChildRunID != cpAdmittedRunID {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	onlyRefused(t, dir+"/runs", cpAdmittedRunID, oboRefusalReason)
}

// seqChildAdmit admits every child under a fresh id, in order, so a nested
// tree can be told apart.
func seqChildAdmit(t *testing.T, ids ...string) *fakeChildAdmit {
	t.Helper()
	f := newFakeChildAdmit(t)
	f.Close()
	var n int
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.hits++
		w.Header().Set("Content-Type", "application/json")
		if n >= len(ids) {
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(apiclient.AdmitResponse{Outcome: apiclient.AdmitOutcomeRefused, Reason: "x"})
			return
		}
		id := ids[n]
		n++
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(apiclient.AdmitResponse{Outcome: apiclient.AdmitOutcomeAdmitted, RunID: id, ConfigHash: "sha256:test"})
	}))
	t.Cleanup(f.Close)
	return f
}

// capturedAdmits records the ids handed to a runDeps.onAdmit callback.
type capturedAdmits struct {
	mu  sync.Mutex
	ids []string
}

func (c *capturedAdmits) add(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ids = append(c.ids, id)
}

func (c *capturedAdmits) got() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.ids...)
}

func nestedSpawnConfig() config.Config {
	cfg := spawnTestConfig()
	for i := range cfg.Agents {
		if cfg.Agents[i].Name == "child" {
			cfg.Agents[i].MaySpawn = []config.SpawnTarget{{Role: "worker", Workflow: "child-wf"}}
		}
	}
	return cfg
}

func TestSpawnOnAdmitRegistersChildAtDepth(t *testing.T) {
	const childID, grandID = "r-00112233445566c1", "r-00112233445566c2"
	deps, _ := liveDeps(t, nestedSpawnConfig(), t.TempDir())
	cp := seqChildAdmit(t, childID, grandID)
	underControlPlane(deps, cp)
	var cap capturedAdmits
	deps.onAdmit = cap.add
	res, err := deps.Spawn(context.Background(), "worker", "child-wf", "spawn:worker/child-wf:deep", parentBinding())
	if err != nil || res.Status != "succeeded" || res.ChildRunID != childID {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if got := cap.got(); len(got) != 2 || got[0] != childID || got[1] != grandID {
		t.Fatalf("onAdmit saw %v, want the child and the grandchild", got)
	}
	// A refused admission is never announced: the third admission is refused.
	res, err = deps.Spawn(context.Background(), "worker", "child-wf", "x", parentBinding())
	if err != nil || res.Status != "refused" {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if got := cap.got(); len(got) != 2 {
		t.Fatalf("a refused admission reached onAdmit: %v", got)
	}
}

func TestSpawnOnAdmitNilSafe(t *testing.T) {
	deps, _ := liveDeps(t, spawnTestConfig(), t.TempDir())
	underControlPlane(deps, newFakeChildAdmit(t))
	if deps.onAdmit != nil {
		t.Fatal("onAdmit must default to nil")
	}
	res, err := deps.Spawn(context.Background(), "worker", "child-wf", "hello", parentBinding())
	if err != nil || res.Status != "succeeded" {
		t.Fatalf("res=%+v err=%v", res, err)
	}
}
