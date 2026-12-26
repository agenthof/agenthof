package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/agenthof/agenthof/internal/apiclient"
	"github.com/agenthof/agenthof/internal/engine"
	"github.com/agenthof/agenthof/internal/identity/oidctest"
	"github.com/agenthof/agenthof/internal/ledger"
)

const cpAdmittedRunID = "r-00112233445566ff"

// cpChildRunID is the id the fake control plane admits a spawned child under:
// distinct from the root's, as the real door's ids are.
const cpChildRunID = "r-00112233445566aa"

// fakeControlPlane stands in for the admission door: it records what it was
// asked and answers with a canned status and envelope.
type fakeControlPlane struct {
	*httptest.Server
	mu       sync.Mutex
	hits     int
	childHit int
	childReq apiclient.AdmitChildRequest
	// childCode/childResp, when set, replace the default admitted answer to a
	// child admission.
	childCode int
	childResp apiclient.AdmitResponse
	req       apiclient.AdmitRequest
	invoker   string
	point     string
	respCode  int
	resp      apiclient.AdmitResponse
	// held is the ledger the report door holds for the run, byte for byte;
	// reportCode, when set, answers every cursor and report request.
	dir        string
	reportCode int
	reportHits int
}

func newFakeControlPlane(t *testing.T) *fakeControlPlane {
	t.Helper()
	f := &fakeControlPlane{respCode: http.StatusAccepted, dir: t.TempDir()}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if r.URL.Path == "/v1/admit/child" {
			// A spawned child is admitted too; it is not a root admission and
			// must not disturb what the root's was recorded as.
			f.childHit++
			f.childReq = apiclient.AdmitChildRequest{}
			_ = json.NewDecoder(r.Body).Decode(&f.childReq)
			code, resp := http.StatusAccepted, apiclient.AdmitResponse{Outcome: apiclient.AdmitOutcomeAdmitted, RunID: cpChildRunID, ConfigHash: "sha256:test"}
			if f.childCode != 0 {
				code, resp = f.childCode, f.childResp
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(code)
			_ = json.NewEncoder(w).Encode(resp)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/cursor") || strings.HasSuffix(r.URL.Path, "/report") {
			f.serveReport(w, r)
			return
		}
		f.hits++
		_ = json.NewDecoder(r.Body).Decode(&f.req)
		f.invoker = r.Header.Get("Authorization")
		f.point = r.Header.Get("X-Agenthof-Point-Authorization")
		resp := f.resp
		if f.respCode == http.StatusAccepted {
			resp = apiclient.AdmitResponse{Outcome: apiclient.AdmitOutcomeAdmitted, RunID: cpAdmittedRunID, ConfigHash: f.req.ConfigHash}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(f.respCode)
		_ = json.NewEncoder(w).Encode(resp)
	}))
	t.Cleanup(f.Close)
	return f
}

// serveReport is the report door and cursor, holding what it is sent in a
// file so its chain head is the real one. The caller holds f.mu.
func (f *fakeControlPlane) serveReport(w http.ResponseWriter, r *http.Request) {
	f.reportHits++
	if f.reportCode != 0 {
		w.WriteHeader(f.reportCode)
		return
	}
	held := f.heldPath(r.URL.Path)
	recs, head, _ := ledger.ReadVerify(held, ledger.Unlocked)
	if strings.HasSuffix(r.URL.Path, "/cursor") {
		_ = json.NewEncoder(w).Encode(map[string]any{"index": len(recs), "head": head.Hash})
		return
	}
	body, _ := io.ReadAll(r.Body)
	if from, _ := strconv.Atoi(r.Header.Get("Agenthof-From-Index")); from != len(recs)+1 {
		w.WriteHeader(http.StatusConflict)
		return
	}
	fh, err := os.OpenFile(held, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	_, _ = fh.Write(body)
	_ = fh.Close()
	recs, head, _ = ledger.ReadVerify(held, ledger.Unlocked)
	_ = json.NewEncoder(w).Encode(map[string]any{"through_index": len(recs), "head_after": head.Hash})
}

// heldPath is where the door keeps the ledger of the run a report or cursor
// path names (/v1/points/runs/{id}/...).
func (f *fakeControlPlane) heldPath(urlPath string) string {
	id := strings.Split(strings.TrimPrefix(urlPath, "/v1/points/runs/"), "/")[0]
	return filepath.Join(f.dir, id+".jsonl")
}

// heldLines returns the ledger lines the report door holds for the root run.
func (f *fakeControlPlane) heldLines() []string { return f.heldLinesFor(cpAdmittedRunID) }

// heldLinesFor returns the ledger lines the report door holds for one run, or
// nil when it holds none.
func (f *fakeControlPlane) heldLinesFor(id string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	b, err := os.ReadFile(filepath.Join(f.dir, id+".jsonl"))
	if err != nil {
		return nil
	}
	return strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
}

func (f *fakeControlPlane) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.hits
}

func (f *fakeControlPlane) childCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.childHit
}

// cpEnv points the invoker verifier and the point's machine credential at
// in-process issuers and returns a verifiable invoker token.
func cpEnv(t *testing.T) string {
	t.Helper()
	pointIssuer(t, 3600)
	key := oidctest.NewKey(t)
	iss := oidctest.NewServer(t, key)
	t.Setenv("AGENTHOF_OIDC_ISSUER", iss.URL)
	t.Setenv("AGENTHOF_OIDC_CLIENT_ID", "agenthof")
	t.Setenv("AGENTHOF_TOKEN", "")
	return oidctest.MintToken(t, key, map[string]any{"iss": iss.URL, "aud": "agenthof", "exp": time.Now().Add(time.Hour).Unix(), "sub": "u-1"})
}

func cpRun(t *testing.T, ctl, logs, tok string, extra ...string) (int, string) {
	t.Helper()
	args := append([]string{"software-engineer", "fix-bug", "--input", "x", "--token", tok,
		"--control-log", ctl, "--log-dir", logs, "--artifact-dir", t.TempDir()}, extra...)
	var out bytes.Buffer
	code := cmdRun(args, &out, io.Discard)
	return code, out.String()
}

func noRunLogs(t *testing.T, logs string) {
	t.Helper()
	if ents, _ := os.ReadDir(logs); len(ents) != 0 {
		t.Fatalf("the engine ran: %d run ledger(s) written", len(ents))
	}
}

func TestRunControlPlaneAdmitsThenRunsUnderTheAdmittedID(t *testing.T) {
	t.Chdir(t.TempDir())
	tok := cpEnv(t)
	h := adoptedRoot(t)
	cp := newFakeControlPlane(t)
	logs := t.TempDir()
	code, out := cpRun(t, h.Ctl, logs, tok, "--control-plane", cp.URL)
	if code != 0 || !strings.Contains(out, "run "+cpAdmittedRunID+" finished: succeeded") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if cp.count() != 1 {
		t.Fatalf("admit called %d times", cp.count())
	}
	if cp.req.Role != "software-engineer" || cp.req.Workflow != "fix-bug" || cp.req.ConfigHash != h.Hash || cp.req.IsAsk {
		t.Fatalf("admit request %+v, want hash %s", cp.req, h.Hash)
	}
	if cp.invoker != "Bearer "+tok || !strings.HasPrefix(cp.point, "Bearer ") || cp.point == cp.invoker {
		t.Fatalf("tokens: invoker %q point %q", cp.invoker, cp.point)
	}
	evs, _, err := engine.ReadLog(logs, cpAdmittedRunID)
	if err != nil || len(evs) == 0 {
		t.Fatalf("no run ledger under the admitted id: %v", err)
	}
}

func TestRunControlPlaneWithServerIsAUsageError(t *testing.T) {
	t.Chdir(t.TempDir())
	tok := cpEnv(t)
	h := adoptedRoot(t)
	cp := newFakeControlPlane(t)
	logs := t.TempDir()
	code, out := cpRun(t, h.Ctl, logs, tok, "--control-plane", cp.URL, "--server", cp.URL)
	if code != 2 || !strings.Contains(out, "--control-plane") || !strings.Contains(out, "--server") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if cp.count() != 0 {
		t.Fatal("nothing may be sent")
	}
	noRunLogs(t, logs)
	// The environment form is the same conflict.
	t.Setenv("AGENTHOF_SERVER", cp.URL)
	if code, _ := cpRun(t, h.Ctl, logs, tok, "--control-plane", cp.URL); code != 2 {
		t.Fatalf("AGENTHOF_SERVER: exit %d", code)
	}
	t.Setenv("AGENTHOF_SERVER", "")
	t.Setenv("AGENTHOF_CONTROL_PLANE", "")
	t.Setenv("AGENTHOF_CONTROL_PLANE", cp.URL)
	if code, _ := cpRun(t, h.Ctl, logs, tok, "--server", cp.URL); code != 2 {
		t.Fatalf("AGENTHOF_CONTROL_PLANE with --server: exit %d", code)
	}
	if cp.count() != 0 {
		t.Fatal("nothing may be sent")
	}
	noRunLogs(t, logs)
}

// Without the flag the run is purely local: nothing reaches a control plane
// and the run id is minted here, not taken from one.
func TestRunWithoutControlPlaneFlagStaysLocal(t *testing.T) {
	t.Chdir(t.TempDir())
	tok := cpEnv(t)
	h := adoptedRoot(t)
	cp := newFakeControlPlane(t)
	logs := t.TempDir()
	code, out := cpRun(t, h.Ctl, logs, tok)
	if code != 0 || !strings.Contains(out, "finished: succeeded") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if cp.count() != 0 {
		t.Fatalf("a local run reached a control plane %d time(s)", cp.count())
	}
	if strings.Contains(out, cpAdmittedRunID) {
		t.Fatalf("a control-plane id was used locally:\n%s", out)
	}
}

func TestControlPlaneHostStateNoInstallIsNotReportedAsLocallyApplied(t *testing.T) {
	ctl := filepath.Join(t.TempDir(), "control.jsonl")
	_, _, err := controlPlaneHostState(ctl, "")
	if err == nil || !strings.Contains(err.Error(), msgNoConfigInstalled) || strings.Contains(err.Error(), ctl) {
		t.Fatalf("err = %v", err)
	}
}

func TestRunControlPlaneRefusesAsAndNeedsAVerifiedToken(t *testing.T) {
	t.Chdir(t.TempDir())
	tok := cpEnv(t)
	h := adoptedRoot(t)
	cp := newFakeControlPlane(t)
	logs := t.TempDir()
	code, out := cpRun(t, h.Ctl, logs, tok, "--control-plane", cp.URL, "--as", "dana@example.com")
	if code != 2 || !strings.Contains(out, "--as") {
		t.Fatalf("--as: exit %d\n%s", code, out)
	}
	code, out = cpRun(t, h.Ctl, logs, "", "--control-plane", cp.URL)
	if code != 2 || !strings.Contains(out, "token") {
		t.Fatalf("no token: exit %d\n%s", code, out)
	}
	if cp.count() != 0 {
		t.Fatal("nothing may be sent")
	}
	noRunLogs(t, logs)
}

func TestRunControlPlaneFailsClosedAtStartup(t *testing.T) {
	t.Chdir(t.TempDir())
	tok := cpEnv(t)
	cases := []struct {
		name string
		ctl  func(t *testing.T) string
		want string
	}{
		{"no pinned key", func(t *testing.T) string {
			h := adoptedRoot(t)
			if err := os.Remove(verifyPubPath(h.Ctl)); err != nil {
				t.Fatal(err)
			}
			return h.Ctl
		}, "pinned"},
		{"locally applied install", func(t *testing.T) string {
			ctl, _, _ := signedRoot(t) // keygen pins the key; the install was applied here
			if err := os.WriteFile(verifyPubPath(ctl), mustRead(t, signingPubPath(ctl)), 0o600); err != nil {
				t.Fatal(err)
			}
			return ctl
		}, "adopted"},
		{"unpinned and locally applied", func(t *testing.T) string { return applied(t, writeSample(t)) }, "pinned"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cp := newFakeControlPlane(t)
			ctl := c.ctl(t)
			logs := t.TempDir()
			code, out := cpRun(t, ctl, logs, tok, "--control-plane", cp.URL)
			if code != 1 || !strings.Contains(out, c.want) {
				t.Fatalf("exit %d\n%s", code, out)
			}
			if strings.Contains(out, "/") && strings.Contains(out, filepath.Dir(ctl)) {
				t.Fatalf("a host path leaked: %s", out)
			}
			if cp.count() != 0 {
				t.Fatal("nothing may be sent")
			}
			noRunLogs(t, logs)
		})
	}
}

func TestRunControlPlaneRefusalAndOutageDoNotRunTheEngine(t *testing.T) {
	t.Chdir(t.TempDir())
	tok := cpEnv(t)
	h := adoptedRoot(t)
	t.Run("refused", func(t *testing.T) {
		cp := newFakeControlPlane(t)
		cp.respCode = http.StatusForbidden
		cp.resp = apiclient.AdmitResponse{Outcome: apiclient.AdmitOutcomeRefused, Reason: "no such workflow"}
		logs := t.TempDir()
		code, out := cpRun(t, h.Ctl, logs, tok, "--control-plane", cp.URL)
		if code != 1 || !strings.Contains(out, "no such workflow") {
			t.Fatalf("exit %d\n%s", code, out)
		}
		noRunLogs(t, logs)
	})
	t.Run("unreachable", func(t *testing.T) {
		cp := newFakeControlPlane(t)
		cp.Close()
		logs := t.TempDir()
		code, out := cpRun(t, h.Ctl, logs, tok, "--control-plane", cp.URL)
		if code != 1 {
			t.Fatalf("exit %d\n%s", code, out)
		}
		noRunLogs(t, logs)
	})
	t.Run("no point credential", func(t *testing.T) {
		t.Setenv("AGENTHOF_POINT_TOKEN_URL", "")
		cp := newFakeControlPlane(t)
		logs := t.TempDir()
		code, out := cpRun(t, h.Ctl, logs, tok, "--control-plane", cp.URL)
		if code != 1 || cp.count() != 0 {
			t.Fatalf("exit %d hits %d\n%s", code, cp.count(), out)
		}
		noRunLogs(t, logs)
	})
}

func TestControlPlaneStartupCheck(t *testing.T) {
	cases := []struct {
		name                              string
		serverSet, asSet, pinned, adopted bool
		wantErr, wantUsage                bool
	}{
		{"ok", false, false, true, true, false, false},
		{"server", true, false, true, true, true, true},
		{"as", false, true, true, true, true, true},
		{"no pinned key", false, false, false, true, true, false},
		{"not adopted", false, false, true, false, true, false},
	}
	for _, c := range cases {
		err := controlPlaneStartupCheck(c.serverSet, c.asSet, c.pinned, c.adopted)
		if (err != nil) != c.wantErr {
			t.Fatalf("%s: err %v", c.name, err)
		}
		var u *usageError
		if err != nil && errors.As(err, &u) != c.wantUsage {
			t.Fatalf("%s: usage=%v err %v", c.name, errors.As(err, &u), err)
		}
	}
}

func TestAdmitRootViaControlPlaneStopsWhenThePointCannotAuthenticate(t *testing.T) {
	cp := newFakeControlPlane(t)
	point := func(context.Context) (string, error) { return "", errors.New("no credential") }
	if _, err := admitRootViaControlPlane(context.Background(), cp.URL, "inv", point, apiclient.AdmitRequest{Role: "r", Workflow: "w"}); err == nil {
		t.Fatal("expected an error")
	}
	if cp.count() != 0 {
		t.Fatal("nothing may be sent without a point token")
	}
}

func fastReporting(t *testing.T) {
	t.Helper()
	fastBackoff(t)
	oi, of := reportInterval, reportFinalTimeout
	reportInterval, reportFinalTimeout = 5*time.Millisecond, 5*time.Second
	t.Cleanup(func() { reportInterval, reportFinalTimeout = oi, of })
}

func localLines(t *testing.T, logs, id string) []string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(logs, id+".jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
}

func TestControlPlaneRunStreamsItsLedger(t *testing.T) {
	t.Chdir(t.TempDir())
	fastReporting(t)
	tok := cpEnv(t)
	h := adoptedRoot(t)
	cp := newFakeControlPlane(t)
	logs := t.TempDir()
	code, out := cpRun(t, h.Ctl, logs, tok, "--control-plane", cp.URL)
	if code != 0 || !strings.Contains(out, "run "+cpAdmittedRunID+" finished: succeeded") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	local := localLines(t, logs, cpAdmittedRunID)
	if len(local) < 2 {
		t.Fatalf("local ledger has %d line(s)", len(local))
	}
	held := cp.heldLines()
	if strings.Join(held, "\n") != strings.Join(local, "\n") {
		t.Fatalf("the door holds %d line(s), the local ledger %d", len(held), len(local))
	}
	if cp.count() != 1 {
		t.Fatalf("reporting disturbed admission: %d", cp.count())
	}
}

func TestControlPlaneRunReportsEvenWhenLocallyRefused(t *testing.T) {
	t.Chdir(t.TempDir())
	fastReporting(t)
	tok := cpEnv(t)
	h := adoptedRoot(t)
	cp := newFakeControlPlane(t)
	// Admitted centrally under a workflow this host's install does not hold:
	// the engine refuses it locally, writing a lone run_refused.
	logs := t.TempDir()
	args := []string{"software-engineer", "no-such-workflow", "--input", "x", "--token", tok,
		"--control-log", h.Ctl, "--log-dir", logs, "--artifact-dir", t.TempDir(), "--control-plane", cp.URL}
	var out bytes.Buffer
	code := cmdRun(args, &out, io.Discard)
	if code != 1 || !strings.Contains(out.String(), "refused") {
		t.Fatalf("exit %d\n%s", code, out.String())
	}
	local := localLines(t, logs, cpAdmittedRunID)
	if len(local) != 1 || !strings.Contains(local[0], "run_refused") {
		t.Fatalf("local ledger: %v", local)
	}
	if held := cp.heldLines(); strings.Join(held, "\n") != local[0] {
		t.Fatalf("the door holds %v", held)
	}
}

func TestControlPlaneReportOutageIsNonFatal(t *testing.T) {
	t.Chdir(t.TempDir())
	fastReporting(t)
	tok := cpEnv(t)
	h := adoptedRoot(t)
	cp := newFakeControlPlane(t)
	cp.reportCode = http.StatusServiceUnavailable
	logs := t.TempDir()
	args := []string{"software-engineer", "fix-bug", "--input", "x", "--token", tok,
		"--control-log", h.Ctl, "--log-dir", logs, "--artifact-dir", t.TempDir(), "--control-plane", cp.URL}
	var out, errb bytes.Buffer
	code := cmdRun(args, &out, &errb)
	if code != 0 || !strings.Contains(out.String(), "run "+cpAdmittedRunID+" finished: succeeded") {
		t.Fatalf("exit %d\n%s", code, out.String())
	}
	if strings.Contains(out.String(), "WARN") {
		t.Fatalf("the warning belongs on stderr:\n%s", out.String())
	}
	if !strings.Contains(errb.String(), "agenthof point report "+cpAdmittedRunID) {
		t.Fatalf("no recovery warning:\n%s", errb.String())
	}
	if len(localLines(t, logs, cpAdmittedRunID)) < 2 {
		t.Fatal("the local ledger is the buffer and must be whole")
	}
}
