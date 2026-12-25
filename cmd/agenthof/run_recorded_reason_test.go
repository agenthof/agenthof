package main

import (
	"bytes"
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
	"testing"

	"github.com/agenthof/agenthof/internal/apiclient"
	"github.com/agenthof/agenthof/internal/config"
	"github.com/agenthof/agenthof/internal/engine"
	"github.com/agenthof/agenthof/internal/identity"
	"github.com/agenthof/agenthof/internal/obs"
	"github.com/agenthof/agenthof/internal/serve"
)

var refusedLineRE = regexp.MustCompile(`run (r-[0-9a-f]{16}) refused: `)

// runRefused runs `agenthof run` expecting a recorded refusal and returns the
// printed output and the run ledger's recorded reason.
func runRefused(t *testing.T, ctl, root string, extra ...string) (printed, recorded string) {
	t.Helper()
	logs := t.TempDir()
	var out bytes.Buffer
	args := append([]string{"software-engineer", "fix-bug", "--input", "hi", "--as", "dana@example.com", "--config", root, "--control-log", ctl, "--log-dir", logs}, extra...)
	if code := cmdRun(args, &out, io.Discard); code != 1 {
		t.Fatalf("run: exit %d\n%s", code, out.String())
	}
	m := refusedLineRE.FindStringSubmatch(out.String())
	if m == nil {
		t.Fatalf("no refusal line:\n%s", out.String())
	}
	ev, _, err := engine.ReadLog(logs, m[1])
	if err != nil || len(ev) != 1 || ev[0].Type != "run_refused" {
		t.Fatalf("ledger %+v %v", ev, err)
	}
	return out.String(), ev[0].Reason
}

// assertRecorded checks the run printed want (full, with host paths) and
// recorded exactly wantRecorded, which names none of them.
func assertRecorded(t *testing.T, printed, recorded, wantPrinted, wantRecorded string, hostDirs ...string) {
	t.Helper()
	if !strings.Contains(printed, "run: "+wantPrinted+"\n") {
		t.Fatalf("printed output lost the full error\nwant line %q\n%s", wantPrinted, printed)
	}
	if recorded != wantRecorded {
		t.Fatalf("recorded reason\n got %q\nwant %q", recorded, wantRecorded)
	}
	for _, d := range hostDirs {
		if strings.Contains(recorded, d) {
			t.Fatalf("recorded reason names host dir %q: %q", d, recorded)
		}
	}
}

func TestRunRecordsVerifyRefusalsWithoutHostPaths(t *testing.T) {
	t.Setenv("AGENTHOF_TOKEN", "")
	ctl, root, _ := pinnedRoot(t)
	dir := filepath.Dir(ctl)
	logID := controlLogID(t, ctl)
	sep := string(filepath.Separator)
	strip := func(s string) string { return strings.ReplaceAll(s, dir+sep, "") }
	floor := verifyFloorPath(ctl)

	// Foreign ledger: the remedy keeps its file NAME, never the directory.
	other := strings.Repeat("f", 32)
	if err := os.WriteFile(floor, []byte(other+" 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	printed, recorded := runRefused(t, ctl, root)
	assertRecorded(t, printed, recorded,
		"configuration not verified: foreign ledger: install is of ledger "+logID+"; this root last verified ledger "+other+" (version 1); remove "+floor+" to accept the new ledger",
		"configuration not verified: foreign ledger: install is of ledger "+logID+"; this root last verified ledger "+other+" (version 1); remove verify.floor to accept the new ledger",
		dir)

	// A corrupt floor and an unreadable one stay distinct.
	if err := os.WriteFile(floor, []byte("garbage\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	printed, corrupt := runRefused(t, ctl, root)
	assertRecorded(t, printed, corrupt, "configuration not verifiable: verify.floor: 1 fields; want <log_id> <version>",
		"configuration not verifiable: verify.floor: 1 fields; want <log_id> <version>", dir)
	if err := os.Remove(floor); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(floor, 0o700); err != nil {
		t.Fatal(err)
	}
	printed, unreadable := runRefused(t, ctl, root)
	if !strings.Contains(printed, dir) || strings.Contains(unreadable, dir) || unreadable == corrupt ||
		!strings.HasPrefix(unreadable, "configuration not verifiable: verify.floor: ") {
		t.Fatalf("unreadable floor: printed %q recorded %q", printed, unreadable)
	}
	if want := strip(strings.TrimPrefix(strings.SplitN(printed, "\n", 2)[0], "run: ")); unreadable != want {
		t.Fatalf("unreadable floor recorded %q, want %q", unreadable, want)
	}
	if err := os.Remove(floor); err != nil {
		t.Fatal(err)
	}

	// The pinned key.
	if err := os.WriteFile(verifyPubPath(ctl), []byte("junk\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	printed, recorded = runRefused(t, ctl, root)
	assertRecorded(t, printed, recorded,
		"configuration not verifiable: pinned key "+verifyPubPath(ctl)+": signing public key: no PEM block",
		"configuration not verifiable: pinned key verify.pub: signing public key: no PEM block", dir)
	pinHostKey(t, ctl)

	// installed.lock that cannot be opened.
	lock := installedLock(ctl)
	if err := os.Remove(lock); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if err := os.Mkdir(lock, 0o700); err != nil {
		t.Fatal(err)
	}
	printed, recorded = runRefused(t, ctl, root)
	if !strings.Contains(printed, dir) || strings.Contains(recorded, dir) || !strings.HasPrefix(recorded, "configuration not verifiable: installed.lock: ") {
		t.Fatalf("installed.lock: printed %q recorded %q", printed, recorded)
	}
	if want := strip(strings.TrimPrefix(strings.SplitN(printed, "\n", 2)[0], "run: ")); recorded != want {
		t.Fatalf("installed.lock recorded %q, want %q", recorded, want)
	}
}

func TestRunRecordsAnUnreadableControlLedgerWithoutItsPath(t *testing.T) {
	t.Setenv("AGENTHOF_TOKEN", "")
	root := writeSample(t)
	ctl := applied(t, root)
	if err := os.Remove(ctl); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(ctl, 0o700); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(ctl)
	printed, recorded := runRefused(t, ctl, root)
	if !strings.Contains(printed, ctl) || strings.Contains(recorded, dir) || !strings.HasPrefix(recorded, "configuration not verifiable: control ledger control.jsonl: ") {
		t.Fatalf("printed %q recorded %q", printed, recorded)
	}
	if want := "configuration not verifiable: control ledger control.jsonl: read ledger: read control.jsonl: is a directory"; recorded != want {
		t.Fatalf("recorded %q, want %q", recorded, want)
	}
}

func TestRunRecordsAVerifyKeyOutsideTheControlRootWithoutItsDirectory(t *testing.T) {
	t.Setenv("AGENTHOF_TOKEN", "")
	t.Setenv("AGENTHOF_SERVER", "")
	t.Setenv("AGENTHOF_CONTROL_PLANE", "")
	ctl, root, _ := signedRoot(t)
	keyDir := t.TempDir()
	missing := filepath.Join(keyDir, "nowhere.pub")
	printed, recorded := runRefused(t, ctl, root, "--verify-key", missing)
	if !strings.Contains(printed, keyDir) {
		t.Fatalf("printed lost the key path:\n%s", printed)
	}
	if strings.Contains(recorded, keyDir) || !strings.HasPrefix(recorded, "configuration not verifiable: pinned key nowhere.pub: ") {
		t.Fatalf("recorded %q", recorded)
	}
	if want := strings.ReplaceAll(strings.TrimPrefix(strings.SplitN(printed, "\n", 2)[0], "run: "), keyDir+string(filepath.Separator), ""); recorded != want {
		t.Fatalf("recorded %q, want %q", recorded, want)
	}
}

func TestRunRecordsAMissingSnapshotWithoutHostPaths(t *testing.T) {
	t.Setenv("AGENTHOF_TOKEN", "")
	root := writeSample(t)
	ctl := applied(t, root)
	hash := readPointer(t, ctl)
	dir := filepath.Dir(ctl)
	if err := os.RemoveAll(config.SnapshotDir(installedStore(ctl), hash)); err != nil {
		t.Fatal(err)
	}
	printed, recorded := runRefused(t, ctl, root)
	if !strings.Contains(printed, dir) {
		t.Fatalf("printed lost the path:\n%s", printed)
	}
	if want := missingSnapshotReason(hash); recorded != want {
		t.Fatalf("recorded\n got %q\nwant %q", recorded, want)
	}
}

// missingSnapshotReason is the recorded reason for a pointer whose snapshot
// directory is gone: the store-relative form of the stat fault, its cause cut
// at the recording cap, the fixed prefix on top.
func missingSnapshotReason(hash string) string {
	h := strings.TrimPrefix(hash, "sha256:")
	cause := "installed config " + hash + ": config root " + h + ": stat " + h + ": no such file or directory"
	return "configuration invalid: " + cause[:maxRecordedErrLen]
}

func TestRunRecordsTheTamperVerdictWhole(t *testing.T) {
	t.Setenv("AGENTHOF_TOKEN", "")
	root := writeSample(t)
	ctl := applied(t, root)
	hash := readPointer(t, ctl)
	f := filepath.Join(config.SnapshotDir(installedStore(ctl), hash), "agents", "coder.yaml")
	if err := os.WriteFile(f, append(mustRead(t, f), []byte("# tampered\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	printed, recorded := runRefused(t, ctl, root)
	first := strings.SplitN(printed, "\n", 2)[0]
	m := regexp.MustCompile(`^installed config (sha256:[0-9a-f]{64}): snapshot hashes as (sha256:[0-9a-f]{64}), not as its pointer$`).FindStringSubmatch(first)
	if m == nil || len(first) != maxRecordedErrLen {
		t.Fatalf("tamper line (%d bytes): %q", len(first), first)
	}
	if recorded != "configuration invalid: "+first {
		t.Fatalf("the tamper verdict must be recorded whole\n got %q\nwant %q", recorded, "configuration invalid: "+first)
	}
}

func TestConfigInvalidReasonKeepsEvidenceAndScrubsHostPaths(t *testing.T) {
	c := rootsFor("/srv/ctl/control.jsonl", "/srv/cfg", "", "")
	cause := errors.New("installed config sha256:ab: agents/x.yaml: yaml: line 2: bad; also open /srv/ctl/installed/sha256:ab/gateway.yaml: denied")
	got := c.configInvalidReason(cause)
	want := "configuration invalid: installed config sha256:ab: agents/x.yaml: yaml: line 2: bad; also open sha256:ab/gateway.yaml: denied"
	if got != want {
		t.Fatalf("got %q\nwant %q", got, want)
	}
}

func TestRunRootsAddTheVerifyKeyDirectoryOnlyWhenGiven(t *testing.T) {
	withKey := runRoots("/srv/ctl/control.jsonl", "", "", "", "/etc/keys/operator.pub")
	if got := withKey.recordedReason(notVerifiable("pinned key /etc/keys/operator.pub: no PEM block")); got != "configuration not verifiable: pinned key operator.pub: no PEM block" {
		t.Fatalf("got %q", got)
	}
	noKey := runRoots("/srv/ctl/control.jsonl", "", "", "", "")
	// Accepted residual: a verify refusal gets the root strip only, so a key
	// directory no root covers is recorded as it is.
	if got := noKey.recordedReason(notVerifiable("pinned key /etc/keys/operator.pub: no PEM block")); !strings.Contains(got, "/etc/keys/") {
		t.Fatalf("an unrelated root must not be stripped: %q", got)
	}
	// Likewise a key directly under "/": its directory is too short to be a root.
	rootKey := runRoots("/srv/ctl/control.jsonl", "", "", "", "/k.pub")
	if got := rootKey.recordedReason(notVerifiable("pinned key /k.pub: no PEM block")); got != "configuration not verifiable: pinned key /k.pub: no PEM block" {
		t.Fatalf("got %q", got)
	}
}

// ask records the same path-free reasons as run and prints the full error.
func TestAskRecordsRefusalsWithoutHostPaths(t *testing.T) {
	t.Setenv("AGENTHOF_TOKEN", "")
	ctl, root, _ := pinnedRoot(t)
	dir := filepath.Dir(ctl)
	logID := controlLogID(t, ctl)
	ask := func() (string, string) {
		t.Helper()
		logs := t.TempDir()
		var stderr bytes.Buffer
		code := cmdAsk([]string{"--as", "dana@example.com", "--groups", "eng", "--config", root, "--control-log", ctl, "--log-dir", logs, "--artifact-dir", t.TempDir(), "hello"}, io.Discard, &stderr)
		m := regexp.MustCompile(`ask (r-[0-9a-f]{16}) refused: `).FindStringSubmatch(stderr.String())
		if code != 1 || m == nil {
			t.Fatalf("ask: code %d\n%s", code, stderr.String())
		}
		ev, _, err := engine.ReadLog(logs, m[1])
		if err != nil || len(ev) != 1 || ev[0].Type != "run_refused" {
			t.Fatalf("ledger %+v %v", ev, err)
		}
		return stderr.String(), ev[0].Reason
	}

	other := strings.Repeat("f", 32)
	if err := os.WriteFile(verifyFloorPath(ctl), []byte(other+" 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stderr, recorded := ask()
	if !strings.Contains(stderr, "remove "+verifyFloorPath(ctl)+" to accept") {
		t.Fatalf("stderr lost the full path:\n%s", stderr)
	}
	if want := foreignLedgerReason(logID, other); recorded != want {
		t.Fatalf("verify\n got %q\nwant %q", recorded, want)
	}
	if err := os.Remove(verifyFloorPath(ctl)); err != nil {
		t.Fatal(err)
	}

	hash := readPointer(t, ctl)
	if err := os.RemoveAll(config.SnapshotDir(installedStore(ctl), hash)); err != nil {
		t.Fatal(err)
	}
	stderr, recorded = ask()
	if !strings.Contains(stderr, dir) {
		t.Fatalf("stderr lost the full path:\n%s", stderr)
	}
	if want := missingSnapshotReason(hash); recorded != want {
		t.Fatalf("config invalid\n got %q\nwant %q", recorded, want)
	}
}

func foreignLedgerReason(logID, floorLogID string) string {
	return "configuration not verified: foreign ledger: install is of ledger " + logID + "; this root last verified ledger " + floorLogID + " (version 1); remove verify.floor to accept the new ledger"
}

// Prepare's configuration-invalid error carries the path-free reason, and the
// operator's log keeps the full cause.
func TestRunHostPrepareConfigInvalidIsPathFreeAndLogsTheCause(t *testing.T) {
	t.Setenv("AGENTHOF_TOKEN", "")
	root := writeSample(t)
	ctl := applied(t, root)
	hash := readPointer(t, ctl)
	if err := os.RemoveAll(config.SnapshotDir(installedStore(ctl), hash)); err != nil {
		t.Fatal(err)
	}
	var logbuf bytes.Buffer
	h := &runHost{controlLog: ctl, logDir: t.TempDir(), artifactDir: t.TempDir(), logger: obs.New(&logbuf, slog.LevelDebug, obs.FormatText), broker: newBroker(subjectTokenTypeFromEnv(os.Getenv))}
	_, err := h.Prepare(identity.Invoker{}, "")
	if !errors.Is(err, serve.ErrConfigInvalid) {
		t.Fatalf("got %v", err)
	}
	if want := missingSnapshotReason(hash); err.Error() != want {
		t.Fatalf("err %q", err.Error())
	}
	if !strings.Contains(logbuf.String(), filepath.Dir(ctl)) {
		t.Fatalf("the operator log lost the full cause:\n%s", logbuf.String())
	}
}

// The serve door records the same path-free reason; the POST body stays the
// fixed headline.
func TestServeRecordsVerifyRefusalWithoutHostPaths(t *testing.T) {
	t.Setenv("AGENTHOF_TOKEN", "")
	ctl, _, _ := pinnedRoot(t)
	logID := controlLogID(t, ctl)
	other := strings.Repeat("f", 32)
	if err := os.WriteFile(verifyFloorPath(ctl), []byte(other+" 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	logs := t.TempDir()
	logger := obs.New(io.Discard, slog.LevelDebug, obs.FormatText)
	srv, err := serve.New(serve.Config{
		Auth:   staticAuth{identity.Invoker{Subject: "dana@example.com", Issuer: "i", Method: "oidc", Groups: []string{"platform-eng"}}},
		Host:   &runHost{controlLog: ctl, logDir: logs, artifactDir: t.TempDir(), logger: logger},
		Config: &configHost{controlLog: ctl, logger: logger}, LogDir: logs, ControlLog: ctl, MaxConcurrentRuns: 1, ServerHost: "127.0.0.1:0", Logger: logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewServer(srv.Handler())
	t.Cleanup(hs.Close)
	req, _ := http.NewRequest(http.MethodPost, hs.URL+"/v1/runs", strings.NewReader(`{"role":"software-engineer","workflow":"fix-bug","input":"x"}`))
	req.Header.Set("Authorization", "Bearer x")
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	var acc apiclient.RunAccepted
	if err := json.Unmarshal(raw, &acc); err != nil || acc.Status != apiclient.StatusRefused || acc.Reason != "configuration not verified: foreign ledger" {
		t.Fatalf("%v %s", err, raw)
	}
	ev, _, err := engine.ReadLog(logs, acc.RunID)
	if err != nil || len(ev) != 1 || ev[0].Type != "run_refused" {
		t.Fatalf("ledger %+v %v", ev, err)
	}
	want := "configuration not verified: foreign ledger: install is of ledger " + logID + "; this root last verified ledger " + other + " (version 1); remove verify.floor to accept the new ledger"
	if ev[0].Reason != want {
		t.Fatalf("recorded\n got %q\nwant %q", ev[0].Reason, want)
	}
}
