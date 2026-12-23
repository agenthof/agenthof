package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agenthof/agenthof/internal/config"
	"github.com/agenthof/agenthof/internal/control"
	"github.com/agenthof/agenthof/internal/sidecar"
)

// lastRecordedIOError returns the recorded reason of the control ledger's last event,
// failing unless it is an error/io_error.
func lastRecordedIOError(t *testing.T, ctl string) string {
	t.Helper()
	e := lastControlEvent(t, ctl)
	if e.Outcome != "error" || e.Reason == nil || e.Reason.Code != control.CodeIOError {
		t.Fatalf("want error/io_error: %+v", e)
	}
	return e.Reason.Message
}

// A control command whose installed.lock cannot be opened prints the full
// error and records it relative to the control root: the host directory never
// reaches the ledger. The vehicle is a directory where the lock file belongs —
// a HELD lock is an unrecorded busy, never a recorded fault.
func TestControlCommandsRecordALockFaultWithoutHostPaths(t *testing.T) {
	t.Setenv("AGENTHOF_TOKEN", "")
	t.Setenv("LITELLM_MASTER_KEY", "sk-master-test")
	asDana := []string{"--as", "dana@example.com", "--groups", "platform-eng"}
	const want = "open installed.lock: is a directory"
	cases := []struct {
		name string
		run  func(ctl string, out *bytes.Buffer) int
	}{
		{"apply", func(ctl string, out *bytes.Buffer) int {
			return cmdApply(append([]string{"--config", writeSample(t), "--control-log", ctl}, asDana...), out)
		}},
		{"registry disable", func(ctl string, out *bytes.Buffer) int {
			return cmdRegistry(append([]string{"disable", "coder", "--config", writeSample(t), "--control-log", ctl}, asDana...), out)
		}},
		{"gateway provision", func(ctl string, out *bytes.Buffer) int {
			return cmdGateway(append([]string{"provision", "--control-log", ctl, "--admin-base", "http://127.0.0.1:1"}, asDana...), out)
		}},
		{"runs prune", func(ctl string, out *bytes.Buffer) int {
			return cmdRuns(append([]string{"prune", "--older-than", "1h", "--control-log", ctl}, asDana...), out)
		}},
		{"config vouch", func(ctl string, out *bytes.Buffer) int {
			return cmdConfigVouch(append([]string{"--control-log", ctl}, asDana...), out)
		}},
		{"audit seal", func(ctl string, out *bytes.Buffer) int {
			return cmdAudit(append([]string{"seal", "--control-log", ctl}, asDana...), out)
		}},
		{"registry grant", func(ctl string, out *bytes.Buffer) int {
			return cmdRegistryGrant("grant", append([]string{"coder", "--tool", "wiki", "--config", writeSample(t), "--control-log", ctl}, asDana...), out)
		}},
		{"enroll", func(ctl string, out *bytes.Buffer) int {
			var e bytes.Buffer
			code := cmdEnroll(append([]string{filepath.Join(t.TempDir(), "card.json"), "--name", "triage", "--role", "software-engineer", "--config", writeSample(t), "--control-log", ctl}, asDana...), out, &e)
			out.Write(e.Bytes())
			return code
		}},
		{"enroll mcp", func(ctl string, out *bytes.Buffer) int {
			var e bytes.Buffer
			code := cmdEnrollMCP(append([]string{"drive", "--config", writeSample(t), "--control-log", ctl, "--socket", "/run/agenthof/m.sock", "--token-env", "MCP_TOKEN", "--command", "/opt/x", "--tools", "a"}, asDana...), out, &e)
			out.Write(e.Bytes())
			return code
		}},
		{"audit anchor", func(ctl string, out *bytes.Buffer) int {
			tlogPostureFor(t, ctl, "http://127.0.0.1:9")
			return cmdAudit(append([]string{"anchor", "--control-log", ctl}, asDana...), out)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			ctl := filepath.Join(dir, "control.jsonl")
			if err := os.MkdirAll(installedLock(ctl), 0o700); err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			if code := tc.run(ctl, &out); code != 1 {
				t.Fatalf("exit %d\n%s", code, out.String())
			}
			if !strings.Contains(out.String(), "open "+installedLock(ctl)+": is a directory") {
				t.Fatalf("the printed line lost the full error:\n%s", out.String())
			}
			if got := lastRecordedIOError(t, ctl); got != want {
				t.Fatalf("recorded reason\n got %q\nwant %q", got, want)
			}
		})
	}
}

// A damaged installed pointer is recorded naming the pointer relative to the
// store; the printed line keeps the full path.
func TestRegistryFlipRecordsAnInstalledReadFaultWithoutHostPaths(t *testing.T) {
	t.Setenv("AGENTHOF_TOKEN", "")
	ctl := filepath.Join(t.TempDir(), "control.jsonl")
	store := installedStore(ctl)
	if err := os.MkdirAll(store, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(store, config.InstalledPointer), []byte("garbage\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if code := cmdRegistry([]string{"disable", "coder", "--config", writeSample(t), "--control-log", ctl, "--groups", "platform-eng"}, &out); code != 1 {
		t.Fatalf("exit %d\n%s", code, out.String())
	}
	if !strings.Contains(out.String(), store) {
		t.Fatalf("the printed line lost the full path:\n%s", out.String())
	}
	if got, want := lastRecordedIOError(t, ctl), "installed config: current: malformed pointer (want sha256:<hex>)"; got != want {
		t.Fatalf("recorded reason\n got %q\nwant %q", got, want)
	}
}

// A damaged installed pointer met by the enroll, enroll mcp and registry grant
// commands is recorded naming the pointer relative to the store, as the flip
// does; the printed output keeps the full path.
func TestControlCommandsRecordAnInstalledReadFaultWithoutHostPaths(t *testing.T) {
	t.Setenv("AGENTHOF_TOKEN", "")
	asDana := []string{"--as", "dana@example.com", "--groups", "platform-eng"}
	const want = "installed config: current: malformed pointer (want sha256:<hex>)"
	cases := []struct {
		name string
		run  func(ctl string, out *bytes.Buffer) int
	}{
		{"registry grant", func(ctl string, out *bytes.Buffer) int {
			return cmdRegistryGrant("grant", append([]string{"coder", "--tool", "wiki", "--config", writeSample(t), "--control-log", ctl}, asDana...), out)
		}},
		{"enroll", func(ctl string, out *bytes.Buffer) int {
			var e bytes.Buffer
			code := cmdEnroll(append([]string{filepath.Join(t.TempDir(), "card.json"), "--name", "triage", "--role", "software-engineer", "--config", writeSample(t), "--control-log", ctl}, asDana...), out, &e)
			out.Write(e.Bytes())
			return code
		}},
		{"enroll mcp", func(ctl string, out *bytes.Buffer) int {
			var e bytes.Buffer
			code := cmdEnrollMCP(append([]string{"drive", "--config", writeSample(t), "--control-log", ctl, "--socket", "/run/agenthof/m.sock", "--token-env", "MCP_TOKEN", "--command", "/opt/x", "--tools", "a"}, asDana...), out, &e)
			out.Write(e.Bytes())
			return code
		}},
		{"audit anchor", func(ctl string, out *bytes.Buffer) int {
			tlogPostureFor(t, ctl, "http://127.0.0.1:9")
			return cmdAudit(append([]string{"anchor", "--control-log", ctl}, asDana...), out)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctl := filepath.Join(t.TempDir(), "control.jsonl")
			store := installedStore(ctl)
			if err := os.MkdirAll(store, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(store, config.InstalledPointer), []byte("garbage\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			if code := tc.run(ctl, &out); code != 1 {
				t.Fatalf("exit %d\n%s", code, out.String())
			}
			if !strings.Contains(out.String(), store) {
				t.Fatalf("the printed output lost the full path:\n%s", out.String())
			}
			if got := lastRecordedIOError(t, ctl); got != want {
				t.Fatalf("recorded reason\n got %q\nwant %q", got, want)
			}
		})
	}
}

// The directory --config names is the operator's own layout: a bootstrap-era
// flip that cannot load it prints the full error and records it without it.
func TestRegistryFlipRecordsAnUnreadableConfigWithoutTheConfigRoot(t *testing.T) {
	t.Setenv("AGENTHOF_TOKEN", "")
	const missing = "/nonexistent-agenthof-config-root"
	ctl := filepath.Join(t.TempDir(), "control.jsonl")
	var out bytes.Buffer
	if code := cmdRegistry([]string{"disable", "coder", "--config", missing, "--control-log", ctl}, &out); code != 1 {
		t.Fatalf("exit %d\n%s", code, out.String())
	}
	if !strings.Contains(out.String(), missing) {
		t.Fatalf("the printed line lost the full path:\n%s", out.String())
	}
	const want = "config root nonexistent-agenthof-config-root: stat nonexistent-agenthof-config-root: no such file or directory"
	if got := lastRecordedIOError(t, ctl); got != want {
		t.Fatalf("recorded reason\n got %q\nwant %q", got, want)
	}
}

// A snapshot that cannot be staged or committed records neither the store nor
// the snapshot directory, only what failed.
func TestRegistryFlipRecordsASnapshotFaultWithoutHostPaths(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root: directory modes are not enforced")
	}
	t.Setenv("AGENTHOF_TOKEN", "")
	root := writeSample(t)
	ctl := applied(t, root)
	store := installedStore(ctl)
	if err := os.Chmod(store, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(store, 0o700) })
	var out bytes.Buffer
	if code := cmdRegistry([]string{"disable", "coder", "--config", root, "--control-log", ctl, "--as", "dana@example.com", "--groups", "platform-eng"}, &out); code != 1 {
		t.Fatalf("exit %d\n%s", code, out.String())
	}
	if !strings.Contains(out.String(), store) {
		t.Fatalf("the printed line lost the full path:\n%s", out.String())
	}
	got := lastRecordedIOError(t, ctl)
	if !strings.HasPrefix(got, "installed config: mkdir .staging-") || !strings.HasSuffix(got, ": permission denied") {
		t.Fatalf("recorded reason %q", got)
	}
}

// The commit's "remove <snapshot dir>" remedy names the snapshot directory in
// full on the printed line; the recorded reason names no host path (the byte
// cap cuts it before the remedy, and the scrub covers it if the cap ever
// grows).
func TestRegistryFlipRecordsACommitFaultWithoutTheSnapshotDir(t *testing.T) {
	t.Setenv("AGENTHOF_TOKEN", "")
	root := writeSample(t)
	ctl := applied(t, root)
	store := installedStore(ctl)
	// The hash the flip will install already names a snapshot whose bytes do
	// not hash to it, so the commit refuses and tells the operator to remove it.
	forced := "sha256:" + strings.Repeat("ab", 32)
	snap := config.SnapshotDir(store, forced)
	if err := os.MkdirAll(snap, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snap, "stray"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	orig := hashConfigDir
	hashConfigDir = func(string) (string, error) { return forced, nil }
	t.Cleanup(func() { hashConfigDir = orig })
	var out bytes.Buffer
	if code := cmdRegistry([]string{"disable", "coder", "--config", root, "--control-log", ctl, "--as", "dana@example.com", "--groups", "platform-eng"}, &out); code != 1 {
		t.Fatalf("exit %d\n%s", code, out.String())
	}
	if !strings.Contains(out.String(), "remove "+snap+" and re-apply") {
		t.Fatalf("the printed line lost the full path:\n%s", out.String())
	}
	const wantReason = "installed config: existing snapshot sha256:abababababababababababababababababababababababababababababababab is corrupt (its bytes hash as sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991"
	if got := lastRecordedIOError(t, ctl); got != wantReason {
		t.Fatalf("recorded reason\n got %q\nwant %q", got, wantReason)
	}
}

// The install-read fault keeps the tamper verdict whole and strips only the
// path: the verdict names the hash and the snapshot's own digest, no path, so
// it must come through byte for byte.
func TestRegistryFlipKeepsTheTamperVerdictWhole(t *testing.T) {
	t.Setenv("AGENTHOF_TOKEN", "")
	root := writeSample(t)
	ctl := applied(t, root)
	before := readPointer(t, ctl)
	snap := config.SnapshotDir(installedStore(ctl), before)
	coder := filepath.Join(snap, "agents", "coder.yaml")
	data, err := os.ReadFile(coder)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(coder, append(data, []byte("# edited in place\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := config.HashDir(snap)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if code := cmdRegistry([]string{"disable", "coder", "--config", root, "--control-log", ctl, "--as", "dana@example.com", "--groups", "platform-eng"}, &out); code != 1 {
		t.Fatalf("exit %d\n%s", code, out.String())
	}
	want := "installed config " + before + ": snapshot hashes as " + got + ", not as its pointer"
	if m := lastRecordedIOError(t, ctl); m != want {
		t.Fatalf("recorded reason\n got %q\nwant %q", m, want)
	}
}

// runs prune names the control log, the run-log directory and the artifact
// directory in its faults; the printed line keeps them, the recorded reason
// none.
func TestRunsPruneRecordsAFaultWithoutHostPaths(t *testing.T) {
	t.Setenv("AGENTHOF_TOKEN", "")
	ctl := applied(t, writeSample(t))
	logDir := filepath.Join(t.TempDir(), "runs")
	artifactDir := filepath.Join(t.TempDir(), "artifacts")
	// A regular file where the run-log directory belongs: the sweep cannot read it.
	if err := os.WriteFile(logDir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	code := cmdRuns(pruneArgs(ctl, "--older-than", "1h", "--log-dir", logDir, "--artifact-dir", artifactDir), &out)
	if code != 1 {
		t.Fatalf("exit %d\n%s", code, out.String())
	}
	if !strings.Contains(out.String(), logDir) {
		t.Fatalf("the printed line lost the full path:\n%s", out.String())
	}
	if got, want := lastRecordedIOError(t, ctl), "open runs: not a directory"; got != want {
		t.Fatalf("recorded reason\n got %q\nwant %q", got, want)
	}
}

// config adopt's recorded fault names files relative to the control root.
func TestConfigAdoptRecordsAFaultWithoutHostPaths(t *testing.T) {
	cp, _ := adoptPlane(t)
	ctl, snapFile := adoptFrom(t, cp)
	if err := os.MkdirAll(installedLock(ctl), 0o700); err != nil {
		t.Fatal(err)
	}
	code, out := adoptCode(t, ctl, snapFile)
	if code != 1 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if !strings.Contains(out, "open "+installedLock(ctl)+": is a directory") {
		t.Fatalf("the printed line lost the full error:\n%s", out)
	}
	e := controlEvents(t, ctl)
	last := e[len(e)-1]
	if last.Action != "adopted" || last.Outcome != "error" || last.Reason == nil || last.Reason.Code != control.CodeIOError {
		t.Fatalf("record: %+v", last)
	}
	if want := "open installed.lock: is a directory"; last.Reason.Message != want {
		t.Fatalf("recorded reason\n got %q\nwant %q", last.Reason.Message, want)
	}
}

// The anchor record for a proof that could not be written beside its run
// names the sidecar relative to the run-log directory, not the host.
func TestAuditAnchorRunRecordsAProofFaultWithoutTheLogDir(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root: directory modes are not enforced")
	}
	f := newRunsFixture(t)
	useRunsBackend(t)
	// A run-log directory the proof cannot be created in: the write error names
	// the directory.
	// The anchoring lock already exists, so taking it needs no write to the
	// directory.
	if err := os.WriteFile(sidecar.LockPath(f.logDir), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(f.logDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(f.logDir, 0o700) })
	code, out, _ := anchorCmd(f.args("--run", f.id))
	if code != 1 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if !strings.Contains(out, f.logDir) {
		t.Fatalf("the printed line lost the full path:\n%s", out)
	}
	d := lastControl(t, f.ctl)
	if d.Reason == nil || d.Reason.Code != control.CodeIOError {
		t.Fatalf("record %+v", d)
	}
	if m := d.Reason.Message; !strings.HasPrefix(m, "open "+f.id+".anchor.tmp-") || !strings.HasSuffix(m, ": permission denied") {
		t.Fatalf("recorded reason %q", m)
	}
}

// relativeConfig makes a sample configuration whose agent file cannot be read,
// under a RELATIVE path from a fresh working directory, and returns that path.
// A relative --config is named as given in the errors, so only the bound root
// can strip it.
func relativeConfig(t *testing.T) string {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("running as root: a mode-0 file is readable")
	}
	cwd := t.TempDir()
	t.Chdir(cwd)
	rel := filepath.Join("ops-layout", "team-x", "cfg")
	src := writeSample(t)
	if err := os.MkdirAll(filepath.Dir(rel), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.CopyFS(rel, os.DirFS(src)); err != nil {
		t.Fatal(err)
	}
	agent := filepath.Join(rel, "agents", "coder.yaml")
	if err := os.Chmod(agent, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(cwd, agent), 0o600) })
	return rel
}

// An apply whose RELATIVE --config cannot be read records the file relative to
// that directory; the printed line keeps the path as given.
func TestApplyRecordsARelativeConfigFaultWithoutTheConfigDir(t *testing.T) {
	t.Setenv("AGENTHOF_TOKEN", "")
	rel := relativeConfig(t)
	ctl := filepath.Join(t.TempDir(), "control.jsonl")
	var out bytes.Buffer
	args := []string{"--config", rel, "--control-log", ctl, "--as", "dana@example.com", "--groups", "platform-eng"}
	if code := cmdApply(args, &out); code != 1 {
		t.Fatalf("exit %d\n%s", code, out.String())
	}
	if !strings.Contains(out.String(), filepath.Join(rel, "agents", "coder.yaml")) {
		t.Fatalf("the printed line lost the path as given:\n%s", out.String())
	}
	if got, want := lastRecordedIOError(t, ctl), "agents/coder.yaml: open agents/coder.yaml: permission denied"; got != want {
		t.Fatalf("recorded reason\n got %q\nwant %q", got, want)
	}
}

// The kill switch's bootstrap-era load of a RELATIVE --config records likewise.
func TestRegistryFlipRecordsARelativeConfigFaultWithoutTheConfigDir(t *testing.T) {
	t.Setenv("AGENTHOF_TOKEN", "")
	rel := relativeConfig(t)
	ctl := filepath.Join(t.TempDir(), "control.jsonl")
	var out bytes.Buffer
	if code := cmdRegistry([]string{"disable", "coder", "--config", rel, "--control-log", ctl, "--groups", "platform-eng"}, &out); code != 1 {
		t.Fatalf("exit %d\n%s", code, out.String())
	}
	if !strings.Contains(out.String(), filepath.Join(rel, "agents", "coder.yaml")) {
		t.Fatalf("the printed line lost the path as given:\n%s", out.String())
	}
	if got, want := lastRecordedIOError(t, ctl), "agents/coder.yaml: open agents/coder.yaml: permission denied"; got != want {
		t.Fatalf("recorded reason\n got %q\nwant %q", got, want)
	}
}
