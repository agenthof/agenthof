package main

import (
	"bytes"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/agenthof/agenthof/internal/apiclient"
	"github.com/agenthof/agenthof/internal/config"
	"github.com/agenthof/agenthof/internal/control"
	"github.com/agenthof/agenthof/internal/identity"
	"github.com/agenthof/agenthof/internal/obs"
	"github.com/agenthof/agenthof/internal/serve"
)

// A serve-hosted apply prints to io.Discard, so an I/O fault's full cause
// must reach the operator's log while the recorded reason is path-free.
func TestServeApplyIOFaultLogsTheFullCause(t *testing.T) {
	t.Setenv("AGENTHOF_TOKEN", "")
	h, ctl, logs := newConfigHost(t, true)
	// A directory where the writer lock file belongs: the lock cannot be opened.
	if err := os.MkdirAll(installedLock(ctl), 0o700); err != nil {
		t.Fatal(err)
	}
	res := h.Apply(apiInvoker, sampleBundle(t), apiclient.Precondition{ExpectNone: true}, apiVia())
	if res.Status != apiclient.ApplyError {
		t.Fatalf("status %q, want error: %+v", res.Status, res)
	}
	if !strings.Contains(logs.String(), installedLock(ctl)) {
		t.Fatalf("the operator log lost the full cause:\n%s", logs.String())
	}
	ev := controlEvents(t, ctl)
	if len(ev) != 1 || ev[0].Reason == nil || ev[0].Reason.Code != control.CodeIOError {
		t.Fatalf("recorded %+v", ev)
	}
	// The recorded reason is path-free: the operator's log above holds the
	// full cause, the ledger names the file relative to the control root.
	if want := "open installed.lock: is a directory"; ev[0].Reason.Message != want {
		t.Fatalf("recorded reason\n got %q\nwant %q", ev[0].Reason.Message, want)
	}
}

// unreadableStage stages the bundle, then makes one staged file unreadable:
// the load error names the staging copy by its absolute path.
type unreadableStage struct{ bundleSource }

func (u unreadableStage) Stage(store string) (string, error) {
	temp, err := u.bundleSource.Stage(store)
	if err != nil {
		return "", err
	}
	if err := os.Chmod(filepath.Join(temp, "agents", "coder.yaml"), 0); err != nil {
		return "", err
	}
	return temp, nil
}

func (u unreadableStage) verifyStaged() bool { return false }

// The wire Errors[] list is path-free; the operator's log keeps the full error.
func TestServeApplyWireErrorsAreScrubbedAndLogged(t *testing.T) {
	t.Setenv("AGENTHOF_TOKEN", "")
	if os.Geteuid() == 0 {
		t.Skip("root reads a mode-0 file")
	}
	h, ctl, logs := newConfigHost(t, true)
	bundle := sampleBundle(t)
	if _, ok := bundle["agents/coder.yaml"]; !ok {
		t.Fatalf("sample bundle lacks the agent file: %v", bundle)
	}
	want, err := config.HashFiles(bundle)
	if err != nil {
		t.Fatal(err)
	}
	// The unreadable copy cannot be hashed; the seam stands in for a hash the
	// copy yields, so the load error is judged a rejection.
	orig := hashConfigDir
	hashConfigDir = func(string) (string, error) { return want, nil }
	t.Cleanup(func() { hashConfigDir = orig })

	res := applyResult(h.runApply(applyRequest{
		ControlLog: ctl, Invoker: apiInvoker, Source: unreadableStage{bundleSource(bundle)},
		AllowBootstrap: true, Origin: apiVia(),
	}))
	if res.Status != apiclient.ApplyRejected || len(res.Errors) == 0 {
		t.Fatalf("want rejected with errors: %+v", res)
	}
	store := installedStore(ctl)
	if want := []string{"agents/coder.yaml: open agents/coder.yaml: permission denied"}; !slices.Equal(res.Errors, want) {
		t.Fatalf("wire errors\n got %q\nwant %q", res.Errors, want)
	}
	if !strings.Contains(logs.String(), store) {
		t.Fatalf("the operator log lost the full error:\n%s", logs.String())
	}
	// The recorded reason of the rejection names the staged file relative to
	// the staging copy, never the copy itself.
	ev := controlEvents(t, ctl)
	last := ev[len(ev)-1]
	if last.Outcome != "rejected" || last.Reason == nil {
		t.Fatalf("recorded %+v", last)
	}
	if strings.Contains(last.Reason.Message, ".staging-") || strings.Contains(last.Reason.Message, store) {
		t.Fatalf("the recorded reason names the staging copy: %q", last.Reason.Message)
	}
	if want := "agents/coder.yaml: open agents/coder.yaml: permission denied"; last.Reason.Message != want {
		t.Fatalf("recorded reason\n got %q\nwant %q", last.Reason.Message, want)
	}
}

// Prepare's verify-refusal operator log line keeps the full path while the
// refusal the run records is scrubbed.
func TestRunHostPrepareVerifyRefusalLogsTheFullCause(t *testing.T) {
	t.Setenv("AGENTHOF_TOKEN", "")
	ctl, _, _ := pinnedRoot(t)
	other := strings.Repeat("f", 32)
	if err := os.WriteFile(verifyFloorPath(ctl), []byte(other+" 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var logbuf bytes.Buffer
	h := &runHost{controlLog: ctl, logDir: t.TempDir(), artifactDir: t.TempDir(), logger: obs.New(&logbuf, slog.LevelDebug, obs.FormatText)}
	_, err := h.Prepare(identity.Invoker{}, "")
	var nv *serve.ConfigNotVerifiedError
	if !errors.As(err, &nv) {
		t.Fatalf("got %v", err)
	}
	// The installed ledger's id is random per run: pin the fixed prefix and
	// suffix, which together leave no room for a path.
	const prefix = "configuration not verified: foreign ledger: install is of ledger "
	suffix := "; this root last verified ledger " + other + " (version 1); remove verify.floor to accept the new ledger"
	if !strings.HasPrefix(nv.Reason, prefix) || !strings.HasSuffix(nv.Reason, suffix) {
		t.Fatalf("recorded reason %q", nv.Reason)
	}
	if id := strings.TrimSuffix(strings.TrimPrefix(nv.Reason, prefix), suffix); len(id) != 32 || strings.ContainsAny(id, "/ ") {
		t.Fatalf("the ledger id %q is not a bare 32-hex id", id)
	}
	if !strings.Contains(logbuf.String(), verifyFloorPath(ctl)) {
		t.Fatalf("the operator log lost the full path:\n%s", logbuf.String())
	}
}
