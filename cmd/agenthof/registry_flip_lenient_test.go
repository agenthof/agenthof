package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agenthof/agenthof/internal/config"
	"github.com/agenthof/agenthof/internal/control"
)

// The two constructs the strict admission loader (CheckPlainKeys) rejects but
// the lenient installed read (checkDecodeKeys) accepts: a second YAML document,
// and a null list element. A snapshot an older binary admitted can hold either;
// re-reading it under a stricter binary must not fail on them.
const flipStraySecondDoc = "\n---\nstray_from_an_older_binary: true\n"

// A role with a null element in its allowed_groups list. Strict load refuses
// the null element; the lenient decode keeps the first-document role.
const flipStrayNullElementRole = "name: software-engineer\nworkflows: [fix-bug]\nallowed_groups:\n  - \"*\"\n  -\n"

// commitStrayedBundle installs `bundle` as the snapshot and vouches the new
// pointer on the ledger, as a pre-upgrade snapshot would hold it. It asserts
// the strict admission loader rejects the installed bytes, so a passing
// kill-switch test proves leniency rather than passing vacuously.
func commitStrayedBundle(t *testing.T, ctl string, bundle map[string][]byte) {
	t.Helper()
	store := installedStore(ctl)
	hash, err := config.HashFiles(bundle)
	if err != nil {
		t.Fatal(err)
	}
	temp, err := config.StageFiles(store, bundle)
	if err != nil {
		t.Fatal(err)
	}
	if err := config.CommitSnapshot(store, temp, hash); err != nil {
		t.Fatal(err)
	}
	// Non-vacuity: the strict admission loader must reject the installed bytes
	// just planted, or the kill-switch assertion proves nothing about leniency.
	if _, errs := config.LoadDir(config.SnapshotDir(store, hash)); len(errs) == 0 {
		t.Fatal("test premise: strict LoadDir must reject the planted installed stray")
	}
	// Vouch the new pointer with the applier's own recorded invoker, so the
	// flip's on-record check passes and only the strict-vs-lenient load is
	// under test.
	evs := controlEvents(t, ctl)
	if _, err := control.Append(ctl, control.Event{
		Action:     "apply",
		Outcome:    "success",
		Invoker:    evs[len(evs)-1].Invoker,
		Witness:    control.CaptureWitness(),
		ConfigHash: hash,
	}); err != nil {
		t.Fatal(err)
	}
}

// plantAppendStray re-commits the installed snapshot with `appends` appended to
// the named bundle files.
func plantAppendStray(t *testing.T, ctl string, appends map[string]string) {
	t.Helper()
	bundle, err := config.SnapshotBundle(installedStore(ctl), readPointer(t, ctl))
	if err != nil {
		t.Fatal(err)
	}
	for rel, suffix := range appends {
		cur, ok := bundle[rel]
		if !ok {
			t.Fatalf("bundle has no %s to stray", rel)
		}
		bundle[rel] = append(append([]byte{}, cur...), []byte(suffix)...)
	}
	commitStrayedBundle(t, ctl, bundle)
}

// plantReplaceStray re-commits the installed snapshot with the named bundle
// files replaced wholesale — for a stray that cannot be expressed as a suffix.
func plantReplaceStray(t *testing.T, ctl string, replace map[string]string) {
	t.Helper()
	bundle, err := config.SnapshotBundle(installedStore(ctl), readPointer(t, ctl))
	if err != nil {
		t.Fatal(err)
	}
	for rel, content := range replace {
		if _, ok := bundle[rel]; !ok {
			t.Fatalf("bundle has no %s to replace", rel)
		}
		bundle[rel] = []byte(content)
	}
	commitStrayedBundle(t, ctl, bundle)
}

func coderEnabledInInstalled(t *testing.T, ctl string) bool {
	t.Helper()
	bundle, err := config.SnapshotBundle(installedStore(ctl), readPointer(t, ctl))
	if err != nil {
		t.Fatal(err)
	}
	b, ok := bundle["agents/coder.yaml"]
	if !ok {
		t.Fatal("installed snapshot has no agents/coder.yaml")
	}
	return !strings.Contains(string(b), "enabled: false")
}

func assertNoStagingResidue(t *testing.T, ctl string) {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(installedStore(ctl), ".staging-*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) > 0 {
		t.Fatalf("staging residue left behind: %v", matches)
	}
}

func bootstrapInstalled(t *testing.T, root, controlPath string) {
	t.Helper()
	var out bytes.Buffer
	if code := cmdApply([]string{"--config", root, "--control-log", controlPath, "--as", "dana@example.com", "--groups", "platform-eng"}, &out); code != 0 {
		t.Fatalf("bootstrap apply: %d\n%s", code, out.String())
	}
}

// assertFlipSucceeds runs the kill switch and checks the installed state
// really changed, the strayed file survived, the success is recorded, and no
// staging residue is left.
func assertFlipSucceeds(t *testing.T, root, controlPath, action, strayFile string) {
	t.Helper()
	var out bytes.Buffer
	code := cmdRegistry([]string{action, "coder", "--config", root, "--control-log", controlPath, "--as", "dana@example.com", "--groups", "platform-eng"}, &out)
	if code != 0 {
		t.Fatalf("%s coder must succeed despite the stray in %s: exit %d\n%s", action, strayFile, code, out.String())
	}
	wantState := "disabled"
	if action == "enable" {
		wantState = "enabled"
	}
	if !strings.Contains(out.String(), "agent coder "+wantState) {
		t.Fatalf("output missing confirmation: %s", out.String())
	}
	if got := coderEnabledInInstalled(t, controlPath); got != (action == "enable") {
		t.Fatalf("installed coder enabled=%v, want %v", got, action == "enable")
	}
	evs := controlEvents(t, controlPath)
	last := evs[len(evs)-1]
	if last.Action != action || last.Outcome != "success" || last.Agent != "coder" {
		t.Fatalf("last control event = %+v, want success %s coder", last, action)
	}
	assertNoStagingResidue(t, controlPath)
}

func mustBundle(t *testing.T, ctl, rel string) []byte {
	t.Helper()
	bundle, err := config.SnapshotBundle(installedStore(ctl), readPointer(t, ctl))
	if err != nil {
		t.Fatal(err)
	}
	return bundle[rel]
}

// TestRegistryFlipLenientLoadIgnoresStrayInUnrelatedFile: the kill switch is a
// break-glass override of the already-verified installed snapshot, so a stray
// in a file OTHER than the target's — a construct the strict admission loader
// now rejects but an older binary admitted — must not lock it out. The strict
// load belongs only to admission (apply); every post-install read of the
// verified snapshot is lenient, and the kill switch had been the straggler.
// Covers a second-document stray across each non-target file kind, for disable
// and enable.
func TestRegistryFlipLenientLoadIgnoresStrayInUnrelatedFile(t *testing.T) {
	for _, strayFile := range []string{"agents/planner.yaml", "workflows/fix-bug.yaml", "roles/se.yaml", "gateway.yaml"} {
		for _, action := range []string{"disable", "enable"} {
			t.Run(action+"/"+strayFile, func(t *testing.T) {
				t.Setenv("AGENTHOF_TOKEN", "")
				root := writeSample(t)
				controlPath := filepath.Join(t.TempDir(), "control.jsonl")
				bootstrapInstalled(t, root, controlPath)
				// enable must flip a currently-disabled agent: disable coder
				// cleanly first (clean snapshot), then plant the stray.
				if action == "enable" {
					var out bytes.Buffer
					if code := cmdRegistry([]string{"disable", "coder", "--config", root, "--control-log", controlPath, "--as", "dana@example.com", "--groups", "platform-eng"}, &out); code != 0 {
						t.Fatalf("pre-disable: %d\n%s", code, out.String())
					}
				}
				plantAppendStray(t, controlPath, map[string]string{strayFile: flipStraySecondDoc})
				assertFlipSucceeds(t, root, controlPath, action, strayFile)
				// The strayed file survived the flip's load+re-commit untouched.
				if !strings.Contains(string(mustBundle(t, controlPath, strayFile)), "stray_from_an_older_binary") {
					t.Fatalf("stray in %s was dropped by the flip; a copy must preserve every file", strayFile)
				}
			})
		}
	}
}

// TestRegistryFlipLenientLoadIgnoresNullElementStray exercises the OTHER
// forgiven construct — a null list element — in a non-target file, so the
// matrix is not limited to the second-document case the comments also name.
func TestRegistryFlipLenientLoadIgnoresNullElementStray(t *testing.T) {
	t.Setenv("AGENTHOF_TOKEN", "")
	root := writeSample(t)
	controlPath := filepath.Join(t.TempDir(), "control.jsonl")
	bootstrapInstalled(t, root, controlPath)
	plantReplaceStray(t, controlPath, map[string]string{"roles/se.yaml": flipStrayNullElementRole})
	assertFlipSucceeds(t, root, controlPath, "disable", "roles/se.yaml")
}

// TestRegistryFlipStrayInTargetFileStillRefused guards the deliberate other
// half of the rule: SetEnabled runs CheckPlainKeys on the TARGET agent's own
// file, because its decode/re-encode would silently drop a null element or a
// second document. Making the snapshot LOAD lenient must not loosen that — a
// stray in the target's own file is still refused, recorded io_error, with the
// agent untouched. The recorded reason must name the file relatively, never
// leaking the host staging path.
func TestRegistryFlipStrayInTargetFileStillRefused(t *testing.T) {
	t.Setenv("AGENTHOF_TOKEN", "")
	root := writeSample(t)
	controlPath := filepath.Join(t.TempDir(), "control.jsonl")
	bootstrapInstalled(t, root, controlPath)
	plantAppendStray(t, controlPath, map[string]string{"agents/coder.yaml": flipStraySecondDoc})

	var out bytes.Buffer
	code := cmdRegistry([]string{"disable", "coder", "--config", root, "--control-log", controlPath, "--as", "dana@example.com", "--groups", "platform-eng"}, &out)
	if code == 0 {
		t.Fatalf("disable must be refused when the target's own file is unsafe to re-marshal:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "agents/coder.yaml") || strings.Contains(out.String(), ".staging-") {
		t.Fatalf("refusal must name the file relatively, not by host staging path:\n%s", out.String())
	}
	data, err := os.ReadFile(controlPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"io_error"`) || !strings.Contains(string(data), `"action":"disable"`) {
		t.Fatalf("want an io_error disable recorded:\n%s", data)
	}
	if !strings.Contains(string(data), "agents/coder.yaml") || strings.Contains(string(data), ".staging-") {
		t.Fatalf("recorded reason must name the file relatively, not leak the host staging path:\n%s", data)
	}
	if !coderEnabledInInstalled(t, controlPath) {
		t.Fatal("a refused flip must leave the installed agent untouched")
	}
	assertNoStagingResidue(t, controlPath)
}
