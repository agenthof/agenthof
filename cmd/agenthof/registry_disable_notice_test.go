package main

import (
	"bytes"
	"strings"
	"testing"
)

const pausedNoticeMarker = "paused"

// TestRegistryDisable_PrintsPausedWorkflows: the kill switch names the
// workflows the disable just paused, against an installed snapshot and on the
// nothing-installed bootstrap path alike; the exit code is unchanged.
func TestRegistryDisable_PrintsPausedWorkflows(t *testing.T) {
	t.Setenv("AGENTHOF_TOKEN", "")
	check := func(t *testing.T, root, ctl string) {
		t.Helper()
		var out bytes.Buffer
		code := cmdRegistry([]string{"disable", "coder", "--config", root,
			"--control-log", ctl, "--as", "dana@example.com", "--groups", "platform-eng"}, &out)
		if code != 0 {
			t.Fatalf("disable: exit %d\n%s", code, out.String())
		}
		s := out.String()
		for _, want := range []string{"agent coder disabled", "fix-bug", "registry enable coder", "control head: seq="} {
			if !strings.Contains(s, want) {
				t.Fatalf("output missing %q:\n%s", want, s)
			}
		}
		if !strings.Contains(s, pausedNoticeMarker) {
			t.Fatalf("no paused-workflows notice:\n%s", s)
		}
	}
	t.Run("installed", func(t *testing.T) {
		root := writeSample(t)
		ctl, _ := bootstrapped(t, root)
		check(t, root, ctl)
	})
	t.Run("nothing installed", func(t *testing.T) {
		root := writeSample(t)
		check(t, root, t.TempDir()+"/control.jsonl")
	})
}

// TestRegistryEnable_PrintsNoNotice: only a disable prints the notice.
func TestRegistryEnable_PrintsNoNotice(t *testing.T) {
	t.Setenv("AGENTHOF_TOKEN", "")
	root := writeSample(t)
	ctl, _ := bootstrapped(t, root)
	var out bytes.Buffer
	if code := cmdRegistry([]string{"enable", "coder", "--config", root,
		"--control-log", ctl, "--groups", "platform-eng"}, &out); code != 0 {
		t.Fatalf("enable: exit %d\n%s", code, out.String())
	}
	if strings.Contains(out.String(), pausedNoticeMarker) || strings.Contains(out.String(), "fix-bug") {
		t.Fatalf("enable must print no paused-workflows notice:\n%s", out.String())
	}
}

// TestRegistryDisable_UnreferencedAgentPrintsNoNotice: an agent no workflow
// references pauses nothing, so the disable is silent about workflows.
func TestRegistryDisable_UnreferencedAgentPrintsNoNotice(t *testing.T) {
	t.Setenv("AGENTHOF_TOKEN", "")
	root := writeSample(t)
	writeFileIn(t, root, "agents/loner.yaml", "name: loner\nmodel: fast\ninstruction: idle\noutput: note\nendpoint: http://127.0.0.1:1\n")
	ctl, _ := bootstrapped(t, root)
	var out bytes.Buffer
	if code := cmdRegistry([]string{"disable", "loner", "--config", root,
		"--control-log", ctl, "--groups", "platform-eng"}, &out); code != 0 {
		t.Fatalf("disable: exit %d\n%s", code, out.String())
	}
	if !strings.Contains(out.String(), "agent loner disabled") || strings.Contains(out.String(), pausedNoticeMarker) {
		t.Fatalf("an unreferenced agent must print no paused notice:\n%s", out.String())
	}
}
