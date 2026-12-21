package main

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agenthof/agenthof/internal/apiclient"
	"github.com/agenthof/agenthof/internal/config"
)

// ptrBool is a local helper for AgentDef.Enabled (*bool).
func ptrBool(b bool) *bool { return &b }

// TestKillSwitchRevertsDetection pins the detection in both directions and the
// three non-reverts, straight against the helper so the referenced-agent build
// rules (which forbid applying a source that disables an agent a workflow uses)
// do not get in the way of the comparison itself.
func TestKillSwitchRevertsDetection(t *testing.T) {
	root := writeSample(t)
	ctl := applied(t, root)
	store := installedStore(ctl)
	base, hash, installed, errs := config.LoadInstalled(store)
	if !installed || len(errs) > 0 {
		t.Fatalf("baseline: installed=%v errs=%v", installed, errs)
	}
	// writeSample installs planner + coder, both enabled (no enabled field).
	withEnabled := func(name string, enabled bool) config.Config {
		out := config.Config{Agents: make([]config.AgentDef, len(base.Agents))}
		copy(out.Agents, base.Agents)
		for i := range out.Agents {
			if out.Agents[i].Name == name {
				out.Agents[i].Enabled = ptrBool(enabled)
			}
		}
		return out
	}

	t.Run("source disables an enabled agent (the other direction)", func(t *testing.T) {
		// Baseline coder is enabled; a source that disables it is a flip the
		// apply would overwrite. The disabled→enabled direction is covered
		// end-to-end by TestApplyThenKillSwitchThenApplyReasserts.
		changes, compared := killSwitchReverts(store, hash, withEnabled("coder", false))
		if !compared || len(changes) != 1 {
			t.Fatalf("want 1 change, compared; got compared=%v changes=%v", compared, changes)
		}
		if c := changes[0]; c.Agent != "coder" || c.WasEnabled != true || c.NowEnabled != false {
			t.Fatalf("change: %+v", c)
		}
	})

	t.Run("no divergence when source matches installed", func(t *testing.T) {
		changes, compared := killSwitchReverts(store, hash, base)
		if !compared || len(changes) != 0 {
			t.Fatalf("want 0 changes, compared; got compared=%v changes=%v", compared, changes)
		}
	})

	t.Run("agent only in source is not a revert", func(t *testing.T) {
		src := config.Config{Agents: append([]config.AgentDef{{Name: "ghost", Enabled: ptrBool(false)}}, base.Agents...)}
		changes, compared := killSwitchReverts(store, hash, src)
		if !compared || len(changes) != 0 {
			t.Fatalf("new agent must not warn; compared=%v changes=%v", compared, changes)
		}
	})

	t.Run("agent only in baseline is not a revert", func(t *testing.T) {
		// A source missing one of the baseline's agents: the removed agent is
		// gone, not flipped — no warning.
		var src config.Config
		for _, a := range base.Agents {
			if a.Name != "coder" {
				src.Agents = append(src.Agents, a)
			}
		}
		changes, compared := killSwitchReverts(store, hash, src)
		if !compared || len(changes) != 0 {
			t.Fatalf("removed agent must not warn; compared=%v changes=%v", compared, changes)
		}
	})

	t.Run("unreadable baseline yields no comparison", func(t *testing.T) {
		_, compared := killSwitchReverts(store, "sha256:"+strings.Repeat("0", 64), base)
		if compared {
			t.Fatalf("a baseline that cannot be read must report compared=false")
		}
	})
}

// TestApplyNoKillSwitchWarningWhenNothingOverwritten covers the two quiet
// paths: a bootstrap apply (no baseline) and a re-apply of the unchanged
// directory (installed == source) must print no warning.
func TestApplyNoKillSwitchWarningWhenNothingOverwritten(t *testing.T) {
	root := writeSample(t)
	controlLog := filepath.Join(root, "control.jsonl")

	var out bytes.Buffer
	if code := cmdApply([]string{"--config", root, "--control-log", controlLog, "--groups", "platform-eng"}, &out); code != 0 {
		t.Fatalf("bootstrap apply: %d\n%s", code, out.String())
	}
	if strings.Contains(out.String(), "apply WARNING") {
		t.Fatalf("bootstrap apply must not warn:\n%s", out.String())
	}

	out.Reset()
	if code := cmdApply([]string{"--config", root, "--control-log", controlLog, "--groups", "platform-eng"}, &out); code != 0 {
		t.Fatalf("re-apply: %d\n%s", code, out.String())
	}
	if strings.Contains(out.String(), "apply WARNING") {
		t.Fatalf("an unchanged re-apply must not warn:\n%s", out.String())
	}
}

// TestApplyResultCarriesKillSwitchReverts pins the wire mapping both ways and
// that an empty advisory is omitted from the JSON.
func TestApplyResultCarriesKillSwitchReverts(t *testing.T) {
	o := applyOutcome{
		Kind:      applyInstalled,
		Installed: true,
		KillSwitchReverts: []enabledChange{
			{Agent: "coder", WasEnabled: false, NowEnabled: true},
		},
	}
	res := applyResult(o)
	if len(res.KillSwitchReverts) != 1 {
		t.Fatalf("mapping dropped the advisory: %+v", res)
	}
	if c := res.KillSwitchReverts[0]; c.Agent != "coder" || c.InstalledEnabled != false || c.SourceEnabled != true {
		t.Fatalf("mapped wrong: %+v", c)
	}

	b, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"kill_switch_reverts"`) {
		t.Fatalf("field missing from the wire: %s", b)
	}
	var back apiclient.ApplyResult
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if len(back.KillSwitchReverts) != 1 || back.KillSwitchReverts[0].Agent != "coder" {
		t.Fatalf("round-trip lost the advisory: %+v", back)
	}

	// An empty advisory is omitted entirely (omitempty).
	empty, err := json.Marshal(applyResult(applyOutcome{Kind: applyInstalled, Installed: true}))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(empty), "kill_switch_reverts") {
		t.Fatalf("empty advisory must be omitted: %s", empty)
	}
}

// TestPrintApplyResultRendersKillSwitchWarning proves an apply over --server
// warns in exactly the words the local apply uses — the shared renderer.
func TestPrintApplyResultRendersKillSwitchWarning(t *testing.T) {
	res := apiclient.ApplyResult{
		Status:     apiclient.ApplyInstalled,
		ConfigHash: "sha256:" + strings.Repeat("a", 64),
		Agents:     2, Workflows: 1, Roles: 2,
		KillSwitchReverts: []apiclient.ApplyEnabledChange{
			{Agent: "coder", InstalledEnabled: false, SourceEnabled: true},
		},
	}
	var out bytes.Buffer
	if code := printApplyResult(res, apiclient.Precondition{}, "", &out); code != 0 {
		t.Fatalf("installed must exit 0: %d\n%s", code, out.String())
	}
	for _, want := range []string{"apply WARNING", "coder: was disabled, now enabled", "registry disable|enable"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("server apply must warn; missing %q:\n%s", want, out.String())
		}
	}

	// Parity: the advisory also renders on installed_not_recorded (the install
	// landed, the success append did not) — the native path prints it there
	// too, before the not-recorded line.
	out.Reset()
	nr := res
	nr.Status = apiclient.ApplyInstalledNotRecorded
	_ = printApplyResult(nr, apiclient.Precondition{}, "", &out)
	if !strings.Contains(out.String(), "apply WARNING") || !strings.Contains(out.String(), "coder: was disabled, now enabled") {
		t.Fatalf("installed_not_recorded must also warn:\n%s", out.String())
	}
	if !strings.Contains(out.String(), msgInstalledNotRecorded) {
		t.Fatalf("installed_not_recorded must still print its own line:\n%s", out.String())
	}

	// No advisory → no warning line, byte-for-byte the pre-advisory output.
	out.Reset()
	res.KillSwitchReverts = nil
	_ = printApplyResult(res, apiclient.Precondition{}, "", &out)
	if strings.Contains(out.String(), "apply WARNING") {
		t.Fatalf("no advisory must print no warning:\n%s", out.String())
	}
}
