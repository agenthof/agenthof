package investigate

import (
	"strings"
	"testing"
	"time"

	"github.com/agenthof/agenthof/internal/control"
	"github.com/agenthof/agenthof/internal/identity"
)

func TestConfigJoinAdopted(t *testing.T) {
	id := strings.Repeat("ab", 16)
	ev := joinFixture(t, control.Event{Action: "adopted", Outcome: "success", ConfigHash: "sha256:aaa", Bootstrap: true,
		Adopted: &control.Adopted{ControlLogID: id, Version: 4, InstalledAt: "2026-09-21T09:00:00Z"}})
	line := ConfigJoin(ev, "verified", "sha256:aaa", time.Now())
	want := "config sha256:aaa — adopted from control ledger " + id + " version 4 by dana@example.com (asserted) at " + ev[0].Time.Format(time.RFC3339)
	if line != want {
		t.Fatalf("line=%q\nwant=%q", line, want)
	}
}

func TestConfigJoinAdoptedWithoutPayload(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	ev := []control.DecodedEvent{{Seq: 1, Time: t0, Action: "adopted", Outcome: "success", ConfigHash: "sha256:aaa",
		Invoker: identity.Invoker{Subject: "dana@example.com", Issuer: "local", Method: "asserted"}}}
	line := ConfigJoin(ev, "verified", "sha256:aaa", t0.Add(time.Hour))
	if line != "config sha256:aaa — adopted (record carries no control-plane facts)" {
		t.Fatalf("line=%q", line)
	}
	if strings.Contains(line, "kill switch") || strings.Contains(line, "agent ") {
		t.Fatalf("never the flip form: %q", line)
	}
}

func TestConfigJoinLaterFormNamesAdoption(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	ev := []control.DecodedEvent{{Seq: 1, Time: t0, Action: "adopted", Outcome: "success", ConfigHash: "sha256:aaa"}}
	line := ConfigJoin(ev, "verified", "sha256:aaa", t0.Add(-time.Hour))
	if !strings.HasSuffix(line, "(matches a later apply, kill-switch flip, vouch or adoption)") {
		t.Fatalf("line=%q", line)
	}
}
