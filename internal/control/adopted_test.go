package control_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agenthof/agenthof/internal/control"
	"github.com/agenthof/agenthof/internal/identity"
	"github.com/agenthof/agenthof/internal/ledger"
)

var (
	adoptedHash  = "sha256:" + strings.Repeat("ab", 32)
	adoptedHashB = "sha256:" + strings.Repeat("cd", 32)
	adoptedLogID = strings.Repeat("0f", 16)
)

func adoptedEvent() control.Event {
	return control.Event{
		Action: "adopted", Outcome: "success", ConfigHash: adoptedHash,
		Adopted: &control.Adopted{ControlLogID: adoptedLogID, Version: 7, InstalledAt: "2026-12-23T10:00:00.12Z"},
		Invoker: identity.Static("dana@example.com"), Witness: control.CaptureWitness(),
	}
}

func refusal() *control.Reason {
	return &control.Reason{Code: control.CodeNotAuthorized, Message: "refused"}
}

func TestAppendAdoptedShape(t *testing.T) {
	rows := []struct {
		name   string
		mutate func(*control.Event)
		ok     bool
	}{
		{"base", func(*control.Event) {}, true},
		{"success without payload", func(e *control.Event) { e.Adopted = nil }, false},
		{"success without hash", func(e *control.Event) { e.ConfigHash = "" }, false},
		{"refused with payload", func(e *control.Event) { e.Outcome, e.Reason = "refused", refusal() }, false},
		{"refused no payload no hash", func(e *control.Event) {
			e.Outcome, e.Reason, e.Adopted, e.ConfigHash = "refused", refusal(), nil, ""
		}, true},
		{"refused no payload with hash", func(e *control.Event) { e.Outcome, e.Reason, e.Adopted = "refused", refusal(), nil }, true},
		{"error no payload with hash", func(e *control.Event) { e.Outcome, e.Reason, e.Adopted = "error", refusal(), nil }, true},
		{"error with payload", func(e *control.Event) { e.Outcome, e.Reason = "error", refusal() }, false},
		{"apply carrying payload", func(e *control.Event) { e.Action = "apply" }, false},
		{"uppercase log id", func(e *control.Event) { e.Adopted.ControlLogID = strings.ToUpper(adoptedLogID) }, false},
		{"short log id", func(e *control.Event) { e.Adopted.ControlLogID = adoptedLogID[:31] }, false},
		{"version zero", func(e *control.Event) { e.Adopted.Version = 0 }, false},
	}
	errSubs := map[string]string{
		"refused with payload":   "carries no payload",
		"apply carrying payload": `adopted payload on a "apply" record`,
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "control.jsonl")
			e := adoptedEvent()
			a := *e.Adopted
			e.Adopted = &a
			r.mutate(&e)
			_, err := control.Append(p, e)
			if !r.ok {
				if err == nil {
					t.Fatal("Append accepted a malformed adopted record")
				}
				if errSubs[r.name] != "" && !strings.Contains(err.Error(), errSubs[r.name]) {
					t.Fatalf("rejected by the wrong permit: %v, want substring %q", err, errSubs[r.name])
				}
				if _, serr := os.Stat(p); serr == nil {
					t.Fatal("a refused append created the ledger file")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if r.name != "base" {
				return
			}
			raw, _ := os.ReadFile(p)
			line := strings.TrimSpace(string(raw))
			if !strings.Contains(line, `"adopted":{"control_log_id":`) {
				t.Fatalf("wire shape: %s", line)
			}
			d, derr := control.Decode([]byte(line))
			if derr != nil {
				t.Fatal(derr)
			}
			if d.Adopted == nil || *d.Adopted != *e.Adopted {
				t.Fatalf("round trip: got %+v want %+v", d.Adopted, e.Adopted)
			}
		})
	}
}

func TestAppendAdoptedInstalledAtMustBeCanonical(t *testing.T) {
	rows := []struct {
		at string
		ok bool
	}{
		{"2026-12-23T10:00:00Z", true},
		{"2026-12-23T10:00:00.123456789Z", true},
		{"2026-12-23T10:00:00.12Z", true},
		{"2026-12-23T10:00:00.120Z", false},
		{"2026-12-23T10:00:00.000Z", false},
		{"2026-12-23T12:00:00+02:00", false},
		{"2026-12-23 10:00:00Z", false},
		{"", false},
	}
	for _, r := range rows {
		t.Run(r.at, func(t *testing.T) {
			e := adoptedEvent()
			e.Adopted.InstalledAt = r.at
			if err := control.ValidateAdopted(e.Adopted); (err == nil) != r.ok {
				t.Fatalf("ValidateAdopted(%q) = %v, want ok=%v", r.at, err, r.ok)
			}
			_, err := control.Append(filepath.Join(t.TempDir(), "control.jsonl"), e)
			if (err == nil) != r.ok {
				t.Fatalf("Append(%q) = %v, want ok=%v", r.at, err, r.ok)
			}
			if r.ok {
				if _, terr := e.Adopted.Time(); terr != nil {
					t.Fatal(terr)
				}
			}
		})
	}
	if err := control.ValidateAdopted(nil); err == nil {
		t.Fatal("ValidateAdopted(nil) must be an error")
	}
}

func TestAdoptedGenesisKeepsTheLocalLogID(t *testing.T) {
	p := filepath.Join(t.TempDir(), "control.jsonl")
	e := adoptedEvent()
	e.Bootstrap = true
	if _, err := control.Append(p, e); err != nil {
		t.Fatal(err)
	}
	recs, _, err := ledger.ReadVerify(p, ledger.Locked)
	if err != nil {
		t.Fatal(err)
	}
	id, err := control.GenesisLogID(recs)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(p)
	var genesis struct {
		LogID string `json:"log_id"`
	}
	if err := json.Unmarshal([]byte(strings.SplitN(string(raw), "\n", 2)[0]), &genesis); err != nil || genesis.LogID != id {
		t.Fatalf("local id %q must be the genesis line's log_id %q (%v)", id, genesis.LogID, err)
	}
	if !control.IsLogID(id) || id == e.Adopted.ControlLogID {
		t.Fatalf("local log id %q must be 32 hex and differ from the adopted %q", id, e.Adopted.ControlLogID)
	}
}

func TestAdoptedKeyFoldScope(t *testing.T) {
	line := func(top, nested string) string {
		return fmt.Sprintf(`{"v":"control/1","seq":1,"time":"2026-12-23T10:00:00Z","action":"adopted","outcome":"success",`+
			`"invoker":{"subject":"dana@example.com","issuer":"local","method":"asserted"},`+
			`"witness":{"os_user":"dana","hostname":"host"},"config_hash":%q,`+
			`%q:{%q:%q,"version":7,"installed_at":"2026-12-23T10:00:00Z"},"prev":""}`+"\n",
			adoptedHash, top, nested, adoptedLogID)
	}
	_, _, err := ledger.VerifyReader(strings.NewReader(line("Adopted", "control_log_id")), ledger.Start{})
	var broken *ledger.ChainBrokenError
	if !errors.As(err, &broken) {
		t.Fatalf("a top-level \"Adopted\" key must be rejected by the fold guard, got %v", err)
	}
	raw := line("adopted", "Control_Log_ID")
	if _, _, err := ledger.VerifyReader(strings.NewReader(raw), ledger.Start{}); err != nil {
		t.Fatalf("a nested non-canonical key is outside the fold guard's scope: %v", err)
	}
	d, err := control.Decode([]byte(strings.TrimSpace(raw)))
	if err != nil {
		t.Fatal(err)
	}
	if d.Adopted == nil || d.Adopted.ControlLogID != adoptedLogID {
		t.Fatalf("Decode folds nested keys case-insensitively, as for anchor/seal/grant: %+v", d.Adopted)
	}
}

func ledgerOfEvents(t *testing.T, events []control.Event) []ledger.Record {
	t.Helper()
	p := filepath.Join(t.TempDir(), "control.jsonl")
	for _, e := range events {
		if _, err := control.Append(p, e); err != nil {
			t.Fatal(err)
		}
	}
	recs, _, err := ledger.ReadVerify(p, ledger.Locked)
	if err != nil {
		t.Fatal(err)
	}
	return recs
}

// ev builds one history entry: kind is "apply", "vouch", "adopted", "enable",
// "disable", with ":boot" for Bootstrap and ":refused" for a refusal.
func ev(kind string) control.Event {
	parts := strings.Split(kind, ":")
	e := control.Event{Action: parts[0], Outcome: "success", ConfigHash: adoptedHash,
		Invoker: identity.Static("dana@example.com"), Witness: control.CaptureWitness()}
	if parts[0] == "enable" || parts[0] == "disable" {
		e.Agent = "dana-agent"
	}
	if parts[0] == "adopted" {
		e.Adopted = &control.Adopted{ControlLogID: adoptedLogID, Version: 1, InstalledAt: "2026-12-23T10:00:00Z"}
	}
	for _, m := range parts[1:] {
		switch m {
		case "boot":
			e.Bootstrap = true
		case "refused":
			e.Outcome, e.Reason, e.Adopted = "refused", refusal(), nil
		}
	}
	return e
}

func TestInstallingAcceptsAdopted(t *testing.T) {
	for _, kind := range []string{"adopted", "adopted:boot", "adopted:refused"} {
		recs := ledgerOfEvents(t, []control.Event{ev(kind)})
		d, err := control.Decode(recs[0].Raw)
		if err != nil {
			t.Fatal(err)
		}
		want := kind != "adopted:refused"
		if got := control.Installing(d); got != want {
			t.Fatalf("%s: Installing = %v, want %v", kind, got, want)
		}
		last, ok := control.LastInstalling(recs)
		if ok != want || (want && last.Action != "adopted") {
			t.Fatalf("%s: LastInstalling = %+v, %v", kind, last, ok)
		}
	}
}

func TestInAdoptedLineage(t *testing.T) {
	rows := []struct {
		hist []string
		want bool
	}{
		{nil, false},
		{[]string{"apply:boot"}, false},
		{[]string{"apply:boot", "vouch"}, false},
		{[]string{"adopted:boot"}, true},
		{[]string{"apply:boot", "adopted"}, true},
		{[]string{"adopted", "adopted"}, true},
		{[]string{"adopted", "apply"}, true},
		{[]string{"adopted", "disable", "vouch"}, true},
		{[]string{"adopted", "apply:boot"}, false},
		{[]string{"adopted", "apply:boot", "adopted"}, true},
		{[]string{"apply:boot", "adopted:refused"}, false},
		{[]string{"adopted", "enable:boot"}, true},
	}
	for _, r := range rows {
		t.Run(strings.Join(r.hist, ","), func(t *testing.T) {
			var events []control.Event
			for _, h := range r.hist {
				events = append(events, ev(h))
			}
			var recs []ledger.Record
			if len(events) > 0 {
				recs = ledgerOfEvents(t, events)
			}
			if got := control.InAdoptedLineage(recs); got != r.want {
				t.Fatalf("InAdoptedLineage = %v, want %v", got, r.want)
			}
		})
	}
}

func TestLastAdoptedIsByHash(t *testing.T) {
	mk := func(hash string, version int) control.Event {
		e := ev("adopted")
		e.ConfigHash = hash
		e.Adopted.Version = version
		return e
	}
	refused := ev("adopted:refused")
	recs := ledgerOfEvents(t, []control.Event{mk(adoptedHash, 3), mk(adoptedHashB, 4), mk(adoptedHash, 6), refused})
	for _, c := range []struct {
		hash    string
		version int
		ok      bool
	}{{adoptedHash, 6, true}, {adoptedHashB, 4, true}, {"sha256:" + strings.Repeat("ee", 32), 0, false}} {
		d, ok := control.LastAdopted(recs, c.hash)
		if ok != c.ok || (ok && d.Adopted.Version != c.version) {
			t.Fatalf("LastAdopted(%s) = %+v, %v; want version %d ok %v", c.hash, d.Adopted, ok, c.version, c.ok)
		}
	}
}

func adoptedWire(seq int, withPayload bool) ledger.Record {
	payload := ""
	if withPayload {
		payload = fmt.Sprintf(`"adopted":{"control_log_id":%q,"version":%d,"installed_at":"2026-12-23T10:00:00Z"},`, adoptedLogID, seq)
	}
	return ledger.Record{Raw: []byte(fmt.Sprintf(
		`{"v":"control/1","seq":%d,"time":"2026-12-23T10:00:00Z","action":"adopted","outcome":"success",`+
			`"invoker":{"subject":"dana@example.com","issuer":"local","method":"asserted"},`+
			`"witness":{"os_user":"dana","hostname":"host"},"config_hash":%q,%s"prev":""}`, seq, adoptedHash, payload))}
}

// A newer record with no payload is found, not skipped for an older valid one,
// so the caller refuses it.
func TestLastAdoptedFindsANilPayloadRecord(t *testing.T) {
	recs := []ledger.Record{adoptedWire(1, true), adoptedWire(2, false)}
	d, ok := control.LastAdopted(recs, adoptedHash)
	if !ok || d.Seq != 2 || d.Adopted != nil {
		t.Fatalf("LastAdopted = seq %d adopted %+v ok %v; want the newer record with a nil payload", d.Seq, d.Adopted, ok)
	}
}

func TestInAdoptedLineageSkipsUndecodableRecords(t *testing.T) {
	recs := []ledger.Record{adoptedWire(1, true), {Raw: []byte("not json")}}
	if !control.InAdoptedLineage(recs) {
		t.Fatal("an undecodable record must be skipped, leaving the lineage as it was")
	}
}
