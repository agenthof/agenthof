package control_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agenthof/agenthof/internal/control"
	"github.com/agenthof/agenthof/internal/identity"
	"github.com/agenthof/agenthof/internal/ledger"
)

func grantEvent(action string, g *control.GrantChange) control.Event {
	return control.Event{Action: action, Agent: "dana-agent", Outcome: "success", Grant: g,
		Invoker: identity.Static("dana@example.com"), Witness: control.CaptureWitness()}
}

func toolChange() *control.GrantChange {
	return &control.GrantChange{Kind: "tool", Resource: "drive", Tools: []string{"search", "read"}, Mode: "read-only", Widened: true}
}

func renderOne(t *testing.T, p string) string {
	t.Helper()
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return control.Render([]ledger.Record{{Raw: []byte(strings.TrimSpace(string(raw)))}}, ledger.Head{Count: 1}, nil)
}

func TestGrantRevokeRoundTripAndRender(t *testing.T) {
	for _, action := range []string{"grant", "revoke"} {
		t.Run(action, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "control.jsonl")
			if _, err := control.Append(p, grantEvent(action, toolChange())); err != nil {
				t.Fatal(err)
			}
			raw, _ := os.ReadFile(p)
			line := strings.TrimSpace(string(raw))
			d, err := control.Decode([]byte(line))
			if err != nil {
				t.Fatal(err)
			}
			g := d.Grant
			if g == nil || g.Kind != "tool" || g.Resource != "drive" || len(g.Tools) != 2 || g.Mode != "read-only" || !g.Widened || d.Action != action {
				t.Fatalf("payload did not round-trip: %+v", g)
			}
			if strings.Contains(line, "config_hash") {
				t.Fatalf("no config_hash expected: %s", line)
			}
			if control.Installing(d) {
				t.Fatal("a " + action + " installs nothing")
			}
			out := renderOne(t, p)
			want := "granted to"
			if action == "revoke" {
				want = "revoked from"
			}
			if !strings.Contains(out, "search,read on drive (read-only) "+want+" agent dana-agent") {
				t.Fatalf("render:\n%s", out)
			}
		})
	}
}

func TestGrantScalarRender(t *testing.T) {
	p := filepath.Join(t.TempDir(), "control.jsonl")
	g := &control.GrantChange{Kind: "model", From: "old-m", To: "new-m", Widened: true}
	if _, err := control.Append(p, grantEvent("grant", g)); err != nil {
		t.Fatal(err)
	}
	if out := renderOne(t, p); !strings.Contains(out, "model old-m -> new-m granted to agent dana-agent") {
		t.Fatalf("render:\n%s", out)
	}
}

func TestGrantAcceptDigestRoundTrips(t *testing.T) {
	p := filepath.Join(t.TempDir(), "control.jsonl")
	c := toolChange()
	c.AcceptSHA256 = enrollDigest
	if _, err := control.Append(p, grantEvent("grant", c)); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(p)
	d, err := control.Decode([]byte(strings.TrimSpace(string(raw))))
	if err != nil || d.Grant == nil || d.Grant.AcceptSHA256 != enrollDigest {
		t.Fatalf("digest did not round-trip: %+v %v", d.Grant, err)
	}
	c.AcceptSHA256 = strings.Repeat("x", control.MaxEnrollRequestedLen+1)
	if _, err := control.Append(filepath.Join(t.TempDir(), "control.jsonl"), grantEvent("grant", c)); err == nil {
		t.Fatal("an over-long digest must be rejected")
	}
}

func TestGrantShapeRejects(t *testing.T) {
	long := strings.Repeat("x", control.MaxEnrollRequestedLen+1)
	cases := map[string]func(*control.Event){
		"config_hash":  func(e *control.Event) { e.ConfigHash = enrollDigest },
		"bad kind":     func(e *control.Event) { e.Grant.Kind = "other" },
		"long tool":    func(e *control.Event) { e.Grant.Tools = []string{long} },
		"too many":     func(e *control.Event) { e.Grant.Tools = make([]string, control.MaxEnrollRequested+1) },
		"nil on win":   func(e *control.Event) { e.Grant = nil },
		"wrong action": func(e *control.Event) { e.Action = "apply" },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			e := grantEvent("grant", toolChange())
			mut(&e)
			if _, err := control.Append(filepath.Join(t.TempDir(), "control.jsonl"), e); err == nil {
				t.Fatal("must be rejected")
			}
		})
	}
	e := grantEvent("grant", toolChange())
	e.ConfigHash = enrollDigest
	_, err := control.Append(filepath.Join(t.TempDir(), "control.jsonl"), e)
	if err == nil || !strings.Contains(err.Error(), "carries no config_hash") {
		t.Fatalf("want config_hash error, got %v", err)
	}
}

func TestGrantRefusalMayOmitPayload(t *testing.T) {
	p := filepath.Join(t.TempDir(), "control.jsonl")
	e := grantEvent("revoke", nil)
	e.Outcome = "refused"
	e.Reason = &control.Reason{Code: control.CodeConsentDeclined, Message: "declined"}
	if _, err := control.Append(p, e); err != nil {
		t.Fatal(err)
	}
	if out := renderOne(t, p); !strings.Contains(out, "revoke refused") {
		t.Fatalf("render:\n%s", out)
	}
}

func TestUnknownActionRendersBareAction(t *testing.T) {
	line := `{"v":"control/1","seq":1,"time":"2026-12-18T00:00:00Z","action":"future_op","outcome":"success","invoker":{},"witness":{},"prev":""}`
	out := control.Render([]ledger.Record{{Raw: []byte(line)}}, ledger.Head{Count: 1}, nil)
	if !strings.Contains(out, "future_op") {
		t.Fatalf("unknown action must degrade to the bare action:\n%s", out)
	}
}

func TestGrantChainVerifies(t *testing.T) {
	p := filepath.Join(t.TempDir(), "control.jsonl")
	for _, e := range []control.Event{enrollMCPEvent(goodEnrollMCP()), grantEvent("grant", toolChange()), grantEvent("revoke", toolChange())} {
		if _, err := control.Append(p, e); err != nil {
			t.Fatal(err)
		}
	}
	recs, head, err := ledger.ReadVerify(p, ledger.Locked)
	if err != nil || len(recs) != 3 || head.Count != 3 {
		t.Fatalf("chain must verify: recs=%d head=%+v err=%v", len(recs), head, err)
	}
}
