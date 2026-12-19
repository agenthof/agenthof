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

// grantEvent builds a successful event; a grant payload is made to satisfy
// the consent invariant (widened, with a digest) and a revoke payload to
// narrow, unless the caller built it otherwise.
func grantEvent(action string, g *control.GrantChange) control.Event {
	if g != nil && action == "grant" {
		c := *g
		c.Widened = true
		if c.AcceptSHA256 == "" {
			c.AcceptSHA256 = enrollDigest
		}
		g = &c
	}
	if g != nil && action == "revoke" {
		c := *g
		c.Widened, c.AcceptSHA256 = false, ""
		g = &c
	}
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
			if g == nil || g.Kind != "tool" || g.Resource != "drive" || len(g.Tools) != 2 || g.Mode != "read-only" || g.Widened != (action == "grant") || d.Action != action {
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
		"config_hash": func(e *control.Event) { e.ConfigHash = enrollDigest },
		"bad kind":    func(e *control.Event) { e.Grant.Kind = "other" },
		"long tool":   func(e *control.Event) { e.Grant.Tools = []string{long} },
		"too many":    func(e *control.Event) { e.Grant.Tools = make([]string, control.MaxEnrollRequested+1) },
		"nil on win":  func(e *control.Event) { e.Grant = nil },
		// `enable` has no payload permit of its own, so this exercises
		// checkGrantShape's "grant payload on a non-grant record" branch
		// rather than another action's permit.
		"wrong action": func(e *control.Event) { e.Action = "enable" },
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
	// A grant payload on a non-grant action is rejected by the grant permit.
	e = grantEvent("grant", toolChange())
	e.Action = "enable"
	_, err = control.Append(filepath.Join(t.TempDir(), "control.jsonl"), e)
	if err == nil || !strings.Contains(err.Error(), "grant payload on") {
		t.Fatalf("want wrong-action payload error, got %v", err)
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

func TestGrantShapeConsentInvariant(t *testing.T) {
	cases := map[string]struct {
		action string
		mut    func(*control.GrantChange)
		want   string
	}{
		"grant not widened":     {"grant", func(g *control.GrantChange) { g.Widened = false }, "must be a widening"},
		"grant without digest":  {"grant", func(g *control.GrantChange) { g.AcceptSHA256 = "" }, "must be a widening"},
		"grant short digest":    {"grant", func(g *control.GrantChange) { g.AcceptSHA256 = "abc" }, "must be a widening"},
		"grant upper digest":    {"grant", func(g *control.GrantChange) { g.AcceptSHA256 = strings.ToUpper(enrollDigest) }, "must be a widening"},
		"revoke widened":        {"revoke", func(g *control.GrantChange) { g.Widened = true }, "must narrow"},
		"revoke carries digest": {"revoke", func(g *control.GrantChange) { g.AcceptSHA256 = enrollDigest }, "must narrow"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			e := grantEvent(c.action, toolChange())
			g := *e.Grant
			c.mut(&g)
			e.Grant = &g
			_, err := control.Append(filepath.Join(t.TempDir(), "control.jsonl"), e)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want rejection containing %q, got %v", c.want, err)
			}
		})
	}
	// a refusal may carry a payload without the digest or the widening flag.
	e := grantEvent("grant", toolChange())
	g := *e.Grant
	g.Widened, g.AcceptSHA256 = false, ""
	e.Grant, e.Outcome = &g, "refused"
	e.Reason = &control.Reason{Code: control.CodeConsentDeclined, Message: "declined"}
	if _, err := control.Append(filepath.Join(t.TempDir(), "control.jsonl"), e); err != nil {
		t.Fatalf("a refusal is not held to the success invariant: %v", err)
	}
}

func TestValidateGrantBounds(t *testing.T) {
	if err := control.ValidateGrant(toolChange()); err != nil {
		t.Fatal(err)
	}
	long := strings.Repeat("x", control.MaxEnrollRequestedLen+1)
	for name, mut := range map[string]func(*control.GrantChange){
		"resource": func(g *control.GrantChange) { g.Resource = strings.Repeat("r", 65) },
		"tools":    func(g *control.GrantChange) { g.Tools = make([]string, control.MaxEnrollRequested+1) },
		"entry":    func(g *control.GrantChange) { g.Tools = []string{long} },
		"mode":     func(g *control.GrantChange) { g.Mode = long },
		"kind":     func(g *control.GrantChange) { g.Kind = "x" },
	} {
		g := *toolChange()
		mut(&g)
		if err := control.ValidateGrant(&g); err == nil {
			t.Errorf("%s: over-bound payload accepted", name)
		}
	}
	// the reported field is deterministic
	g := *toolChange()
	g.Mode, g.From, g.To = long, long, long
	for i := 0; i < 20; i++ {
		if err := control.ValidateGrant(&g); err == nil || !strings.Contains(err.Error(), "mode is") {
			t.Fatalf("want a stable mode error, got %v", err)
		}
	}
}

func TestRevokeRenderDistinguishesNarrowingFromRemoval(t *testing.T) {
	cases := []struct {
		name string
		g    *control.GrantChange
		want string
		not  string
	}{
		{"narrowing", &control.GrantChange{Kind: "tool", Resource: "docs", Mode: "read-only"}, "docs narrowed to read-only for agent dana-agent", "revoked"},
		{"whole grant removed", &control.GrantChange{Kind: "tool", Resource: "docs"}, "tools * on docs revoked from agent dana-agent", "narrowed"},
		{"tools removed", &control.GrantChange{Kind: "tool", Resource: "docs", Tools: []string{"read"}}, "tools read on docs revoked from agent dana-agent", "narrowed"},
		{"model cleared", &control.GrantChange{Kind: "model", From: "fast"}, "model fast -> (none) revoked from agent dana-agent", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "control.jsonl")
			if _, err := control.Append(p, grantEvent("revoke", c.g)); err != nil {
				t.Fatal(err)
			}
			out := renderOne(t, p)
			if !strings.Contains(out, c.want) || (c.not != "" && strings.Contains(out, c.not)) {
				t.Fatalf("render:\n%s", out)
			}
		})
	}
}

func TestRefusedGrantRendersItsOutcome(t *testing.T) {
	p := filepath.Join(t.TempDir(), "control.jsonl")
	e := grantEvent("grant", toolChange())
	e.Outcome = "refused"
	e.Reason = &control.Reason{Code: control.CodeConsentDeclined, Message: "declined"}
	if _, err := control.Append(p, e); err != nil {
		t.Fatal(err)
	}
	if out := renderOne(t, p); !strings.Contains(out, "refused") || strings.Contains(out, "granted to agent") {
		t.Fatalf("a refused grant must not read as done:\n%s", out)
	}
	// an action this binary does not know still shows a non-success outcome.
	line := `{"v":"control/1","seq":1,"time":"2026-12-18T00:00:00Z","action":"future_op","outcome":"refused","invoker":{},"witness":{},"prev":""}`
	out := control.Render([]ledger.Record{{Raw: []byte(line)}}, ledger.Head{Count: 1}, nil)
	if !strings.Contains(out, "future_op refused") {
		t.Fatalf("unknown action must carry its outcome:\n%s", out)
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

func execChange() *control.GrantChange {
	return &control.GrantChange{Kind: "exec", Exe: "git", Args: []string{"status"}, Widened: true, AcceptSHA256: enrollDigest}
}

func TestValidateGrantExecBounds(t *testing.T) {
	if err := control.ValidateGrant(execChange()); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*control.GrantChange){
		"empty exe": func(g *control.GrantChange) { g.Exe = "" },
		"long exe":  func(g *control.GrantChange) { g.Exe = strings.Repeat("e", control.MaxEnrollArgLen+1) },
		"too many":  func(g *control.GrantChange) { g.Args = make([]string, control.MaxEnrollCommand+1) },
		"long arg":  func(g *control.GrantChange) { g.Args = []string{strings.Repeat("a", control.MaxEnrollArgLen+1)} },
	} {
		g := *execChange()
		mut(&g)
		if err := control.ValidateGrant(&g); err == nil {
			t.Errorf("%s: invalid exec payload accepted", name)
		}
	}
	// an entry longer than a tool entry cap but within the argv cap stays revocable
	g := *execChange()
	g.Args = []string{strings.Repeat("a", control.MaxEnrollRequestedLen+1)}
	if err := control.ValidateGrant(&g); err != nil {
		t.Errorf("argv-bounded arg refused: %v", err)
	}
}

func TestExecRenderGrantAndRevoke(t *testing.T) {
	render := func(action string, g *control.GrantChange) string {
		p := filepath.Join(t.TempDir(), "control.jsonl")
		if _, err := control.Append(p, grantEvent(action, g)); err != nil {
			t.Fatal(err)
		}
		return renderOne(t, p)
	}
	out := render("grant", &control.GrantChange{Kind: "exec", Exe: "git", Args: []string{"status"}})
	for _, w := range []string{`exec "git"`, "with arguments beginning", `"status"`, "granted to agent dana-agent"} {
		if !strings.Contains(out, w) {
			t.Errorf("render missing %q:\n%s", w, out)
		}
	}
	if out := render("grant", &control.GrantChange{Kind: "exec", Exe: "git"}); !strings.Contains(out, "with any arguments") {
		t.Errorf("empty args render:\n%s", out)
	}
	if out := render("revoke", &control.GrantChange{Kind: "exec", Exe: "git"}); !strings.Contains(out, "revoked from agent dana-agent") {
		t.Errorf("revoke render:\n%s", out)
	}
}

func TestExecGrantShapeConsentInvariant(t *testing.T) {
	p := func() string { return filepath.Join(t.TempDir(), "control.jsonl") }
	mk := func(action string, g control.GrantChange) control.Event {
		return control.Event{Action: action, Agent: "dana-agent", Outcome: "success", Grant: &g,
			Invoker: identity.Static("dana@example.com"), Witness: control.CaptureWitness()}
	}
	if _, err := control.Append(p(), mk("grant", control.GrantChange{Kind: "exec", Exe: "git"})); err == nil {
		t.Error("exec grant without widened+digest accepted")
	}
	if _, err := control.Append(p(), mk("grant", *execChange())); err != nil {
		t.Errorf("valid exec grant refused: %v", err)
	}
	if _, err := control.Append(p(), mk("revoke", control.GrantChange{Kind: "exec", Exe: "git", Widened: true})); err == nil {
		t.Error("exec revoke carrying widened accepted")
	}
	if _, err := control.Append(p(), mk("revoke", control.GrantChange{Kind: "exec", Exe: "git"})); err != nil {
		t.Errorf("valid exec revoke refused: %v", err)
	}
}

func spawnChange() *control.GrantChange {
	return &control.GrantChange{Kind: "spawn", SpawnRole: "reviewer", SpawnWorkflow: "review-pr", Widened: true, AcceptSHA256: enrollDigest}
}

func TestValidateGrantSpawnBounds(t *testing.T) {
	if err := control.ValidateGrant(spawnChange()); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*control.GrantChange){
		"empty role":     func(g *control.GrantChange) { g.SpawnRole = "" },
		"empty workflow": func(g *control.GrantChange) { g.SpawnWorkflow = "" },
		"long role":      func(g *control.GrantChange) { g.SpawnRole = strings.Repeat("r", control.MaxEnrollRequestedLen+1) },
		"long workflow":  func(g *control.GrantChange) { g.SpawnWorkflow = strings.Repeat("w", control.MaxEnrollRequestedLen+1) },
	} {
		g := *spawnChange()
		mut(&g)
		if err := control.ValidateGrant(&g); err == nil {
			t.Errorf("%s: invalid spawn payload accepted", name)
		}
	}
}

func TestSpawnRenderGrantAndRevoke(t *testing.T) {
	render := func(action string, g *control.GrantChange) string {
		p := filepath.Join(t.TempDir(), "control.jsonl")
		if _, err := control.Append(p, grantEvent(action, g)); err != nil {
			t.Fatal(err)
		}
		return renderOne(t, p)
	}
	out := render("grant", &control.GrantChange{Kind: "spawn", SpawnRole: "reviewer", SpawnWorkflow: "review-pr"})
	for _, w := range []string{"may_spawn", "reviewer/review-pr", "granted to agent dana-agent"} {
		if !strings.Contains(out, w) {
			t.Errorf("render missing %q:\n%s", w, out)
		}
	}
	if out := render("revoke", &control.GrantChange{Kind: "spawn", SpawnRole: "reviewer", SpawnWorkflow: "review-pr"}); !strings.Contains(out, "revoked from agent dana-agent") {
		t.Errorf("revoke render:\n%s", out)
	}
}

func TestSpawnGrantShapeConsentInvariant(t *testing.T) {
	p := func() string { return filepath.Join(t.TempDir(), "control.jsonl") }
	mk := func(action string, g control.GrantChange) control.Event {
		return control.Event{Action: action, Agent: "dana-agent", Outcome: "success", Grant: &g,
			Invoker: identity.Static("dana@example.com"), Witness: control.CaptureWitness()}
	}
	if _, err := control.Append(p(), mk("grant", control.GrantChange{Kind: "spawn", SpawnRole: "reviewer", SpawnWorkflow: "review-pr"})); err == nil {
		t.Error("spawn grant without widened+digest accepted")
	}
	if _, err := control.Append(p(), mk("grant", *spawnChange())); err != nil {
		t.Errorf("valid spawn grant refused: %v", err)
	}
	if _, err := control.Append(p(), mk("revoke", control.GrantChange{Kind: "spawn", SpawnRole: "reviewer", SpawnWorkflow: "review-pr"})); err != nil {
		t.Errorf("valid spawn revoke refused: %v", err)
	}
}
