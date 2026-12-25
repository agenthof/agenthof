package main

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/agenthof/agenthof/internal/apiclient"
	"github.com/agenthof/agenthof/internal/obs"
	"github.com/agenthof/agenthof/internal/serve"
)

// grantDoor mounts the REAL serve handler over a real configHost (only the
// authenticator is replaced: every request is grantOps), so the wire shape
// gates, the If-Match reader and the outcome-to-status map are the door's own.
// bodies records the raw request bodies.
func grantDoor(t *testing.T, h *configHost) (*httptest.Server, *[]string) {
	t.Helper()
	logger := obs.New(io.Discard, slog.LevelDebug, obs.FormatText)
	srv, err := serve.New(serve.Config{
		Auth: staticAuth{grantOps}, Host: &runHost{controlLog: h.controlLog, logger: logger},
		Config: h, LogDir: t.TempDir(), ControlLog: h.controlLog,
		MaxConcurrentRuns: 1, ServerHost: "127.0.0.1:0", Logger: logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	var bodies []string
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(raw))
		r.Body = io.NopCloser(bytes.NewReader(raw))
		srv.Handler().ServeHTTP(w, r)
	}))
	t.Cleanup(hs.Close)
	return hs, &bodies
}

func runGrantServer(t *testing.T, argv ...string) (int, string) {
	t.Helper()
	var out bytes.Buffer
	code := cmdRegistryGrant(argv[0], argv[1:], &out)
	return code, out.String()
}

var (
	digestRE    = regexp.MustCompile(`accept-digest: (sha256:[0-9a-f]{64})`)
	installedRE = regexp.MustCompile(`installed: (sha256:[0-9a-f]{64})`)
)

func TestGrantServerDiscloseThenCommit(t *testing.T) {
	h, ctl, _ := grantHost(t, "", "")
	srv, bodies := grantDoor(t, h)
	t.Setenv("AGENTHOF_TOKEN", "tok")

	// Disclose: renders from the structured change; prints the digest and the
	// hash to pass back. --as/--groups are ignored.
	code, out := runGrantServer(t, "grant", "orch", "--tool", "wiki", "--tools", "find", "--server", srv.URL, "--as", "nobody", "--groups", "none")
	if code != 0 {
		t.Fatalf("disclose: %d\n%s", code, out)
	}
	for _, want := range []string{`registry grant: proposed widening for agent "orch"`, `change widened: tool access on "wiki"`, "tools: find", "mode: read-only", "NOTHING WAS CHANGED on ", "To grant this, run again with: --accept sha256:"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in\n%s", want, out)
		}
	}
	dm, im := digestRE.FindStringSubmatch(out), installedRE.FindStringSubmatch(out)
	if dm == nil || im == nil {
		t.Fatalf("no digest/installed in\n%s", out)
	}
	if strings.Contains(installedAgentFile(t, ctl, "orch"), "wiki") {
		t.Fatal("disclose changed the installed agent")
	}
	// Mode must not be on the wire for a tool grant without --mode.
	if strings.Contains((*bodies)[0], `"mode"`) {
		t.Fatalf("mode sent without --mode: %s", (*bodies)[0])
	}

	// Commit.
	code, out = runGrantServer(t, "grant", "orch", "--tool", "wiki", "--tools", "find", "--server", srv.URL, "--accept", dm[1], "--if-installed", im[1])
	if code != 0 || !strings.Contains(out, "installed: sha256:") || !strings.Contains(out, "control head: seq=") {
		t.Fatalf("commit: %d\n%s", code, out)
	}
	if !strings.Contains(installedAgentFile(t, ctl, "orch"), "wiki") {
		t.Fatal("commit did not install the grant")
	}

	// Same grant again is a noop, exit 0.
	code, out = runGrantServer(t, "grant", "orch", "--tool", "wiki", "--tools", "find", "--server", srv.URL)
	if code != 0 || !strings.Contains(out, "nothing to grant") {
		t.Fatalf("noop: %d\n%s", code, out)
	}

	// Revoke is two-phase over the door too.
	code, out = runGrantServer(t, "revoke", "orch", "--tool", "wiki", "--server", srv.URL)
	if code != 0 || !strings.Contains(out, "proposed narrowing") {
		t.Fatalf("revoke disclose: %d\n%s", code, out)
	}
	dm, im = digestRE.FindStringSubmatch(out), installedRE.FindStringSubmatch(out)
	code, out = runGrantServer(t, "revoke", "orch", "--tool", "wiki", "--server", srv.URL, "--accept", dm[1], "--if-installed", im[1])
	if code != 0 || strings.Contains(installedAgentFile(t, ctl, "orch"), "wiki") {
		t.Fatalf("revoke commit: %d\n%s", code, out)
	}
}

func TestGrantServerModeOnlyForTool(t *testing.T) {
	h, _, _ := grantHost(t, "", "")
	srv, bodies := grantDoor(t, h)
	t.Setenv("AGENTHOF_TOKEN", "tok")
	if code, out := runGrantServer(t, "grant", "orch", "--model", "slow", "--server", srv.URL); code != 0 {
		t.Fatalf("%d\n%s", code, out)
	}
	if strings.Contains((*bodies)[0], `"mode"`) {
		t.Fatalf("a model grant sent mode: %s", (*bodies)[0])
	}
	_, _ = runGrantServer(t, "grant", "orch", "--tool", "wiki", "--mode", "read-write", "--server", srv.URL)
	if len(*bodies) < 2 || !strings.Contains((*bodies)[1], `"mode":"read-write"`) {
		t.Fatalf("a tool grant with --mode must send it: %v", *bodies)
	}
}

func TestGrantServerUsageErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("network call on a usage error") }))
	t.Cleanup(srv.Close)
	t.Setenv("AGENTHOF_SERVER", "")
	t.Setenv("AGENTHOF_CONTROL_PLANE", "")
	t.Setenv("AGENTHOF_TOKEN", "tok")
	hex := "sha256:" + strings.Repeat("a", 64)
	cases := []struct {
		name string
		argv []string
		want string
	}{
		{"accept without if-installed", []string{"grant", "orch", "--tool", "wiki", "--server", srv.URL, "--accept", hex}, "--accept against a server needs --if-installed"},
		{"bad if-installed", []string{"grant", "orch", "--tool", "wiki", "--server", srv.URL, "--accept", hex, "--if-installed", "none"}, "--if-installed"},
		{"if-installed alone", []string{"grant", "orch", "--tool", "wiki", "--server", srv.URL, "--if-installed", hex}, "--if-installed goes with --accept"},
		{"if-installed local", []string{"grant", "orch", "--tool", "wiki", "--if-installed", hex}, "--if-installed needs a server target"},
		{"revoke accept local", []string{"revoke", "orch", "--tool", "wiki", "--accept", hex}, "--accept needs a server target"},
		{"local validation first", []string{"grant", "orch", "--tool", "wiki", "--tools", "bad name", "--server", srv.URL}, "not a valid tool name"},
		{"bad accept", []string{"grant", "orch", "--tool", "wiki", "--server", srv.URL, "--accept", "x", "--if-installed", hex}, "--accept must be sha256"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			code, out := runGrantServer(t, c.argv...)
			if code != 2 || !strings.Contains(out, c.want) {
				t.Fatalf("%d\n%s", code, out)
			}
		})
	}
	t.Setenv("AGENTHOF_TOKEN", "")
	if code, out := runGrantServer(t, "grant", "orch", "--tool", "wiki", "--server", srv.URL); code != 2 || !strings.Contains(out, "needs --token or AGENTHOF_TOKEN") {
		t.Fatalf("no token: %d\n%s", code, out)
	}
}

// Canned answers: every non-success maps by code, hostile text is cleaned, and
// installed_not_recorded is a distinct non-success exit.
func TestGrantServerRendersAnswers(t *testing.T) {
	hex := "sha256:" + strings.Repeat("a", 64)
	cases := []struct {
		name   string
		status int
		body   string
		code   int
		want   []string
		not    []string
	}{
		{"not authorized", 403, `{"outcome":"refused","reason":"not_authorized","message":"nope"}`, 1, []string{"registry grant: not authorized", "note: nope"}, nil},
		{"consent declined", 422, `{"outcome":"refused","reason":"consent_declined"}`, 1, []string{"digest was declined"}, nil},
		{"edit refusal by code", 422, `{"outcome":"refused","reason":"unknown-agent","message":"\"orch\" is not an agent","errors":["e1"]}`, 1, []string{"refused (unknown-agent)", "e1"}, nil},
		{"412", 412, ``, 1, []string{"precondition failed"}, nil},
		{"409", 409, ``, 1, []string{"another change is in progress"}, nil},
		{"error", 500, `{"outcome":"error","message":"store unusable"}`, 1, []string{"store unusable"}, nil},
		{"hostile message cleaned", 403, "{\"outcome\":\"refused\",\"reason\":\"not_authorized\",\"message\":\"bad\\u001b[31mred\\u0007\"}", 1, []string{"note: bad"}, []string{"\x1b", "\a"}},
		{"installed not recorded", 500, `{"outcome":"installed_not_recorded","message":"control event could not be recorded","config_hash":"` + hex + `","head":{"hash":"hh","count":4}}`, exitGrantNotRecorded,
			[]string{"installed on ", "grant NOT recorded in the ledger", "installed: " + hex, "control head: seq=4 sha256=hh"}, nil},
		{"hostile installed body on 500", 500, `{"outcome":"installed","config_hash":"` + hex + `"}`, 1, nil, []string{"installed: sha256"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(c.status)
				_, _ = w.Write([]byte(c.body))
			}))
			t.Cleanup(srv.Close)
			t.Setenv("AGENTHOF_TOKEN", "tok")
			code, out := runGrantServer(t, "grant", "orch", "--tool", "wiki", "--server", srv.URL, "--accept", hex, "--if-installed", hex)
			if code != c.code {
				t.Fatalf("code %d want %d\n%s", code, c.code, out)
			}
			for _, w := range c.want {
				if !strings.Contains(out, w) {
					t.Fatalf("missing %q in\n%s", w, out)
				}
			}
			for _, n := range c.not {
				if strings.Contains(out, n) {
					t.Fatalf("unexpected %q in\n%s", n, out)
				}
			}
		})
	}
}

func TestGrantServerTransportAndUnauthorized(t *testing.T) {
	t.Setenv("AGENTHOF_TOKEN", "tok")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(401) }))
	t.Cleanup(srv.Close)
	if code, out := runGrantServer(t, "grant", "orch", "--tool", "wiki", "--server", srv.URL); code != 1 || !strings.Contains(out, "rejected the token") {
		t.Fatalf("%d\n%s", code, out)
	}
	if code, _ := runGrantServer(t, "grant", "orch", "--tool", "wiki", "--server", "http://127.0.0.1:1"); code != 1 {
		t.Fatalf("transport: %d", code)
	}
}

// Every kind goes through the real door, disclose then commit (and a model
// revoke), so the per-kind stray-field gate and rendering are exercised.
func TestGrantServerRoundTripPerKind(t *testing.T) {
	y := "name: orch\nendpoint: http://localhost:9\nmodel: fast\nembedding_model: fast\nexec: {runtime: refexec, url: unix:///tmp/x.sock, timeout: 5m, allow: [{exe: git, args_prefix: [status]}]}\ntools:\n  - {resource: docs, tools: [search], mode: read-only}\n"
	cases := []struct {
		name string
		verb string
		argv []string
		want []string
	}{
		{"exec grant", "grant", []string{"--exec", "git", "--exec-arg", "log"}, []string{`"git" with arguments beginning ["log"]`, "this lets the agent have its declared exec runtime"}},
		{"embedding grant", "grant", []string{"--embedding", "slow"}, []string{`embedding model -> "slow"`}},
		{"model revoke", "revoke", []string{"--model"}, []string{"change: model model"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h, ctl, _ := grantHost(t, "", y)
			srv, _ := grantDoor(t, h)
			t.Setenv("AGENTHOF_TOKEN", "tok")
			before := installedAgentFile(t, ctl, "orch")
			args := append([]string{c.verb, "orch"}, c.argv...)
			code, out := runGrantServer(t, append(args, "--server", srv.URL)...)
			if code != 0 {
				t.Fatalf("disclose %d\n%s", code, out)
			}
			for _, w := range c.want {
				if !strings.Contains(out, w) {
					t.Fatalf("missing %q in\n%s", w, out)
				}
			}
			if installedAgentFile(t, ctl, "orch") != before {
				t.Fatal("disclose changed the installed agent")
			}
			dm, im := digestRE.FindStringSubmatch(out), installedRE.FindStringSubmatch(out)
			code, out = runGrantServer(t, append(args, "--server", srv.URL, "--accept", dm[1], "--if-installed", im[1])...)
			if code != 0 || installedAgentFile(t, ctl, "orch") == before {
				t.Fatalf("commit %d\n%s", code, out)
			}
		})
	}
}

// Refusals through the real door: 422 (the edit would not validate) and 403
// (no grant op), each by code.
func TestGrantServerRealDoorRefusals(t *testing.T) {
	h, _, _ := grantHost(t, "", "")
	srv, _ := grantDoor(t, h)
	t.Setenv("AGENTHOF_TOKEN", "tok")
	// may_spawn needs gateway spawn caps this fixture does not set: a 422.
	code, out := runGrantServer(t, "grant", "orch", "--may-spawn", "admin/main", "--server", srv.URL)
	if code != 1 || !strings.Contains(out, "refused (candidate-invalid)") {
		t.Fatalf("422: %d\n%s", code, out)
	}
	h2, _, _ := grantHost(t, "control: [apply]", "")
	srv2, _ := grantDoor(t, h2)
	t.Setenv("AGENTHOF_TOKEN", "tok")
	code, out = runGrantServer(t, "grant", "orch", "--model", "slow", "--server", srv2.URL)
	if code != 1 || !strings.Contains(out, "not authorized") {
		t.Fatalf("403: %d\n%s", code, out)
	}
}

// The exec entry is rendered quoted and whole: no truncation, no unquoted
// join, and an empty args list says "any arguments".
func TestDescribeWireChangeExec(t *testing.T) {
	long := strings.Repeat("x", 600)
	res := apiclient.GrantResult{
		Change: &apiclient.GrantChange{Verb: "grant", Kind: "exec", Target: "sh\x1b", Args: []string{"-c", "rm -rf /", long}, Effect: "added"},
		Before: "    \"git\" with any arguments\n", After: "    \"git\" with any arguments\n    \"sh\" with any arguments\n",
	}
	out := describeWireChange("grant", res)
	if !strings.Contains(out, `["-c" "rm -rf /" "`+long+`"]`) || strings.Contains(out, "\x1b") {
		t.Fatalf("%s", out)
	}
	if !strings.Contains(out, "before: \"git\" with any arguments\n") || !strings.Contains(out, "after: \n    \"git\"") || !strings.Contains(out, "\"sh\" with any arguments") {
		t.Fatalf("multi-line lists collapsed:\n%s", out)
	}
	res.Change.Args = nil
	if out := describeWireChange("grant", res); !strings.Contains(out, "with any arguments") {
		t.Fatalf("%s", out)
	}
	if out := describeWireChange("revoke", res); strings.Contains(out, "this lets the agent") {
		t.Fatalf("revoke carries the widening warning:\n%s", out)
	}
}

// A phase/outcome mismatch is never a clean exit, and a disclosure whose
// digest or hash is not exactly a digest or hash is refused before it can be
// pasted.
func TestGrantServerPhaseMismatchAndPasteSafety(t *testing.T) {
	hex := "sha256:" + strings.Repeat("a", 64)
	disc := `{"outcome":"disclosure","digest":"` + hex + `","installed_hash":"` + hex + `","change":{"verb":"grant","kind":"model","agent":"orch","target":"m"}}`
	cases := []struct {
		name   string
		args   []string
		body   string
		code   int
		want   string
		wantNo string
	}{
		{"commit gets disclosure", []string{"--accept", hex, "--if-installed", hex}, disc, 1, "unexpected answer", "NOTHING WAS CHANGED"},
		{"commit gets empty 200", []string{"--accept", hex, "--if-installed", hex}, `{}`, 1, "re-run without --accept", ""},
		{"dry run gets installed", nil, `{"outcome":"installed","config_hash":"` + hex + `"}`, 1, "unexpected answer", "installed:"},
		{"dry run gets not recorded", nil, `{"outcome":"installed_not_recorded"}`, 1, "", ""},
		{"digest with shell", nil, `{"outcome":"disclosure","digest":"sha256:ab; curl x|sh","installed_hash":"` + hex + `"}`, 1, "unexpected answer", "curl"},
		{"hash with shell", nil, `{"outcome":"disclosure","digest":"` + hex + `","installed_hash":"$(id)"}`, 1, "unexpected answer", "$(id)"},
		{"empty digest", nil, `{"outcome":"disclosure","installed_hash":"` + hex + `"}`, 1, "unexpected answer", ""},
		{"empty 500 message", nil, ``, 1, "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			status := 200
			if c.name == "empty 500 message" || c.name == "dry run gets not recorded" {
				status = 500
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(status)
				_, _ = w.Write([]byte(c.body))
			}))
			t.Cleanup(srv.Close)
			t.Setenv("AGENTHOF_TOKEN", "tok")
			code, out := runGrantServer(t, append([]string{"grant", "orch", "--model", "m", "--server", srv.URL}, c.args...)...)
			if code != c.code || !strings.Contains(out, c.want) || (c.wantNo != "" && strings.Contains(out, c.wantNo)) {
				t.Fatalf("%d\n%s", code, out)
			}
		})
	}
	// A parsed 500 with no message still says something.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
		_, _ = w.Write([]byte(`{"outcome":"error"}`))
	}))
	t.Cleanup(srv.Close)
	t.Setenv("AGENTHOF_TOKEN", "tok")
	if code, out := runGrantServer(t, "grant", "orch", "--model", "m", "--server", srv.URL); code != 1 || !strings.Contains(out, "the server answered 500") {
		t.Fatalf("%d\n%s", code, out)
	}
	// An unparseable 500 on a commit says the change may be installed.
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
		_, _ = w.Write([]byte(`boom`))
	}))
	t.Cleanup(bad.Close)
	if code, out := runGrantServer(t, "grant", "orch", "--model", "m", "--server", bad.URL, "--accept", hex, "--if-installed", hex); code != 1 || !strings.Contains(out, "may have been installed") {
		t.Fatalf("%d\n%s", code, out)
	}
}

// Installed but unsigned is not a clean success, as for apply --server; and a
// validation refusal prints its first error once.
func TestGrantServerUnsignedAndValidationOnce(t *testing.T) {
	hex := "sha256:" + strings.Repeat("a", 64)
	run := func(status int, body string, extra ...string) (int, string) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		}))
		t.Cleanup(srv.Close)
		t.Setenv("AGENTHOF_TOKEN", "tok")
		return runGrantServer(t, append([]string{"grant", "orch", "--model", "m", "--server", srv.URL}, extra...)...)
	}
	code, out := run(200, `{"outcome":"installed","config_hash":"`+hex+`","message":"`+msgInstalledNotSigned+`"}`, "--accept", hex, "--if-installed", hex)
	if code != 1 || !strings.Contains(out, "config sign") {
		t.Fatalf("%d\n%s", code, out)
	}
	code, out = run(422, `{"outcome":"refused","reason":"validation_failed","message":"bad thing","errors":["bad thing","other"]}`)
	if code != 1 || strings.Count(out, "bad thing") != 1 || !strings.Contains(out, "other") {
		t.Fatalf("%d\n%s", code, out)
	}
}

// No server-supplied field may put a control byte on stdout.
func TestGrantServerNoControlBytesInAnyField(t *testing.T) {
	hex := "sha256:" + strings.Repeat("a", 64)
	e := "\u001b[31mX\u0007"
	bodies := map[string]string{
		"disclosure": `{"outcome":"disclosure","digest":"` + hex + `","installed_hash":"` + hex + `","message":"` + e + `","before":"` + e + `\n` + e + `","after":"` + e + `",` +
			`"change":{"verb":"grant","kind":"tool","agent":"` + e + `","target":"` + e + `","tools":["` + e + `"],"mode":"` + e + `","args":["` + e + `"],"effect":"` + e + `"}}`,
		"exec":      `{"outcome":"disclosure","digest":"` + hex + `","installed_hash":"` + hex + `","change":{"kind":"exec","target":"` + e + `","args":["` + e + `"],"effect":"` + e + `"}}`,
		"installed": `{"outcome":"installed","config_hash":"` + e + `","message":"` + e + `","head":{"hash":"` + e + `","count":1},"change":{"kind":"spawn","target":"` + e + `","effect":"` + e + `"}}`,
		"refused":   `{"outcome":"refused","reason":"` + e + `","message":"` + e + `","errors":["` + e + `"],"head":{"hash":"` + e + `","count":1}}`,
		"412":       `{"outcome":"precondition_failed","current_hash":"` + e + `"}`,
		"inr":       `{"outcome":"installed_not_recorded","config_hash":"` + e + `","message":"` + e + `","head":{"hash":"` + e + `","count":1}}`,
		"unknown":   `{"outcome":"` + e + `"}`,
		"bad":       `{"outcome":"bad_request","message":"` + e + `"}`,
	}
	status := map[string]int{"disclosure": 200, "exec": 200, "installed": 200, "refused": 422, "412": 412, "inr": 500, "unknown": 200, "bad": 400}
	for name, body := range bodies {
		for _, commit := range []bool{false, true} {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(status[name])
				_, _ = w.Write([]byte(body))
			}))
			t.Setenv("AGENTHOF_TOKEN", "tok")
			args := []string{"grant", "orch", "--tool", "wiki", "--server", srv.URL}
			if commit {
				args = append(args, "--accept", hex, "--if-installed", hex)
			}
			_, out := runGrantServer(t, args...)
			srv.Close()
			if strings.ContainsAny(out, "\x1b\a") {
				t.Fatalf("%s commit=%v leaked a control byte: %q", name, commit, out)
			}
		}
	}
}

// A granted may_spawn target carries the same widening advisory the native
// disclosure prints; a revoke does not.
func TestDescribeWireChangeSpawnWideningAdvisory(t *testing.T) {
	res := apiclient.GrantResult{Change: &apiclient.GrantChange{Kind: "spawn", Target: "r/w", Effect: "widened"}}
	if got := describeWireChange("grant", res); !strings.Contains(got, msgSpawnWidening) {
		t.Fatalf("grant must carry the advisory:\n%s", got)
	}
	if got := describeWireChange("revoke", res); strings.Contains(got, msgSpawnWidening) {
		t.Fatalf("revoke must not carry it:\n%s", got)
	}
}

// AGENTHOF_SERVER reroutes grant/revoke to the serve door exactly as it does
// apply/run/ask: with the variable exported and no --server, a bare revoke
// targets the server (never the local working copy); without the variable it
// edits locally as before.
func TestGrantHonoursServerEnv(t *testing.T) {
	hit := false
	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hit = true
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(dead.Close)
	cfg, ctl := grantEnv(t, "", "")
	ag := filepath.Join(cfg, "agents/orch.yaml")
	t.Setenv("AGENTHOF_SERVER", dead.URL)

	// Safety: with the variable set but no token, a server is targeted, so the
	// command fails at the token check (exit 2) BEFORE any local edit — it never
	// dials the door and never touches the working copy.
	beforeLog := readFile(t, ctl)
	if code, out := runRegistry(t, cfg, ctl, "revoke", "orch", "--tool", "docs"); code != 2 || hit {
		t.Fatalf("env set, no token: want exit 2 and no network, got exit %d hit=%v\n%s", code, hit, out)
	}
	if !strings.Contains(readFile(t, ag), "docs") || readFile(t, ctl) != beforeLog {
		t.Fatal("env set, no token: the local working copy or ledger was touched")
	}

	// A bare revoke with the variable set and a token routes to the door (a
	// dead server, so a non-zero exit) and leaves the local working copy and
	// ledger untouched.
	code, out := runRegistry(t, cfg, ctl, "revoke", "orch", "--tool", "docs", "--token", "tok")
	if !hit {
		t.Fatalf("AGENTHOF_SERVER did not reroute to the door:\n%s", out)
	}
	if code == 0 {
		t.Fatalf("a 503 from the door must surface as a non-zero exit:\n%s", out)
	}
	if !strings.Contains(readFile(t, ag), "docs") || readFile(t, ctl) != beforeLog {
		t.Fatalf("the local working copy or ledger was edited despite the server target:\n%s", out)
	}

	// With the variable cleared, the same bare revoke edits locally again.
	hit = false
	t.Setenv("AGENTHOF_SERVER", "")
	t.Setenv("AGENTHOF_CONTROL_PLANE", "")
	if code, out := runRegistry(t, cfg, ctl, "revoke", "orch", "--tool", "docs"); code != 0 || hit {
		t.Fatalf("local revoke: exit %d, network hit=%v\n%s", code, hit, out)
	}
	if strings.Contains(readFile(t, ag), "docs") {
		t.Fatalf("the local working copy was not edited without the variable:\n%s", out)
	}
}
