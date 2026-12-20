package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/agenthof/agenthof/internal/apiclient"
)

// grantDoor is an in-process stand-in for serve's grant door over a REAL
// configHost: the same decode, the same host call, the same outcome-to-status
// map as handlers_config.go, minus authentication (grantOps is the invoker).
func grantDoor(t *testing.T, h *configHost) (*httptest.Server, *[]string) {
	t.Helper()
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		verb := strings.TrimPrefix(r.URL.Path, "/v1/config/")
		raw, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(raw))
		var gb struct {
			apiclient.GrantRequest
			Accept string `json:"accept"`
		}
		if err := json.Unmarshal(raw, &gb); err != nil {
			http.Error(w, "bad", 400)
			return
		}
		res := h.Grant(grantOps, verb, gb.GrantRequest, gb.Accept, r.Header.Get("If-Match"), apiVia())
		code := http.StatusOK
		switch res.Outcome {
		case apiclient.GrantPreconditionFailed:
			code = 412
		case apiclient.GrantBusy:
			code = 409
		case apiclient.GrantRefused:
			code = 422
		case apiclient.GrantBadRequest:
			code = 400
		case apiclient.GrantError, apiclient.GrantInstalledNotRecorded:
			code = 500
		}
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(res)
	}))
	t.Cleanup(srv.Close)
	return srv, &bodies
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
	for _, want := range []string{`registry grant: proposed widening for agent "orch"`, `change widened: tool access on "wiki"`, "tools: find", "mode: read-only", "nothing changed. To grant this, run again with: --accept sha256:"} {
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
	t.Setenv("AGENTHOF_TOKEN", "tok")
	hex := "sha256:" + strings.Repeat("a", 64)
	cases := []struct {
		name string
		argv []string
		want string
	}{
		{"accept without if-installed", []string{"grant", "orch", "--tool", "wiki", "--server", srv.URL, "--accept", hex}, "--accept with --server needs --if-installed"},
		{"bad if-installed", []string{"grant", "orch", "--tool", "wiki", "--server", srv.URL, "--accept", hex, "--if-installed", "none"}, "--if-installed"},
		{"if-installed alone", []string{"grant", "orch", "--tool", "wiki", "--server", srv.URL, "--if-installed", hex}, "--if-installed goes with --accept"},
		{"if-installed local", []string{"grant", "orch", "--tool", "wiki", "--if-installed", hex}, "--if-installed needs --server"},
		{"revoke accept local", []string{"revoke", "orch", "--tool", "wiki", "--accept", hex}, "--accept needs --server"},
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
	if code, out := runGrantServer(t, "grant", "orch", "--tool", "wiki", "--server", srv.URL); code != 2 || !strings.Contains(out, "--server needs --token") {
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
			[]string{"installed; grant NOT recorded in the ledger", "installed: " + hex, "control head: seq=4 sha256=hh"}, nil},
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
