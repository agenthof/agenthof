package main

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agenthof/agenthof/internal/apiclient"
	"github.com/agenthof/agenthof/internal/engine"
	"github.com/agenthof/agenthof/internal/identity"
	"github.com/agenthof/agenthof/internal/obs"
	"github.com/agenthof/agenthof/internal/serve"
)

// TestServeRefusalStatusEndToEnd mounts the REAL serve handler over the real
// runHost on an installed configuration with paused workflows, and pins the
// status AND the body reason on both doors: a disabled-agent refusal for an
// authorized invoker is 422 with the disabled reason; the same paused
// workflow for an invoker the role's groups do not admit is 403 with the
// groups reason (authorization is decided first, so the status never reveals
// that the workflow is paused).
func TestServeRefusalStatusEndToEnd(t *testing.T) {
	t.Setenv("AGENTHOF_TOKEN", "")
	root := t.TempDir()
	files := map[string]string{
		"gateway.yaml":                "models:\n  fast:\n    endpoint: http://localhost:4000\n    model: fast\nspawn:\n  max_depth: 2\n  max_parallel: 2\n  max_total_spawns: 4\nspawn_supervisor: unix:///nonexistent/agenthof-spawn/refspawn.sock\n",
		"agents/orchestrator.yaml":    "name: orchestrator\nmodel: fast\ninstruction: route\noutput: text\nendpoint: http://127.0.0.1:8080/\nmay_spawn:\n  - {role: dev, workflow: generic-chat}\n",
		"agents/chat.yaml":            "name: chat\ndescription: a general chat agent\nmodel: fast\ninstruction: answer\noutput: text\ngrounding: generated\nendpoint: http://127.0.0.1:8080/\n",
		"workflows/ask.yaml":          "name: ask\nsteps:\n  - name: s\n    agent: orchestrator\n",
		"workflows/generic-chat.yaml": "name: generic-chat\ndescription: answers general questions\nsteps:\n  - name: s\n    agent: chat\n",
		"roles/orchestrator.yaml":     "name: orchestrator\nworkflows: [ask]\nallowed_groups: [eng]\n",
		"roles/dev.yaml":              "name: dev\nworkflows: [generic-chat]\nallowed_groups: [eng]\n",
		"roles/admin.yaml":            "name: admin\nallowed_groups: [eng]\ncontrol: [apply, enable, disable]\n",
	}
	for rel, content := range files {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	ctl := filepath.Join(t.TempDir(), "control.jsonl")
	var out bytes.Buffer
	if code := cmdApply([]string{"--config", root, "--control-log", ctl, "--as", "dana@example.com", "--groups", "eng"}, &out); code != 0 {
		t.Fatalf("apply: %d\n%s", code, out.String())
	}
	for _, agent := range []string{"chat", "orchestrator"} {
		out.Reset()
		if code := cmdRegistry([]string{"disable", agent, "--config", root, "--control-log", ctl, "--as", "dana@example.com", "--groups", "eng"}, &out); code != 0 {
			t.Fatalf("disable %s: %d\n%s", agent, code, out.String())
		}
	}

	door := func(groups ...string) *httptest.Server {
		logger := obs.New(io.Discard, slog.LevelDebug, obs.FormatText)
		srv, err := serve.New(serve.Config{
			Auth:   staticAuth{identity.Invoker{Subject: "dana@example.com", Issuer: "i", Method: "oidc", Groups: groups}},
			Host:   &runHost{controlLog: ctl, logDir: t.TempDir(), artifactDir: t.TempDir(), logger: logger},
			Config: &configHost{controlLog: ctl, logger: logger}, LogDir: t.TempDir(), ControlLog: ctl, MaxConcurrentRuns: 1, ServerHost: "127.0.0.1:0", Logger: logger,
		})
		if err != nil {
			t.Fatal(err)
		}
		hs := httptest.NewServer(srv.Handler())
		t.Cleanup(hs.Close)
		return hs
	}
	post := func(hs *httptest.Server, path, body string) (int, apiclient.RunAccepted) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, hs.URL+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer x")
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		raw, _ := io.ReadAll(resp.Body)
		var acc apiclient.RunAccepted
		if err := json.Unmarshal(raw, &acc); err != nil {
			t.Fatalf("%s: %v\n%s", path, err, raw)
		}
		return resp.StatusCode, acc
	}
	const groupsReasonDev = `role "dev" requires membership in one of its allowed groups (eng); the invoker's groups don't qualify`
	const groupsReasonOrch = `role "orchestrator" requires membership in one of its allowed groups (eng); the invoker's groups don't qualify`
	runBody := `{"role":"dev","workflow":"generic-chat","input":"x"}`

	cases := []struct {
		name, path, body string
		groups           []string
		wantStatus       int
		wantReason       string
	}{
		{"run, admitted, paused", "/v1/runs", runBody, []string{"eng"}, http.StatusUnprocessableEntity, engine.DisabledAgentReason("generic-chat", "chat")},
		{"run, unadmitted, paused", "/v1/runs", runBody, []string{"other"}, http.StatusForbidden, groupsReasonDev},
		{"ask, admitted, disabled orchestrator", "/v1/ask", `{"prompt":"hi"}`, []string{"eng"}, http.StatusUnprocessableEntity, engine.DisabledAgentReason("ask", "orchestrator")},
		{"ask, unadmitted, disabled orchestrator", "/v1/ask", `{"prompt":"hi"}`, []string{"other"}, http.StatusForbidden, groupsReasonOrch},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			status, acc := post(door(tc.groups...), tc.path, tc.body)
			if status != tc.wantStatus || acc.Status != apiclient.StatusRefused || acc.Reason != tc.wantReason {
				t.Fatalf("got %d %+v, want %d refused %q", status, acc, tc.wantStatus, tc.wantReason)
			}
		})
	}
}
