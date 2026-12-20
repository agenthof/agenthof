package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/agenthof/agenthof/internal/config"
)

// proposeFixture builds the inputs proposeEdit takes: a working configuration
// loaded from a temp dir, an installed configuration, and a reader that serves
// the raw agent file from memory.
func proposeFixture(t *testing.T, agentYAML string) (work, inst config.Config, read func(string) ([]byte, error)) {
	t.Helper()
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{
		"agents/orch.yaml":    agentYAML,
		"workflows/main.yaml": "name: main\nsteps:\n  - {name: s, agent: orch}\n",
		"roles/admin.yaml":    "name: admin\nworkflows: [main]\nallowed_groups: [ops]\ncontrol: [apply, grant, revoke]\n",
		"gateway.yaml":        grantGateway,
	})
	cfg, errs := config.LoadDir(dir)
	if len(errs) > 0 {
		t.Fatalf("load: %v", errs)
	}
	return cfg, cfg, func(sf string) ([]byte, error) {
		if sf != "agents/orch.yaml" {
			return nil, errors.New("unexpected file " + sf)
		}
		return []byte(agentYAML), nil
	}
}

func TestProposeEdit(t *testing.T) {
	const base = "name: orch\nendpoint: http://localhost:9\nmodel: fast\ntools:\n  - {resource: docs, tools: [search], mode: read-only}\n"
	toolReq := func(verb, res string) grantRequest {
		return grantRequest{verb: verb, agent: "orch", kind: "tool", resource: res, tools: []string{"*"}, mode: "read-only"}
	}

	t.Run("clean grant is a disclosure", func(t *testing.T) {
		work, inst, read := proposeFixture(t, base)
		o := proposeEdit(toolReq("grant", "wiki"), work, inst, read)
		if o.kind != outcomeDisclosure {
			t.Fatalf("kind %v reason %+v", o.kind, o.reason)
		}
		if o.def.Name != "orch" {
			t.Errorf("def.Name = %q", o.def.Name)
		}
		if len(o.digest) != 64 || len(o.newBytes) == 0 || o.def.SourceFile != "agents/orch.yaml" || !o.change.Widened {
			t.Errorf("incomplete disclosure: %+v", o)
		}
		if len(o.before) != 1 {
			t.Errorf("before = %v, want the one held grant", o.before)
		}
	})

	t.Run("no-op", func(t *testing.T) {
		work, inst, read := proposeFixture(t, base)
		o := proposeEdit(toolReq("revoke", "absent"), work, inst, read)
		if o.kind != outcomeNoop {
			t.Fatalf("kind %v reason %+v", o.kind, o.reason)
		}
		if len(o.before) != 1 {
			t.Errorf("before not populated on a no-op: %v", o.before)
		}
	})

	refusals := []struct {
		name string
		req  grantRequest
		read func(string) ([]byte, error)
		want grantReasonCode
	}{
		{name: "unknown agent", req: grantRequest{verb: "grant", agent: "nope", kind: "tool", resource: "wiki"}, want: reasonUnknownAgent},
		{name: "read error", req: toolReq("grant", "wiki"), read: func(string) ([]byte, error) { return nil, errors.New("boom") }, want: reasonReadFile},
		{name: "direction", req: grantRequest{verb: "revoke", agent: "orch", kind: "model", model: "slow"}, want: reasonWrongDirection},
		{name: "undefined model", req: grantRequest{verb: "grant", agent: "orch", kind: "model", model: "ghost"}, want: reasonModelUndefined},
		{name: "unknown kind", req: grantRequest{verb: "grant", agent: "orch", kind: "bogus"}, want: reasonUnknownKind},
		{name: "plain keys", req: toolReq("grant", "wiki"), read: func(string) ([]byte, error) { return []byte("name: [\n"), nil }, want: reasonPlainKeys},
		{name: "yaml parse", req: toolReq("grant", "wiki"), read: func(string) ([]byte, error) { return []byte("name: [a]\n"), nil }, want: reasonYAMLParse},
	}
	for _, tc := range refusals {
		t.Run(tc.name, func(t *testing.T) {
			work, inst, read := proposeFixture(t, base)
			if tc.read != nil {
				read = tc.read
			}
			o := proposeEdit(tc.req, work, inst, read)
			if o.kind != outcomeRefusal || o.reason.code != tc.want {
				t.Fatalf("kind %v reason %+v, want refusal %s", o.kind, o.reason, tc.want)
			}
			switch tc.want {
			case reasonUnknownAgent:
				if o.reason.agent != "nope" {
					t.Errorf("agent = %q", o.reason.agent)
				}
			case reasonModelUndefined:
				if o.reason.model != "ghost" {
					t.Errorf("model = %q", o.reason.model)
				}
			}
		})
	}

	for _, verb := range []string{"", "bogus", "GRANT"} {
		t.Run("bad verb "+verb, func(t *testing.T) {
			work, inst, read := proposeFixture(t, base)
			o := proposeEdit(toolReq(verb, "wiki"), work, inst, read)
			if o.kind != outcomeRefusal || o.reason.code != reasonBadVerb {
				t.Fatalf("kind %v reason %+v, want refusal %s", o.kind, o.reason, reasonBadVerb)
			}
			var buf bytes.Buffer
			if code := renderGrantRefusal(&buf, "grant", "/cfg", o.reason); code != 1 || strings.Contains(buf.String(), "/cfg") {
				t.Fatalf("code %d, output %q", code, buf.String())
			}
		})
	}

	t.Run("zero outcome is refused", func(t *testing.T) {
		var buf bytes.Buffer
		_, noop, code := renderGrantOutcome(&buf, "/cfg", "grant", grantOutcome{})
		if code != 1 || noop {
			t.Fatalf("code %d noop %v, want 1/false", code, noop)
		}
	})

	t.Run("unknown reason code is refused", func(t *testing.T) {
		var buf bytes.Buffer
		_, noop, code := renderGrantOutcome(&buf, "/cfg", "grant", grantOutcome{kind: outcomeRefusal, reason: grantReason{code: "made-up"}})
		if code != 1 || noop || !strings.Contains(buf.String(), "unknown refusal") {
			t.Fatalf("code %d noop %v out %q", code, noop, buf.String())
		}
	})

	t.Run("grant only widens", func(t *testing.T) {
		work, inst, read := proposeFixture(t, "name: orch\nendpoint: http://localhost:9\nmodel: fast\ntools:\n  - {resource: docs, tools: [search], mode: read-write}\n")
		req := toolReq("grant", "docs")
		req.modeSet = true
		o := proposeEdit(req, work, inst, read)
		if o.kind != outcomeRefusal || o.reason.code != reasonGrantOnlyWidens || o.reason.resource != "docs" {
			t.Fatalf("kind %v reason %+v", o.kind, o.reason)
		}
	})
}
