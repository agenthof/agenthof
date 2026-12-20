package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/agenthof/agenthof/internal/apiclient"
	"github.com/agenthof/agenthof/internal/control"
	"github.com/agenthof/agenthof/internal/origin"
)

// exitGrantNotRecorded is `registry grant|revoke --server` when the change IS
// installed but its grant/revoke event is NOT on the control ledger: not a
// clean success (the record is missing) and not a plain failure (the install
// stands and must not be retried blindly). 13 follows the audit verdicts.
const exitGrantNotRecorded = 13

// wireGrantRequest builds the wire request from the parsed one. Mode is set
// only for a tool kind that was given --mode: the door rejects a mode on any
// other kind as a stray field.
func wireGrantRequest(r grantRequest) apiclient.GrantRequest {
	w := apiclient.GrantRequest{
		Kind: r.kind, Agent: r.agent, Resource: r.resource, Tools: r.tools,
		Model: r.model, ExecExe: r.execExe, ExecArgs: r.execArgs,
		SpawnRole: r.spawnRole, SpawnWorkflow: r.spawnWorkflow,
	}
	if r.kind == "tool" && r.modeSet {
		m := r.mode
		w.Mode = &m
	}
	return w
}

// grantViaServer is `registry grant|revoke` over the API. req has already
// passed validateGrantRequest. With no accept it is a dry-run disclose; with
// accept (the disclosed digest) and ifInstalled (the disclosed installed hash)
// it commits. Everything the server says is cleaned before it is printed.
func grantViaServer(base, token string, req grantRequest, accept, ifInstalled string, out io.Writer) int {
	verb := req.verb
	warnInsecureServer(base, os.Stderr)
	acceptWire := ""
	if accept != "" {
		acceptWire = "sha256:" + accept
	}
	res, err := apiclient.New(base, token, nil).Grant(context.Background(), verb, wireGrantRequest(req), acceptWire, ifInstalled)
	if err != nil {
		if errors.Is(err, apiclient.ErrUnauthorized) {
			_, _ = fmt.Fprintf(out, "registry %s: the server rejected the token\n", verb)
		} else {
			_, _ = fmt.Fprintf(out, "registry %s: %s\n", verb, origin.Clean(err.Error()))
		}
		return 1
	}
	return printGrantResult(out, verb, base, req, accept != "", res)
}

// printGrantResult renders the server's answer from its structured fields;
// a refusal is mapped by its machine code, never by its text.
func printGrantResult(out io.Writer, verb, base string, req grantRequest, commit bool, res apiclient.GrantResult) int {
	p := func(format string, a ...any) { _, _ = fmt.Fprintf(out, format, a...) }
	agent := origin.Clean(req.agent)
	head := func() {
		if res.Head != nil {
			p("control head: seq=%d sha256=%s\n", res.Head.Count, origin.Clean(res.Head.Hash))
		}
	}
	note := func() {
		if res.Message != "" {
			p("note: %s\n", origin.Clean(res.Message))
		}
	}
	switch res.Outcome {
	case apiclient.GrantDisclosure:
		dir := map[string]string{"grant": "widening", "revoke": "narrowing"}[verb]
		kindNote := ""
		if req.kind == "exec" {
			kindNote = ": exec"
		}
		p("registry %s: proposed %s for agent %q%s\n", verb, dir, agent, kindNote)
		p("%s", describeWireChange(res))
		note()
		digest, installed := origin.Clean(res.Digest), origin.Clean(res.InstalledHash)
		p("accept-digest: %s\n", digest)
		p("installed: %s\n", installed)
		p("nothing changed. To %s this, run again with: --accept %s --if-installed %s\n", verb, digest, installed)
		return 0
	case apiclient.GrantNoop:
		p("registry %s: nothing to %s for agent %q; nothing changed\n", verb, verb, agent)
		if res.InstalledHash != "" {
			p("installed: %s\n", origin.Clean(res.InstalledHash))
		}
		return 0
	case apiclient.GrantInstalled:
		p("%s: agent %q updated on the server\n", verb, agent)
		p("%s", describeWireChange(res))
		head()
		note()
		p("installed: %s\n", origin.Clean(res.ConfigHash))
		return 0
	case apiclient.GrantInstalledNotRecorded:
		p("registry %s: installed; %s NOT recorded in the ledger (the change stands; an operator must check the server's control ledger)\n", verb, verb)
		head()
		note()
		if res.ConfigHash != "" {
			p("installed: %s\n", origin.Clean(res.ConfigHash))
		}
		return exitGrantNotRecorded
	case apiclient.GrantRefused:
		switch res.Reason {
		case control.CodeNotAuthorized:
			p("registry %s: not authorized\n", verb)
		case control.CodeNotOnRecord:
			p("registry %s: the installed configuration is not on record\n", verb)
		case control.CodeConsentDeclined:
			p("registry %s: the accepted digest was declined; run again without --accept to get a fresh digest\n", verb)
		case control.CodeValidationFailed:
			p("registry %s: the edited agent would not validate\n", verb)
		default:
			p("registry %s: refused (%s)\n", verb, origin.Clean(res.Reason))
		}
		note()
		for _, e := range res.Errors {
			p("%s\n", origin.Clean(e))
		}
		head()
		return 1
	case apiclient.GrantPreconditionFailed:
		if res.CurrentHash == "" {
			p("registry %s: precondition failed: the installed configuration is not the one you disclosed against\n", verb)
			return 1
		}
		p("registry %s: precondition failed: the installed configuration is now %s; run again without --accept to see the change against it\n", verb, origin.Clean(res.CurrentHash))
		return 1
	case apiclient.GrantBusy:
		p("registry %s: another change is in progress on the server; retry\n", verb)
		return 1
	case apiclient.GrantBadRequest:
		p("registry %s: the server rejected the request: %s\n", verb, origin.Clean(res.Message))
		return 1
	case apiclient.GrantError:
		p("registry %s: %s\n", verb, origin.Clean(res.Message))
		return 1
	}
	p("registry %s: unexpected answer %q from %s\n", verb, origin.Clean(res.Outcome), origin.Clean(base))
	return 1
}

// describeWireChange states the change from the structured GrantChange, with
// the server's before/after text when it sent one. Nothing is printed raw.
func describeWireChange(res apiclient.GrantResult) string {
	c := res.Change
	if c == nil {
		return ""
	}
	var b strings.Builder
	target := origin.Clean(c.Target)
	switch c.Kind {
	case "tool":
		tools := "all tools (\"*\")"
		if len(c.Tools) > 0 {
			tools = cleanJoin(c.Tools, ", ")
		}
		mode := origin.Clean(c.Mode)
		if mode == "" {
			mode = "(unchanged)"
		}
		fmt.Fprintf(&b, "change %s: tool access on %q, tools: %s, mode: %s\n", origin.Clean(c.Effect), target, tools, mode)
	case "exec":
		fmt.Fprintf(&b, "change %s: exec allowlist entry %q, args: [%s]\n", origin.Clean(c.Effect), target, cleanJoin(c.Args, " "))
	case "spawn":
		fmt.Fprintf(&b, "change %s: may_spawn target %s\n", origin.Clean(c.Effect), target)
	case "model", "embedding":
		fmt.Fprintf(&b, "change: %s model -> %q\n", origin.Clean(c.Kind), target)
	default:
		fmt.Fprintf(&b, "change: %s\n", origin.Clean(c.Kind))
	}
	if res.Before != "" || res.After != "" {
		fmt.Fprintf(&b, "  before: %s\n  after:  %s\n", origin.Clean(res.Before), origin.Clean(res.After))
	}
	return b.String()
}

func cleanJoin(ss []string, sep string) string {
	c := make([]string, len(ss))
	for i, s := range ss {
		c[i] = origin.Clean(s)
	}
	return strings.Join(c, sep)
}
