package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode"

	"github.com/agenthof/agenthof/internal/apiclient"
	"github.com/agenthof/agenthof/internal/clientenv"
	"github.com/agenthof/agenthof/internal/config"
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
// it commits. Everything the server says is sanitised before it is printed.
func grantViaServer(base, token string, req grantRequest, accept, ifInstalled string, out io.Writer) int {
	verb := req.verb
	clientenv.WarnInsecureServer(base, os.Stderr)
	acceptWire := ""
	if accept != "" {
		acceptWire = "sha256:" + accept
	}
	res, err := apiclient.New(base, token, nil).Grant(context.Background(), verb, wireGrantRequest(req), acceptWire, ifInstalled)
	if err != nil {
		if errors.Is(err, apiclient.ErrUnauthorized) {
			_, _ = fmt.Fprintf(out, "registry %s: the server rejected the token\n", verb)
			return 1
		}
		_, _ = fmt.Fprintf(out, "registry %s: %s\n", verb, origin.Clean(err.Error()))
		if accept != "" {
			_, _ = fmt.Fprintln(out, "the change may have been installed; re-run without --accept to check")
		}
		return 1
	}
	return printGrantResult(out, verb, base, req, accept != "", res)
}

// safe drops every non-printable rune (control and ANSI bytes included) and
// applies no length cap: the disclosure must show what is being authorized.
func safe(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return -1
	}, s)
}

func safeJoin(ss []string, sep string) string {
	c := make([]string, len(ss))
	for i, s := range ss {
		c[i] = safe(s)
	}
	return strings.Join(c, sep)
}

// msgExecWidening is the native exec-widening warning, shown with a granted
// exec entry.
const msgExecWidening = "  this lets the agent have its declared exec runtime run that command on its own initiative; the runtime, not Agenthof, runs and confines it, and allowlisting an executable trusts that program's full capability surface\n"

// msgSpawnWidening is the native may_spawn-widening advisory, shown with a
// granted spawn target.
const msgSpawnWidening = "  this lets the agent start that child run (role/workflow) through the spawn door\n"

// printGrantResult renders the server's answer from its structured fields; a
// refusal is mapped by its machine code, never by its text. commit says which
// phase was asked: an answer that belongs to the other phase is unexpected and
// exits 1, so a script never takes a dry run for a commit.
func printGrantResult(out io.Writer, verb, base string, req grantRequest, commit bool, res apiclient.GrantResult) int {
	p := func(format string, a ...any) { _, _ = fmt.Fprintf(out, format, a...) }
	agent := safe(req.agent)
	srv := safe(base)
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
	// text is the server's message, or a generic line with the HTTP status.
	text := func() string {
		if m := origin.Clean(res.Message); m != "" {
			return m
		}
		return fmt.Sprintf("the server answered %d", res.HTTPStatus)
	}
	unexpected := func() int {
		p("registry %s: unexpected answer %q from %s\n", verb, origin.Clean(res.Outcome), srv)
		if commit {
			p("the change may have been installed; re-run without --accept to check\n")
		}
		return 1
	}
	switch res.Outcome {
	case apiclient.GrantDisclosure:
		// A commit never answers with a disclosure; and the re-run line below is
		// pasted by the operator, so both values must be exactly what they claim.
		if commit || !acceptRE.MatchString(res.Digest) || !ifInstalledRE.MatchString(res.InstalledHash) {
			return unexpected()
		}
		dir := map[string]string{"grant": "widening", "revoke": "narrowing"}[verb]
		kindNote := ""
		if req.kind == "exec" {
			kindNote = ": exec"
		}
		p("registry %s: proposed %s for agent %q%s on %s\n", verb, dir, agent, kindNote, srv)
		p("%s", describeWireChange(verb, res))
		note()
		p("accept-digest: %s\n", res.Digest)
		p("installed: %s\n", res.InstalledHash)
		p("NOTHING WAS CHANGED on %s. To %s this, run again with: --accept %s --if-installed %s\n", srv, verb, res.Digest, res.InstalledHash)
		return 0
	case apiclient.GrantNoop:
		p("registry %s: nothing to %s for agent %q on %s; nothing changed\n", verb, verb, agent, srv)
		if ifInstalledRE.MatchString(res.InstalledHash) {
			p("installed: %s\n", res.InstalledHash)
		}
		return 0
	case apiclient.GrantInstalled:
		if !commit {
			return unexpected()
		}
		p("%s: agent %q updated on %s\n", verb, agent, srv)
		p("%s", describeWireChange(verb, res))
		head()
		p("installed: %s\n", origin.Clean(res.ConfigHash))
		if res.Message == msgInstalledNotSigned {
			// The twin of apply --server: installed, but not a clean success.
			p("%s; an operator must run config sign on the server\n", msgInstalledNotSigned)
			return 1
		}
		note()
		return 0
	case apiclient.GrantInstalledNotRecorded:
		if !commit {
			return unexpected()
		}
		p("registry %s: installed on %s; %s NOT recorded in the ledger (the change stands; an operator must check the server's control ledger)\n", verb, srv, verb)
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
		msg := origin.Clean(res.Message)
		if msg != "" {
			p("note: %s\n", msg)
		}
		for _, e := range res.Errors {
			if e = origin.Clean(e); e != msg {
				p("%s\n", e)
			}
		}
		// The client surfaces no ledger head on a refusal (it drops it on every non-200).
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
		p("registry %s: the server rejected the request: %s\n", verb, text())
		return 1
	case apiclient.GrantError:
		p("registry %s: %s\n", verb, text())
		return 1
	}
	return unexpected()
}

// describeWireChange states the change from the structured GrantChange, with
// the server's before/after text when it sent one. Nothing is printed raw, and
// nothing is shortened.
func describeWireChange(verb string, res apiclient.GrantResult) string {
	c := res.Change
	if c == nil {
		return ""
	}
	var b strings.Builder
	target := safe(c.Target)
	switch c.Kind {
	case "tool":
		tools := "all tools (\"*\")"
		if len(c.Tools) > 0 {
			tools = safeJoin(c.Tools, ", ")
		}
		mode := safe(c.Mode)
		if mode == "" {
			mode = "(unchanged)"
		}
		_, _ = fmt.Fprintf(&b, "change %s: tool access on %q, tools: %s, mode: %s\n", safe(c.Effect), target, tools, mode)
	case "exec":
		entry := fmtExecEntry(config.ExecEntry{Exe: c.Target, ArgsPrefix: c.Args})
		_, _ = fmt.Fprintf(&b, "change %s: exec allowlist entry: %s\n", safe(c.Effect), entry)
		if verb == "grant" {
			b.WriteString(msgExecWidening)
		}
	case "spawn":
		_, _ = fmt.Fprintf(&b, "change %s: may_spawn target %q\n", safe(c.Effect), target)
		if verb == "grant" {
			b.WriteString(msgSpawnWidening)
		}
	case "model", "embedding":
		_, _ = fmt.Fprintf(&b, "change: %s model -> %q\n", safe(c.Kind), target)
	default:
		_, _ = fmt.Fprintf(&b, "change: %s\n", safe(c.Kind))
	}
	side := func(label, text string) {
		lines := strings.Split(strings.TrimRight(text, "\n"), "\n")
		if len(lines) == 1 {
			_, _ = fmt.Fprintf(&b, "  %s %s\n", label, strings.TrimLeft(safe(lines[0]), " "))
			return
		}
		_, _ = fmt.Fprintf(&b, "  %s\n", label)
		for _, l := range lines {
			_, _ = fmt.Fprintf(&b, "    %s\n", strings.TrimLeft(safe(l), " "))
		}
	}
	if res.Before != "" || res.After != "" {
		side("before:", res.Before)
		side("after: ", res.After)
	}
	return b.String()
}
