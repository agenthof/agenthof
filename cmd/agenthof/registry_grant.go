package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"gopkg.in/yaml.v3"

	"github.com/agenthof/agenthof/internal/authz"
	"github.com/agenthof/agenthof/internal/clientenv"
	"github.com/agenthof/agenthof/internal/config"
	"github.com/agenthof/agenthof/internal/control"
	"github.com/agenthof/agenthof/internal/ledger"
	"github.com/agenthof/agenthof/internal/origin"
	"github.com/agenthof/agenthof/internal/registry"
)

// registryGrantAppend records the grant and revoke events; a variable so a
// test can fail it.
var registryGrantAppend = control.Append

// grantBeforeExclusiveLock is a test seam: called after the consent check and
// just before the exclusive lock is taken. Nil in production.
var grantBeforeExclusiveLock func()

const msgGrantDeclined = "the accepted digest does not match the proposed agent file"

// argList is a repeatable string flag. Each occurrence is one token, kept
// byte-exact: there is no comma splitting, so a token may hold a comma or a
// space.
type argList []string

func (a *argList) String() string {
	if a == nil {
		return ""
	}
	return strings.Join(*a, " ")
}

func (a *argList) Set(v string) error {
	*a = append(*a, v)
	return nil
}

// grantRequest is one parsed `registry grant|revoke` invocation. Exactly one
// of the five kinds is requested, so each event is singly attributable.
type grantRequest struct {
	verb     string // "grant" | "revoke"
	agent    string
	kind     string // "tool" | "model" | "embedding" | "exec" | "spawn"
	resource string // tool kind
	tools    []string
	mode     string
	modeSet  bool     // --mode was given explicitly
	model    string   // grant --model/--embedding value
	execExe  string   // exec kind: the executable of the allowlist entry
	execArgs []string // exec kind: its args_prefix (empty = any arguments)

	spawnRole     string // spawn kind: the may_spawn target's role
	spawnWorkflow string // spawn kind: the may_spawn target's workflow
}

// grantProposal is the one in-memory mutation of an agent file: the bytes it
// would hold, what changed, and the digest of those bytes (the digest the
// operator consents to).
type grantProposal struct {
	path     string
	newBytes []byte
	change   config.GrantChange
	digest   string // lowercase hex sha256 of newBytes
	def      config.AgentDef
	before   []config.ToolGrant // the agent's grants before the edit
	// beforeExec is the agent's exec allowlist before the edit.
	beforeExec []config.ExecEntry
	// beforeSpawn is the agent's may_spawn list before the edit.
	beforeSpawn []config.SpawnTarget
}

// grantUsageLine is the usage synopsis a malformed registry grant or revoke
// invocation is shown.
func grantUsageLine(verb string) string {
	if verb == "revoke" {
		return "usage: agenthof registry revoke <agent> (--tool <resource> [--tools a,b | --mode read-only] | --model | --embedding | --exec <exe> [--exec-arg <token>]... | --may-spawn role/workflow)"
	}
	return "usage: agenthof registry grant <agent> (--tool <resource> [--tools a,b] [--mode read-only|read-write] | --model <m> | --embedding <m> | --exec <exe> [--exec-arg <token>]... | --may-spawn role/workflow) [--accept sha256:<hex>]"
}

// msgRevokeModelNeedsClear is the refusal for a revoke of a model kind that
// names a value (or, on the flag path, omits the clearing flag).
func msgRevokeModelNeedsClear(kind, agent string) string {
	return fmt.Sprintf("revoke clears the model: use --%s without a value; to set one use `registry grant %s --%s <model>`", kind, origin.Clean(agent), kind)
}

// grantProblemCode names one config-independent defect of a grant request.
// The set is closed: each front end renders a code in its own vocabulary (the
// native CLI in flags, the serve door in wire fields).
type grantProblemCode string

const (
	probBadVerb             grantProblemCode = "bad-verb"
	probToolNeedsResource   grantProblemCode = "tool-needs-resource"
	probToolName            grantProblemCode = "tool-name"
	probModeInvalid         grantProblemCode = "mode-invalid"
	probRevokeWriteMode     grantProblemCode = "revoke-write-mode"
	probRevokeModeNarrow    grantProblemCode = "revoke-mode-narrows-only"
	probRevokeModeAndTools  grantProblemCode = "revoke-mode-and-tools"
	probExecNeedsExe        grantProblemCode = "exec-needs-exe"
	probExecExeNotPrintable grantProblemCode = "exec-exe-not-printable"
	probExecExeTooLong      grantProblemCode = "exec-exe-too-long"
	probExecTooManyArgs     grantProblemCode = "exec-too-many-args"
	probExecArgNotPrintable grantProblemCode = "exec-arg-not-printable"
	probExecArgTooLong      grantProblemCode = "exec-arg-too-long"
	probSpawnShape          grantProblemCode = "spawn-shape"
	probSpawnNotPrintable   grantProblemCode = "spawn-not-printable"
	probModelGrantEmpty     grantProblemCode = "model-grant-empty"
	probModelRevokeValue    grantProblemCode = "model-revoke-value"
)

// grantProblem is a code plus the facts a renderer needs. It carries data
// only: no flag, no usage line, no path.
type grantProblem struct {
	code     grantProblemCode
	verb     string
	agent    string
	kind     string
	resource string
	token    string
	n, limit int
}

// validateGrantRequest is checkGrantRequest rendered for the native CLI: the
// normalized request and a usage message, "" when the request is valid.
func validateGrantRequest(req grantRequest) (grantRequest, string) {
	req, p := checkGrantRequest(req)
	if p == nil {
		return req, ""
	}
	return req, cliGrantProblem(*p)
}

// checkGrantRequest runs the checks on a grantRequest that need no
// configuration: tool names, the mode rules, the exec argv limits, the
// may_spawn shape and the model value, and applies the defaults of a new tool
// grant (all tools, read-only). It returns the normalized request and the
// first problem, nil when the request is valid. Checks that need the loaded
// configuration stay with the edit. The caller has already ensured exactly
// one kind is requested.
func checkGrantRequest(req grantRequest) (grantRequest, *grantProblem) {
	verb, agent := req.verb, req.agent
	prob := func(code grantProblemCode) (grantRequest, *grantProblem) {
		return req, &grantProblem{code: code, verb: verb, agent: agent, kind: req.kind, resource: req.resource}
	}
	if verb != "grant" && verb != "revoke" {
		return prob(probBadVerb)
	}
	switch req.kind {
	case "tool":
		if req.resource == "" {
			return prob(probToolNeedsResource)
		}
		for _, t := range req.tools {
			if t != "*" && !mcpToolNameRE.MatchString(t) {
				r, p := prob(probToolName)
				p.token = t
				return r, p
			}
		}
		if verb == "grant" {
			if len(req.tools) == 0 {
				req.tools = []string{"*"}
			}
			if !req.modeSet {
				req.mode = "read-only"
			}
			if req.mode != "read-only" && req.mode != "read-write" {
				return prob(probModeInvalid)
			}
		} else {
			if req.modeSet && req.mode == "read-write" {
				return prob(probRevokeWriteMode)
			}
			if req.modeSet && req.mode != "read-only" {
				return prob(probRevokeModeNarrow)
			}
			if req.modeSet && len(req.tools) > 0 {
				return prob(probRevokeModeAndTools)
			}
		}
	case "exec":
		if p := checkExecArgv(req.execExe, req.execArgs); p != nil {
			p.verb = verb
			return req, p
		}
	case "spawn":
		role, workflow := req.spawnRole, req.spawnWorkflow
		if role == "" || workflow == "" || strings.Contains(role, "/") || strings.Contains(workflow, "/") {
			return prob(probSpawnShape)
		}
		if !printableToken(role) || !printableToken(workflow) {
			return prob(probSpawnNotPrintable)
		}
	case "model", "embedding":
		if verb == "grant" {
			if req.model == "" {
				return prob(probModelGrantEmpty)
			}
		} else if req.model != "" {
			return prob(probModelRevokeValue)
		}
	}
	return req, nil
}

// cliGrantProblem renders a problem as the native CLI always has: in flags,
// with the usage line where it always followed.
func cliGrantProblem(p grantProblem) string {
	usageLine := grantUsageLine(p.verb)
	agent, res := origin.Clean(p.agent), origin.Clean(p.resource)
	switch p.code {
	case probBadVerb:
		return fmt.Sprintf("the verb must be grant or revoke, not %q", origin.Clean(p.verb))
	case probToolNeedsResource:
		return "--tool needs a tool resource name\n" + usageLine
	case probToolName:
		return fmt.Sprintf("--tools: %q is not a valid tool name (letters, digits and _ . : / - only)", origin.Clean(p.token))
	case probModeInvalid:
		return "--mode must be read-only or read-write"
	case probRevokeWriteMode:
		return fmt.Sprintf("revoke only narrows; to widen a grant to read-write use `registry grant %s --tool %s --mode read-write`", agent, res)
	case probRevokeModeNarrow:
		return "--mode can only narrow to read-only"
	case probRevokeModeAndTools:
		return "name --tools or --mode, not both"
	case probExecNeedsExe:
		return "--exec needs an executable name\n" + usageLine
	case probExecExeNotPrintable:
		return "--exec: the executable has a non-printable character\n" + usageLine
	case probExecExeTooLong:
		return fmt.Sprintf("--exec: the executable is %d bytes; the cap is %d\n%s", p.n, p.limit, usageLine)
	case probExecTooManyArgs:
		return fmt.Sprintf("--exec-arg: %d arguments; the cap is %d\n%s", p.n, p.limit, usageLine)
	case probExecArgNotPrintable:
		return "--exec-arg: an argument has a non-printable character\n" + usageLine
	case probExecArgTooLong:
		return fmt.Sprintf("--exec-arg: an argument is %d bytes; the cap is %d\n%s", p.n, p.limit, usageLine)
	case probSpawnShape:
		return "--may-spawn must be role/workflow (exactly one '/')\n" + usageLine
	case probSpawnNotPrintable:
		return "--may-spawn: role/workflow has a non-printable character"
	case probModelGrantEmpty:
		return fmt.Sprintf("grant sets a model: give a model name; to clear it use `registry revoke %s --%s`", agent, p.kind)
	case probModelRevokeValue:
		return msgRevokeModelNeedsClear(p.kind, p.agent)
	}
	return "invalid request"
}

// cmdRegistryGrant is `registry grant|revoke <agent> ...`: the verb is the
// direction. grant only widens an agent's rights and always discloses the
// widening and requires --accept sha256:<digest> of the post-edit agent file;
// revoke only narrows and never prompts. It edits the working agent file in
// place and ledgers the change; it installs nothing (apply is its own act).
// All output, disclosures and refusals alike, goes to out, as for the other
// registry subcommands.
func cmdRegistryGrant(verb string, argv []string, out io.Writer) int {
	agent := ""
	if len(argv) > 0 && !strings.HasPrefix(argv[0], "-") {
		agent, argv = argv[0], argv[1:]
	}
	fs := flag.NewFlagSet("registry "+verb, flag.ContinueOnError)
	tool := fs.String("tool", "", "tool resource to "+verb+" access to")
	toolsFlag := fs.String("tools", "", "comma-separated tool names with --tool (default: all tools, \"*\")")
	var modeHelp string
	if verb == "grant" {
		modeHelp = "with --tool: read-only (default on a new grant) or read-write"
	} else {
		modeHelp = "with --tool: narrow read-write grants to read-only (instead of --tools)"
	}
	mode := fs.String("mode", "", modeHelp)
	var modelVal, embedVal *string
	var modelClear, embedClear *bool
	var accept *string
	if verb == "grant" {
		modelVal = fs.String("model", "", "set or change the agent's chat model")
		embedVal = fs.String("embedding", "", "set or change the agent's embedding model")
		accept = fs.String("accept", "", "consent: proceed only if the proposed agent file's digest is this sha256:<hex>, as disclosed by a run without --accept")
	} else {
		accept = fs.String("accept", "", "when targeting a server: commit the disclosed narrowing whose digest is this sha256:<hex>, as disclosed by a run without --accept")
		modelClear = fs.Bool("model", false, "clear the agent's chat model")
		embedClear = fs.Bool("embedding", false, "clear the agent's embedding model")
	}
	execExe := fs.String("exec", "", "exec allowlist entry to "+verb+": the executable (with --exec-arg for its leading arguments)")
	var execArgs argList
	fs.Var(&execArgs, "exec-arg", "with --exec: one leading argument of the entry; repeat for several (each is taken verbatim, no comma splitting)")
	maySpawn := fs.String("may-spawn", "", "may_spawn target to "+verb+", written role/workflow (the child run the agent may start)")
	cfgDir := fs.String("config", "./config", "working configuration directory edited in place")
	controlLog := fs.String("control-log", ".agenthof/control.jsonl", "control-plane ledger path; the installed configuration is read from installed/ beside it")
	as := fs.String("as", "", "invoker identity (defaults to the OS user); ignored when --token is given")
	groups := fs.String("groups", "", "comma-separated groups asserted for the --as identity; DEV ONLY — self-asserted, not verified, ignored when --token is given")
	token := fs.String("token", "", "raw OIDC token to authenticate the invoker (env AGENTHOF_TOKEN fallback); when set, identity comes from the token, not --as/--groups; it must carry a verified email")
	server := fs.String("server", "", verb+" over an agenthof serve API at this base URL (env AGENTHOF_SERVER); needs --token/AGENTHOF_TOKEN; edits the server's installed configuration, not --config")
	ifInstalled := fs.String("if-installed", "", "when targeting a server, with --accept: the installed configuration hash the disclosure reported (sha256:<hex>)")
	fs.SetOutput(out)
	if err := fs.Parse(argv); err != nil {
		return 2
	}
	if agent == "" && fs.NArg() == 1 {
		agent = fs.Arg(0)
	} else if fs.NArg() > 0 {
		_, _ = fmt.Fprintf(out, "registry %s: unexpected argument %q\n", verb, origin.Clean(fs.Arg(0)))
		return 2
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })

	usageLine := grantUsageLine(verb)
	usage := func(format string, a ...any) int {
		_, _ = fmt.Fprintf(out, "registry "+verb+": "+format+"\n", a...)
		return 2
	}
	req := grantRequest{verb: verb, agent: agent, mode: *mode, modeSet: set["mode"]}
	targets := 0
	for _, n := range []string{"tool", "model", "embedding", "exec", "may-spawn"} {
		if set[n] {
			targets++
		}
	}
	if agent == "" || targets != 1 {
		return usage("name an agent and exactly one of --tool, --model, --embedding, --exec, --may-spawn\n%s", usageLine)
	}
	if set["exec-arg"] && !set["exec"] {
		return usage("--exec-arg goes with --exec\n%s", usageLine)
	}
	switch {
	case set["tool"]:
		req.kind, req.resource = "tool", *tool
		req.tools = splitList(*toolsFlag)
	case set["exec"]:
		if set["tools"] || set["mode"] {
			return usage("--tools and --mode go with --tool")
		}
		req.kind, req.execExe = "exec", *execExe
		if len(execArgs) > 0 {
			req.execArgs = []string(execArgs)
		}
	case set["may-spawn"]:
		if set["tools"] || set["mode"] {
			return usage("--tools and --mode go with --tool")
		}
		req.kind = "spawn"
		// A missing "/" leaves workflow empty, which validateGrantRequest refuses.
		req.spawnRole, req.spawnWorkflow, _ = strings.Cut(*maySpawn, "/")
	default:
		if set["tools"] || set["mode"] {
			return usage("--tools and --mode go with --tool")
		}
		if set["embedding"] {
			req.kind = "embedding"
		} else {
			req.kind = "model"
		}
		if verb == "grant" {
			req.model = *modelVal
			if req.kind == "embedding" {
				req.model = *embedVal
			}
		} else {
			clear := *modelClear
			if req.kind == "embedding" {
				clear = *embedClear
			}
			if !clear {
				return usage("%s", msgRevokeModelNeedsClear(req.kind, agent))
			}
		}
	}
	req, msg := validateGrantRequest(req)
	if msg != "" {
		return usage("%s", msg)
	}
	if req.kind == "exec" && strings.ContainsFunc(req.execExe, unicode.IsSpace) {
		_, _ = fmt.Fprintf(out, "warning: the executable %q contains whitespace; it is matched as one executable name, not split into arguments (use --exec-arg for arguments)\n", req.execExe)
	}
	if base := clientenv.ServerBase(*server); base != "" {
		tok := clientenv.ServerToken(*token)
		if tok == "" {
			return usage("a server target (--server or AGENTHOF_SERVER) needs --token or AGENTHOF_TOKEN")
		}
		var d string
		if set["accept"] {
			var ok bool
			if d, ok = parseAccept(*accept); !ok {
				return usage("--accept must be sha256:<64 lowercase hex digits>")
			}
			if !ifInstalledRE.MatchString(*ifInstalled) {
				return usage("--accept against a server needs --if-installed sha256:<64 lowercase hex digits> (the installed hash the disclosure printed)")
			}
		} else if set["if-installed"] {
			return usage("--if-installed goes with --accept")
		}
		if set["as"] || set["groups"] {
			_, _ = fmt.Fprintln(os.Stderr, "registry "+verb+": --as/--groups are ignored when targeting a server; the server authenticates your --token")
		}
		if set["config"] || set["control-log"] {
			_, _ = fmt.Fprintln(os.Stderr, "registry "+verb+": --config/--control-log are ignored when targeting a server; the change is made to the server's installed configuration")
		}
		return grantViaServer(base, tok, req, d, *ifInstalled, out)
	}
	if set["if-installed"] {
		return usage("--if-installed needs a server target (--server or AGENTHOF_SERVER)")
	}
	if verb == "revoke" && set["accept"] {
		return usage("--accept needs a server target (--server or AGENTHOF_SERVER); a local revoke never prompts")
	}
	var acceptDigest string
	if verb == "grant" && *accept != "" {
		d, ok := parseAccept(*accept)
		if !ok {
			return usage("--accept must be sha256:<64 lowercase hex digits>")
		}
		acceptDigest = d
	}

	inv, assertedAs, refused, usageErr, verifyErr := resolveInvoker(*as, *groups, *token)
	if usageErr {
		_, _ = fmt.Fprintf(out, "registry %s: AGENTHOF_OIDC_ISSUER must be set in the environment to authenticate --token\n", verb)
		return 2
	}
	if !controlLedgerWritable("registry "+verb, *controlLog, out) {
		return 1
	}
	refuse := func(format string, a ...any) int {
		_, _ = fmt.Fprintf(out, "registry "+verb+": "+format+"\n", a...)
		return 1
	}
	record := func(outcome string, reason *control.Reason, p *control.GrantChange, code int) int {
		head, err := registryGrantAppend(*controlLog, control.Event{
			Action:     verb,
			Agent:      agent,
			Outcome:    outcome,
			Reason:     reason,
			Invoker:    inv,
			AssertedAs: assertedAs,
			Witness:    control.CaptureWitness(),
			Grant:      p,
		})
		if err != nil {
			_, _ = fmt.Fprintln(out, err)
			return 1
		}
		_, _ = fmt.Fprintf(out, "control head: seq=%d sha256=%s\n", head.Count, head.Hash)
		return code
	}
	if refused {
		_, _ = fmt.Fprintf(out, "registry %s: token authentication failed: %v\n", verb, verifyErr)
		return record("refused", &control.Reason{Code: control.CodeTokenVerificationFailed, Message: "token verification failed"}, nil, 1)
	}

	// Recorded errors name files relative to the control root and store; the
	// printed line keeps the full error.
	roots := rootsFor(*controlLog, "", "", "")
	store := installedStore(*controlLog)
	unlock, lockErr := ledger.LockFileShared(installedLock(*controlLog))
	if lockErr != nil {
		if errors.Is(lockErr, ledger.ErrLockHeld) {
			return refuse("%s", msgLockBusy)
		}
		_, _ = fmt.Fprintln(out, lockErr)
		return record("error", &control.Reason{Code: control.CodeIOError, Message: roots.recordedReason(lockErr)}, nil, 1)
	}
	instCfg, hash, installed, instErrs, refusal, adopted := func() (config.Config, string, bool, []error, *verifyRefusal, *control.Reason) {
		defer unlock()
		cfg, h, ok, errs := config.LoadInstalled(store)
		if len(errs) > 0 || !ok {
			return cfg, h, ok, errs, nil, nil
		}
		records, _, rf := vouchInstalled(*controlLog, h)
		if rf != nil {
			return cfg, h, ok, nil, rf, nil
		}
		return cfg, h, ok, nil, nil, refuseIfAdoptedLineage(records, ok)
	}()
	if len(instErrs) > 0 {
		for _, e := range instErrs {
			_, _ = fmt.Fprintln(out, e)
		}
		_, _ = fmt.Fprint(out, installedHatch("registry "+verb, verb, store))
		return record("error", &control.Reason{Code: control.CodeIOError, Message: roots.recordedReason(instErrs[0])}, nil, 1)
	}
	if !installed {
		_, _ = fmt.Fprintf(out, "registry %s: %s\n", verb, msgNothingInstalled)
		_, _ = fmt.Fprintf(out, "%s under %s; run: agenthof apply --config <dir> --control-log %s\n", msgNoConfigInstalled, store, *controlLog)
		return record("refused", &control.Reason{Code: control.CodeNotAuthorized, Message: msgNothingInstalled}, nil, 1)
	}
	if refusal != nil {
		switch {
		case refusal.Transient():
			return refuse("%s", msgLockBusy)
		case refusal.Kind != verifyNotOnRecord:
			return refuse("%s", refusal.Error())
		}
		_, _ = fmt.Fprintf(out, "registry %s: %s\n", verb, refusal.Error())
		return record("refused", vouchRefused(refusal), nil, 1)
	}
	if adopted != nil {
		_, _ = fmt.Fprintf(out, "registry %s: %s\n", verb, adopted.Message)
		return record("refused", adopted, nil, 1)
	}
	// The verb is the op: grant needs the grant op, revoke the revoke op, so a
	// role may be allowed to narrow without being allowed to widen.
	if !authz.ControlAllows(instCfg.Roles, inv, verb) {
		reason := control.NotAuthorized(verb)
		_, _ = fmt.Fprintf(out, "registry %s: %s\n", verb, reason.Message)
		return record("refused", reason, nil, 1)
	}

	// The caller does the I/O: it reads agent files from the config directory
	// and loads the working configuration afresh for each of the two passes
	// (decide, then again under the lock before writing).
	readAgentFile := func(sf string) ([]byte, error) {
		return os.ReadFile(filepath.Join(*cfgDir, filepath.FromSlash(sf)))
	}
	decide := func() (grantProposal, bool, int) {
		workCfg, loadErrs := config.LoadDir(*cfgDir)
		if len(loadErrs) > 0 {
			for _, e := range loadErrs {
				_, _ = fmt.Fprintln(out, origin.Clean(e.Error()))
			}
			return grantProposal{}, false, refuse("the configuration in %s does not load; fix it before editing", *cfgDir)
		}
		return renderGrantOutcome(out, *cfgDir, verb, proposeEdit(req, workCfg, instCfg, readAgentFile))
	}
	p, noop, code := decide()
	if code != 0 {
		return code
	}
	if noop {
		return nothingTo(out, verb, req, p.beforeExec)
	}
	var payload *control.GrantChange

	// A pending edit elsewhere in the directory is installed by apply too.
	var dirNote string
	if cur, err := config.HashDir(*cfgDir); err == nil && cur != hash {
		dirNote = fmt.Sprintf("note: the configuration in %s differs from the installed configuration; apply installs the WHOLE directory, including those other edits, and may re-enable an agent the kill switch disabled\n", *cfgDir)
	}

	if verb == "grant" {
		kindNote := ""
		if req.kind == "exec" {
			kindNote = ": exec"
		}
		_, _ = fmt.Fprintf(out, "registry grant: proposed widening for agent %q%s\n", origin.Clean(agent), kindNote)
		_, _ = fmt.Fprint(out, describeChange(p))
		if prov := p.def.Provenance; prov != nil {
			_, _ = fmt.Fprintf(out, "note: this agent was enrolled from card version %s; this widening may go beyond what card version %s requested\n",
				origin.Clean(prov.CardVersion), origin.Clean(prov.CardVersion))
		}
		_, _ = fmt.Fprint(out, dirNote)
		_, _ = fmt.Fprintf(out, "accept-digest: sha256:%s\n", p.digest)
		if acceptDigest == "" {
			_, _ = fmt.Fprintf(out, "nothing written. To grant this, run again with: --accept sha256:%s\n(the digest binds the edited agent file, not the --config directory; check that too)\n", p.digest)
			return 0
		}
		if err := checkAccept("sha256:"+acceptDigest, p.digest); err != nil {
			_, _ = fmt.Fprintf(out, "registry grant: %s; nothing written\n", msgGrantDeclined)
			return record("refused", &control.Reason{Code: control.CodeConsentDeclined, Message: msgGrantDeclined}, toControlGrant(p, ""), 1)
		}
	}

	if grantBeforeExclusiveLock != nil {
		grantBeforeExclusiveLock()
	}
	// Write, under the installed-configuration lock, and only if the installed
	// configuration is still the one this decision was made against.
	wunlock, lockErr := ledger.LockFile(installedLock(*controlLog))
	if lockErr != nil {
		if errors.Is(lockErr, ledger.ErrLockHeld) {
			return refuse("%s", msgLockBusy)
		}
		return refuse("%v", lockErr)
	}
	defer wunlock()
	if cur, ok, err := config.InstalledHash(store); err != nil || !ok || cur != hash {
		return refuse("the installed configuration changed while editing; nothing written; run again")
	}
	// Judge the write against the files as they are now.
	p2, noop, code := decide()
	if code != 0 {
		return code
	}
	if noop {
		return nothingTo(out, verb, req, p.beforeExec)
	}
	if verb == "grant" && p2.digest != p.digest {
		return refuse("the agent file or configuration changed since the digest was disclosed; nothing written; run again")
	}
	// Record the digest sourced from the bytes about to be written. It equals
	// the consented acceptDigest (checkAccept verified the match and the p2==p
	// check above preserved it); sourcing it from p2 keeps the recorded digest
	// tied to the written bytes rather than the input flag.
	p, payload = p2, toControlGrant(p2, p2.digest)

	snap, err := snapshot(p.path)
	if err != nil {
		return refuse("%v; nothing written", err)
	}
	fail := func(cause string, a ...any) int {
		msg := fmt.Sprintf(cause, a...)
		if err := snap.restore(); err != nil {
			return refuse("%s; the edit could NOT be reverted: check %s by hand", msg, p.path)
		}
		return refuse("%s; the edit was reverted", msg)
	}
	if err := config.WriteFileAtomic(p.path, p.newBytes); err != nil {
		return fail("%v", err)
	}
	// Confirm the written state validates before ledgering it, so a recorded
	// success always describes a validated, written configuration.
	wroteCfg, reloadErrs := config.LoadDir(*cfgDir)
	if len(reloadErrs) > 0 {
		return fail("the written configuration does not load: %s", origin.Clean(reloadErrs[0].Error()))
	}
	if _, verrs := registry.Build(wroteCfg); len(verrs) > 0 {
		return fail("the written configuration does not validate: %s", origin.Clean(verrs[0].Error()))
	}
	head, err := registryGrantAppend(*controlLog, control.Event{
		Action:     verb,
		Agent:      agent,
		Outcome:    "success",
		Invoker:    inv,
		AssertedAs: assertedAs,
		Witness:    control.CaptureWitness(),
		Grant:      payload,
	})
	if err != nil {
		_, _ = fmt.Fprintln(out, err)
		return fail("the change could not be recorded")
	}
	_, _ = fmt.Fprintf(out, "%s: agent %q, 1 file edited under %s\n", verb, origin.Clean(agent), *cfgDir)
	_, _ = fmt.Fprint(out, describeChange(p))
	_, _ = fmt.Fprintf(out, "control head: seq=%d sha256=%s\n", head.Count, head.Hash)
	_, _ = fmt.Fprint(out, dirNote)
	_, _ = fmt.Fprintf(out, "next: agenthof apply --config %s\n", *cfgDir)
	return 0
}

// onlyTargetChanged reports whether before and after differ at most in the
// field req targets: the model, the embedding model, the exec allowlist (never
// the rest of the exec block), the may_spawn list, or the grants on
// req.resource. Everything else must be unchanged.
func onlyTargetChanged(before, after config.AgentDef, req grantRequest) bool {
	mask := func(a config.AgentDef) config.AgentDef {
		switch req.kind {
		case "model":
			a.Model = ""
		case "embedding":
			a.EmbeddingModel = ""
		case "exec":
			// Only the allowlist: runtime, url and timeout stay compared.
			a.Exec.Allow = nil
		case "spawn":
			a.MaySpawn = nil
		default: // "tool"
			var kept []config.ToolGrant
			for _, g := range a.Tools {
				if g.Resource != req.resource {
					kept = append(kept, g)
				}
			}
			a.Tools = kept
		}
		return a
	}
	return reflect.DeepEqual(mask(before), mask(after))
}

// coversTool reports whether g confers tool: a ["*"] grant covers any tool.
func coversTool(g config.ToolGrant, tool string) bool {
	return g.AllTools() || slices.Contains(g.Tools, tool)
}

// requestsAllTools reports whether a tool request names "*".
func requestsAllTools(tools []string) bool { return slices.Contains(tools, "*") }

// grantSatisfied reports whether the resource's decoded grants already hold
// what a grant request asks: at least one grant, every grant covering the
// requested tools (all of them for "*"), and read-write on every grant when
// that mode is requested.
func grantSatisfied(gs []config.ToolGrant, tools []string, all bool, mode string) bool {
	if len(gs) == 0 {
		return false
	}
	for _, g := range gs {
		if all && !g.AllTools() {
			return false
		}
		if !all {
			for _, t := range tools {
				if !coversTool(g, t) {
					return false
				}
			}
		}
		if mode == "read-write" && g.Mode != "read-write" {
			return false
		}
	}
	return true
}

// revokeHolds reports whether the resource's decoded grants hold anything a
// revoke request would take away: any grant (whole removal), any read-write
// grant (narrow to read-only), or any of the named tools.
func revokeHolds(gs []config.ToolGrant, tools []string, mode string) bool {
	switch {
	case mode == "" && (len(tools) == 0 || requestsAllTools(tools)):
		return len(gs) > 0
	case mode != "":
		return slices.ContainsFunc(gs, func(g config.ToolGrant) bool { return g.Mode == "read-write" })
	}
	for _, g := range gs {
		for _, t := range tools {
			if coversTool(g, t) {
				return true
			}
		}
	}
	return false
}

// noopHeldNothing is the construct-agnostic check behind a reported no-op: the
// decoded agent must genuinely have nothing to change for the request. If it
// holds something the node view did not see, the no-op would be false. It is a
// variable so a test can prove proposeEdit consults it.
var noopHeldNothing = func(req grantRequest, before config.AgentDef) error {
	switch req.kind {
	case "model", "embedding":
		cur := before.Model
		if req.kind == "embedding" {
			cur = before.EmbeddingModel
		}
		if cur != req.model {
			return fmt.Errorf("the agent's %s is %q, which could not be read plainly", req.kind, cur)
		}
	case "exec":
		if req.verb == "revoke" {
			// A revoke removes the exact entry; a no-op means none matches
			// exactly (coverage by a broader entry is still a no-op, not a miss).
			for _, e := range before.Exec.Allow {
				if e.Exe == req.execExe && slices.Equal(e.ArgsPrefix, req.execArgs) {
					return errors.New("the agent holds this exec entry but it could not be read plainly")
				}
			}
			return nil
		}
		// A grant is a no-op only when the entry is already covered.
		if !config.ExecAllowCovers(before.Exec.Allow, req.execExe, req.execArgs) {
			return errors.New("the agent does not hold this exec entry yet it was reported as held")
		}
	case "spawn":
		target := config.SpawnTarget{Role: req.spawnRole, Workflow: req.spawnWorkflow}
		held := slices.Contains(before.MaySpawn, target)
		if req.verb == "revoke" {
			if held {
				return errors.New("the agent holds this may_spawn target but it could not be read plainly")
			}
			return nil
		}
		if !held {
			return errors.New("the agent does not hold this may_spawn target yet it was reported as held")
		}
	default:
		gs := grantsFor(before.Tools, req.resource)
		if req.verb == "revoke" {
			if revokeHolds(gs, req.tools, ifModeSet(req)) {
				return errors.New("the agent holds this but it could not be read plainly")
			}
			return nil
		}
		if !grantSatisfied(gs, req.tools, requestsAllTools(req.tools), req.mode) {
			return errors.New("the agent does not hold this yet it was reported as held")
		}
	}
	return nil
}

// editTookEffect asserts, on the decoded before and after states, that the
// change the mutator claimed (ch) is what actually happened to the target. It
// is a variable only so a test can prove proposeEdit consults it; production
// never reassigns it, and a test that overrides it must stay sequential.
var editTookEffect = func(req grantRequest, ch config.GrantChange, before, after config.AgentDef) error {
	switch ch.Kind {
	case "model", "embedding":
		b, a := before.Model, after.Model
		if ch.Kind == "embedding" {
			b, a = before.EmbeddingModel, after.EmbeddingModel
		}
		if b != ch.From {
			return fmt.Errorf("%s was %q, not %q", ch.Kind, b, ch.From)
		}
		if a != ch.To {
			return fmt.Errorf("%s is %q, not %q", ch.Kind, a, ch.To)
		}
	case "tool":
		bg, ag := grantsFor(before.Tools, ch.Resource), grantsFor(after.Tools, ch.Resource)
		if reflect.DeepEqual(bg, ag) {
			return fmt.Errorf("the grants on %q are unchanged", ch.Resource)
		}
		if ch.Widened {
			tools := ch.Tools
			all := len(tools) == 0
			if !grantSatisfied(ag, tools, all, ch.Mode) {
				return fmt.Errorf("the grants on %q do not hold the requested grant", ch.Resource)
			}
			return nil
		}
		if want := expectedAfterRevoke(bg, req); !sameGrants(want, ag) {
			return fmt.Errorf("the grants on %q are not what the request leaves", ch.Resource)
		}
	default:
		return fmt.Errorf("unknown change kind %q", ch.Kind)
	}
	return nil
}

// expectedAfterRevoke is what a revoke request must leave on the resource,
// computed from the decoded before-state alone: named tools removed from each
// grant (an emptied grant dropped), read-write grants lowered to read-only, or
// every grant removed.
func expectedAfterRevoke(before []config.ToolGrant, req grantRequest) []config.ToolGrant {
	mode := ifModeSet(req)
	if mode == "" && (len(req.tools) == 0 || requestsAllTools(req.tools)) {
		return nil
	}
	var out []config.ToolGrant
	for _, g := range before {
		if mode != "" {
			if g.Mode == "read-write" {
				g.Mode = "read-only"
			}
			out = append(out, g)
			continue
		}
		var left []string
		for _, t := range g.Tools {
			if !slices.Contains(req.tools, t) {
				left = append(left, t)
			}
		}
		if len(g.Tools) > 0 && len(left) == 0 {
			continue
		}
		g.Tools = left
		out = append(out, g)
	}
	return out
}

// sameGrants compares grant lists, treating nil and empty tool lists alike.
func sameGrants(a, b []config.ToolGrant) bool {
	norm := func(gs []config.ToolGrant) []config.ToolGrant {
		out := make([]config.ToolGrant, len(gs))
		for i, g := range gs {
			if len(g.Tools) == 0 {
				g.Tools = nil
			}
			out[i] = g
		}
		return out
	}
	return reflect.DeepEqual(norm(a), norm(b))
}

// printableToken reports whether s is valid UTF-8 with only printable runes —
// the same predicate origin.Clean applies, so what is validated is what is
// shown and what is written (consent fidelity).
func printableToken(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

// checkExecArgv validates an exec request before anything is read or
// mutated, returning the first problem or nil. The tokens are stored verbatim,
// so they must be printable and within the ledger's argv bounds.
func checkExecArgv(exe string, args []string) *grantProblem {
	if exe == "" {
		return &grantProblem{code: probExecNeedsExe}
	}
	if !printableToken(exe) {
		return &grantProblem{code: probExecExeNotPrintable}
	}
	if len(exe) > control.MaxEnrollArgLen {
		return &grantProblem{code: probExecExeTooLong, n: len(exe), limit: control.MaxEnrollArgLen}
	}
	if len(args) > control.MaxEnrollCommand {
		return &grantProblem{code: probExecTooManyArgs, n: len(args), limit: control.MaxEnrollCommand}
	}
	for _, a := range args {
		if !printableToken(a) {
			return &grantProblem{code: probExecArgNotPrintable}
		}
		if len(a) > control.MaxEnrollArgLen {
			return &grantProblem{code: probExecArgTooLong, n: len(a), limit: control.MaxEnrollArgLen}
		}
	}
	return nil
}

// execEditExact is the semantic check on an exec edit, over the DECODED
// result: the edited allowlist must equal the original plus (grant) or minus
// (revoke) exactly the one requested entry, and the rest of the exec block
// (runtime, url, timeout) must be unchanged. It backs up the structural
// checks, which a YAML anchor or merge could otherwise defeat.
func execEditExact(was, now config.AgentDef, req grantRequest) bool {
	if was.Exec.Runtime != now.Exec.Runtime || was.Exec.URL != now.Exec.URL || was.Exec.Timeout != now.Exec.Timeout {
		return false
	}
	same := func(e config.ExecEntry) bool {
		return e.Exe == req.execExe && slices.Equal(e.ArgsPrefix, req.execArgs)
	}
	var want []config.ExecEntry
	if req.verb == "grant" {
		want = append(append(want, was.Exec.Allow...), config.ExecEntry{Exe: req.execExe, ArgsPrefix: req.execArgs})
	} else {
		for _, e := range was.Exec.Allow {
			if !same(e) {
				want = append(want, e)
			}
		}
	}
	return slices.EqualFunc(want, now.Exec.Allow, func(a, b config.ExecEntry) bool {
		return a.Exe == b.Exe && slices.Equal(a.ArgsPrefix, b.ArgsPrefix)
	})
}

// spawnEditExact is the semantic check on a may_spawn edit, over the DECODED
// result: the edited list must equal the original plus (grant) or minus
// (revoke) exactly the one requested target. It backs up the structural check,
// which a YAML anchor or merge could otherwise defeat.
func spawnEditExact(was, now config.AgentDef, req grantRequest) bool {
	target := config.SpawnTarget{Role: req.spawnRole, Workflow: req.spawnWorkflow}
	var want []config.SpawnTarget
	if req.verb == "grant" {
		want = append(append(want, was.MaySpawn...), target)
	} else {
		for _, t := range was.MaySpawn {
			if t != target {
				want = append(want, t)
			}
		}
	}
	return slices.Equal(want, now.MaySpawn)
}

// danglingAlias reports whether any alias in the tree points at a node that is
// no longer structurally reachable — the state an edit leaves when it removes
// an anchor-bearing node an alias elsewhere still references. The match is by
// node identity, not anchor name: a parsed alias's Alias pointer still targets
// the removed node even when another node reuses the same anchor name, so a
// duplicate name cannot defeat the check (and a legitimate edit that keeps the
// anchor node — grants reuse it via setScalar — resolves and is not flagged).
func danglingAlias(n *yaml.Node) bool {
	reachable := map[*yaml.Node]bool{}
	var mark func(*yaml.Node)
	mark = func(m *yaml.Node) {
		if m == nil || reachable[m] {
			return
		}
		reachable[m] = true
		for _, c := range m.Content { // structural children only, never Alias targets
			mark(c)
		}
	}
	mark(n)
	var walk func(*yaml.Node) bool
	walk = func(m *yaml.Node) bool {
		if m == nil {
			return false
		}
		if m.Kind == yaml.AliasNode {
			return m.Alias == nil || !reachable[m.Alias]
		}
		for _, c := range m.Content {
			if walk(c) {
				return true
			}
		}
		return false
	}
	return walk(n)
}

// grantReasonCode names one cause a proposed edit is refused. The set is
// closed: every refusal of proposeEdit is exactly one of these.
type grantReasonCode string

const (
	reasonUnknownAgent     grantReasonCode = "unknown-agent"
	reasonSpawnOnlyExec    grantReasonCode = "spawn-only-exec"
	reasonGrantOnlyWidens  grantReasonCode = "grant-only-widens"
	reasonReadFile         grantReasonCode = "read-file"
	reasonPlainKeys        grantReasonCode = "plain-keys"
	reasonYAMLParse        grantReasonCode = "yaml-parse"
	reasonNotMapping       grantReasonCode = "not-mapping"
	reasonModelUndefined   grantReasonCode = "model-undefined"
	reasonUnknownKind      grantReasonCode = "unknown-kind"
	reasonMutator          grantReasonCode = "mutator"
	reasonNoopCrossCheck   grantReasonCode = "noop-cross-check"
	reasonWrongDirection   grantReasonCode = "wrong-direction"
	reasonDanglingAlias    grantReasonCode = "dangling-alias"
	reasonEncode           grantReasonCode = "encode"
	reasonEditNotParse     grantReasonCode = "edited-file-not-parse"
	reasonOtherFieldChange grantReasonCode = "other-field-changed"
	reasonExecBeyondEntry  grantReasonCode = "exec-beyond-entry"
	reasonSpawnBeyondEntry grantReasonCode = "spawn-beyond-target"
	reasonNoEffect         grantReasonCode = "edit-no-effect"
	reasonInvalidGrant     grantReasonCode = "invalid-grant"
	reasonCandidateInvalid grantReasonCode = "candidate-invalid"
	reasonBadVerb          grantReasonCode = "bad-verb"
)

// grantReason is why an edit was refused. It carries data only: no path, no
// directory, no front-end phrasing, so the native renderer and a serve door
// each build their own message from it.
type grantReason struct {
	code       grantReasonCode
	agent      string   // unknown-agent, spawn-only-exec, grant-only-widens
	resource   string   // grant-only-widens
	sourceFile string   // the agent file (config-relative): plain-keys, yaml-parse, not-mapping, noop-cross-check, dangling-alias, other-field-changed, exec/spawn-beyond, edit-no-effect
	model      string   // model-undefined
	kind       string   // unknown-kind
	widened    bool     // wrong-direction: the request would widen (true) or narrow (false)
	errText    string   // wrapped error text, where the cause wraps one
	errs       []string // candidate-invalid: the validation errors, one per entry
}

type grantOutcomeKind int

const (
	outcomeUnset      grantOutcomeKind = iota // the zero value: never a valid result
	outcomeDisclosure                         // a valid edit, proposed
	outcomeNoop                               // the request changes nothing
	outcomeRefusal                            // refused; reason says why
)

// grantOutcome is the result of proposeEdit: a disclosure (the edit, its
// bytes and digest), a no-op, or a refusal with its reason.
type grantOutcome struct {
	kind        grantOutcomeKind
	change      config.GrantChange
	def         config.AgentDef
	newBytes    []byte
	digest      string // lowercase hex sha256 of newBytes (disclosure)
	before      []config.ToolGrant
	beforeExec  []config.ExecEntry
	beforeSpawn []config.SpawnTarget
	reason      grantReason // refusal only
}

// proposeEdit is the one in-memory mutation of an agent file, decided against
// the loaded working and installed configurations. It does no I/O of its own:
// the agent file's bytes come from readAgentFile (the caller's), and it writes
// nothing and never exits. Everything after the mutation (direction, consent
// digest, validation candidate) derives from the bytes the node serializes to.
func proposeEdit(req grantRequest, workCfg, instCfg config.Config, readAgentFile func(sourceFile string) ([]byte, error)) grantOutcome {
	return proposeEditValidating(req, workCfg, instCfg, readAgentFile, buildFindings)
}

// buildFindings is the native grant/revoke validator: registry.Build alone, the
// finding set a local edit is judged on. The serve door uses configFindings
// instead (Build plus the no-apply floor), the same set apply's step 8 runs.
func buildFindings(cfg config.Config) []registry.ValidationError {
	_, errs := registry.Build(cfg)
	return errs
}

// proposeEditValidating is proposeEdit with a REQUIRED validator that returns
// the findings which refuse the candidate. Both callers pass one explicitly, so
// a weaker validator can never be selected by omission: the native path passes
// buildFindings (registry.Build alone) and the serve disclose passes
// configFindings (Build plus the no-apply floor), the same set apply itself
// runs, so a disclose and its commit cannot disagree about a configuration's
// findings.
func proposeEditValidating(req grantRequest, workCfg, instCfg config.Config, readAgentFile func(sourceFile string) ([]byte, error), validate func(config.Config) []registry.ValidationError) grantOutcome {
	refuse := func(r grantReason) grantOutcome { return grantOutcome{kind: outcomeRefusal, reason: r} }
	verb, agent := req.verb, req.agent
	// Fail closed: only the two known verbs have a direction; any other value
	// must never fall through to the revoke side.
	if verb != "grant" && verb != "revoke" {
		return refuse(grantReason{code: reasonBadVerb})
	}
	idx := slices.IndexFunc(workCfg.Agents, func(a config.AgentDef) bool { return a.Name == agent })
	if idx < 0 {
		return refuse(grantReason{code: reasonUnknownAgent, agent: agent})
	}
	cur := workCfg.Agents[idx]
	sf := cur.SourceFile
	// A spawn-only (enrolled) agent can never hold exec: refuse up front,
	// before any mutation, with the reason.
	if req.kind == "exec" && cur.SpawnOnly() {
		return refuse(grantReason{code: reasonSpawnOnlyExec, agent: agent})
	}
	// An explicit read-only on a grant the agent already holds read-write
	// is a narrowing, whatever else the request adds: wrong verb.
	if verb == "grant" && req.kind == "tool" && req.modeSet && req.mode == "read-only" {
		for _, g := range cur.Tools {
			if g.Resource == req.resource && g.Mode == "read-write" {
				return refuse(grantReason{code: reasonGrantOnlyWidens, agent: agent, resource: req.resource})
			}
		}
	}
	raw, err := readAgentFile(sf)
	if err != nil {
		return refuse(grantReason{code: reasonReadFile, errText: err.Error()})
	}
	// The bytes just read must pass the same byte-level rules the loader
	// applies (plain keys, no binary or null-element scalars, one document),
	// so the node the mutator edits reads the same through the decoder and
	// the node view, and no second document is dropped by the rewrite.
	if err := config.CheckPlainKeys(raw); err != nil {
		return refuse(grantReason{code: reasonPlainKeys, sourceFile: sf, errText: err.Error()})
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return refuse(grantReason{code: reasonYAMLParse, sourceFile: sf, errText: err.Error()})
	}
	// The decoded before-state of the very bytes the mutator edits.
	var was config.AgentDef
	if err := yaml.Unmarshal(raw, &was); err != nil {
		return refuse(grantReason{code: reasonYAMLParse, sourceFile: sf, errText: err.Error()})
	}
	was.SourceFile = sf
	out := grantOutcome{before: was.Tools, beforeExec: was.Exec.Allow, beforeSpawn: was.MaySpawn}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return refuse(grantReason{code: reasonNotMapping, sourceFile: sf})
	}
	root := doc.Content[0]
	switch {
	case req.kind == "tool" && verb == "grant":
		out.change, err = config.GrantTool(root, req.resource, req.tools, req.mode)
	case req.kind == "tool":
		out.change, err = config.RevokeTool(root, req.resource, req.tools, ifModeSet(req))
	case req.kind == "exec" && verb == "grant":
		out.change, err = config.GrantExec(root, req.execExe, req.execArgs)
	case req.kind == "exec":
		out.change, err = config.RevokeExec(root, req.execExe, req.execArgs)
	case req.kind == "spawn" && verb == "grant":
		out.change, err = config.GrantSpawn(root, req.spawnRole, req.spawnWorkflow)
	case req.kind == "spawn":
		out.change, err = config.RevokeSpawn(root, req.spawnRole, req.spawnWorkflow)
	case req.kind == "model" || req.kind == "embedding":
		model := req.model // "" under revoke: clear
		if verb == "grant" && !validModel(instCfg, model) {
			return refuse(grantReason{code: reasonModelUndefined, model: model})
		}
		out.change, err = config.SetAgentModel(root, req.kind == "embedding", model)
	default:
		return refuse(grantReason{code: reasonUnknownKind, kind: req.kind})
	}
	if err != nil {
		return refuse(grantReason{code: reasonMutator, errText: err.Error()})
	}
	if out.change.NoOp() {
		// Before reporting "nothing to do", confirm the decoded agent
		// genuinely holds nothing the node view missed.
		if err := noopHeldNothing(req, was); err != nil {
			return refuse(grantReason{code: reasonNoopCrossCheck, sourceFile: sf, errText: err.Error()})
		}
		out.kind = outcomeNoop
		return out
	}
	if out.change.Widened != (verb == "grant") {
		return refuse(grantReason{code: reasonWrongDirection, widened: out.change.Widened})
	}
	// Clearing a field whose value node carries a YAML anchor that is
	// aliased elsewhere in the file removes the anchor and leaves a dangling
	// alias. That is caught here with a clear message, before the encode
	// that would otherwise fail to re-parse with an opaque anchor error.
	if danglingAlias(&doc) {
		return refuse(grantReason{code: reasonDanglingAlias, sourceFile: sf})
	}
	encoded, err := config.EncodeConfigDoc(&doc)
	if err != nil {
		return refuse(grantReason{code: reasonEncode, errText: err.Error()})
	}
	out.newBytes = encoded
	sum := sha256.Sum256(out.newBytes)
	out.digest = hex.EncodeToString(sum[:])
	if err := yaml.Unmarshal(out.newBytes, &out.def); err != nil {
		return refuse(grantReason{code: reasonEditNotParse, errText: err.Error()})
	}
	out.def.SourceFile = sf
	// The edit may change only the targeted field. A YAML anchor or merge
	// can make one rewritten node also supply another field (an anchored
	// value aliased elsewhere, a merged-in model); that second change
	// would be neither disclosed nor recorded, so it is refused.
	if !onlyTargetChanged(was, out.def, req) {
		return refuse(grantReason{code: reasonOtherFieldChange, sourceFile: sf})
	}
	switch req.kind {
	case "exec":
		// exec has its own post-check (the decoded allowlist is the before
		// set plus/minus exactly the one entry, the rest of the block
		// unchanged); the general net below does not model the exec kind.
		if !execEditExact(was, out.def, req) {
			return refuse(grantReason{code: reasonExecBeyondEntry, sourceFile: sf})
		}
	case "spawn":
		// spawn's post-check: the decoded may_spawn list is the before set
		// plus/minus exactly the one target.
		if !spawnEditExact(was, out.def, req) {
			return refuse(grantReason{code: reasonSpawnBeyondEntry, sourceFile: sf})
		}
	default:
		if err := editTookEffect(req, out.change, was, out.def); err != nil {
			return refuse(grantReason{code: reasonNoEffect, sourceFile: sf, errText: err.Error()})
		}
	}
	if err := control.ValidateGrant(toControlGrant(grantProposal{change: out.change, def: out.def}, "")); err != nil {
		return refuse(grantReason{code: reasonInvalidGrant, errText: err.Error()})
	}
	// Validate the proposed state with the registry's own checks, in
	// memory: nothing is written unless it passes.
	cand := workCfg
	cand.Agents = append([]config.AgentDef(nil), workCfg.Agents...)
	cand.Agents[idx] = out.def
	verrs := validate(cand)
	if len(verrs) > 0 {
		errs := make([]string, len(verrs))
		for i, e := range verrs {
			errs[i] = e.Error()
		}
		return refuse(grantReason{code: reasonCandidateInvalid, errs: errs})
	}
	out.kind = outcomeDisclosure
	return out
}

// renderGrantOutcome turns a proposeEdit outcome into what the terminal needs:
// a refusal is printed exactly as the CLI always has and yields its exit code;
// a no-op yields noop (the caller reports it); a disclosure yields the proposal
// to disclose or write. It maps an outcome to terminal output and an exit code.
func renderGrantOutcome(out io.Writer, cfgDir, verb string, o grantOutcome) (p grantProposal, noop bool, code int) {
	switch o.kind {
	case outcomeRefusal:
		return p, false, renderGrantRefusal(out, verb, cfgDir, o.reason)
	case outcomeNoop:
		p.beforeExec = o.beforeExec
		return p, true, 0
	case outcomeDisclosure:
		p = grantProposal{
			path:        filepath.Join(cfgDir, filepath.FromSlash(o.def.SourceFile)),
			newBytes:    o.newBytes,
			change:      o.change,
			digest:      o.digest,
			def:         o.def,
			before:      o.before,
			beforeExec:  o.beforeExec,
			beforeSpawn: o.beforeSpawn,
		}
		return p, false, 0
	}
	_, _ = fmt.Fprintf(out, "registry %s: internal error: unknown outcome kind %d; nothing written\n", verb, int(o.kind))
	return p, false, 1
}

// renderGrantRefusal prints a refusal for the terminal exactly as the CLI
// always has and returns the exit code.
func renderGrantRefusal(out io.Writer, verb, cfgDir string, r grantReason) int {
	refuse := func(format string, a ...any) int {
		_, _ = fmt.Fprintf(out, "registry "+verb+": "+format+"\n", a...)
		return 1
	}
	agent := origin.Clean(r.agent)
	sf := origin.Clean(r.sourceFile)
	switch r.code {
	case reasonUnknownAgent:
		return refuse("%q is not an agent in %s; nothing written", agent, cfgDir)
	case reasonSpawnOnlyExec:
		return refuse("%q is a spawn-only agent (enrolled with provenance) and can never hold exec; nothing written", agent)
	case reasonGrantOnlyWidens:
		return refuse("grant only widens; %q holds %q read-write, to narrow it use `registry revoke %s --tool %s --mode read-only`; nothing written",
			agent, origin.Clean(r.resource), agent, origin.Clean(r.resource))
	case reasonPlainKeys:
		return refuse("%s: %s; edit the file by hand; nothing written", r.sourceFile, r.errText)
	case reasonYAMLParse:
		return refuse("%s: %s; nothing written", r.sourceFile, r.errText)
	case reasonNotMapping:
		return refuse("%s: top level is not a mapping; nothing written", r.sourceFile)
	case reasonModelUndefined:
		return refuse("model %q is not defined in the installed configuration; nothing written", origin.Clean(r.model))
	case reasonUnknownKind:
		return refuse("internal error: unknown change kind %q; nothing written", r.kind)
	case reasonBadVerb:
		return refuse("internal error: unknown verb; nothing written")
	case reasonReadFile, reasonMutator, reasonEncode, reasonInvalidGrant:
		return refuse("%s; nothing written", r.errText)
	case reasonNoopCrossCheck:
		return refuse("%s; edit %s by hand; nothing written", r.errText, sf)
	case reasonWrongDirection:
		return refuse("that request would %s the agent's rights: use `registry %s` for it; nothing written",
			map[bool]string{true: "widen", false: "narrow"}[r.widened], map[bool]string{true: "grant", false: "revoke"}[r.widened])
	case reasonDanglingAlias:
		return refuse("that edit would remove a YAML anchor that an alias elsewhere in %s still points to; edit the file by hand; nothing written", sf)
	case reasonEditNotParse:
		return refuse("the edited agent file does not parse: %s; nothing written", r.errText)
	case reasonOtherFieldChange:
		return refuse("the edit would also change another field through a YAML anchor or merge key (<<); edit %s by hand; nothing written", sf)
	case reasonExecBeyondEntry:
		return refuse("the edit changed the exec block beyond the one entry; edit %s by hand; nothing written", sf)
	case reasonSpawnBeyondEntry:
		return refuse("the edit changed may_spawn beyond the one target; edit %s by hand; nothing written", sf)
	case reasonNoEffect:
		return refuse("the edit did not take effect as claimed (%s); edit %s by hand; nothing written", r.errText, sf)
	case reasonCandidateInvalid:
		for _, e := range r.errs {
			_, _ = fmt.Fprintln(out, origin.Clean(e))
		}
		return refuse("the edited agent would not pass validation in %s; nothing was written", cfgDir)
	}
	return refuse("internal error: unknown refusal %q; nothing written", string(r.code))
}

// ifModeSet is the narrowing mode a revoke asks for: empty unless --mode was
// given, so a bare revoke removes the whole grant.
func ifModeSet(r grantRequest) string {
	if r.modeSet {
		return r.mode
	}
	return ""
}

// validModel reports whether the installed configuration defines model. There
// is no model catalog in the registry package, so this is the check (stricter
// than apply, deliberately): an agent is never pointed at a model the
// installed gateway does not route.
func validModel(inst config.Config, model string) bool {
	_, ok := inst.Gateway.Models[model]
	return ok
}

// nothingTo reports an idempotent request that changes nothing: an
// already-held grant or a revoke of something not held. Nothing is written or
// recorded, and it is success. A revoke of an exec entry that no entry equals
// still says so when a broader entry covers the command, since the agent can
// run it regardless.
func nothingTo(out io.Writer, verb string, r grantRequest, beforeExec []config.ExecEntry) int {
	what := r.kind
	held := "the agent already holds this"
	if verb == "revoke" {
		held = "the agent does not hold this"
	}
	switch r.kind {
	case "tool":
		what = fmt.Sprintf("tool %q", origin.Clean(r.resource))
	case "exec":
		what = fmt.Sprintf("exec %s", fmtExecEntry(config.ExecEntry{Exe: r.execExe, ArgsPrefix: r.execArgs}))
		if verb == "grant" {
			held = "an existing allowlist entry already covers this command"
		} else {
			held = "no allowlist entry is exactly this"
			if config.ExecAllowCovers(beforeExec, r.execExe, r.execArgs) {
				held += "; another allowlist entry still covers that command, so the agent can still run it"
			}
		}
	case "spawn":
		what = fmt.Sprintf("may_spawn %s/%s", origin.Clean(r.spawnRole), origin.Clean(r.spawnWorkflow))
	}
	_, _ = fmt.Fprintf(out, "registry %s: nothing to %s for agent %q (%s: %s); nothing written\n", verb, verb, origin.Clean(r.agent), what, held)
	return 0
}

// grantsFor returns the grants for resource.
func grantsFor(gs []config.ToolGrant, resource string) []config.ToolGrant {
	var out []config.ToolGrant
	for _, g := range gs {
		if g.Resource == resource {
			out = append(out, g)
		}
	}
	return out
}

func grantMode(g config.ToolGrant) string {
	if g.Mode == "" {
		return "read-only"
	}
	return g.Mode
}

// fmtGrants renders a resource's grants as the agent holds them.
func fmtGrants(gs []config.ToolGrant) string {
	if len(gs) == 0 {
		return "none"
	}
	parts := make([]string, len(gs))
	for i, g := range gs {
		tools := "all tools (\"*\")"
		if !g.AllTools() {
			cleaned := make([]string, len(g.Tools))
			for j, t := range g.Tools {
				cleaned[j] = origin.Clean(t)
			}
			tools = strings.Join(cleaned, ", ")
		}
		parts[i] = fmt.Sprintf("tools: %s, mode: %s", tools, grantMode(g))
	}
	return strings.Join(parts, "; ")
}

// effectiveGrant folds a resource's resulting grants into the one reach they
// confer: the union of their tools (nil means all) and the widest mode. The
// fold is deliberately conservative — it reports the broadest access any grant
// confers — so the disclosure and ledger never understate the agent's reach
// (config validation forbids most multi-grant shapes anyway).
func effectiveGrant(gs []config.ToolGrant) (tools []string, mode string) {
	for _, g := range gs {
		if mode == "" || grantMode(g) == "read-write" {
			mode = grantMode(g)
		}
	}
	for _, g := range gs {
		if g.AllTools() {
			return nil, mode
		}
		for _, t := range g.Tools {
			if !slices.Contains(tools, t) {
				tools = append(tools, t)
			}
		}
	}
	return tools, mode
}

// fmtExecEntry renders one allowlist entry in plain words. Tokens are quoted
// with %q and deliberately not passed through origin.Clean: Clean truncates and
// drops runes, and the operator consents to the bytes that are written, so the
// shown token must equal the written one (%q escapes anything unprintable).
func fmtExecEntry(e config.ExecEntry) string {
	if len(e.ArgsPrefix) == 0 {
		return fmt.Sprintf("%q with any arguments", e.Exe)
	}
	q := make([]string, len(e.ArgsPrefix))
	for i, a := range e.ArgsPrefix {
		q[i] = fmt.Sprintf("%q", a)
	}
	return fmt.Sprintf("%q with arguments beginning [%s]", e.Exe, strings.Join(q, " "))
}

// fmtExecAllow renders an allowlist, one entry per line.
func fmtExecAllow(es []config.ExecEntry) string {
	if len(es) == 0 {
		return "    none\n"
	}
	var b strings.Builder
	for _, e := range es {
		b.WriteString("    " + fmtExecEntry(e) + "\n")
	}
	return b.String()
}

// describeChange is the plain-language statement of a change, as disclosed
// before a grant and echoed after either verb. A grant states what the agent
// will actually hold afterwards, from the edited file, not what was asked.
func describeChange(p grantProposal) string {
	c := p.change
	show := func(s string) string {
		if s == "" {
			return "(none)"
		}
		return fmt.Sprintf("%q", origin.Clean(s))
	}
	switch c.Kind {
	case "tool":
		if c.Widened {
			return fmt.Sprintf("tool access on %q:\n  before: %s\n  after:  %s\n",
				origin.Clean(c.Resource), fmtGrants(grantsFor(p.before, c.Resource)), fmtGrants(grantsFor(p.def.Tools, c.Resource)))
		}
		if c.Mode == "read-only" && len(c.Tools) == 0 {
			return fmt.Sprintf("change narrows tool access: resource %q stays granted, now read-only\n", origin.Clean(c.Resource))
		}
		tools := "all tools (\"*\")"
		if len(c.Tools) > 0 {
			tools = strings.Join(c.Tools, ", ")
		}
		mode := c.Mode
		if mode == "" {
			mode = "(unchanged)"
		}
		return fmt.Sprintf("change revokes tool access: resource %q, tools: %s, mode: %s\n", origin.Clean(c.Resource), tools, mode)
	case "exec":
		entry := fmtExecEntry(config.ExecEntry{Exe: c.Exe, ArgsPrefix: c.Args})
		lists := fmt.Sprintf("  before:\n%s  after:\n%s", fmtExecAllow(p.beforeExec), fmtExecAllow(p.def.Exec.Allow))
		if c.Widened {
			return fmt.Sprintf("exec allowlist entry: %s\n  this lets the agent have its declared exec runtime run that command on its own initiative; the runtime, not Agenthof, runs and confines it, and allowlisting an executable trusts that program's full capability surface\n%s", entry, lists)
		}
		note := ""
		if config.ExecAllowCovers(p.def.Exec.Allow, c.Exe, c.Args) {
			note = "  note: another allowlist entry still covers that command, so the agent can still run it\n"
		}
		return fmt.Sprintf("change revokes exec allowlist entry: %s\n%s%s", entry, note, lists)
	case "spawn":
		target := origin.Clean(c.SpawnRole) + "/" + origin.Clean(c.SpawnWorkflow)
		lists := fmt.Sprintf("  before: %s\n  after:  %s\n", fmtMaySpawn(p.beforeSpawn), fmtMaySpawn(p.def.MaySpawn))
		if c.Widened {
			return fmt.Sprintf("may_spawn target: %s\n  this lets the agent start that child run (role/workflow) through the spawn door\n%s", target, lists)
		}
		return fmt.Sprintf("change revokes may_spawn target: %s\n%s", target, lists)
	case "model", "embedding":
		return fmt.Sprintf("change: %s %s: %s -> %s\n", c.Kind, "model", show(c.From), show(c.To))
	default:
		return fmt.Sprintf("change: %s\n", origin.Clean(c.Kind))
	}
}

// fmtMaySpawn renders a may_spawn list as role/workflow targets, or "none".
func fmtMaySpawn(ts []config.SpawnTarget) string {
	if len(ts) == 0 {
		return "none"
	}
	parts := make([]string, len(ts))
	for i, t := range ts {
		parts[i] = origin.Clean(t.Role) + "/" + origin.Clean(t.Workflow)
	}
	return strings.Join(parts, ", ")
}

// toControlGrant translates the change into the control package's event
// payload field by field; the two types are deliberately independent. A tool
// grant records the EFFECTIVE resulting reach on the resource (from the edited
// file), not the request, and the digest the operator consented to.
func toControlGrant(p grantProposal, acceptHex string) *control.GrantChange {
	c := p.change
	g := &control.GrantChange{
		Kind: c.Kind, Resource: c.Resource, Tools: c.Tools, Mode: c.Mode,
		From: c.From, To: c.To, Widened: c.Widened,
		Exe: c.Exe, Args: c.Args,
		SpawnRole: c.SpawnRole, SpawnWorkflow: c.SpawnWorkflow,
	}
	if c.Kind == "tool" && c.Widened {
		g.Tools, g.Mode = effectiveGrant(grantsFor(p.def.Tools, c.Resource))
	}
	if c.Widened {
		g.AcceptSHA256 = acceptHex
	}
	return g
}
