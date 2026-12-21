package registry

import (
	"fmt"
	"net"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/agenthof/agenthof/internal/authz"
	"github.com/agenthof/agenthof/internal/config"
)

type ValidationError struct{ File, Entity, Code, Msg string }

func (e ValidationError) Error() string { return fmt.Sprintf("%s: %s: %s", e.File, e.Entity, e.Msg) }

// envNameRE is the shape of an environment variable name an operator may pass
// through to a launched MCP server. Names only, never values.
var envNameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// IsEnvName reports whether s has the shape of an environment variable name.
func IsEnvName(s string) bool { return envNameRE.MatchString(s) }

// fetchLaunchers are package launchers that download code at spawn time.
var fetchLaunchers = []string{"npx", "npm", "uvx", "pipx", "bunx"}

// IsFetchAtSpawn reports whether argv launches code fetched at spawn time (a
// package launcher such as npx or uvx, with or without -y/--yes) rather than
// an operator-vetted, already-installed binary. This is a guard-rail, not an
// airtight check: `env npx` or `sh -c ...` evade it. The real pin is the
// operator-vetted absolute path.
func IsFetchAtSpawn(argv []string) bool {
	return len(argv) > 0 && slices.Contains(fetchLaunchers, filepath.Base(argv[0]))
}

// validEgressEntry accepts a bare host or host:port. It restates the shape
// refbridge enforces on its own side (core never imports deploy/): commas are
// rejected because the entries are joined with them; @ and = are credential
// shapes; a scheme or path is not a host.
func validEgressEntry(entry string) bool {
	if entry == "" || strings.ContainsAny(entry, " \t/,@=") {
		return false
	}
	if !strings.Contains(entry, ":") {
		return true
	}
	host, port, err := net.SplitHostPort(entry)
	if err != nil || host == "" {
		return false
	}
	n, err := strconv.ParseUint(port, 10, 16)
	return err == nil && n > 0
}

// launchSpecErrors returns messages for an invalid launch spec on r. A
// refbridge resource with no command is the legacy side-file launch and is
// valid.
func launchSpecErrors(r config.ToolResource) []string {
	var msgs []string
	if !r.IsRefbridge() {
		if len(r.Command) > 0 || len(r.EnvPassthrough) > 0 || len(r.Egress) > 0 {
			msgs = append(msgs, "command, env_passthrough and egress are only valid with runtime refbridge")
		}
		return msgs
	}
	if len(r.Command) == 0 && (len(r.EnvPassthrough) > 0 || len(r.Egress) > 0) {
		// Without a command the side-file launch applies and these values
		// would be inert: refuse rather than imply they are governed.
		msgs = append(msgs, "env_passthrough and egress require command: a launch spec without a command is not applied")
	}
	if len(r.Command) > 0 {
		if !filepath.IsAbs(r.Command[0]) {
			msgs = append(msgs, "command[0] must be an absolute path to a pinned install")
		} else if IsFetchAtSpawn(r.Command) {
			msgs = append(msgs, "command must be a pinned install, not fetch-at-spawn (npx, npm, uvx, pipx, bunx)")
		}
	}
	for _, n := range r.EnvPassthrough {
		if !envNameRE.MatchString(n) {
			msgs = append(msgs, "env_passthrough entries must be environment variable names")
			break
		}
	}
	for _, cred := range []struct{ field, name string }{
		{"token_env", r.TokenEnv}, {"client_id_env", r.ClientIDEnv}, {"client_secret_env", r.ClientSecretEnv},
	} {
		if cred.name != "" && slices.Contains(r.EnvPassthrough, cred.name) {
			msgs = append(msgs, "env_passthrough must not include "+cred.field)
		}
	}
	for _, e := range r.Egress {
		if !validEgressEntry(e) {
			msgs = append(msgs, "egress entries must be a host or host:port")
			break
		}
	}
	return msgs
}

func Validate(cfg config.Config) []ValidationError {
	var errs []ValidationError
	add := func(file, entity, code, msg string) {
		errs = append(errs, ValidationError{File: file, Entity: entity, Code: code, Msg: msg})
	}

	agents := map[string]config.AgentDef{}
	for _, a := range cfg.Agents {
		if a.Name == "" {
			add(a.SourceFile, "(agent)", "missing-name", "agent has no name")
			continue
		}
		if _, dup := agents[a.Name]; dup {
			add(a.SourceFile, a.Name, "duplicate-name", "agent name already defined")
			continue
		}
		agents[a.Name] = a

		// Validate execution tier and endpoint. "contained" is rejected: the
		// tier was removed, and every agent is fronted.
		if a.Execution == "contained" {
			add(a.SourceFile, a.Name, "bad-execution",
				"execution \"contained\" was removed; set execution: fronted and an endpoint")
		} else if a.Execution != "" && a.Execution != "fronted" {
			add(a.SourceFile, a.Name, "bad-execution",
				fmt.Sprintf("execution %q must be \"fronted\"", a.Execution))
		}

		switch a.Grounding {
		case "", "generated", "grounded", "mixed":
		default:
			add(a.SourceFile, a.Name, "bad-grounding",
				fmt.Sprintf("grounding %q must be \"generated\", \"grounded\" or \"mixed\"", a.Grounding))
		}

		effectiveExec := a.EffectiveExecution()
		if a.SpawnOnly() {
			// An enrolled agent runs only as a spawned, confiner-contained
			// child; it has no endpoint to dial and no
			// exec door. Either would give it a way to run uncontained.
			if !a.Provenance.HasWellFormedForm() {
				add(a.SourceFile, a.Name, "bad-provenance",
					"provenance must carry a well-formed artifact: a digest-pinned image (name@sha256:<64 hex>) or a host program with an id and at least one build {os, arch, sha256:<64 hex>}")
			}
			// The registry image form (the pulled digest) is additive: it is the
			// same content as the build image in the registry's serialization, so
			// it must itself be digest-pinned and must accompany the build image.
			if a.Provenance.Registry != "" {
				if a.Provenance.RegistryDigest() == "" {
					add(a.SourceFile, a.Name, "bad-provenance",
						"the registry image ref must be digest-pinned (name@sha256:<64 hex>)")
				} else if a.Provenance.ImageDigest() == "" {
					add(a.SourceFile, a.Name, "bad-provenance",
						"a registry image ref requires the build image form (image: name@sha256:<64 hex>)")
				}
			}
			if a.Endpoint != "" {
				add(a.SourceFile, a.Name, "spawn-only-endpoint",
					"a spawn-only agent (one with provenance) runs only as a spawned child and must not declare an endpoint")
			}
			if a.Exec.Declared() {
				add(a.SourceFile, a.Name, "spawn-only-exec",
					"a spawn-only agent (one with provenance) must not declare exec")
			}
		} else if a.Endpoint == "" {
			msg := "fronted agents must have an endpoint"
			if a.Execution == "" {
				msg = "agents are fronted and must declare an endpoint (the contained tier was removed)"
			}
			add(a.SourceFile, a.Name, "fronted-needs-endpoint", msg)
		} else if !validSecureOrUnixEndpoint(a.Endpoint) {
			add(a.SourceFile, a.Name, "bad-endpoint",
				"endpoint must be https, loopback http, or unix:// socket")
		}

		// Tools are gateway tool-resource grants. Each must name a declared
		// gateway.tools resource and state both axes of its scope: tools
		// (["*"] or a named list) and mode (read-only | read-write). The shape
		// rules are the struct twins of UnmarshalYAML's, in the same order,
		// because an AgentDef built in Go never saw the parser; a grant that
		// fails one is reported for that and nothing else — not unknown-tool,
		// not a duplicate — so each rejection continues. A resource may be
		// granted more than once only when every grant of it is every-tool
		// read-write (Start dedups those); any other grant makes a second
		// grant of that resource bad-tool-grant. Tool NAMES cannot be checked
		// against the upstream here (no network at apply); Start fails the
		// step when an allowlisted name is not exposed.
		grantedAll := map[string]bool{}
		grantedLimited := map[string]bool{}
		for _, grant := range a.Tools {
			if grant.Resource == "" {
				add(a.SourceFile, a.Name, "bad-tool-grant", "tool grant has an empty resource id")
				continue
			}
			if len(grant.Tools) == 0 && grant.Mode == "" {
				add(a.SourceFile, a.Name, "bad-tool-grant",
					fmt.Sprintf("a tool grant needs tools and mode: write {resource: %q, tools: [\"*\"], mode: read-write} for every tool, or list tools and set mode", grant.Resource))
				continue
			}
			switch grant.Mode {
			case "all":
				add(a.SourceFile, a.Name, "bad-tool-grant",
					fmt.Sprintf("tool grant for resource %q: mode: all is retired; write tools: [\"*\"], mode: read-write for every tool, or mode: read-only", grant.Resource))
				continue
			case "", "read-only", "read-write":
			default:
				add(a.SourceFile, a.Name, "bad-tool-grant",
					fmt.Sprintf("tool grant for resource %q has mode %q (want read-only or read-write)", grant.Resource, grant.Mode))
				continue
			}
			if len(grant.Tools) == 0 {
				add(a.SourceFile, a.Name, "bad-tool-grant",
					fmt.Sprintf("tool grant for resource %q has no tools: list the tools it may call, or tools: [\"*\"] for every tool", grant.Resource))
				continue
			}
			if slices.Contains(grant.Tools, "*") && len(grant.Tools) != 1 {
				add(a.SourceFile, a.Name, "bad-tool-grant",
					fmt.Sprintf("tool grant for resource %q lists \"*\" alongside other tools; \"*\" must be the only entry", grant.Resource))
				continue
			}
			if grant.Mode == "" {
				add(a.SourceFile, a.Name, "bad-tool-grant",
					fmt.Sprintf("tool grant for resource %q has no mode: set mode: read-only or read-write", grant.Resource))
				continue
			}
			known := true
			res, ok := cfg.Gateway.Tools[grant.Resource]
			if !ok {
				known = false
				add(a.SourceFile, a.Name, "unknown-tool",
					fmt.Sprintf("agent references tool %q, which is not a declared gateway tool resource", grant.Resource))
			}
			// ["*"] is a marker, never a tool name: every walk over Tools
			// branches on AllTools first.
			if !grant.AllTools() {
				for _, name := range grant.Tools {
					if name == "" {
						add(a.SourceFile, a.Name, "bad-tool-grant",
							fmt.Sprintf("tool grant for resource %q lists an empty tool name", grant.Resource))
					}
				}
			}
			// Resource-dependent checks need the gateway entry. An unknown
			// resource is already unknown-tool; do not also complain that
			// its zero ReadOnlyTools list is missing.
			if known && grant.ReadOnly() {
				if len(res.ReadOnlyTools) == 0 {
					add(a.SourceFile, a.Name, "bad-tool-grant",
						fmt.Sprintf("tool grant for resource %q is mode read-only but the resource declares no read_only_tools", grant.Resource))
				} else if !grant.AllTools() {
					// A named read-only grant narrows the classification and
					// can never widen it. ["*"] + read-only IS the
					// classification, so there is nothing to check.
					classified := map[string]bool{}
					for _, name := range res.ReadOnlyTools {
						classified[name] = true
					}
					for _, name := range grant.Tools {
						if name != "" && !classified[name] {
							add(a.SourceFile, a.Name, "bad-tool-grant",
								fmt.Sprintf("tool grant for resource %q lists %q, which is not in read_only_tools", grant.Resource, name))
						}
					}
				}
			}
			seen := grantedAll[grant.Resource] || grantedLimited[grant.Resource]
			if seen && (!grant.EveryToolReadWrite() || grantedLimited[grant.Resource]) {
				add(a.SourceFile, a.Name, "bad-tool-grant",
					fmt.Sprintf(`resource %q is granted more than once; a repeat is allowed only when every grant is the every-tool read-write grant (tools: ["*"], mode: read-write) — merge them into one grant`, grant.Resource))
			}
			if grant.EveryToolReadWrite() {
				grantedAll[grant.Resource] = true
			} else {
				grantedLimited[grant.Resource] = true
			}
		}

		if a.Exec.Declared() {
			if effectiveExec != "fronted" {
				add(a.SourceFile, a.Name, "bad-exec-config", "exec is only valid on fronted agents")
			}
			// Exec is first-hand only: a trusted runtime, reached over a local
			// socket (its directory permissions are what make it trusted,
			// exactly as runtime: refbridge on a tool resource), under a
			// deadline Agenthof enforces. Each is required — there is no exec
			// without an operator-run runtime — and each absence is named.
			switch a.Exec.Runtime {
			case "refexec":
			case "":
				add(a.SourceFile, a.Name, "bad-exec-config",
					"exec.runtime is required: exec is always first-hand via a trusted runtime (only refexec is implemented)")
			default:
				add(a.SourceFile, a.Name, "bad-exec-config",
					fmt.Sprintf("exec.runtime %q is not implemented (only refexec)", a.Exec.Runtime))
			}
			if !strings.HasPrefix(a.Exec.URL, config.UnixScheme) || !validSecureOrUnixEndpoint(a.Exec.URL) {
				add(a.SourceFile, a.Name, "bad-exec-config",
					"exec.url must be a unix:// socket path (absolute): the runtime that serves the exec door")
			}
			if a.Exec.Timeout < time.Second {
				add(a.SourceFile, a.Name, "bad-exec-config",
					"exec.timeout is required: a duration of at least 1s, such as 5m")
			}
			// The refexec socket must live outside gateway.refbox_socket_dir:
			// that directory is bind-mounted into the agent's compartment, so a
			// socket inside it would let the agent dial the runtime directly —
			// un-allowlisted and un-recorded. Make it impossible, not merely
			// forbidden in prose.
			if cfg.Gateway.RefboxSocketDir != "" && strings.HasPrefix(a.Exec.URL, config.UnixScheme) &&
				InsideDir(filepath.Dir(strings.TrimPrefix(a.Exec.URL, config.UnixScheme)), cfg.Gateway.RefboxSocketDir) {
				add(a.SourceFile, a.Name, "bad-exec-config",
					"exec.url must not be inside gateway.refbox_socket_dir: that directory is mounted into the agent's compartment, so the agent could reach the runtime directly")
			}
			if len(a.Exec.Allow) == 0 {
				add(a.SourceFile, a.Name, "bad-exec-config", "exec.allow is empty")
			}
			for _, e := range a.Exec.Allow {
				if e.Exe == "" {
					add(a.SourceFile, a.Name, "bad-exec-config", "exec.allow entry has an empty exe")
				}
			}
		}
	}

	for id, r := range cfg.Gateway.Tools {
		if r.Kind != "mcp" {
			add("gateway.yaml", id, "bad-tool-resource",
				fmt.Sprintf("tool resource %q must set kind: mcp", id))
		}
		if !validSecureOrUnixEndpoint(r.URL) {
			add("gateway.yaml", id, "bad-tool-resource",
				fmt.Sprintf("tool resource %q: url must be set and https (or loopback http, or a unix:// socket)", id))
		}
		switch r.Runtime {
		case "":
		case "refbridge":
			// A trusted runtime is reached only over a local socket (its
			// directory permissions are what make it trusted); a remote url
			// declaring one would let a remote server write attestations.
			if !strings.HasPrefix(r.URL, config.UnixScheme) {
				add("gateway.yaml", id, "bad-tool-resource",
					fmt.Sprintf("tool resource %q: runtime refbridge requires a unix:// url", id))
			}
		default:
			add("gateway.yaml", id, "bad-tool-resource",
				fmt.Sprintf("tool resource %q: runtime %q is not implemented (only refbridge)", id, r.Runtime))
		}
		for _, m := range launchSpecErrors(r) {
			add("gateway.yaml", id, "bad-tool-resource", fmt.Sprintf("tool resource %q: %s", id, m))
		}
		if r.CredentialSource != "static_env" {
			add("gateway.yaml", id, "bad-tool-resource",
				fmt.Sprintf("tool resource %q: credential_source %q is not implemented (only static_env)", id, r.CredentialSource))
		}
		if r.TokenEnv != "" && !envNameRE.MatchString(r.TokenEnv) {
			add("gateway.yaml", id, "bad-tool-resource",
				fmt.Sprintf("tool resource %q: token_env must be an environment variable name, never a value", id))
		}
		switch r.GrantType {
		case "":
			if r.TokenEnv == "" {
				add("gateway.yaml", id, "bad-tool-resource",
					fmt.Sprintf("tool resource %q: token_env is required for the direct-bearer grant", id))
			}
		case "client_credentials":
			if r.ClientAuth != "client_secret_basic" {
				add("gateway.yaml", id, "bad-tool-resource",
					fmt.Sprintf("tool resource %q: client_auth %q is not implemented (only client_secret_basic)", id, r.ClientAuth))
			}
			if r.Issuer == "" {
				add("gateway.yaml", id, "bad-tool-resource",
					fmt.Sprintf("tool resource %q: issuer is required for client_credentials", id))
			}
			if r.ClientIDEnv == "" {
				add("gateway.yaml", id, "bad-tool-resource",
					fmt.Sprintf("tool resource %q: client_id_env is required for client_credentials", id))
			}
			if r.ClientSecretEnv == "" {
				add("gateway.yaml", id, "bad-tool-resource",
					fmt.Sprintf("tool resource %q: client_secret_env is required for client_credentials", id))
			}
			if !validSecureEndpoint(r.TokenEndpoint) {
				add("gateway.yaml", id, "bad-tool-resource",
					fmt.Sprintf("tool resource %q: token_endpoint must be set and https (or loopback http)", id))
			}
		case "token_exchange":
			// On behalf of the invoker: the invoker's verified token is
			// exchanged at token_endpoint for a token audienced to this
			// upstream. Agenthof authenticates as an OAuth client, so the
			// client coordinates are required exactly as for
			// client_credentials; audience is what the exchange is FOR and
			// must be stated (config is law — no default upstream).
			if r.ClientAuth != "client_secret_basic" {
				add("gateway.yaml", id, "bad-tool-resource",
					fmt.Sprintf("tool resource %q: client_auth %q is not implemented (only client_secret_basic)", id, r.ClientAuth))
			}
			if r.Audience == "" {
				add("gateway.yaml", id, "bad-tool-resource",
					fmt.Sprintf("tool resource %q: audience is required for token_exchange", id))
			}
			if r.ClientIDEnv == "" {
				add("gateway.yaml", id, "bad-tool-resource",
					fmt.Sprintf("tool resource %q: client_id_env is required for token_exchange", id))
			}
			if r.ClientSecretEnv == "" {
				add("gateway.yaml", id, "bad-tool-resource",
					fmt.Sprintf("tool resource %q: client_secret_env is required for token_exchange", id))
			}
			if !validSecureEndpoint(r.TokenEndpoint) {
				add("gateway.yaml", id, "bad-tool-resource",
					fmt.Sprintf("tool resource %q: token_endpoint must be set and https (or loopback http)", id))
			}
			// An on-behalf-of resource has exactly one credential path — the
			// exchanged token. A direct bearer beside it is contradictory,
			// and issuer is the client_credentials cache key (token_exchange
			// keys by the subject token and reaches the server through
			// token_endpoint), so both are rejected rather than ignored.
			if r.TokenEnv != "" {
				add("gateway.yaml", id, "bad-tool-resource",
					fmt.Sprintf("tool resource %q: token_env must not be set with grant_type token_exchange (an on-behalf-of resource has no direct bearer)", id))
			}
			if r.Issuer != "" {
				add("gateway.yaml", id, "bad-tool-resource",
					fmt.Sprintf("tool resource %q: issuer must not be set with grant_type token_exchange (the exchange is keyed by the subject token, not an issuer)", id))
			}
		default:
			add("gateway.yaml", id, "bad-tool-resource",
				fmt.Sprintf("tool resource %q: grant_type %q is not implemented (client_credentials or token_exchange)", id, r.GrantType))
		}
		if r.GrantType != "token_exchange" && r.Audience != "" {
			add("gateway.yaml", id, "bad-tool-resource",
				fmt.Sprintf("tool resource %q: audience is only valid with grant_type token_exchange", id))
		}
		seenRO := map[string]bool{}
		for _, name := range r.ReadOnlyTools {
			if name == "" || seenRO[name] {
				add("gateway.yaml", id, "bad-tool-resource",
					fmt.Sprintf("tool resource %q: read_only_tools entries must be non-empty and unique", id))
				break
			}
			seenRO[name] = true
		}
	}

	workflows := map[string]config.WorkflowDef{}
	for _, w := range cfg.Workflows {
		if w.Name == "" {
			add(w.SourceFile, "(workflow)", "missing-name", "workflow has no name")
			continue
		}
		if _, dup := workflows[w.Name]; dup {
			add(w.SourceFile, w.Name, "duplicate-name", "workflow name already defined")
			continue
		}
		workflows[w.Name] = w
		if len(w.Steps) == 0 {
			add(w.SourceFile, w.Name, "no-steps", "workflow has no steps")
			continue
		}
		index := map[string]int{}
		for i, s := range w.Steps {
			index[s.Name] = i
		}
		for i, s := range w.Steps {
			if _, ok := agents[s.Agent]; !ok {
				add(w.SourceFile, w.Name, "dangling-agent-ref",
					fmt.Sprintf("step %q references agent %q, which does not exist", s.Name, s.Agent))
			}
			// A step whose agent is disabled is NOT a validation finding: the
			// configuration stays valid and installable, and the dependent
			// workflow is paused at admission rather than rejected at load.
			if s.MaxBounces < 0 || s.MaxBounces > 10 {
				add(w.SourceFile, w.Name, "bad-bounces",
					fmt.Sprintf("step %q: max_bounces must be between 0 and 10", s.Name))
			}
			if s.OnSuccess != "" {
				last := i == len(w.Steps)-1
				if !last || s.OnSuccess != "finish" {
					j, ok := index[s.OnSuccess]
					if !ok || j != i+1 {
						add(w.SourceFile, w.Name, "bad-graph",
							fmt.Sprintf("step %q: on_success must be the next step (or \"finish\" on the last step); branching is not yet supported", s.Name))
					}
				}
			}
			if s.OnFailure != "" {
				j, ok := index[s.OnFailure]
				if !ok || j >= i {
					add(w.SourceFile, w.Name, "bad-graph",
						fmt.Sprintf("step %q: on_failure must name an earlier step; forward or unknown targets are not supported", s.Name))
				}
			}
		}
	}

	roles := map[string]config.RoleDef{}
	for _, r := range cfg.Roles {
		if r.Name == "" {
			add(r.SourceFile, "(role)", "missing-name", "role has no name")
			continue
		}
		if _, dup := roles[r.Name]; dup {
			add(r.SourceFile, r.Name, "duplicate-name", "role name already defined")
			continue
		}
		roles[r.Name] = r
		// A role is a bundle of capability: the workflows it owns (run time)
		// and/or the control operations it grants (control plane). One with
		// neither does nothing and is rejected; one with only control: is an
		// operator role that applies config and runs nothing — legitimate.
		if len(r.Workflows) == 0 && len(r.Control) == 0 {
			add(r.SourceFile, r.Name, "no-capability",
				"role owns no workflows and grants no control operations; list at least one workflow or one control operation")
		}
		// control: is an optional grant over a fixed set (authz.ControlOps).
		// Absent means no control permission; present-but-empty names none and
		// is rejected like any other empty grant (Article VI); an unknown token
		// is a typo that must fail here, not silently grant nothing at the gate.
		if r.Control != nil && len(r.Control) == 0 {
			add(r.SourceFile, r.Name, "control-empty",
				"control is present but names no operations; list the operations this role may perform ("+strings.Join(authz.ControlOps, ", ")+") or omit the key")
		}
		for _, op := range r.Control {
			if !authz.KnownControlOp(op) {
				add(r.SourceFile, r.Name, "control-bad-op",
					fmt.Sprintf("control names %q, which is not a control operation (%s)", op, strings.Join(authz.ControlOps, ", ")))
			}
		}
		// The control gate never honors "*" (authz.ControlAllows), so a public
		// control role could never authorize anyone — but it is a footgun the
		// operator meant something by. Make the bad outcome impossible: reject
		// it loudly here.
		if len(r.Control) > 0 && slices.Contains(r.AllowedGroups, "*") {
			add(r.SourceFile, r.Name, "public-control-role",
				`a role that grants control operations must name real groups in allowed_groups, not ["*"]: the control gate never honors the public marker, so such a role would authorize no one — a silent no-op you meant something by`)
		}
		if len(r.AllowedGroups) == 0 {
			add(r.SourceFile, r.Name, "no-access-floor",
				`role has no allowed_groups; list real groups or ["*"] to declare it public`)
		}
		for _, wf := range r.Workflows {
			if _, ok := workflows[wf]; !ok {
				add(r.SourceFile, r.Name, "dangling-workflow-ref",
					fmt.Sprintf("role references workflow %q, which does not exist", wf))
			}
		}
	}

	// Spawn: each may_spawn target must resolve to a role that exists and
	// owns a workflow that exists; the policy caps are required as soon as
	// any agent declares may_spawn (config is law — a gateway.yaml that is
	// missing altogether arrives here as a zero policy and is rejected the
	// same way); the optional static type-cycle check runs last.
	spawnDeclared := false
	for _, a := range cfg.Agents {
		if a.Name == "" {
			continue
		}
		seen := map[config.SpawnTarget]bool{}
		for _, t := range a.MaySpawn {
			spawnDeclared = true
			if t.Role == "" || t.Workflow == "" {
				add(a.SourceFile, a.Name, "bad-spawn-target", "may_spawn entries must name both a role and a workflow")
				continue
			}
			if seen[t] {
				add(a.SourceFile, a.Name, "bad-spawn-target",
					fmt.Sprintf("may_spawn lists %s/%s more than once", t.Role, t.Workflow))
				continue
			}
			seen[t] = true
			ro, ok := roles[t.Role]
			if !ok {
				add(a.SourceFile, a.Name, "bad-spawn-target",
					fmt.Sprintf("may_spawn names role %q, which does not exist", t.Role))
				continue
			}
			if _, ok := workflows[t.Workflow]; !ok {
				add(a.SourceFile, a.Name, "bad-spawn-target",
					fmt.Sprintf("may_spawn names workflow %q, which does not exist", t.Workflow))
				continue
			}
			if !slices.Contains(ro.Workflows, t.Workflow) {
				add(a.SourceFile, a.Name, "bad-spawn-target",
					fmt.Sprintf("may_spawn names %s/%s, but role %q does not own workflow %q", t.Role, t.Workflow, t.Role, t.Workflow))
			}
		}
	}
	policy := cfg.Gateway.Spawn
	for _, c := range []struct {
		key string
		val int
	}{{"max_depth", policy.MaxDepth}, {"max_parallel", policy.MaxParallel}, {"max_total_spawns", policy.MaxTotalSpawns}} {
		switch {
		case c.val < 0:
			add("gateway.yaml", "spawn", "bad-spawn-policy", fmt.Sprintf("spawn.%s must not be negative", c.key))
		case c.val == 0 && spawnDeclared:
			add("gateway.yaml", "spawn", "spawn-policy-required",
				fmt.Sprintf("an agent declares may_spawn, so gateway.yaml must set spawn.%s to at least 1: a missing cap is never unbounded", c.key))
		}
	}
	// refbox_socket_dir is mounted into agent compartments at the same path
	// inside and out, and it is the directory every containment check
	// measures a socket against. A relative value breaks both: it would
	// resolve against whatever directory Agenthof happens to run in, and it
	// cannot be compared with the absolute paths it guards — InsideDir fails
	// closed on such a pair, so every absolute socket path would be reported
	// as inside it. Config is law: reject the shape here instead.
	if dir := cfg.Gateway.RefboxSocketDir; dir != "" && !filepath.IsAbs(dir) {
		add("gateway.yaml", "refbox_socket_dir", "bad-refbox-socket-dir",
			"refbox_socket_dir must be an absolute path: it is mounted into agent compartments at the same path inside and out, and it is what every socket's placement is checked against")
	}
	// The supervisor is where a child's compartments come from. Without one
	// there is nowhere to run a child, so may_spawn is refused at apply
	// rather than at the door; with one, it is a local socket in a directory
	// no agent compartment can see.
	switch sup := cfg.Gateway.SpawnSupervisor; {
	case sup == "" && spawnDeclared:
		add("gateway.yaml", "spawn_supervisor", "spawn-supervisor-required",
			"an agent declares may_spawn, so gateway.yaml must set spawn_supervisor to the compartment supervisor's unix:// socket: a child run is never started without one")
	case sup != "" && (!strings.HasPrefix(sup, config.UnixScheme) || !validSecureOrUnixEndpoint(sup)):
		add("gateway.yaml", "spawn_supervisor", "bad-spawn-supervisor",
			"spawn_supervisor must be a unix:// socket path (absolute)")
	case sup != "" && cfg.Gateway.RefboxSocketDir != "" &&
		InsideDir(filepath.Dir(strings.TrimPrefix(sup, config.UnixScheme)), cfg.Gateway.RefboxSocketDir):
		add("gateway.yaml", "spawn_supervisor", "bad-spawn-supervisor",
			"spawn_supervisor must not be inside gateway.refbox_socket_dir: that directory is mounted into agent compartments, so an agent could reach the supervisor directly")
	}
	signerKIDs := map[string]bool{}
	for i, ts := range cfg.Gateway.TrustedSigners {
		id := fmt.Sprintf("trusted_signers[%d]", i)
		switch {
		case !config.ValidSignerKID(ts.KID):
			add("gateway.yaml", id, "bad-trusted-signer",
				fmt.Sprintf("trusted_signers kid must be 1 to %d printable ASCII characters, no spaces", config.MaxSignerKIDLen))
		case signerKIDs[ts.KID]:
			add("gateway.yaml", id, "bad-trusted-signer", fmt.Sprintf("trusted_signers lists a kid more than once (%q)", ts.KID))
		default:
			signerKIDs[ts.KID] = true
		}
		if _, err := ts.PublicKey(); err != nil {
			add("gateway.yaml", id, "bad-trusted-signer", "trusted_signers "+err.Error())
		}
	}
	if cfg.Gateway.StepTimeout != 0 && cfg.Gateway.StepTimeout < time.Second {
		add("gateway.yaml", "step_timeout", "bad-step-timeout", "step_timeout must be a duration of at least 1s, such as 5m")
	}
	if policy.RejectCycles {
		if cycle := spawnCycle(agents, workflows); cycle != nil {
			add("gateway.yaml", "spawn", "spawn-cycle",
				fmt.Sprintf("spawn.reject_cycles is set and the may_spawn graph has a cycle: %s", strings.Join(cycle, " -> ")))
		}
	}
	return errs
}

// spawnCycle finds a directed cycle in the agent-type spawn graph: an edge
// A -> B exists when A's may_spawn names a workflow that has a step run by
// B. It returns one cycle as a path with its first node repeated at the end,
// or nil. Because may_spawn fully determines what a run can reach, this
// static check is complete. Nodes and edges are visited in sorted order so
// the reported cycle is deterministic.
func spawnCycle(agents map[string]config.AgentDef, workflows map[string]config.WorkflowDef) []string {
	edges := map[string][]string{}
	for name, a := range agents {
		seen := map[string]bool{}
		for _, t := range a.MaySpawn {
			wf, ok := workflows[t.Workflow]
			if !ok {
				continue // already reported as bad-spawn-target
			}
			for _, s := range wf.Steps {
				if !seen[s.Agent] {
					seen[s.Agent] = true
					edges[name] = append(edges[name], s.Agent)
				}
			}
		}
		sort.Strings(edges[name])
	}
	const (
		white = iota
		grey
		black
	)
	color := map[string]int{}
	var stack []string
	var walk func(n string) []string
	walk = func(n string) []string {
		color[n] = grey
		stack = append(stack, n)
		for _, m := range edges[n] {
			switch color[m] {
			case grey:
				for i, s := range stack {
					if s == m {
						return append(append([]string{}, stack[i:]...), m)
					}
				}
			case white:
				if c := walk(m); c != nil {
					return c
				}
			}
		}
		stack = stack[:len(stack)-1]
		color[n] = black
		return nil
	}
	names := make([]string, 0, len(agents))
	for name := range agents {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if color[name] == white {
			if c := walk(name); c != nil {
				return c
			}
		}
	}
	return nil
}

// validSecureEndpoint requires an https URL, or http only to a loopback host
// (for tests and local development). It guards any endpoint that receives a
// gateway-injected credential over the NETWORK: a client_credentials token
// endpoint directly, and — through validSecureOrUnixEndpoint — a tool
// resource's upstream url or an agent endpoint that is not a local socket. A
// credential over plaintext http to a remote host is exactly the leak
// Article I guards against, so it is rejected at apply time.
func validSecureEndpoint(raw string) bool {
	if raw == "" {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	if u.Scheme == "http" {
		host := u.Hostname()
		return host == "localhost" || host == "127.0.0.1" || host == "::1"
	}
	return false
}

// validSecureOrUnixEndpoint is validSecureEndpoint plus the unix://<absolute
// socket path> form, for the two endpoints Agenthof dials on the operator's
// own host: a fronted agent's endpoint (a refbox agent is reached over a
// bind-mounted Unix socket) and a tool resource's url (a refbridge-fronted
// stdio server is reached the same way). A local Unix socket never touches
// the network and is gated by directory permissions and the mount namespace,
// so it is at least as strict as loopback http, which any local user can
// reach. token_endpoint keeps validSecureEndpoint: it is a remote endpoint
// that receives a client secret.
func validSecureOrUnixEndpoint(raw string) bool {
	if path, ok := strings.CutPrefix(raw, config.UnixScheme); ok {
		// The wire contract pins unix://<absolute-socket-path>. A relative path
		// would resolve against the process working directory at dial time —
		// silently not the socket the operator meant — so reject it here
		// (config is law). IsAbs also rejects the empty path.
		return filepath.IsAbs(path)
	}
	return validSecureEndpoint(raw)
}

// InsideDir reports whether dir is parent itself or anywhere below it, after
// cleaning both. It is the one rule for "this path would be visible inside a
// mounted directory"; a sibling whose name merely shares a prefix is outside.
// Exported for the spawn door's runtime check on what a supervisor hands back.
//
// Every caller reads it as "reject this path", so a pair it cannot relate at
// all — one absolute, the other relative, which filepath.Rel refuses — is
// reported as inside: an unanswerable containment question fails closed, not
// open.
func InsideDir(dir, parent string) bool {
	rel, err := filepath.Rel(filepath.Clean(parent), filepath.Clean(dir))
	if err != nil {
		return true
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
