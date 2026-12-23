// Package rungateway is Agenthof's per-run listener: the doors a fronted,
// credential-starved agent reaches during one step. The tool door is an
// enforced inbound MCP proxy (authenticate the step by its run token,
// authorize against the agent's allowlist, inject a resource credential the
// agent never sees, forward upstream, append a tool_call per call — carrying
// a trusted runtime's attestation when the resource declares one); the exec
// and model doors ride the same listener; and the spawn door starts a
// governed child run through a Spawner. Every door records what it did on
// the run's ledger.
package rungateway

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/agenthof/agenthof/internal/broker"
	"github.com/agenthof/agenthof/internal/config"
	"github.com/agenthof/agenthof/internal/engine"
	"github.com/agenthof/agenthof/internal/gateway"
	"github.com/agenthof/agenthof/internal/obs"
	"github.com/agenthof/agenthof/internal/origin"
)

// connectTimeout bounds an upstream connect/list-tools call at Start time so a
// hung upstream fails the step instead of hanging Start indefinitely.
const connectTimeout = 30 * time.Second

// Gateway implements engine.ToolProxy: for one fronted step it mints a run
// token, connects to each tool resource the agent's grants name as an MCP
// client (with a broker-injected credential the agent never sees), mirrors
// the granted tools — every tool of an every-tool read-write grant, the
// resource's read_only_tools under tools: ["*"] + mode: read-only, only the
// named tools of a named grant — onto an inbound MCP server gated by the run
// token, and forwards calls, appending a tool_call event per call (carrying
// a trusted runtime's attestation when the resource declares one).
type Gateway struct {
	tools   map[string]config.ToolResource
	broker  broker.Broker
	gwcfg   config.GatewayConfig
	keyRoot string
	// subjectToken is the invoker's verified inbound token for this run —
	// the RFC 8693 subject token. Per run, never per step: it is handed to
	// New once, never placed on engine.Binding (forwarded, rides every step
	// header) or Start, and reaches a broker only on the ref of a
	// token_exchange resource. Empty when the invoker was not OIDC-verified.
	subjectToken string

	// logger is the operational logger New was given (never nil — New
	// applies obs.OrDiscard). stepLogger is logger scoped to the current
	// step's run id and agent: Start sets it under mu so Stop, which has no
	// binding of its own, logs with the same identifiers.
	logger     *slog.Logger
	stepLogger *slog.Logger

	mu       sync.Mutex
	srv      *http.Server
	sessions []upstream
	closing  bool
	// sockPath is set when this step's listener is a Unix socket. Stop removes
	// it explicitly so the unlink is synchronous with Stop returning: srv.Close
	// also unlinks (via Serve's deferred listener Close), but that runs in
	// another goroutine, so without this a caller — or a test — could observe
	// Stop return before the socket file is gone.
	sockPath string
	// stepCancel ends the step context Start derived for this step's doors.
	// Stop calls it before waiting: the SDK hands a tool handler the
	// session's context, not the HTTP request's, so cutting the connection
	// does not end an upstream tool call — this does. Under mu.
	stepCancel context.CancelFunc
	// inflight counts admitted door calls currently running, so Stop can wait
	// for them to finish independent of how the underlying HTTP server treats
	// in-flight connections when closed.
	inflight sync.WaitGroup
	// doorCalls counts the door calls admitted during the current step —
	// every request that took the admission hold (admit), whether it then
	// succeeded, failed or was refused. Under mu; Start resets it; Stop
	// returns it after inflight.Wait, when no admitted call can still be
	// running, so the engine reads it race-free on its own goroutine.
	doorCalls int
	// spawner runs a child run for the spawn door; nil means the door
	// refuses (fail-closed). Set once by WithSpawner, before the first Start.
	spawner Spawner
	// spawnInflight and spawnTotal are the spawn door's cap accounting, under
	// mu. They live for the whole run: Start does NOT reset them, because
	// max_total_spawns bounds a run's whole life, not one step.
	spawnInflight int
	spawnTotal    int
	// execURL, when set, is the first-hand exec runtime the exec door dials
	// in place of every agent's exec.url: a spawned child's agents are
	// served by the child's own refexec, so the per-child gateway carries
	// it. Set once by WithExecURL, before the first Start.
	execURL string
}

// New builds a Gateway over the gateway config. Tool resources come from
// gw.Tools. keyRoot is the working directory gateway provision writes role
// keys under (".", the same root as EnsureRoleKey), not the --config directory.
// logger receives operational diagnostics (never ledger events); nil means
// discard. subjectToken is the invoker's verified inbound token, exchanged
// per user for each token_exchange resource; "" when the invoker has none
// (cmdRun refuses an OBO workflow before it gets here in that case).
func New(gw config.GatewayConfig, keyRoot string, b broker.Broker, logger *slog.Logger, subjectToken string) *Gateway {
	l := obs.OrDiscard(logger)
	return &Gateway{tools: gw.Tools, broker: b, gwcfg: gw, keyRoot: keyRoot, logger: l, stepLogger: l, subjectToken: subjectToken}
}

// allowedTools is what Start derives from the agent's tool grants: resource
// id → the tool names the agent may see. A PRESENT key with a nil set is an
// every-tool read-write grant (tools: ["*"], mode: read-write — every tool
// the resource exposes); an ABSENT key is a resource the agent was not
// granted at all; a present key with an EMPTY set grants nothing. The other
// three cells of the grant's 2×2 — ["*"] read-only (the resource's
// read_only_tools), named read-write, named read-only — arrive here as
// ordinary non-nil sets. allows is the only reader, so the present-vs-nil
// distinction cannot be confused with "not granted".
type allowedTools map[string]map[string]struct{}

// allows reports whether tool on resourceID is within the agent's grant.
func (a allowedTools) allows(resourceID, tool string) bool {
	names, granted := a[resourceID]
	if !granted {
		return false
	}
	if names == nil {
		return true // every-tool read-write grant: every tool
	}
	_, ok := names[tool]
	return ok
}

// readOnlySet is the resource's read_only_tools as a set. It is the one place
// the operator's classification is turned into a lookup, so the allow-build
// and the hint check cannot disagree about what "classified read-only" means.
func readOnlySet(res config.ToolResource) map[string]struct{} {
	names := make(map[string]struct{}, len(res.ReadOnlyTools))
	for _, name := range res.ReadOnlyTools {
		names[name] = struct{}{}
	}
	return names
}

// toolClass is the operator-declared read/write class recorded on a tool_call
// event: "read_only" when the tool is in the resource's read_only_tools, else
// "write". It reuses readOnlySet so the recorded class cannot disagree with the
// allow-build's notion of "classified read-only". It is a declaration (the
// operator's configuration), never a measurement.
func toolClass(res config.ToolResource, tool string) string {
	if _, ro := readOnlySet(res)[tool]; ro {
		return "read_only"
	}
	return "write"
}

// Start serves one fronted step. It mints a run token, connects to each
// resource the agent's tool grants name as an upstream MCP client, mirrors
// their tools onto an inbound MCP server gated by that token, and binds an
// ephemeral localhost listener. ctx is the step's context; the spawn door
// derives each child run's context from it, so the step's deadline or
// cancel tears the children down. It returns the URL the agent must call
// and the token it must present — the token travels only in the HTTP
// Authorization header, never on Binding or the ledger.
func (p *Gateway) Start(ctx context.Context, bind engine.Binding, agent config.AgentDef, appendEvent func(engine.Event)) (string, string, error) {
	token, err := mintToken()
	if err != nil {
		return "", "", fmt.Errorf("mint run token: %w", err)
	}

	logger := p.logger.With("run", bind.RunID, "agent", agent.Name)

	// Registry validation already rejects an exec block that is not first-hand
	// (runtime: refexec) or lacks a unix:// url or a timeout, but Start is
	// reachable without the registry, so it fails closed on all three rather
	// than dialing nowhere, forever, or running a command the runtime then
	// disowns at attestation.
	if agent.Exec.Declared() && (agent.Exec.Runtime != "refexec" || !strings.HasPrefix(p.execURLFor(agent), config.UnixScheme) || agent.Exec.Timeout <= 0) {
		logger.Error("gateway start refused", "reason", "exec must be first-hand (runtime: refexec) with a unix:// url and a positive timeout")
		return "", "", fmt.Errorf("exec runtime %q must be refexec with a unix:// url and a positive timeout", agent.Exec.Runtime)
	}

	// Build the per-resource allowlist. Registry validation already rejects
	// a malformed grant and a resource granted twice when either grant is
	// not every-tool read-write — but Start is reachable without the
	// registry, so it fails closed on the same shape rules, in the same
	// order as UnmarshalYAML and Validate, before the duplicate guard (so a
	// pair of malformed grants is reported as what it is, not as a
	// duplicate) and before the effective-set block, which therefore only
	// ever sees a well-formed grant: tools ["*"] or named, mode read-only or
	// read-write.
	allow := allowedTools{}
	for _, grant := range agent.Tools {
		switch {
		case len(grant.Tools) == 0 && grant.Mode == "":
			logger.Error("gateway start refused", "reason", "tool grant names no tools and sets no mode", "resource", grant.Resource)
			return "", "", fmt.Errorf("resource %q grant needs tools and mode: write {resource: %q, tools: [\"*\"], mode: read-write} for every tool, or list tools and set mode", grant.Resource, grant.Resource)
		case grant.Mode == "all":
			logger.Error("gateway start refused", "reason", "tool grant uses the retired mode: all", "resource", grant.Resource)
			return "", "", fmt.Errorf("resource %q grant: mode: all is retired; write tools: [\"*\"], mode: read-write for every tool, or mode: read-only", grant.Resource)
		case grant.Mode != "" && grant.Mode != "read-only" && grant.Mode != "read-write":
			logger.Error("gateway start refused", "reason", "tool grant mode not implemented", "resource", grant.Resource)
			return "", "", fmt.Errorf("resource %q grant has mode %q (want read-only or read-write)", grant.Resource, grant.Mode)
		case len(grant.Tools) == 0:
			logger.Error("gateway start refused", "reason", "tool grant names no tools", "resource", grant.Resource)
			return "", "", fmt.Errorf("resource %q grant has no tools: list the tools it may call, or tools: [\"*\"] for every tool", grant.Resource)
		case slices.Contains(grant.Tools, "*") && len(grant.Tools) != 1:
			logger.Error("gateway start refused", "reason", "tool grant lists \"*\" alongside other tools", "resource", grant.Resource)
			return "", "", fmt.Errorf("resource %q grant lists \"*\" alongside other tools; \"*\" must be the only entry", grant.Resource)
		case grant.Mode == "":
			logger.Error("gateway start refused", "reason", "tool grant sets no mode", "resource", grant.Resource)
			return "", "", fmt.Errorf("resource %q grant has no mode: set mode: read-only or read-write", grant.Resource)
		}
		prev, seen := allow[grant.Resource]
		if seen && (!grant.EveryToolReadWrite() || prev != nil) {
			logger.Error("gateway start refused", "reason", "resource granted more than once with a limited grant", "resource", grant.Resource)
			return "", "", fmt.Errorf(`resource %q is granted more than once; a repeat is allowed only when every grant is the every-tool read-write grant (tools: ["*"], mode: read-write)`, grant.Resource)
		}
		res := p.tools[grant.Resource]
		// The 2×2 — breadth (["*"] or named) × mode (read-write or
		// read-only). Branch on AllTools first: "*" is a marker, never a
		// name to look up or to put in a set.
		switch {
		case grant.EveryToolReadWrite():
			allow[grant.Resource] = nil // present, nil: every tool
		case grant.AllTools():
			// ["*"] + read-only: the operator's whole classification.
			allow[grant.Resource] = readOnlySet(res)
		default:
			// A named read-only grant narrows the operator's classification;
			// it can never widen it, so a name outside read_only_tools is
			// refused before the list is trusted.
			if grant.ReadOnly() {
				classified := readOnlySet(res)
				for _, name := range grant.Tools {
					if _, ok := classified[name]; !ok {
						logger.Error("gateway start refused", "reason", "tool is not classified read-only", "resource", grant.Resource, "tool", name)
						return "", "", fmt.Errorf("resource %q tool %q is not classified read-only", grant.Resource, name)
					}
				}
			}
			names := make(map[string]struct{}, len(grant.Tools))
			for _, name := range grant.Tools {
				names[name] = struct{}{}
			}
			allow[grant.Resource] = names
		}
	}

	inbound := mcp.NewServer(&mcp.Implementation{Name: "agenthof-tool-proxy", Version: "v0.1.0"}, nil)

	var sessions []upstream
	stepCtx, stepCancel := context.WithCancel(ctx)
	closeSessions := func() {
		stepCancel()
		for _, s := range sessions {
			s.close()
		}
	}

	// Mirror in the grants' declared order (not map iteration order) so a
	// name collision between two allowlisted resources' tools is resolved
	// deterministically rather than by map-order luck — and rejected outright
	// rather than silently letting the last one registered shadow the first.
	seenResource := map[string]bool{}
	mirroredBy := map[string]string{} // upstream tool name -> resource id that mirrored it
	for _, grant := range agent.Tools {
		id := grant.Resource
		if seenResource[id] {
			continue
		}
		seenResource[id] = true

		res, ok := p.tools[id]
		if !ok {
			// Registry validation guarantees every tool grant names a
			// gateway resource; skip defensively rather than fail the
			// step over a state that should be unreachable.
			continue
		}

		up, err := p.connectUpstream(id, res)
		if err != nil {
			logger.Error("upstream connect failed", "resource", id, "class", origin.Class(err))
			closeSessions()
			return "", "", fmt.Errorf("connect upstream %q: %w", id, err)
		}
		sessions = append(sessions, up)
		sess := up.sess

		listCtx, cancel := context.WithTimeout(context.Background(), connectTimeout)
		list, err := sess.ListTools(listCtx, nil)
		cancel()
		if err != nil {
			logger.Error("upstream list tools failed", "resource", id, "class", origin.Class(err))
			closeSessions()
			return "", "", fmt.Errorf("list tools for %q: %w", id, err)
		}
		classified := readOnlySet(res)
		// Filter FIRST, then collision-check: a tool the grant leaves out
		// never enters mirroredBy, so it cannot manufacture a phantom
		// cross-resource collision — and allowlisting a name away is a way
		// to resolve a real one.
		exposed := map[string]bool{}
		for _, tool := range list.Tools {
			exposed[tool.Name] = true
			if !allow.allows(id, tool.Name) {
				logger.Debug("tool left out by grant", "resource", id, "tool", tool.Name)
				continue
			}
			if owner, dup := mirroredBy[tool.Name]; dup {
				logger.Error("gateway start refused", "reason", "tool exposed by two resources", "tool", tool.Name, "resource", id, "other", owner)
				closeSessions()
				return "", "", fmt.Errorf("tool %q is exposed by both resource %q and %q", tool.Name, owner, id)
			}
			// The upstream's own readOnlyHint is a hint from a party
			// Agenthof does not control, so it never gates the mirror — it
			// can only surface that the operator's classification and the
			// tool disagree. A resource that sends no annotations at all
			// says nothing, so it is not a disagreement.
			if _, ro := classified[tool.Name]; ro && tool.Annotations != nil && !tool.Annotations.ReadOnlyHint {
				logger.Warn("operator-classified read-only tool reports itself mutating", "resource", id, "tool", tool.Name)
			}
			mirroredBy[tool.Name] = id
			logger.Debug("tool mirrored", "resource", id, "tool", tool.Name)
			inbound.AddTool(tool, p.forward(stepCtx, bind, agent, id, allow, sess, appendEvent, logger))
		}
		// What a missing name means depends on where it came from. A name
		// the OPERATOR classified read-only is a standing list, not a claim
		// about this upstream's current tools, so one that is gone is
		// warned and skipped — but a read-only grant that would mirror
		// nothing at all fails, since a fronted agent never reports
		// ListTools to the operator and an empty tool set would be
		// indistinguishable from an off-allowlist attempt. A name the GRANT
		// itself lists (named, read-write or read-only) is an explicit
		// request, so any one of them missing — a typo, or a tool the
		// upstream since removed — fails the step loudly. An every-tool
		// read-write grant names nothing, so there is nothing to check.
		// Declared order makes the reported name deterministic. The three
		// cases are spelled out so "*" never reaches the exposed[] lookup.
		switch {
		case grant.EveryToolReadWrite():
			// Every exposed tool was mirrored above.
		case grant.AllTools():
			// ["*"] + read-only: the intersection with read_only_tools.
			matched := 0
			for _, name := range res.ReadOnlyTools {
				if exposed[name] {
					matched++
					continue
				}
				logger.Warn("read-only tool absent upstream", "resource", id, "tool", name)
			}
			if matched == 0 {
				logger.Error("read-only grant matched no upstream tool", "resource", id)
				closeSessions()
				return "", "", fmt.Errorf("resource %q read-only grant matches no exposed tool", id)
			}
		default:
			for _, name := range grant.Tools {
				if !exposed[name] {
					logger.Error("gateway start refused", "reason", "allowlisted tool not exposed by upstream", "resource", id, "tool", name)
					closeSessions()
					return "", "", fmt.Errorf("resource %q does not expose allowlisted tool %q", id, name)
				}
			}
		}
	}

	inbound.AddReceivingMiddleware(p.toolsCallMiddleware(mirroredBy, bind, agent, appendEvent, logger))

	mux := http.NewServeMux()
	mux.Handle("/", mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return inbound }, nil))
	p.registerDoor(mux, "/exec/authorize", p.execAssertedHandler(bind, agent, appendEvent))
	p.registerDoor(mux, "/exec/attest", p.execAssertedHandler(bind, agent, appendEvent))
	p.registerDoor(mux, "/exec/run", p.execRunHandler(bind, agent, appendEvent, logger))
	for _, rt := range p.v1Routes() {
		p.registerDoor(mux, rt.path, p.modelDoor(rt, bind, agent, appendEvent, logger))
	}
	p.registerDoor(mux, "/spawn", p.spawnHandler(stepCtx, bind, agent, appendEvent, logger))
	handler := authMiddleware(mux, token)

	var ln net.Listener
	var proxyURL string
	if p.gwcfg.RefboxSocketDir != "" {
		ln, proxyURL, err = listenGateway(p.gwcfg.RefboxSocketDir, bind.RunID)
	} else {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
		if err == nil {
			proxyURL = "http://" + ln.Addr().String() + "/"
		}
	}
	if err != nil {
		logger.Error("gateway listen failed", "class", origin.Class(err))
		closeSessions()
		return "", "", fmt.Errorf("listen: %w", err)
	}

	srv := &http.Server{Handler: handler}

	p.mu.Lock()
	p.srv = srv
	p.sessions = sessions
	p.stepCancel = stepCancel
	p.closing = false
	p.doorCalls = 0
	p.sockPath = ""
	p.stepLogger = logger
	if path, ok := strings.CutPrefix(proxyURL, config.UnixScheme); ok {
		p.sockPath = path
	}
	p.mu.Unlock()

	go func() { _ = srv.Serve(ln) }()
	logger.Info("gateway listener started", "network", ln.Addr().Network())

	return proxyURL, token, nil
}

// Stop tears down the inbound listener and closes every upstream session. It
// is synchronous: it waits for every admitted door call already in flight to finish
// (and so for any appendEvent call it made to return) before it returns —
// the caller can safely close the run's ledger immediately after. The wait is
// tracked by the proxy's own bookkeeping (inflight), not by however the HTTP
// server happens to treat an in-flight connection when closed. It returns the
// number of door calls admitted during the step; read after it returns, the
// value is final.
//
// Bound: the step-context cancel ends an upstream tool call at once, so the
// hold wait is prompt; the upstream session close that follows can then take
// up to the SDK's own session-close timeout (the go-sdk's closeDeleteTimeout,
// 5 s today) when a call was in flight, because the SDK's close
// sends a synchronous DELETE that the upstream answers only once its handler
// has seen the cancel notification queued behind the same connection lock.
// So a tool call in flight across step-end can delay Stop's return by up to
// that much — bounded, where the hold alone once waited for the whole call.
func (p *Gateway) Stop() int {
	p.mu.Lock()
	if p.closing {
		n := p.doorCalls
		p.mu.Unlock()
		return n
	}
	p.closing = true
	srv := p.srv
	sessions := p.sessions
	sockPath := p.sockPath
	logger := p.stepLogger
	cancel := p.stepCancel
	p.srv = nil
	p.sessions = nil
	p.sockPath = ""
	p.stepCancel = nil
	p.mu.Unlock()

	// End the step's upstream tool calls first, so a call in flight fails,
	// records and releases its hold; then cut connections. The order matters:
	// closing the sessions first would remove the only cancel path and make
	// the SDK's close timeout the rule rather than the bound (see above).
	if cancel != nil {
		cancel()
	}
	if srv != nil {
		_ = srv.Close() // cut connections now: an admitted call's r.Context() ends, its work is cancelled, it records and releases its hold
	}
	if sockPath != "" {
		_ = os.Remove(sockPath)
	}
	p.inflight.Wait()

	for _, s := range sessions {
		s.close()
	}
	if srv != nil {
		logger.Info("gateway listener stopped")
	}
	p.mu.Lock()
	n := p.doorCalls
	p.mu.Unlock()
	return n
}

// forward returns the ToolHandler mirrored onto the inbound server for one
// upstream tool of resource resourceID. It re-checks the (resource, tool)
// pair against allow at call time (defense in depth, independent of what
// Start already filtered at mirror time), forwards the call to upstream with
// the arguments passed through raw (never touching the run token), and
// appends a tool_call event recording only a result hash + short preview —
// never the call body or any credential. When the resource declares a
// trusted runtime, the runtime's attestation is taken from the result's
// _meta and recorded with the event; see attestation.go.
func (p *Gateway) forward(stepCtx context.Context, bind engine.Binding, agent config.AgentDef, resourceID string, allow allowedTools, upstream *mcp.ClientSession, appendEvent func(engine.Event), logger *slog.Logger) mcp.ToolHandler {
	return func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		// The admission hold is toolsCallMiddleware's and spans this handler.
		// The upstream call ends when the agent gives up (ctx, the session's)
		// or when the step is over (stepCtx — Stop cancels it), so a call in
		// flight across Stop fails, records, and releases its hold at once;
		// Stop's return is then gated only by the upstream session close,
		// which the SDK bounds at its own close timeout (see Stop).
		callCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		stopAfter := context.AfterFunc(stepCtx, cancel)
		defer stopAfter()

		// Defense-in-depth: only allowlisted tools are ever mirrored, so the
		// receiving middleware (toolsCallMiddleware) is the real denial
		// path and this branch is unreachable in normal operation. It stays
		// as a per-tool second gate independent of the mirroring logic.
		if !allow.allows(resourceID, req.Params.Name) {
			denyReason := fmt.Sprintf("tool %q on resource %q is not allowlisted for this run", req.Params.Name, resourceID)
			logger.Warn("tool call refused", "resource", resourceID, "tool", req.Params.Name)
			appendEvent(engine.Event{
				Type:             "tool_call",
				Agent:            agent.Name,
				AuthMode:         authModeFor(p.tools[resourceID]),
				Status:           "refused",
				Reason:           denyReason,
				Tool:             req.Params.Name,
				ToolClass:        toolClass(p.tools[resourceID], req.Params.Name),
				ArgsSHA:          argsSHA(req.Params.Arguments),
				ResourcesTouched: []string{resourceID},
				Binding:          bind,
			})
			return &mcp.CallToolResult{
				IsError: true,
				Content: []mcp.Content{&mcp.TextContent{Text: denyReason}},
			}, nil
		}

		logger.Debug("tool call routed", "resource", resourceID, "tool", req.Params.Name)
		result, callErr := upstream.CallTool(callCtx, &mcp.CallToolParams{
			Name:      req.Params.Name,
			Arguments: req.Params.Arguments, // raw passthrough — never the run token
		})

		// A trusted runtime's first-hand attestation rides on the result's
		// _meta. It is taken out before anything else sees the result: the
		// agent never gets it and the hash below covers the tool's own answer.
		// A JSON-RPC failure has no result and so no attestation — recorded
		// failed as before. A declared runtime that answered without one has
		// broken its contract, so the call fails with a fixed reason rather
		// than being recorded as a plain success (fail clearly, never
		// recover silently); an undeclared resource's claim is dropped.
		var attestation *engine.RuntimeAttestation
		if callErr == nil {
			att, dropped, attErr := takeRuntimeAttestation(result, p.tools[resourceID].Runtime, p.tools[resourceID].Command)
			switch {
			case attErr != nil:
				logger.Error("runtime attestation rejected", "resource", resourceID, "tool", req.Params.Name, "reason", attErr.Error())
				result = &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: attErr.Error()}}}
			case dropped:
				logger.Warn("runtime attestation from an undeclared resource dropped", "resource", resourceID, "tool", req.Params.Name)
			}
			attestation = att
		}

		status := "succeeded"
		var reason string
		if callErr != nil {
			status = "failed"
			reason = toolCallIncompleteReason(callErr)
			// Class only: callErr can wrap a *url.Error carrying the upstream URL.
			logger.Warn("tool call failed", "resource", resourceID, "tool", req.Params.Name, "class", origin.Class(callErr))
		} else if result != nil && result.IsError {
			status = "failed"
			reason = resultErrorText(result)
			logger.Warn("tool call reported error", "resource", resourceID, "tool", req.Params.Name)
		}
		sha, preview := hashResult(result, callErr)

		appendEvent(engine.Event{
			Type:               "tool_call",
			Agent:              agent.Name,
			AuthMode:           authModeFor(p.tools[resourceID]),
			Status:             status,
			Reason:             reason,
			Tool:               req.Params.Name,
			ToolClass:          toolClass(p.tools[resourceID], req.Params.Name),
			ArgsSHA:            argsSHA(req.Params.Arguments),
			ResourcesTouched:   []string{resourceID},
			Binding:            bind,
			ArtifactSHA:        sha,
			Artifact:           preview,
			RuntimeAttestation: attestation,
		})

		if callErr != nil {
			return nil, callErr
		}
		return result, nil
	}
}

// upstreamTransport selects the base transport for a tool resource's url. A
// unix://<path> resource — a refbridge-fronted stdio server, reachable over a
// Unix socket only Agenthof can see — is dialed through a transport whose
// DialContext opens that socket, and the Streamable endpoint becomes the
// fixed placeholder http://agenthof/ (the host is ignored; the route is the
// resource's root, as for the adapter's agent socket). Keep-alives stay ON:
// unlike the adapter's per-call client, this transport backs one MCP session
// per step with a long-lived Streamable/SSE stream, so the POST connection is
// pooled and reused across calls instead of re-dialed per request. That pool
// is what the returned closeIdle releases: closing the MCP session cancels
// the SSE GET but returns the last POST/DELETE connection to the pool, and
// nothing else ever drains a per-step Transport — without closeIdle, every
// step would leave one open socket and its two transport goroutines behind
// for the life of the process. IdleConnTimeout bounds the damage if a close
// path is ever missed. Any other url dials the shared http.DefaultTransport
// unchanged, and its closeIdle is a no-op: the shared pool is never drained
// on one step's behalf.
func upstreamTransport(rawURL string) (base http.RoundTripper, endpoint string, closeIdle func()) {
	if path, ok := strings.CutPrefix(rawURL, config.UnixScheme); ok {
		tr := &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", path)
			},
			IdleConnTimeout: 90 * time.Second,
		}
		return tr, "http://agenthof/", tr.CloseIdleConnections
	}
	return http.DefaultTransport, rawURL, func() {}
}

// upstream is one connected tool resource: the MCP session plus the release
// of the transport pool behind it. close is the only way a session is torn
// down, so the pool cannot be forgotten on any path.
type upstream struct {
	sess      *mcp.ClientSession
	closeIdle func()
}

// close ends the MCP session (DELETE, cancel the SSE stream) and then drains
// the transport's idle pool, so the connection the DELETE rode back on is
// closed rather than parked forever.
func (u upstream) close() {
	_ = u.sess.Close()
	u.closeIdle()
}

// connectUpstream connects to res as an MCP client. The resource's credential
// is resolved per outbound request by injectingTransport (the broker caches),
// not once here — a client_credentials token is short-lived and a step may run
// for minutes, so a token captured at connect could expire mid-step. A unix://
// url is dialed through upstreamTransport; the credential injection is the
// same either way. The returned upstream owns the transport pool: on a failed
// connect it is drained here, on success it is drained by upstream.close.
func (p *Gateway) connectUpstream(id string, res config.ToolResource) (upstream, error) {
	ref := broker.CredentialRef{
		ResourceID:      id,
		Source:          res.CredentialSource,
		Grant:           res.GrantType,
		ClientAuth:      res.ClientAuth,
		Issuer:          res.Issuer,
		TokenURL:        res.TokenEndpoint,
		Scope:           res.Scope,
		TokenEnv:        res.TokenEnv,
		ClientIDEnv:     res.ClientIDEnv,
		ClientSecretEnv: res.ClientSecretEnv,
	}
	// The invoker's token travels only on a token_exchange ref, and so does
	// the audience it is exchanged for. Every other grant resolves without
	// either, so no other broker can see them.
	if res.GrantType == "token_exchange" {
		ref.SubjectToken = p.subjectToken
		ref.Audience = res.Audience
	}
	base, endpoint, closeIdle := upstreamTransport(res.URL)
	httpClient := &http.Client{Transport: &injectingTransport{base: base, broker: p.broker, ref: ref}}
	client := mcp.NewClient(&mcp.Implementation{Name: "agenthof-tool-proxy", Version: "v0.1.0"}, nil)

	// The connect context only bounds the initialize/discover handshake, not
	// the resulting session's lifetime — the SDK's own keepalive/reconnect
	// loops run detached from it — so a bounded context here cannot cut a
	// session short later.
	ctx, cancel := context.WithTimeout(context.Background(), connectTimeout)
	defer cancel()
	sess, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:   endpoint,
		HTTPClient: httpClient,
	}, nil)
	if err != nil {
		closeIdle() // a half-done handshake can still have parked a connection
		return upstream{}, err
	}
	return upstream{sess: sess, closeIdle: closeIdle}, nil
}

// injectingTransport resolves the resource's credential through the broker on
// every outbound request and sets it as the bearer. It is the no-passthrough
// seam: the credential it carries is never the agent's run token, and the
// agent-facing side of the proxy never has access to it. Resolving per request
// (the broker caches) lets a short-lived minted token be refreshed mid-step.
type injectingTransport struct {
	base   http.RoundTripper
	broker broker.Broker
	ref    broker.CredentialRef
}

func (t *injectingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	cred, err := t.broker.Resolve(req.Context(), t.ref)
	if err != nil {
		return nil, err
	}
	req = req.Clone(req.Context())
	req.Header.Set("Authorization", "Bearer "+cred)
	return t.base.RoundTrip(req)
}

// authMiddleware gates the inbound MCP handler behind the run token: a
// missing or mismatched Authorization header is rejected before any MCP
// message is parsed. The comparison is constant-time, so a wrong token
// cannot be distinguished from a right one by how long the check takes.
func authMiddleware(next http.Handler, expectedToken string) http.Handler {
	want := "Bearer " + expectedToken
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte(want)) != 1 {
			http.Error(w, "unauthorized: missing or invalid run token", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// mintToken returns a fresh 32-byte run token, hex-encoded.
func mintToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// admit takes the gateway's admission hold for one door call: the one
// place closing is consulted and inflight is incremented. A request that
// gets ok=false was answered before it could act and is neither counted
// nor recorded; a request that gets ok=true is a door call — counted here,
// and it MUST append exactly one event before calling release. Stop waits
// on exactly these holds.
func (p *Gateway) admit() (release func(), ok bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closing {
		return nil, false
	}
	p.inflight.Add(1)
	p.doorCalls++
	return p.inflight.Done, true
}

// maxDoorBody bounds a route door's request body. The bound predates the
// hold: an oversized body is answered 400 before it is a door call.
const maxDoorBody = 1 << 20

// doorHandler is a route door's body, run under the admission hold with the
// request's bounded body, already checked to be one JSON object. Everything
// it does — the door-specific decode included — is a door call's work, so a
// field of the wrong type is a RECORDED refusal, never a silent 400.
type doorHandler func(w http.ResponseWriter, r *http.Request, body []byte)

// registerDoor is the one way a route door joins the mux. Before the hold:
// the method, a bounded read to EOF (only then does the server watch the
// connection, so Stop cutting it — or the agent hanging up — cancels
// r.Context()), and a syntactic JSON-object check. Then admit: on closing
// the request is answered 503 and is not a door call; otherwise it is
// counted and the door runs under the hold until it returns.
func (p *Gateway) registerDoor(mux *http.ServeMux, pattern string, door doorHandler) {
	mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxDoorBody))
		if err != nil || !isJSONObject(body) {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		release, ok := p.admit()
		if !ok {
			http.Error(w, "gateway is shutting down", http.StatusServiceUnavailable)
			return
		}
		defer release()
		door(w, r, body)
	})
}

// isJSONObject reports whether b is one syntactically valid JSON object.
func isJSONObject(b []byte) bool {
	t := bytes.TrimLeft(b, " \t\r\n")
	return len(t) > 0 && t[0] == '{' && json.Valid(b)
}

// capRunes truncates s to at most n runes. It is the one place the ledger
// caps agent- or upstream-controlled text before it enters an event, so
// hashResult's preview, resultErrorText's failure text, and the model door's
// echoed model name all share the same bound.
func capRunes(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}

// toolCallIncompleteReason is the fixed ledger text for a tool call that did
// not complete (a transport fault or an upstream JSON-RPC error): the error's
// own text can carry the upstream URL, a unix-socket path, an exec path or
// upstream-controlled content, so only its class is recorded. The
// reason, the preview and the preview's hash all use this one string; the
// agent still receives the full error.
func toolCallIncompleteReason(callErr error) string {
	return "tool call failed: " + origin.Class(callErr)
}

// hashResult computes the tool_call event's result hash + preview, mirroring
// how the artifact store hashes step outputs (sha256 + a single-line preview
// capped at 200 runes): the ledger carries only this, never the raw result
// body, which may contain upstream data outside Agenthof's control.
func hashResult(result *mcp.CallToolResult, callErr error) (sha, preview string) {
	var body []byte
	switch {
	case callErr != nil:
		body = []byte(toolCallIncompleteReason(callErr))
	case result != nil:
		body, _ = json.Marshal(result)
	}

	sum := sha256.Sum256(body)
	sha = hex.EncodeToString(sum[:])

	preview = capRunes(strings.Join(strings.Fields(strings.ReplaceAll(string(body), "\n", " ")), " "), 200)
	return sha, preview
}

// mcpMethodToolsCall is the MCP method name for a tool invocation.
const mcpMethodToolsCall = "tools/call"

// The model door's ledger reasons for the branches it reaches after
// admission and before an upstream answers: fixed strings, never an error's
// text (Article III).
const (
	reasonModelRequestMalformed   = "model request malformed"
	reasonModelRequestUnbuildable = "model request could not be rebuilt"
	reasonModelRouteMalformed     = "model route endpoint malformed"
)

// toolsCallMiddleware is the tool door's admission: every tools/call —
// exposed tool or not — takes the gateway's hold here, before dispatch, and
// releases it after the handler returns, so one hold covers the mirrored
// handler and its append (the SDK dispatches on this call stack). An
// unexposed tool is recorded refused here, since the server would otherwise
// reject it as "unknown tool" with no ledger trace; an exposed one is
// recorded by forward — one event per admitted call either way. On closing
// the call is refused without reaching the handler: neither counted nor
// recorded. Every other MCP method (initialize, tools/list, ping) passes
// through untouched — not a door call.
func (p *Gateway) toolsCallMiddleware(mirrored map[string]string, bind engine.Binding, agent config.AgentDef, appendEvent func(engine.Event), logger *slog.Logger) mcp.Middleware {
	return func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if method != mcpMethodToolsCall {
				return next(ctx, method, req)
			}
			release, ok := p.admit()
			if !ok {
				return nil, errors.New("tool proxy is shutting down")
			}
			defer release()
			var name string
			var args json.RawMessage
			if params, ok := req.GetParams().(*mcp.CallToolParamsRaw); ok {
				name, args = params.Name, params.Arguments
			}
			if _, exposed := mirrored[name]; !exposed {
				logger.Warn("tool call refused", "tool", capRunes(name, 200), "reason", "tool is not available to this run")
				appendEvent(engine.Event{
					Type: "tool_call", Agent: agent.Name, Status: "refused",
					Reason: "tool is not available to this run", Tool: name, ArgsSHA: argsSHA(args), Binding: bind,
				})
			}
			return next(ctx, method, req)
		}
	}
}

// argsSHA returns the hex sha256 of a tool call's raw arguments, a fingerprint
// of what a call tried without ever putting the arguments (which may carry data
// outside Agenthof's control) into the ledger. A nil/empty message hashes the
// empty input; no special-casing.
func argsSHA(raw json.RawMessage) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// authModeFor reports the ledger AuthMode string for a resource: the grant
// used to obtain the upstream credential. A fail-closed switch kept in
// lockstep with the broker's grants: a grant this function does not know is
// recorded as configured, never mislabeled static_env.
func authModeFor(res config.ToolResource) string {
	switch res.GrantType {
	case "":
		return "static_env"
	case "client_credentials":
		return "client_credentials"
	case "token_exchange":
		return "token_exchange"
	default:
		return res.GrantType
	}
}

// resultErrorText extracts a short failure message from an upstream
// CallToolResult flagged IsError, for the tool_call event's Reason. It
// carries no Agenthof credential — the text comes from the upstream MCP
// server's own error content, no more than the preview hashResult already
// puts in the ledger.
func resultErrorText(result *mcp.CallToolResult) string {
	var parts []string
	for _, c := range result.Content {
		if t, ok := c.(*mcp.TextContent); ok {
			parts = append(parts, t.Text)
		}
	}
	text := strings.Join(strings.Fields(strings.Join(parts, " ")), " ")
	if text == "" {
		return "upstream tool call reported an error"
	}
	return capRunes(text, 200)
}

// v1Route describes one OpenAI-compatible route on the model door. The zero
// value of every optional field is the chat route's behavior.
type v1Route struct {
	kind        string                       // the call_kind stamped on every model_call this route records
	path        string                       // the mux pattern, and the path joined onto the route's endpoint
	allowed     func(config.AgentDef) string // the one logical model this agent may name here; "" means none
	responseCap int                          // largest upstream body buffered, in bytes

	denyUnset       string // ledger reason and HTTP body when allowed is ""; "" answers as a model mismatch
	promptUsageOnly bool   // true: completion_tokens is never recorded, whatever the upstream sends
	refuseStreaming bool   // true: a text/event-stream answer is recorded failed and not relayed
}

const (
	maxModelName    = 200 // runes of a refused, agent-supplied model name that may enter the ledger or a log
	maxChatResponse = 10 << 20

	reasonEmbeddingsNotAllowed = "embeddings not allowed for this agent"
	maxEmbeddingsResponse      = 32 << 20
	reasonUnexpectedStream     = "unexpected streaming response"
)

// chatRoute is POST /v1/chat/completions: the agent may name only its own
// model. There is no fallback, so an agent with none configured is refused for
// every request.
func (p *Gateway) chatRoute() v1Route {
	return v1Route{
		kind:        "chat",
		path:        "/v1/chat/completions",
		allowed:     func(agent config.AgentDef) string { return agent.Model },
		responseCap: maxChatResponse,
	}
}

// embeddingsRoute is POST /v1/embeddings: the agent may name only its
// embedding_model. There is no fallback to the chat model, so an agent with
// none configured is refused for every request.
func (p *Gateway) embeddingsRoute() v1Route {
	return v1Route{
		kind:            "embeddings",
		path:            "/v1/embeddings",
		allowed:         func(agent config.AgentDef) string { return agent.EmbeddingModel },
		responseCap:     maxEmbeddingsResponse,
		denyUnset:       reasonEmbeddingsNotAllowed,
		promptUsageOnly: true,
		refuseStreaming: true,
	}
}

// v1Routes lists every route the model door serves.
func (p *Gateway) v1Routes() []v1Route {
	return []v1Route{p.chatRoute(), p.embeddingsRoute()}
}

// modelDoor serves one OpenAI-compatible /v1/* route on the per-run listener.
// The agent authenticates with the run token; the proxy authorizes the logical
// model, injects the per-role provider key, and never forwards the run token
// or any X-Agenthof-* header. The whole call runs under the admission hold
// registerDoor took; every admitted call appends exactly one event, including
// one still in flight when Stop runs (Stop cuts the connection, which cancels
// the outbound request and lands in ErrorHandler).
func (p *Gateway) modelDoor(rt v1Route, bind engine.Binding, agent config.AgentDef, rawAppend func(engine.Event), logger *slog.Logger) doorHandler {
	// Every model_call this door records is stamped with the route's kind here,
	// once, so no append site can omit it.
	appendEvent := func(ev engine.Event) {
		ev.CallKind = rt.kind
		rawAppend(ev)
	}
	return func(w http.ResponseWriter, r *http.Request, body []byte) {
		var logical string
		refuse := func(reason string, code int) {
			appendEvent(engine.Event{Type: "model_call", Agent: agent.Name, Status: "refused", Reason: reason, Model: logical, Binding: bind})
			http.Error(w, reason, code)
		}
		fail := func(reason string, code int) {
			appendEvent(engine.Event{Type: "model_call", Agent: agent.Name, Status: "failed", Reason: reason, Model: logical, Binding: bind})
			http.Error(w, reason, code)
		}
		// Decode into json.RawMessage per field rather than map[string]any: an
		// any-decode + re-marshal round-trips every JSON number through
		// float64, silently losing precision above 2^53 (e.g. a seed). Raw
		// bytes for every field but "model" are preserved untouched; only
		// "model" is parsed and later replaced.
		var req map[string]json.RawMessage
		if err := json.Unmarshal(body, &req); err != nil {
			logger.Warn("model call refused", "reason", reasonModelRequestMalformed)
			refuse(reasonModelRequestMalformed, http.StatusBadRequest)
			return
		}
		if raw, ok := req["model"]; ok {
			_ = json.Unmarshal(raw, &logical) // non-string "model" leaves logical "", matching the old .(string) assertion
		}

		// logical is agent-supplied and, until it passes the checks below,
		// unvalidated — cap it before it enters the ledger or a log (same bound
		// as hashResult / resultErrorText) so an oversized "model" value can't
		// bloat the event. Both refusals that record it share this one capped
		// copy; nothing past authorization changes, so a configured name is
		// recorded whole.
		echoed := capRunes(logical, maxModelName)
		allowed := rt.allowed(agent)
		// An empty allowed name means the route is not granted to this agent. It
		// is refused before any comparison, so an empty or absent request model
		// can never equal it.
		if allowed == "" && rt.denyUnset != "" {
			logger.Warn("model call refused", "reason", rt.denyUnset)
			logical = echoed
			refuse(rt.denyUnset, http.StatusForbidden)
			return
		}
		// refuseModel is the one answer to a model the agent may not name here.
		refuseModel := func() {
			logger.Warn("model call refused", "model", echoed)
			logical = echoed
			appendEvent(engine.Event{
				Type: "model_call", Agent: agent.Name, Status: "refused",
				Reason: fmt.Sprintf("model %q is not allowed for this agent", echoed),
				Model:  echoed, Binding: bind,
			})
			http.Error(w, "model not allowed", http.StatusForbidden)
		}
		if allowed == "" || logical == "" || logical != allowed {
			refuseModel()
			return
		}

		// keyRoot is the working dir gateway provision writes keys under
		// (".", per main), not --config. Reading from --config would miss
		// provisioned keys and fall back to the unbudgeted env key.
		roleKey := gateway.LoadRoleKey(p.keyRoot, bind.Role)
		// The admission checks above guarantee logical is non-empty and is the
		// one model this agent names; Resolve refuses an empty name regardless.
		route, err := gateway.Resolve(p.gwcfg, logical, roleKey)
		if err != nil {
			// Resolve's error names an env VARIABLE, never a value, but the
			// message stays fixed anyway: one rule for the whole door.
			logger.Error("model route not resolved", "model", logical)
			appendEvent(engine.Event{
				Type: "model_call", Agent: agent.Name, Status: "failed",
				Reason: "model route not resolved", Model: logical, Binding: bind,
			})
			http.Error(w, "model route not resolved", http.StatusBadGateway)
			return
		}

		modelRaw, err := json.Marshal(route.Model)
		if err != nil {
			fail(reasonModelRequestUnbuildable, http.StatusBadRequest)
			return
		}
		req["model"] = modelRaw
		newBody, err := json.Marshal(req)
		if err != nil {
			fail(reasonModelRequestUnbuildable, http.StatusBadRequest)
			return
		}

		target, err := url.Parse(route.Endpoint)
		if err != nil || target.Scheme == "" || target.Host == "" {
			logger.Error("model route endpoint malformed", "model", logical)
			fail(reasonModelRouteMalformed, http.StatusBadGateway)
			return
		}

		r.Body = io.NopCloser(bytes.NewReader(newBody))
		r.ContentLength = int64(len(newBody))
		r.Header.Set("Content-Length", strconv.Itoa(len(newBody)))
		r.Header.Set("Content-Type", "application/json")
		r.GetBody = func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(newBody)), nil
		}

		// recorded tracks whether this request already appended a model_call
		// event from inside ModifyResponse before returning an error from it.
		// ReverseProxy calls ErrorHandler both when RoundTrip itself fails
		// (upstream unreachable — no event yet) AND when ModifyResponse
		// returns a non-nil error (which, on every path below, has already
		// appended its own event) — without this guard ErrorHandler would
		// double-record the latter. record() is the only way ModifyResponse
		// appends, so no future branch can forget to set it. It is local to
		// this handler invocation (a fresh closure per request), and
		// Rewrite/ModifyResponse/ErrorHandler all run synchronously on the
		// request's own goroutine, so no lock is needed.
		var recorded bool
		record := func(e engine.Event) {
			recorded = true
			appendEvent(e)
		}

		rp := &httputil.ReverseProxy{
			Rewrite: func(pr *httputil.ProxyRequest) {
				pr.Out.URL.Scheme, pr.Out.URL.Host = target.Scheme, target.Host
				pr.Out.Host = target.Host
				pr.Out.URL.Path = singleJoiningSlash(target.Path, rt.path)
				pr.Out.URL.RawQuery = ""
				pr.Out.Header.Set("Authorization", "Bearer "+route.APIKey)
				for k := range pr.Out.Header {
					if strings.HasPrefix(k, "X-Agenthof-") {
						pr.Out.Header.Del(k)
					}
				}
				pr.Out.Header.Del("Cookie")
				// Deleting (not merely leaving empty) lets http.Transport
				// negotiate its own gzip and transparently decode the
				// response: Transport only auto-adds "Accept-Encoding: gzip"
				// and auto-decompresses when the outbound request carries no
				// Accept-Encoding at all. The agent's own HTTP client sets
				// one; forwarding it verbatim would leave ModifyResponse
				// reading raw compressed bytes, so parseUsage would silently
				// fail and the route's response cap would measure compressed size.
				pr.Out.Header.Del("Accept-Encoding")
			},
			ModifyResponse: func(resp *http.Response) error {
				if resp.StatusCode < 200 || resp.StatusCode >= 300 {
					// The numeric code + a fixed status text, never the
					// upstream's own reason phrase (resp.Status), which is
					// upstream-controlled text that could carry anything.
					reason := fmt.Sprintf("upstream %d %s", resp.StatusCode, http.StatusText(resp.StatusCode))
					if resp.StatusCode == http.StatusTooManyRequests {
						reason = "budget"
					}
					logger.Warn("model upstream returned error status", "model", logical, "status", resp.StatusCode)
					record(engine.Event{
						Type: "model_call", Agent: agent.Name, Status: "refused",
						Reason: reason, Model: logical, Binding: bind,
					})
					return nil
				}
				if strings.Contains(resp.Header.Get("Content-Type"), "text/event-stream") {
					if rt.refuseStreaming {
						// This route has no streamed form: close the body
						// unread, record the one failed event, and return an
						// error so ErrorHandler answers 502 without recording
						// again (recorded is set by record).
						_ = resp.Body.Close()
						logger.Error("model upstream answered with a stream", "model", logical)
						record(engine.Event{
							Type: "model_call", Agent: agent.Name, Status: "failed",
							Reason: reasonUnexpectedStream, Model: logical, Binding: bind,
						})
						return errors.New(reasonUnexpectedStream)
					}
					record(engine.Event{
						Type: "model_call", Agent: agent.Name, Status: "started",
						Model: logical, Binding: bind,
					})
					return nil
				}
				rb, err := io.ReadAll(io.LimitReader(resp.Body, int64(rt.responseCap)+1))
				_ = resp.Body.Close()
				if err != nil {
					logger.Error("model upstream read failed", "model", logical, "class", origin.Class(err))
					record(engine.Event{
						Type: "model_call", Agent: agent.Name, Status: "failed",
						Reason: "upstream read failed", Model: logical, Binding: bind,
					})
					return err
				}
				if len(rb) > rt.responseCap {
					logger.Error("model upstream response too large", "model", logical)
					record(engine.Event{
						Type: "model_call", Agent: agent.Name, Status: "failed",
						Reason: "upstream response too large", Model: logical, Binding: bind,
					})
					return fmt.Errorf("upstream response too large")
				}
				resp.Body = io.NopCloser(bytes.NewReader(rb))
				resp.ContentLength = int64(len(rb))
				resp.Header.Set("Content-Length", strconv.Itoa(len(rb)))
				pt, ct := parseUsage(rb)
				if rt.promptUsageOnly {
					ct = nil
				}
				logger.Debug("model call routed", "model", logical)
				record(engine.Event{
					Type: "model_call", Agent: agent.Name, Status: "succeeded",
					Model: logical, PromptTokens: pt, CompletionTokens: ct, Binding: bind,
				})
				return nil
			},
			ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
				// ReverseProxy calls ErrorHandler in exactly two cases: (a) a
				// Transport.RoundTrip failure (connection refused, DNS,
				// timeout — ModifyResponse never ran, nothing recorded yet),
				// or (b) a non-nil return from ModifyResponse (already
				// recorded via record() above). It is NOT reached for a
				// mid-stream response-copy failure — that aborts the handler
				// via the recovered http.ErrAbortHandler panic, bypassing
				// ErrorHandler entirely. The reason is kept deliberately
				// generic rather than "upstream unreachable" (which would be
				// wrong for case (b), e.g. an oversized or unreadable body)
				// — it covers both without claiming more than is known. Only
				// append here when nothing has been recorded yet, so case (a)
				// still leaves a ledger line (Article III: no action without
				// an event) without double-recording case (b), which already
				// appended its own. The error itself is never echoed — it
				// can carry the upstream URL or a wrapped secret — a fixed
				// reason is enough.
				// The operational log follows the same dedupe: case (b) already
				// logged its own Error from ModifyResponse. It gets a fixed
				// message plus an error class — never err.Error(), for the same
				// reason the ledger reason is fixed.
				if !recorded {
					logger.Error("model call did not complete", "model", logical, "class", origin.Class(err))
					appendEvent(engine.Event{
						Type: "model_call", Agent: agent.Name, Status: "failed",
						Reason: "model call did not complete", Model: logical, Binding: bind,
					})
				}
				http.Error(w, "upstream error", http.StatusBadGateway)
			},
		}
		rp.ServeHTTP(w, r)
	}
}

func parseUsage(body []byte) (*int, *int) {
	var parsed struct {
		Usage struct {
			PromptTokens     *int `json:"prompt_tokens"`
			CompletionTokens *int `json:"completion_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, nil
	}
	return parsed.Usage.PromptTokens, parsed.Usage.CompletionTokens
}

func singleJoiningSlash(a, b string) string {
	aslash := strings.HasSuffix(a, "/")
	bslash := strings.HasPrefix(b, "/")
	switch {
	case aslash && bslash:
		return a + b[1:]
	case !aslash && !bslash:
		return a + "/" + b
	}
	return a + b
}
