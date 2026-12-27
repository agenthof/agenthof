package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/agenthof/agenthof/internal/apiclient"
	"github.com/agenthof/agenthof/internal/artifact"
	"github.com/agenthof/agenthof/internal/audit"
	"github.com/agenthof/agenthof/internal/authz"
	"github.com/agenthof/agenthof/internal/broker"
	"github.com/agenthof/agenthof/internal/clientenv"
	"github.com/agenthof/agenthof/internal/completeness"
	"github.com/agenthof/agenthof/internal/config"
	"github.com/agenthof/agenthof/internal/control"
	"github.com/agenthof/agenthof/internal/engine"
	"github.com/agenthof/agenthof/internal/gateway"
	"github.com/agenthof/agenthof/internal/identity"
	"github.com/agenthof/agenthof/internal/investigate"
	"github.com/agenthof/agenthof/internal/ledger"
	"github.com/agenthof/agenthof/internal/obs"
	"github.com/agenthof/agenthof/internal/refspawn"
	"github.com/agenthof/agenthof/internal/registry"
	"github.com/agenthof/agenthof/internal/sidecar"
)

const usage = `agenthof — the agents' court

Usage:
  agenthof apply    --config <dir> [--control-log <path>] [--as <user>] [--groups <a,b>] [--token <jwt>] [--if-installed <sha256:hex|none>] [--server <url> [--bundle <file|->]]
  agenthof config pull [--server <url> [--token <jwt>]] [--control-log <path>] [--out <dir>] [--json]  (the installed configuration, from the server or the local store; --out writes a directory apply --config accepts)
  agenthof config keygen [--control-log <path>]  (generates the operator's Ed25519 signing pair beside the control ledger and prints the public key to pin at every execution point; never overwrites an existing pair)
  agenthof config sign   [--control-log <path>]  (signs the installed configuration with the signing pair beside the control ledger — the remedy when an install reports "signature NOT written"; never recorded)
  agenthof config vouch  [--control-log <path>] [--as <user>] [--groups <a,b>] [--token <jwt>]  (records the install event the control ledger lacks for the snapshot already at installed/current, after verifying its bytes — the recovery for an unrecorded install; any identity the host resolves, always recorded)
  agenthof registry list --config <dir>
  agenthof registry enable|disable <agent> --config <dir> [--control-log <path>] [--as <user>] [--groups <a,b>] [--token <jwt>]
  agenthof registry grant <agent> (--tool <resource> [--tools a,b] [--mode read-only|read-write] | --model <m> | --embedding <m> | --exec <exe> [--exec-arg <a>]...) [--accept sha256:<hex>] [--config <dir>] [--control-log <path>] [--as <user>] [--groups <a,b>] [--token <jwt>]  (widens an agent's rights in the working configuration; discloses the edited agent file's digest and writes nothing until re-run with --accept <that digest>; records the change; installs nothing, run apply)
  agenthof registry revoke <agent> (--tool <resource> [--tools a,b | --mode read-only] | --model | --embedding | --exec <exe> [--exec-arg <a>]...) [--config <dir>] [--control-log <path>] [--as <user>] [--groups <a,b>] [--token <jwt>]  (narrows an agent's rights in the working configuration; never prompts; records the change; installs nothing, run apply)
  agenthof point enroll --name <name> --issuer <iss> --subject <sub> --class org-operated|user-operated [--invoker-issuer <iss> --invoker-subject <sub>] [--control-log <path>] [--as <user>] [--groups <a,b>] [--token <jwt>]  (records an execution point's enrollment in the control ledger; a user-operated point names exactly one invoker; installs nothing and asks for no consent)
  agenthof point revoke --name <name> [--control-log <path>] [--as <user>] [--groups <a,b>] [--token <jwt>]  (records that an enrolled execution point is revoked)
  agenthof card keygen [--dir <dir>]  (writes a curator signing pair, curator.key and curator.pub, and prints the public key and kid for a gateway's trusted_signers; never overwrites)
  agenthof card sign --key <curator.key> --kid <kid> [--out <path>] <card.json>  (signs an agent card with a curator key and writes it to stdout or --out; the card must carry one agenthof extension)
  agenthof enroll <card file|https URL> --name <name> --role <role> [--accept sha256:<hex>] [--config <dir>] [--control-log <path>] [--as <user>] [--groups <a,b>] [--token <jwt>]  (verifies a curator-signed agent card against gateway trusted_signers and discloses the spawn-only agent it would add; with --accept <the disclosed digest> it creates the new agent, workflow and role files and records the enrollment; the card form only creates new files and never edits an existing one; see enroll mcp below for the MCP form)
  agenthof enroll mcp <name> (--command <abs argv> | --from-paste) --socket <abs path> --token-env <NAME> --tools <a,b> [--env N,..] [--egress h,..] [--grant <agent>] [--accept sha256:<hex>] [--config <dir>] [--control-log <path>] [--as <user>] [--groups <a,b>] [--token <jwt>]  (proposes an operator-vetted local stdio MCP as a governed tool resource and discloses it; with --accept <the disclosed digest> it edits gateway.yaml, and with --grant the named agent's file, in place — comments and key order are kept, the exact bytes are not — and records the enrollment; installs nothing, run apply; command arguments are written verbatim to the configuration and ledger, so keep secrets in environment variables)
  agenthof run <role> <workflow> --input <text> [--as <user>] [--groups <a,b>] [--token <jwt>] [--config <dir>] [--control-log <path>] [--verify-key <path>] [--log-dir <dir>] [--artifact-dir <dir>] [--tool-proxy-addr <addr>] [--log-level debug|info|warn|error] [--log-format text|json] [--server <url>]
  agenthof ask [--server <url>] [--approve <role/workflow>] [--as <user>] [--groups <a,b>] [--token <jwt>] [--config <dir>] [--control-log <path>] [--verify-key <path>] [--log-dir <dir>] [--artifact-dir <dir>] [--log-level debug|info|warn|error] [--log-format text|json] "<prompt>"  (routes a prompt to one of the agents the installed orchestrator may spawn; flags precede the prompt, which is the single trailing argument — use -- before a prompt beginning with -)
  agenthof serve [--addr 127.0.0.1:8080] [--allow-non-loopback] [--allow-api-bootstrap] [--addr-file <path>] [--config <dir>] [--log-dir <dir>] [--artifact-dir <dir>] [--control-log <path>] [--max-concurrent-runs <n>] [--shutdown-timeout <dur>] [--log-level ...] [--log-format ...]  (AGENTHOF_OIDC_ISSUER required)
  agenthof audit <run-id> [--log-dir <dir>] [--control-log <path>] [--anchor-key <path>] [--server <url>] [--token <jwt>]
  agenthof receipt <run-id> [--log-dir <dir>] [--json] [--server <url>] [--token <jwt>]  (the honest receipt for an ask run — its grounding, door counts and verdicts — rebuilt from that run's ledgers; --json is local-only)
  agenthof audit report --point <name> --run <run-id> [--control-root <dir>] [--json]
  agenthof audit verify <run-id> [--expect-head <hex>|<count>:<hex>] [--log-dir <dir>] [--control-log <path>] [--anchor-key <path>] [--offline] [--anchor-timeout 30s]
  agenthof audit verify control [--control-log <path>] [--expect-head <hex>|<seq>:<hex>] [--anchor-key <path>] [--integrity <path>] [--offline] [--anchor-timeout 30s] [--sink-timeout 60s]
  agenthof audit anchor [--control-log <path>] [--run <run-id> | --pending [--limit 50]] [--log-dir <dir>] [--as <user>] [--groups <a,b>] [--token <jwt>] [--timeout 30s]  (pins the control-ledger head into the transparency log integrity.yaml names; with --run, a finished run's ledger head, the proof written beside it as <run-id>.anchor; an authorized control action, recorded whether it succeeded or failed; prints the anchored head and entry to ship off the box)
  agenthof audit seal [--control-log <path>] [--as <user>] [--groups <a,b>] [--token <jwt>] [--if-larger-than <size>] [--sink-timeout 2m]  (closes the control ledger's active segment into a sealed file and opens the next; the chain and seq continue unbroken; on a sink: worm root the sealed segment's protected copy is written and confirmed before the rotation completes; an authorized control action, recorded whether it succeeded or failed)
  agenthof audit control [--control-log <path>]
  agenthof audit repair control [--control-log <path>] [--config <dir>] [--as <user>] [--groups <a,b>] [--token <jwt>]
  agenthof audit restore control [--control-log <path>] [--config <dir>] [--as <user>] [--groups <a,b>] [--token <jwt>] [--segment N]... [--integrity <path>] [--sink-timeout 2m] [--rebuild --log-id <id>]  (puts a sealed segment of the control ledger back from the protected copy in the sink, selected by the chain; under the repair grant; recorded, never a taint)
  agenthof runs prune --older-than <duration> [--log-dir <dir>] [--artifact-dir <dir>] [--control-log <path>] [--as <user>] [--groups <a,b>] [--token <jwt>]
  agenthof gateway provision [--control-log <path>] [--as <user>] [--groups <a,b>] [--token <jwt>] [--admin-base <url>]  (mints a per-role model key at the reserved model gateway for the installed roles; recorded in the control ledger; no run consumes it)
  agenthof investigate [--since <dur|RFC3339>] [--until <dur|RFC3339>] [--invoker <id>] [--agent <name>] [--outcome <name>] [--run <run-id>] [--config-hash <hex>] [--json] [--log-dir <dir>] [--control-log <path>] [--anchor-key <path>] [--server <url>] [--token <jwt>]
`

func main() {
	os.Exit(dispatch(os.Args[1:], os.Stdout, os.Stderr))
}

// dispatch routes argv to a subcommand and returns the process exit code.
// It exists (rather than logic living in main) so the testscript harness can
// run the real CLI in-process.
func dispatch(argv []string, stdout, stderr io.Writer) int {
	if len(argv) < 1 {
		_, _ = fmt.Fprint(stderr, usage)
		return 2
	}
	switch argv[0] {
	case "apply":
		return cmdApply(argv[1:], stdout)
	case "config":
		return cmdConfig(argv[1:], stdout)
	case "registry":
		return cmdRegistry(argv[1:], stdout)
	case "enroll":
		// enroll mcp proposes a local MCP resource; every other form's first
		// argument is an agent-card source.
		if len(argv) > 1 && argv[1] == "mcp" {
			return cmdEnrollMCP(argv[2:], stdout, stderr)
		}
		return cmdEnroll(argv[1:], stdout, stderr)
	case "point":
		return cmdPoint(argv[1:], stdout, stderr)
	case "card":
		return cmdCard(argv[1:], stdout, stderr)
	case "run":
		return cmdRun(argv[1:], stdout, stderr)
	case "ask":
		return cmdAsk(argv[1:], stdout, stderr)
	case "audit":
		// audit anchor alone speaks on the operational channel (its run form
		// warns on stderr); every other audit form is stdout only.
		if len(argv) > 1 && argv[1] == "anchor" {
			return cmdAuditAnchor(argv[2:], stdout, stderr)
		}
		return cmdAudit(argv[1:], stdout)
	case "runs":
		return cmdRuns(argv[1:], stdout)
	case "gateway":
		return cmdGateway(argv[1:], stdout)
	case "investigate":
		return cmdInvestigate(argv[1:], stdout)
	case "receipt":
		return cmdReceipt(argv[1:], stdout)
	case "serve":
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return cmdServe(ctx, argv[1:], stdout, stderr)
	default:
		_, _ = fmt.Fprint(stderr, usage)
		return 2
	}
}

// loadRegistry loads and validates the config at configRoot, printing any
// load or validation errors to out. reg is nil when either step failed;
// cfg is still returned so callers that need config fields (e.g. the
// gateway section) don't have to reload it themselves.
func loadRegistry(configRoot string, out io.Writer) (config.Config, *registry.Registry) {
	cfg, loadErrs := config.LoadDir(configRoot)
	for _, e := range loadErrs {
		_, _ = fmt.Fprintln(out, e)
	}
	reg, valErrs := registry.Build(cfg)
	for _, e := range valErrs {
		_, _ = fmt.Fprintln(out, e.Error())
	}
	if len(loadErrs) > 0 || len(valErrs) > 0 {
		return cfg, nil
	}
	return cfg, reg
}

func buildRegistry(configRoot string, out io.Writer) *registry.Registry {
	_, reg := loadRegistry(configRoot, out)
	return reg
}

// resolveRunConfig resolves the configuration a run executes under: the
// INSTALLED snapshot beside controlLog (never the --config directory),
// loaded in full and validated by registry.Build — ONE function, shared by
// `run` and `serve`. installed=false means nothing is installed and the
// caller must refuse; errs holds every load error followed by every
// validation error, in order (cfg is returned even then so callers can
// report them). Callers test errs BEFORE installed: a malformed pointer
// reads back as not-installed-with-an-error and must never invite a
// bootstrap over a damaged store. hash is the installed pointer's value,
// verbatim — the hash the installer (apply, or a kill-switch flip) recorded
// for this snapshot, and the key the audit readers join on; the bytes under
// it are verified against it (config.VerifyInstalled) before they are parsed,
// as the roles-only authorization read does too. It is never empty when
// installed and errs is nil. applyFloorErrors is not run here: it is a property of what may be installed, and the snapshot
// passed it at apply.
//
// verifyKey is the pinned operator public key's path; "" means
// verifyPubPath(controlLog).
//
// Every execution read vouches the install against the control ledger: under
// installed.lock taken SHARED — so pointer and ledger (and, pinned, the .sig)
// are the consistent pair every writer publishes under the exclusive lock, and
// no in-flight install is observable — the pointer must be the LAST install
// the ledger records (vouchInstalled), or the run is refused: unverified is
// that verdict with its recorded reason and reg is nil. A damaged or
// unreadable ledger is the same class of refusal, named. The one unrecorded
// transient is busy (Transient()): installed.lock, or the ledger flock inside
// it, could not be taken within the timeout. When a key is pinned (the file
// exists, or --verify-key names one), the installed configuration must
// additionally carry a signature by that key over the vouched install, at or
// above this root's staleness floor (pinnedVerify); mode says whether a pass
// advances the floor (the execution read) or only judges (serve's startup
// look). With no pin the floor is never read or written.
// Order: the pin (a pin fault needs no lock); installed.lock SHARED;
// LoadInstalled (bytes-vs-pointer first, as always — a damaged or absent
// install is reported as today and never vouched); the vouch, pinned or not
// — pinned, with the signature and the floor layered on it; unlock; Build,
// only after a vouched install. Invariants: at most one of errs and
// unverified is set; any non-transient unverified return has reg == nil (the
// run never executes) — a vouch/signature verdict additionally carries
// installed && hash != "" && cfg loaded, while a pre-read fault (an unreadable
// pinned key, a non-busy lock error) returns before the pointer is read, with
// installed == false and hash == ""; busy ⇒ nothing else is set.
func resolveRunConfig(controlLog, verifyKey string, mode verifyMode) (cfg config.Config, reg *registry.Registry, hash string, installed bool, errs []error, unverified *verifyRefusal) {
	pinned, keyPath, err := pinnedKeyPath(controlLog, verifyKey)
	if err != nil {
		return config.Config{}, nil, "", false, nil, notVerifiable(err.Error())
	}
	var pub ed25519.PublicKey
	if pinned {
		pub, err = loadVerifyPub(keyPath)
		if err != nil {
			return config.Config{}, nil, "", false, nil, notVerifiable(err.Error())
		}
	}
	store := installedStore(controlLog)
	unlock, err := ledger.LockFileShared(installedLock(controlLog))
	if err != nil {
		if errors.Is(err, ledger.ErrLockHeld) {
			return config.Config{}, nil, "", false, nil, &verifyRefusal{Kind: verifyBusy}
		}
		return config.Config{}, nil, "", false, nil, notVerifiable(fmt.Sprintf("installed.lock: %v", err))
	}
	// Hold the shared lock only across the reads it protects — pointer,
	// ledger, .sig, floor — and release it on EVERY path, a panic in
	// LoadInstalled or the verify included, via defer in this closure; Build
	// runs after, unlocked.
	cfg, hash, installed, loadErrs, refusal, storeErr := func() (cfg config.Config, hash string, installed bool, loadErrs []error, refusal *verifyRefusal, storeErr error) {
		defer unlock()
		cfg, hash, installed, loadErrs = config.LoadInstalled(store)
		if !installed || len(loadErrs) > 0 {
			return cfg, hash, installed, loadErrs, nil, nil
		}
		if pinned {
			// The vouch, then the signature and the floor over the install
			// it returned — one ledger read.
			refusal, storeErr = pinnedVerify(controlLog, hash, pub, mode)
		} else {
			var records []ledger.Record
			records, _, refusal = vouchInstalled(controlLog, hash)
			if refusal == nil && control.InAdoptedLineage(records) {
				// An adopted configuration is trusted only through the
				// control plane's signature, so it never runs unpinned.
				refusal = notVerifiable("adopted configuration and no pinned key; restore " + verifyPubPath(controlLog))
			}
		}
		return cfg, hash, true, nil, refusal, storeErr
	}()
	if !installed || len(loadErrs) > 0 {
		// No vouch on a damaged or absent install: "configuration invalid" /
		// "no configuration installed" keep their meaning.
		return buildResolved(cfg, hash, installed, loadErrs)
	}
	if storeErr != nil {
		// A .sig that cannot be read: a store fault, reported as
		// LoadInstalled's I/O faults are — never as a verdict.
		return buildResolved(cfg, hash, true, []error{fmt.Errorf("installed config %s: %w", hash, storeErr)})
	}
	if refusal != nil {
		if refusal.Transient() {
			return config.Config{}, nil, "", false, nil, refusal
		}
		return cfg, nil, hash, true, nil, refusal
	}
	return buildResolved(cfg, hash, true, nil)
}

// buildResolved is resolveRunConfig's tail after LoadInstalled — Build and
// collect — exactly as it ran before any verify existed, so every
// damaged-install answer ("configuration invalid", "no configuration
// installed") is byte-for-byte unchanged. It is reached for a vouched install
// only.
func buildResolved(cfg config.Config, hash string, installed bool, loadErrs []error) (config.Config, *registry.Registry, string, bool, []error, *verifyRefusal) {
	var errs []error
	errs = append(errs, loadErrs...)
	if !installed {
		return cfg, nil, "", false, errs, nil
	}
	reg, valErrs := registry.Build(cfg)
	for _, e := range valErrs {
		errs = append(errs, e)
	}
	if len(errs) > 0 {
		return cfg, nil, hash, true, errs, nil
	}
	return cfg, reg, hash, true, nil, nil
}

// cmdApply is `apply`: flags, the invoker, the ledger-writable check and
// the refused-token branch (which records a fixed reason and never reaches
// the installed configuration), then applyConfig — the one apply the
// server runs too. Exit 0 only when a snapshot was installed AND recorded;
// 1 for every recorded denial, a busy lock, a failed precondition, the
// install-then-record gap, and a damaged ledger (which prints the repair
// hint and records nothing); 2 for usage and for an integrity posture this
// build cannot honour (refused before the ledger is opened, so unrecorded).
func cmdApply(args []string, out io.Writer) int {
	fs := flag.NewFlagSet("apply", flag.ContinueOnError)
	cfgDir := fs.String("config", "./config", "config directory")
	controlLog := fs.String("control-log", ".agenthof/control.jsonl", "control-plane ledger path")
	as := fs.String("as", "", "invoker identity (defaults to the OS user); ignored when --token is given")
	groups := fs.String("groups", "", "comma-separated groups asserted for the --as identity; DEV ONLY — self-asserted, not verified, ignored when --token is given")
	token := fs.String("token", "", "raw OIDC token (ID token, or an access token minted for AGENTHOF_OIDC_AUDIENCE) to authenticate the invoker (env AGENTHOF_TOKEN fallback); when set, identity comes from the token, not --as/--groups; it must carry a verified email")
	ifInstalled := fs.String("if-installed", "", "proceed only if the installed configuration is this sha256:<hex>, or `none` (nothing installed); a mismatch exits 1 and records nothing")
	server := fs.String("server", "", "apply over an agenthof serve API at this base URL (env AGENTHOF_SERVER); needs --token/AGENTHOF_TOKEN and --if-installed")
	bundle := fs.String("bundle", "", "with --server: send this bundle file (the request-body JSON; - reads stdin) instead of reading --config")
	fs.SetOutput(out)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	pre, ok := parseIfInstalled(*ifInstalled)
	if !ok {
		_, _ = fmt.Fprintln(out, "apply: --if-installed must be sha256:<64 lowercase hex digits> or none")
		return 2
	}

	if base := clientenv.ServerBase(*server); base != "" {
		tok := clientenv.ServerToken(*token)
		if tok == "" {
			_, _ = fmt.Fprintln(out, "apply: --server needs --token or AGENTHOF_TOKEN")
			return 2
		}
		if pre == nil {
			_, _ = fmt.Fprintln(out, "apply --server needs --if-installed <sha256:hex> or --if-installed none")
			return 2
		}
		if *as != "" || *groups != "" {
			_, _ = fmt.Fprintln(os.Stderr, "apply: --as/--groups are ignored with --server; the server authenticates your --token")
		}
		return applyViaServer(base, tok, *cfgDir, *bundle, apiclient.Precondition{ExpectInstalled: pre.ExpectInstalled, ExpectNone: pre.ExpectNone}, out)
	}
	if *bundle != "" {
		_, _ = fmt.Fprintln(out, "apply: --bundle needs --server")
		return 2
	}

	inv, assertedAs, refused, usageErr, verifyErr := resolveInvoker(*as, *groups, *token)
	if usageErr {
		_, _ = fmt.Fprintln(out, "apply: AGENTHOF_OIDC_ISSUER must be set in the environment to authenticate --token")
		return 2
	}

	// The root's integrity posture, before the ledger is even opened: a
	// posture this build cannot honour, or a file it cannot read, is a root
	// this binary cannot serve — exit 2, nothing recorded (the same
	// unrecorded class as a ledger that cannot be opened).
	if _, err := loadIntegrity(*controlLog); err != nil {
		_, _ = fmt.Fprintf(out, "apply: %v\n", err)
		return 2
	}

	// Verify the control chain FIRST, before any append (including the
	// refused-token append below): a torn or broken control ledger means
	// the ledger itself is unwritable, so the "audit repair control" hint
	// must always be what a damaged ledger prints, regardless of which
	// branch would otherwise have run next. applyConfig repeats this check
	// (it must never append to a ledger it has not verified); the second
	// open costs one verify of a small file.
	if !ledgerWritable("apply", *controlLog, *cfgDir, out) {
		return 1
	}

	if refused {
		// Never echo the raw token, nor the go-oidc error text, into the
		// ledger: it can echo claim values from the (unverified) token
		// (see resolveInvoker's doc comment) — the recorded reason is a
		// fixed string; only the printed line below shows verifyErr.
		_, _ = fmt.Fprintf(out, "apply: token authentication failed: %v\n", verifyErr)
		head, appendErr := control.Append(*controlLog, control.Event{
			Action:     "apply",
			Outcome:    "refused",
			Reason:     &control.Reason{Code: control.CodeTokenVerificationFailed, Message: "token verification failed"},
			Invoker:    inv,
			AssertedAs: assertedAs,
			Witness:    control.CaptureWitness(),
		})
		if appendErr != nil {
			_, _ = fmt.Fprintln(out, appendErr)
			return 1
		}
		_, _ = fmt.Fprintf(out, "control head: seq=%d sha256=%s\n", head.Count, head.Hash)
		return 1
	}

	res := applyConfig(applyRequest{
		ControlLog: *controlLog, Invoker: inv, AssertedAs: assertedAs,
		Source: dirSource(*cfgDir), Precondition: pre, AllowBootstrap: true,
	}, out)
	switch res.Kind {
	case applyInstalled:
		return 0
	case applyLedgerDamaged:
		_, _ = fmt.Fprintf(out, "control ledger damaged; run: agenthof audit repair control --control-log %s --config %s\n", *controlLog, *cfgDir)
		return 1
	default:
		return 1
	}
}

func cmdRegistry(args []string, out io.Writer) int {
	if len(args) < 1 {
		_, _ = fmt.Fprintln(out, "registry needs a subcommand: list, enable, disable, grant, revoke")
		return 2
	}
	sub := args[0]
	rest := args[1:]
	if sub == "grant" || sub == "revoke" {
		return cmdRegistryGrant(sub, rest, out)
	}
	var target string
	if sub == "enable" || sub == "disable" {
		if len(rest) < 1 {
			_, _ = fmt.Fprintf(out, "registry %s needs an agent name\n", sub)
			return 2
		}
		target, rest = rest[0], rest[1:]
	}
	fs := flag.NewFlagSet("registry", flag.ContinueOnError)
	cfgDir := fs.String("config", "./config", "configuration directory; list builds and lists it; enable|disable use it to look up and flip the agent only while nothing is installed (afterwards the installed snapshot is flipped and re-installed)")
	controlLog := fs.String("control-log", ".agenthof/control.jsonl", "control-plane ledger path (enable/disable only)")
	as := fs.String("as", "", "invoker identity (defaults to the OS user); ignored when --token is given")
	groups := fs.String("groups", "", "comma-separated groups asserted for the --as identity; DEV ONLY — self-asserted, not verified, ignored when --token is given")
	token := fs.String("token", "", "raw OIDC token (ID token, or an access token minted for AGENTHOF_OIDC_AUDIENCE) to authenticate the invoker (env AGENTHOF_TOKEN fallback); when set, identity comes from the token, not --as/--groups; it must carry a verified email")
	fs.SetOutput(out)
	if err := fs.Parse(rest); err != nil {
		return 2
	}
	switch sub {
	case "list":
		reg := buildRegistry(*cfgDir, out)
		if reg == nil {
			return 1
		}
		for _, line := range reg.List() {
			_, _ = fmt.Fprintln(out, line)
		}
		return 0
	case "enable", "disable":
		return cmdRegistryFlip(sub, target, *cfgDir, *controlLog, *as, *groups, *token, out)
	default:
		_, _ = fmt.Fprintf(out, "unknown registry subcommand %q\n", sub)
		return 2
	}
}

// maxRecordedErrLen bounds how much of an underlying config/IO error's
// text is copied into a control event's reason message: config and IO
// errors carry no secrets or invoker identity, and host paths are removed
// before the text is recorded, but it must still be bounded before it goes
// into an append-only ledger.
const maxRecordedErrLen = 200

// truncateErr renders err's message, cut to at most maxRecordedErrLen
// bytes.
func truncateErr(err error) string {
	s := err.Error()
	if len(s) > maxRecordedErrLen {
		s = s[:maxRecordedErrLen]
	}
	return s
}

// controlLedgerWritable is the ledger-writable precheck gateway provision,
// runs prune, audit anchor and config vouch run before they record anything.
// Its repair hint names no --config, since none of those commands has one
// (repair takes it only for its bootstrap fallback). ledgerWritable is the
// same check for apply and the kill switch, whose hint names --config.
func controlLedgerWritable(prefix, controlLog string, out io.Writer) bool {
	return ledgerWritable(prefix, controlLog, "", out)
}

// ledgerWritable classifies control.Writable's answer: contention is busy
// (printed after prefix, unrecorded); a torn or broken ACTIVE prints the
// repair hint (with --config when cfgDir is set); a sealed-not-rotated
// active prints the completion hint; every other fault prints its own text,
// which names the segment, the global seq and the remedy. false means the
// caller returns 1 at once.
func ledgerWritable(prefix, controlLog, cfgDir string, out io.Writer) bool {
	err := control.Writable(controlLog)
	if err == nil {
		return true
	}
	printWritableFault(prefix, controlLog, cfgDir, err, out)
	return false
}

// printWritableFault prints the one line for a writable check that failed
// (the set is never read a second time to print it).
func printWritableFault(prefix, controlLog, cfgDir string, err error, out io.Writer) {
	var torn *ledger.TornError
	var broken *ledger.ChainBrokenError
	switch {
	case errors.Is(err, ledger.ErrLockHeld):
		_, _ = fmt.Fprintf(out, "%s: %s\n", prefix, msgLockBusy)
	case errors.As(err, &torn) || errors.As(err, &broken):
		hint := "control ledger damaged; run: agenthof audit repair control --control-log " + controlLog
		if cfgDir != "" {
			hint += " --config " + cfgDir
		}
		_, _ = fmt.Fprintln(out, hint)
	default:
		_, _ = fmt.Fprintf(out, "%s: %v\n", prefix, err)
	}
}

// cmdRegistryFlip implements the audited write path for `registry
// enable|disable`. Every branch that can write a control event does so
// before returning, once the control chain itself is known writable; the
// only unrecorded exits are an integrity posture this build cannot honour
// (refused before the ledger is opened), a control ledger that cannot be
// opened, and a final append that fails AFTER the state already changed (the
// documented residual window). With something installed the flip is a re-snapshot of
// the installed configuration (flipInstalled); with nothing installed it is
// the bootstrap-era path below — the directory is the only configuration
// there is, so the bit is flipped there and the first apply installs the
// directory as flipped — marked Bootstrap on its record.
func cmdRegistryFlip(action, target, cfgDir, controlLog, as, groups, token string, out io.Writer) int {
	inv, assertedAs, refused, usageErr, verifyErr := resolveInvoker(as, groups, token)
	if usageErr {
		_, _ = fmt.Fprintln(out, "registry: AGENTHOF_OIDC_ISSUER must be set in the environment to authenticate --token")
		return 2
	}

	// The root's integrity posture, before the ledger is opened (see cmdApply).
	if _, err := loadIntegrity(controlLog); err != nil {
		_, _ = fmt.Fprintf(out, "registry %s: %v\n", action, err)
		return 2
	}

	// Verify the control chain FIRST, before any state mutation OR any
	// append (including a refused-token append below): a torn or broken
	// control ledger means the ledger itself is unwritable, so nothing
	// past this point may flip state or record anything — the "audit
	// repair control" hint must always be what a damaged ledger prints,
	// regardless of which branch would otherwise have run next. Contention is
	// not damage: another process holding the writer lock (an apply or a
	// repair in progress) prints the retry line, not the repair hint —
	// mirroring the apply path.
	if !ledgerWritable("registry "+action, controlLog, cfgDir, out) {
		return 1
	}

	// recordExit appends a terminal control event — a refusal or an error,
	// never the success path (which carries a config hash and is built inline
	// below) — and returns the process exit code. The control chain is already
	// known writable, so the only reason the recorded outcome and the returned
	// code can disagree is an append that itself fails here.
	recordExit := func(outcome string, reason *control.Reason) int {
		head, appendErr := control.Append(controlLog, control.Event{
			Action:     action,
			Agent:      target,
			Outcome:    outcome,
			Reason:     reason,
			Invoker:    inv,
			AssertedAs: assertedAs,
			Witness:    control.CaptureWitness(),
		})
		if appendErr != nil {
			_, _ = fmt.Fprintln(out, appendErr)
			return 1
		}
		_, _ = fmt.Fprintf(out, "control head: seq=%d sha256=%s\n", head.Count, head.Hash)
		return 1
	}

	// The host directories this command works under: every recorded error below
	// names files relative to them; the printed line keeps the full error.
	roots := rootsFor(controlLog, cfgDir, "", "")

	if refused {
		// Never echo the raw token, nor the go-oidc error text, into the
		// ledger: it can echo claim values from the (unverified) token
		// (see resolveInvoker's doc comment) — the recorded reason is a
		// fixed string; only the printed line below shows verifyErr.
		_, _ = fmt.Fprintf(out, "registry %s: token authentication failed: %v\n", action, verifyErr)
		return recordExit("refused", &control.Reason{Code: control.CodeTokenVerificationFailed, Message: "token verification failed"})
	}

	// The installed-configuration writer lock (apply.go, step 2): the hash
	// InstalledRoles returns below is the one flipInstalled stages from, so
	// the lock must already be held here, not inside flipInstalled — an
	// apply landing between that read and the stage would otherwise be
	// re-snapshotted over. After the refused-token branch on purpose: a bad
	// token under contention must still record its refusal (that branch
	// reads no pointer), never an unrecorded busy. Held until this command
	// returns, through flipInstalled's commit and append.
	unlock, lockErr := ledger.LockFile(installedLock(controlLog))
	if lockErr != nil {
		if errors.Is(lockErr, ledger.ErrLockHeld) {
			_, _ = fmt.Fprintf(out, "registry %s: %s\n", action, msgLockBusy)
			return 1
		}
		_, _ = fmt.Fprintln(out, lockErr)
		return recordExit("error", &control.Reason{Code: control.CodeIOError, Message: roots.recordedReason(lockErr)})
	}
	defer unlock()

	// Authorize before loading --config whenever a snapshot is installed: the
	// invoker is checked against the INSTALLED configuration's roles — what a
	// previous apply approved — and the ledger must vouch for the installed
	// pointer those roles came from; so an unauthorized caller learns one refusal
	// and never makes this command read --config at all (mirroring the apply
	// path, which records one refusal and never the config's own parse errors).
	// Only the bootstrap-era fallback — nothing installed yet — needs
	// --config's roles to authorize, so that case loads first, below. A
	// pointer present but unusable means nobody can be authorized: fail closed,
	// recorded, nothing flipped.
	installedRoles, installedHash, installed, instErr := config.InstalledRoles(installedStore(controlLog))
	if instErr != nil {
		_, _ = fmt.Fprintln(out, instErr)
		_, _ = fmt.Fprint(out, installedHatch("registry "+action, action, installedStore(controlLog)))
		return recordExit("error", &control.Reason{Code: control.CodeIOError, Message: roots.recordedReason(instErr)})
	}
	// The ledger must vouch for the pointer those roles came from (the same
	// judgment apply and the execution read make; definitive under the
	// exclusive lock). Busy and a damaged ledger are unrecorded, as at the
	// writable check; not on record is a recorded refusal, before
	// authorization — no vouched roles exist until the vouch passes.
	if installed {
		records, _, refusal := vouchInstalled(controlLog, installedHash)
		if refusal == nil {
			if reason := refuseIfAdoptedLineage(records, installed); reason != nil {
				_, _ = fmt.Fprintf(out, "registry %s: %s\n", action, reason.Message)
				return recordExit("refused", reason)
			}
		}
		if refusal != nil {
			switch {
			case refusal.Transient():
				_, _ = fmt.Fprintf(out, "registry %s: %s\n", action, msgLockBusy)
				return 1
			case refusal.Kind != verifyNotOnRecord:
				_, _ = fmt.Fprintf(out, "registry %s: %s\n", action, refusal.Error())
				return 1
			}
			_, _ = fmt.Fprintf(out, "registry %s: %s\n", action, refusal.Error())
			return recordExit("refused", vouchRefused(refusal))
		}
	}
	if installed && !authz.ControlAllows(installedRoles, inv, action) {
		reason := control.NotAuthorized(action)
		_, _ = fmt.Fprintf(out, "registry %s: %s\n", action, reason.Message)
		return recordExit("refused", reason)
	}
	if installed {
		return flipInstalled(action, target, installedStore(controlLog), installedHash, controlLog, inv, assertedAs, recordExit, out)
	}

	// Nothing installed: load --config. It supplies the fallback roles the
	// invoker is authorized against, the unknown-agent check and SetEnabled
	// below. A plain load, never registry.Build: this path flips one bit on
	// the directory, and a full validation here could only refuse a flip of
	// an agent in an otherwise-imperfect config (a disabled agent a workflow
	// references is valid — that workflow is merely paused). The control chain is already known writable,
	// so a config that fails to load at all is a recordable denial —
	// outcome "error", reason io_error — never a silent exit and never
	// conflated with "agent not found", which is reserved for a config that
	// loaded cleanly and genuinely lacks the name. The directory is what
	// this path mutates: the first apply will install it as flipped.
	cfg, loadErrs := config.LoadDir(cfgDir)
	if len(loadErrs) > 0 {
		for _, e := range loadErrs {
			_, _ = fmt.Fprintln(out, e)
		}
		return recordExit("error", &control.Reason{Code: control.CodeIOError, Message: roots.recordedReason(loadErrs[0])})
	}
	if !authz.ControlAllows(cfg.Roles, inv, action) {
		reason := control.NotAuthorized(action)
		_, _ = fmt.Fprintf(out, "registry %s: %s\n", action, reason.Message)
		return recordExit("refused", reason)
	}

	known := false
	for _, a := range cfg.Agents {
		if a.Name == target {
			known = true
			break
		}
	}
	if !known {
		return recordExit("refused", &control.Reason{Code: control.CodeAgentNotFound, Message: fmt.Sprintf("agent %s not found", target)})
	}

	enabled := action == "enable"
	if setErr := registry.SetEnabled(cfgDir, target, enabled); setErr != nil {
		_, _ = fmt.Fprintln(out, setErr)
		return recordExit("error", &control.Reason{Code: control.CodeIOError, Message: roots.recordedReason(setErr)})
	}
	state := "disabled"
	if enabled {
		state = "enabled"
	}
	_, _ = fmt.Fprintf(out, "agent %s %s\n", target, state)

	// Test-only crash hook: simulates the process dying after
	// SetEnabled has already changed on-disk state but before the success
	// control.Append below, so that documented residual-risk window is
	// exercisable by a test instead of only by an unreproducible race.
	if os.Getenv("AGENTHOF_TEST_CRASH_AT") == "after_state_before_append" {
		_, _ = fmt.Fprintln(out, "state changed; event NOT recorded")
		return 1
	}

	// Recompute config_hash by re-reading: SetEnabled just rewrote the
	// agent's YAML file, so the pre-flip hash is already stale. A
	// failure past this point means the state already changed but the
	// event could not be built/appended — the documented residual risk.
	// Routed through the hashConfigDir seam (the same one cmdApply uses)
	// rather than calling config.HashDir directly, so this branch is
	// exercisable by a test too.
	h, hashErr := hashConfigDir(cfgDir)
	if hashErr != nil {
		_, _ = fmt.Fprintln(out, "state changed; event NOT recorded")
		return 1
	}
	head, err := control.Append(controlLog, control.Event{
		Action:     action,
		Agent:      target,
		Outcome:    "success",
		Invoker:    inv,
		AssertedAs: assertedAs,
		Witness:    control.CaptureWitness(),
		ConfigHash: h,
		// This path runs only while nothing is installed: the record is
		// marked so the audit readers never mistake the directory's hash for
		// an install (control.Installing).
		Bootstrap: true,
	})
	if err != nil {
		_, _ = fmt.Fprintln(out, "state changed; event NOT recorded")
		return 1
	}
	_, _ = fmt.Fprintf(out, "control head: seq=%d sha256=%s\n", head.Count, head.Hash)
	if !enabled {
		printPausedByDisable(out, cfg, target)
	}
	return 0
}

// printPausedByDisable is the kill switch's best-effort notice: it names the
// workflows the just-committed disable of target paused (those with a step on
// target), so the operator sees the effect. cfg is the configuration loaded
// BEFORE the flip, so target is marked disabled on a copy here. It only reads
// cfg and writes to out: it cannot fail or change the flip's exit code, and it
// prints nothing when no workflow references target.
func printPausedByDisable(out io.Writer, cfg config.Config, target string) {
	post := cfg
	post.Agents = make([]config.AgentDef, len(cfg.Agents))
	copy(post.Agents, cfg.Agents)
	off := false
	for i := range post.Agents {
		if post.Agents[i].Name == target {
			post.Agents[i].Enabled = &off
		}
	}
	var paused []string
	for _, wf := range post.Workflows {
		for _, a := range config.WorkflowDisabledAgents(post, wf.Name) {
			if a == target {
				paused = append(paused, wf.Name)
				break
			}
		}
	}
	if len(paused) == 0 {
		return
	}
	subject, isAre, reference := "workflows", "are", "they reference"
	if len(paused) == 1 {
		subject, isAre, reference = "workflow", "is", "it references"
	}
	_, _ = fmt.Fprintf(out, "registry NOTE: %s %s %s now paused (%s %s) — `registry enable %s` to resume\n",
		subject, strings.Join(paused, ", "), isAre, reference, target, target)
}

// flipInstalled is the kill switch against an installed snapshot (every
// flip once something is installed): stage a copy of the installed snapshot
// under the store, flip the one bit on the copy, hash the copy, and install
// it through the same store functions apply uses. The configuration
// directory is not touched — after a flip, --config and the installed
// snapshot disagree until the next apply re-asserts the directory (the
// declared-state model, docs/control-plane-lifecycle.md). Every failure
// before the commit changes nothing and is recorded — including a snapshot
// whose bytes do not hash to the pointer, refused before anything is staged;
// the hash precedes the state change, so a hash failure is a plain recorded
// error. After the commit the pointer has moved and only the success append remains: a
// failure there prints "state changed; event NOT recorded", and audit
// control / audit verify control flag the pointer-vs-ledger mismatch.
// Disabling an already-disabled agent whose snapshot a flip wrote yields the
// same bytes → the same hash → CommitSnapshot's identical-snapshot branch
// re-points; a flip that reproduces the installed bytes (an enable on a canonical
// file with an explicit enabled: true) yields the same hash too, which is
// safe: CommitSnapshot's already-present branch verifies and re-points.
// (SetEnabled rewrites the file through the YAML encoder.) After the success append, when a
// signing key is configured beside the control ledger, the re-install is
// signed exactly as an apply's is; a sign failure prints "signature NOT
// written" with the remedy and exits 1 — the flip stands, recorded.
func flipInstalled(action, target, store, hash, controlLog string, inv identity.Invoker, assertedAs string,
	recordExit func(outcome string, reason *control.Reason) int, out io.Writer) int {
	// Verify before staging: a snapshot whose bytes no longer hash to the
	// pointer must not be copied, flipped and installed under the copy's own,
	// correct hash — that would launder tampered bytes into a legitimately
	// named, legitimately recorded snapshot. The authorization read verified
	// and vouched this hash under the same lock; this is the function's own
	// guard before StageSnapshot re-reads the bytes. Nothing is staged, so
	// there is no .staging-* residue, and the recorded message (200 bytes for
	// two sha256 hashes) fits the recorded cap whole.
	roots := rootsFor(controlLog, "", "", "")
	if verr := config.VerifyInstalled(store, hash); verr != nil {
		_, _ = fmt.Fprintln(out, verr)
		return recordExit("error", &control.Reason{Code: control.CodeIOError, Message: roots.recordedReason(verr)})
	}
	temp, stageErr := config.StageSnapshot(store, config.SnapshotDir(store, hash))
	if stageErr != nil {
		_, _ = fmt.Fprintln(out, stageErr)
		return recordExit("error", &control.Reason{Code: control.CodeIOError, Message: roots.recordedReason(stageErr)})
	}
	roots = roots.with(temp)
	committed := false
	defer func() {
		if !committed {
			_ = os.RemoveAll(temp)
		}
	}()

	// Lenient load, never registry.Build (see cmdRegistryFlip: a full
	// validation adds nothing a flip needs), AND never the
	// strict admission loader: the kill switch is a break-glass override of an
	// already-verified snapshot, so a null list element or a second YAML
	// document — constructs the strict admission rules reject but an older
	// binary accepted — in a file OTHER than the target's must not lock it out.
	// The target's own file is still held to those rules: SetEnabled runs
	// CheckPlainKeys before editing it, so both constructs there are
	// still refused. A snapshot that no longer loads even leniently (a
	// type-level decode error, broken YAML) is genuine damage: recorded io_error.
	cfg, loadErrs := config.LoadInstalledDir(temp)
	if len(loadErrs) > 0 {
		for _, e := range loadErrs {
			_, _ = fmt.Fprintln(out, e)
		}
		return recordExit("error", &control.Reason{Code: control.CodeIOError, Message: roots.recordedReason(loadErrs[0])})
	}
	// The lookup is in the INSTALLED snapshot: an agent whose file exists in
	// the directory but was never applied is not installed, so there is
	// nothing to flip.
	known := false
	for _, a := range cfg.Agents {
		if a.Name == target {
			known = true
			break
		}
	}
	if !known {
		return recordExit("refused", &control.Reason{Code: control.CodeAgentNotFound, Message: fmt.Sprintf("agent %s not found", target)})
	}

	enabled := action == "enable"
	if setErr := registry.SetEnabled(temp, target, enabled); setErr != nil {
		// SetEnabled names the file by its absolute staging path; make it
		// relative so neither the operator nor the recorded reason leaks the
		// host path or the random staging name (and so the recorded reason's cap
		// is spent on the cause, not the path).
		_, _ = fmt.Fprintln(out, roots.scrub(setErr))
		return recordExit("error", &control.Reason{Code: control.CodeIOError, Message: roots.recordedReason(setErr)})
	}
	// Through the hashConfigDir seam, so a hash failure is exercisable by a
	// test; it precedes the commit, so it leaves the pointer untouched.
	h, hashErr := hashConfigDir(temp)
	if hashErr != nil {
		_, _ = fmt.Fprintln(out, hashErr)
		return recordExit("error", &control.Reason{Code: control.CodeIOError, Message: roots.recordedReason(hashErr)})
	}
	if err := config.CommitSnapshot(store, temp, h); err != nil {
		// CommitSnapshot leaves the pointer exactly as it was on any error.
		_, _ = fmt.Fprintln(out, err)
		return recordExit("error", &control.Reason{Code: control.CodeIOError, Message: roots.recordedReason(err)})
	}
	committed = true
	state := "disabled"
	if enabled {
		state = "enabled"
	}
	_, _ = fmt.Fprintf(out, "agent %s %s\n", target, state)

	// Test-only crash hook: the process dies after the pointer moved but
	// before the success append — the residual window, exercisable by a
	// test instead of an unreproducible race (the bootstrap path has the
	// same hook after its SetEnabled).
	if os.Getenv("AGENTHOF_TEST_CRASH_AT") == "after_state_before_append" {
		_, _ = fmt.Fprintln(out, "state changed; event NOT recorded")
		return 1
	}
	head, err := control.Append(controlLog, control.Event{
		Action:     action,
		Agent:      target,
		Outcome:    "success",
		Invoker:    inv,
		AssertedAs: assertedAs,
		Witness:    control.CaptureWitness(),
		ConfigHash: h,
	})
	if err != nil {
		_, _ = fmt.Fprintln(out, "state changed; event NOT recorded")
		return 1
	}
	_, _ = fmt.Fprintf(out, "control head: seq=%d sha256=%s\n", head.Count, head.Hash)
	if !enabled {
		printPausedByDisable(out, cfg, target)
	}
	// The flip is an install the pull's version follows, so it signs as
	// apply does — after the record, under the writer lock cmdRegistryFlip
	// holds. A failure leaves the flip installed and recorded; only the
	// signature is missing, and the remedy is named.
	info, signed, err := signIfConfigured(controlLog)
	if err != nil {
		_, _ = fmt.Fprintf(out, "signature NOT written: %v; %s\n", err, signRemedy(controlLog, err))
		return 1
	}
	if signed {
		_, _ = fmt.Fprintf(out, "signed: key_id %s\n", info.KeyID)
	}
	return 0
}

// newBroker builds the process credential broker. Dispatch routes each
// resource's grant to the right sub-broker: a direct-bearer (static_env)
// grant to StaticEnv, a client_credentials grant to ClientCredentials, and a
// token_exchange grant to TokenExchange, which exchanges the invoker's
// verified token (subjectTokenType names its kind) for a per-user upstream
// token. Extracted so the routing is unit-testable without a live run.
//
// A broker's error text can reach the ledger: a failure while the tool
// proxy starts is recorded under the fixed reason "tool proxy start failed",
// but a failure mid-step is recorded as the tool_call's reason verbatim
// (capped at 200 runes) — which is why TokenExchange speaks only a fixed
// vocabulary and never echoes the authorization server.
func newBroker(subjectTokenType string) broker.Broker {
	// A hung upstream token endpoint must not block the outbound call
	// forever: an explicit client with a timeout is required here,
	// mirroring the proxy's own connectTimeout, rather than nil (which
	// falls back to http.DefaultClient, which has no timeout).
	// token_exchange is the first grant to put a secret (the invoker's subject
	// token) in the POST body. Go re-sends a body across a 307/308 redirect
	// while stripping only the Authorization header, so a redirecting token
	// endpoint could carry the human's token to another host. Refuse to follow
	// redirects: a 3xx then lands in the broker's fixed-vocabulary failure path.
	httpClient := boundedHTTPClient()
	return broker.Dispatch{
		StaticEnv:         broker.StaticEnv{},
		ClientCredentials: broker.NewClientCredentials(httpClient),
		TokenExchange:     broker.NewTokenExchange(httpClient, subjectTokenType),
	}
}

// credentialHTTPTimeout bounds one credential-endpoint exchange.
var credentialHTTPTimeout = 30 * time.Second

// boundedHTTPClient is the house client for a credential endpoint: a deadline
// so a hung server cannot block forever, and no redirect following so a body
// carrying a secret is never re-sent to another host.
func boundedHTTPClient() *http.Client {
	return &http.Client{
		Timeout: credentialHTTPTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// cmdRun runs one workflow. out receives command results (and usage errors,
// like every subcommand); stderr receives operational diagnostics built by
// obs.New — the third channel, separate from stdout and from the run ledger.
func cmdRun(args []string, out, stderr io.Writer) int {
	if len(args) < 2 {
		_, _ = fmt.Fprintln(out, "run needs: <role> <workflow>")
		return 2
	}
	role, workflow := args[0], args[1]
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	input := fs.String("input", "", "task input for the workflow")
	as := fs.String("as", "", "invoker identity (defaults to the OS user); ignored when --token is given")
	groups := fs.String("groups", "", "comma-separated groups asserted for the --as identity; DEV ONLY — self-asserted, not verified, ignored when --token is given")
	token := fs.String("token", "", "raw OIDC token (ID token, or an access token minted for AGENTHOF_OIDC_AUDIENCE) to authenticate the invoker (env AGENTHOF_TOKEN fallback); when set, identity comes from the token, not --as/--groups; it must carry a verified email")
	server := fs.String("server", "", "run over an agenthof serve API at this base URL (env AGENTHOF_SERVER); needs --token/AGENTHOF_TOKEN")
	cpFlag := fs.String("control-plane", "", "have the control plane at this base URL (env AGENTHOF_CONTROL_PLANE) admit the run first, then execute it here under the admitted run id; needs --token/AGENTHOF_TOKEN, the point credential (AGENTHOF_POINT_ISSUER, AGENTHOF_POINT_TOKEN_URL, AGENTHOF_POINT_CLIENT_ID, AGENTHOF_POINT_CLIENT_SECRET, AGENTHOF_POINT_SCOPE), a pinned control-plane key and an adopted configuration; not with --server or --as")
	cfgDir := fs.String("config", "./config", "configuration directory you apply from; run executes the INSTALLED configuration (see --control-log), not this directory")
	controlLog := fs.String("control-log", ".agenthof/control.jsonl", "control-plane ledger path; the installed configuration is read from installed/ beside it")
	verifyKey := fs.String("verify-key", "", "path of the pinned operator public key (PKIX PEM, as config keygen prints and signing.pub holds); default verify.pub beside --control-log. When the file exists, the installed configuration must be signed by this key, over the install the control ledger records, at or above verify.floor beside --control-log, or the run is refused")
	logDir := fs.String("log-dir", ".agenthof/runs", "run log directory")
	artifactDir := fs.String("artifact-dir", ".agenthof/artifacts", "artifact store directory")
	// Accepted for forward-compat: the tool proxy always binds 127.0.0.1:0
	// regardless of this flag's value today.
	fs.String("tool-proxy-addr", "127.0.0.1:0", "tool-proxy bind address (currently always binds 127.0.0.1:0; reserved for future use)")
	// Empty defaults are sentinels: an unset flag falls through to the env
	// variable, then to info / text (resolveLogConfig).
	logLevel := fs.String("log-level", "", "operational log level: debug|info|warn|error (default info; env "+envLogLevel+")")
	logFormat := fs.String("log-format", "", "operational log format: text|json (default text; env "+envLogFormat+")")
	fs.SetOutput(out)
	if err := fs.Parse(args[2:]); err != nil {
		return 2
	}
	if *input == "" {
		_, _ = fmt.Fprintln(out, "run needs --input")
		return 2
	}
	level, format, err := resolveLogConfig(*logLevel, *logFormat, os.Getenv)
	if err != nil {
		// A usage error, printed where every other usage error goes: stdout.
		_, _ = fmt.Fprintf(out, "run: %v\n", err)
		return 2
	}
	// Diagnostics go to the stderr writer threaded from dispatch — never to
	// out and never into the ledger. Run lifecycle is Debug: the result line
	// on stdout below is the Info-level signal already.
	logger := obs.New(stderr, level, format)
	logger.Debug("run invoked", "role", role, "workflow", workflow)

	cpBase := controlPlaneBase(*cpFlag)
	if cpBase != "" {
		if code := runControlPlaneStartup(out, "run", cpBase, clientenv.ServerBase(*server) != "", *as != "" || *groups != "", clientenv.ServerToken(*token) != "", *controlLog, *verifyKey); code != 0 {
			return code
		}
	} else if base := clientenv.ServerBase(*server); base != "" {
		tok := clientenv.ServerToken(*token)
		if tok == "" {
			_, _ = fmt.Fprintln(out, "run: --server needs --token or AGENTHOF_TOKEN")
			return 2
		}
		if *as != "" || *groups != "" {
			_, _ = fmt.Fprintln(stderr, "run: --as/--groups are ignored with --server; the server authenticates your --token")
		}
		if *verifyKey != "" {
			_, _ = fmt.Fprintln(stderr, "run: --verify-key is ignored with --server; the server verifies the installed configuration against the key pinned beside its control ledger")
		}
		return runViaServer(base, tok, role, workflow, *input, out)
	}

	r := resolveInvokerForRun(*as, *groups, *token)
	inv, refused, usageErr, verifyErr := r.inv, r.refused, r.usageErr, r.verifyErr
	if usageErr {
		_, _ = fmt.Fprintln(out, "run: AGENTHOF_OIDC_ISSUER must be set in the environment to authenticate --token")
		return 2
	}
	if refused {
		// Never echo the raw token: it's a bearer credential. Nor do we
		// echo the go-oidc error text into the ledger below — it can
		// echo claim values from the (unverified) token.
		_, _ = fmt.Fprintf(out, "run: token authentication failed: %v\n", verifyErr)
		runID, refErr := engine.Refuse(*logDir, role, workflow, inv, "token verification failed", nil)
		if refErr != nil {
			_, _ = fmt.Fprintln(out, refErr)
			return 1
		}
		_, _ = fmt.Fprintf(out, "run %s refused: token verification failed\n", runID)
		return 1
	}

	cfg, reg, h, installed, cfgErrs, unverified := resolveRunConfig(*controlLog, *verifyKey, verifyAndAdvance)
	// What the run ledger records names files relative to these roots; the
	// lines printed here keep the full error.
	roots := runRoots(*controlLog, *cfgDir, *logDir, *artifactDir, *verifyKey)
	for _, e := range cfgErrs {
		_, _ = fmt.Fprintln(out, e.Error())
	}
	if len(cfgErrs) > 0 {
		// Checked BEFORE installed: a malformed pointer or a snapshot that
		// is gone or no longer loads is a damaged install, never "run apply
		// first". No fallback to --config, no re-bootstrap hint: a run has
		// no business touching the store; the control-plane remedies are in
		// docs/control-plane-lifecycle.md.
		reason := roots.configInvalidReason(cfgErrs[0])
		runID, refErr := engine.Refuse(*logDir, role, workflow, inv, reason, nil)
		if refErr != nil {
			_, _ = fmt.Fprintln(out, refErr)
			return 1
		}
		_, _ = fmt.Fprintf(out, "run %s refused: configuration invalid\n", runID)
		return 1
	}
	if unverified != nil {
		if unverified.Transient() {
			// Another process holds the installed-configuration lock past
			// the timeout: availability, not a verdict — apply's own busy
			// shape. No run id, no run ledger, no control event.
			_, _ = fmt.Fprintf(out, "run: %s\n", msgLockBusy)
			return 1
		}
		// The operator's verdict on the installed configuration: the reason
		// in the ledger without host paths — whole, not capped: Detail is
		// bounded (see verifyRefusal) — the headline on the result line.
		_, _ = fmt.Fprintf(out, "run: %s\n", unverified.Error())
		runID, refErr := engine.Refuse(*logDir, role, workflow, inv, roots.scrub(unverified), nil)
		if refErr != nil {
			_, _ = fmt.Fprintln(out, refErr)
			return 1
		}
		_, _ = fmt.Fprintf(out, "run %s refused: %s\n", runID, unverified.Headline())
		return 1
	}
	if !installed {
		// Fail closed, recorded: a fallback to --config would make the
		// directory the executed configuration exactly when the control
		// plane has said nothing. The remedy is named with the exact flags.
		_, _ = fmt.Fprintf(out, "run: %s under %s; run: agenthof apply --config %s --control-log %s\n",
			msgNoConfigInstalled, installedStore(*controlLog), *cfgDir, *controlLog)
		runID, refErr := engine.Refuse(*logDir, role, workflow, inv, msgNoConfigInstalled, nil)
		if refErr != nil {
			_, _ = fmt.Fprintln(out, refErr)
			return 1
		}
		_, _ = fmt.Fprintf(out, "run %s refused: %s\n", runID, msgNoConfigInstalled)
		return 1
	}
	// The pre-run gate — shared with spawned children, so a child fronting an
	// on-behalf-of resource under a dev identity is refused the same way.
	if reason, refused := preRunRefusal(cfg, reg, workflow, inv); refused {
		runID, refErr := engine.Refuse(*logDir, role, workflow, inv, reason, nil)
		if refErr != nil {
			_, _ = fmt.Fprintln(out, refErr)
			return 1
		}
		_, _ = fmt.Fprintf(out, "run %s refused: %s\n", runID, reason)
		return 1
	}
	// One broker for the process; one runDeps for this run and every child
	// it spawns. The verified subject token goes to the gateways and nowhere
	// else — never to the engine, Binding, or the ledger. The compartment
	// supervisor is the spawn door's only way to run a child: unset (valid
	// only when no agent may spawn), every spawn is refused.
	b := newBroker(subjectTokenTypeFromEnv(os.Getenv))
	var sup refspawn.Provisioner
	if ep := cfg.Gateway.SpawnSupervisor; ep != "" {
		client, err := refspawn.New(ep, logger)
		if err != nil {
			_, _ = fmt.Fprintf(out, "run: %v\n", err)
			return 2
		}
		sup = client
	}
	deps := newRunDeps(cfg, reg, b, logger, *logDir, *artifactDir, h, r.subjectToken, sup)
	opts := deps.options(nil)
	var reporter *runReporter
	if cpBase != "" {
		// Admitted remotely first: the control plane mints the run id and
		// records the admission against this install's hash; the engine then
		// runs the workflow here under that id.
		deps.controlPlane, deps.point = cpBase, pointBearer(boundedHTTPClient())
		adm, err := admitRootViaControlPlane(context.Background(), cpBase, r.subjectToken, deps.point,
			apiclient.AdmitRequest{Role: role, Workflow: workflow, ConfigHash: h})
		if err != nil {
			_, _ = fmt.Fprintf(out, "run: control plane: %v\n", err)
			return 1
		}
		if adm.Outcome != apiclient.AdmitOutcomeAdmitted || adm.RunID == "" {
			reportAdmission(out, "run", adm)
			return 1
		}
		opts.RunID = adm.RunID
		reporter = newTreeReporter(cpBase, deps.point, adm.RunID, *logDir)
		reporter.start()
		// Registered before the engine starts, so no admitted child is missed.
		deps.onAdmit = reporter.add
	}
	res, err := engine.Run(context.Background(), reg, role, workflow, *input, inv, deps.executor(), opts)
	if reporter != nil {
		// Every exit after admission, a local refusal included, ends with a
		// last attempt; a reporting failure never alters the result below.
		reporter.finish(stderr)
	}
	if err != nil && res.Status == "refused" {
		_, _ = fmt.Fprintf(out, "run %s refused: %v\n", res.RunID, err)
		return 1
	}
	if err != nil {
		_, _ = fmt.Fprintf(out, "run %s error: %v\n", res.RunID, err)
		return 1
	}
	_, _ = fmt.Fprintf(out, "run %s finished: %s\n", res.RunID, res.Status)
	if res.Status != "succeeded" {
		return 1
	}
	return 0
}

// runControlPlaneStartup is the pre-flight of run and ask under --control-plane: the
// invocation must be sound (no --server, no --as, a token to verify) and the
// host must hold a pinned key and an adopted install. 0 means go on; a
// usage mistake is 2, a refusal of the host's state is 1. Nothing has been
// recorded or sent when it refuses.
func runControlPlaneStartup(out io.Writer, cmd, cpBase string, serverSet, asSet, tokenSet bool, controlLog, verifyKey string) int {
	clientenv.WarnInsecureServer(cpBase, os.Stderr)
	if serverSet || asSet {
		err := controlPlaneStartupCheck(serverSet, asSet, true, true)
		_, _ = fmt.Fprintf(out, "%s: %v\n", cmd, err)
		return 2
	}
	if !tokenSet {
		_, _ = fmt.Fprintf(out, "%s: --control-plane needs --token or AGENTHOF_TOKEN\n", cmd)
		return 2
	}
	pinned, adopted, err := controlPlaneHostState(controlLog, verifyKey)
	if err == nil {
		err = controlPlaneStartupCheck(false, false, pinned, adopted)
	}
	if err != nil {
		_, _ = fmt.Fprintf(out, "%s: %v\n", cmd, err)
		return 1
	}
	return 0
}

func cmdGateway(args []string, out io.Writer) int {
	if len(args) < 1 {
		_, _ = fmt.Fprintln(out, "gateway needs a subcommand: provision")
		return 2
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "provision":
		return cmdGatewayProvision(rest, out)
	default:
		_, _ = fmt.Fprintf(out, "unknown gateway subcommand %q\n", sub)
		return 2
	}
}

// msgProvisionNotRecorded is printed when keys were written or verified but
// the success event could not be appended. Unlike an apply, nothing
// downstream flags it: there is no pointer for the audit readers to compare
// against. The operator re-runs; the re-run finds the keys valid and
// records success.
const msgProvisionNotRecorded = "provision ran; event NOT recorded"

// cmdGatewayProvision is `gateway provision`: mint a provider key at the
// admin API for every INSTALLED role that owns workflows, authorized against
// the installed roles and recorded in the control ledger. It reads the
// installed configuration exactly once, through config.InstalledRoles — the
// lenient roles-only read, never Build, never LoadInstalled — and uses that
// one result both to authorize the caller and as the roles to mint for: a
// kill-switch flip (a snapshot may reference a disabled agent; only the
// dependent workflows pause) never blocks key
// rotation, and the roles authorized against are, by identity, the roles
// minted for. That read verifies the bytes against the pointer and requires
// the ledger's vouch, under installed.lock shared across the two reads
// (lifecycle). Order: flags; the
// master key (a usage fault, unrecorded); the invoker; the root's integrity
// posture (exit 2, unrecorded); ledger writable
// (busy or damaged, unrecorded); a refused token (recorded); the installed
// read under the shared lock (error recorded; busy or damaged ledger
// unrecorded; not on record refused, recorded with the hash); nothing
// installed (refusal recorded, no hash);
// authorize (refusal recorded with the installed hash); mint, the first
// failing role stopping the loop (error recorded with a fixed message and
// the hash — the upstream error is printed, never ledgered); success
// recorded with the hash. Keys land under ./.agenthof/keys/ as before:
// authorization decides whether keys are minted, not where they land. Exit
// 0 only when every role was handled AND the event was recorded.
func cmdGatewayProvision(args []string, out io.Writer) int {
	fs := flag.NewFlagSet("gateway provision", flag.ContinueOnError)
	adminBase := fs.String("admin-base", "http://localhost:4000", "LiteLLM admin API base URL")
	controlLog := fs.String("control-log", ".agenthof/control.jsonl", "control-plane ledger path; the installed configuration is read from installed/ beside it")
	as := fs.String("as", "", "invoker identity (defaults to the OS user); ignored when --token is given")
	groups := fs.String("groups", "", "comma-separated groups asserted for the --as identity; DEV ONLY — self-asserted, not verified, ignored when --token is given")
	token := fs.String("token", "", "raw OIDC token (ID token, or an access token minted for AGENTHOF_OIDC_AUDIENCE) to authenticate the invoker (env AGENTHOF_TOKEN fallback); when set, identity comes from the token, not --as/--groups; it must carry a verified email")
	fs.SetOutput(out)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	// A missing master key is a usage fault of the same class as a bad flag:
	// it precedes identity, so a misconfigured shell never writes an event.
	masterKey := os.Getenv("LITELLM_MASTER_KEY")
	if masterKey == "" {
		_, _ = fmt.Fprintln(out, "gateway provision needs LITELLM_MASTER_KEY set in the environment")
		return 2
	}
	inv, assertedAs, refused, usageErr, verifyErr := resolveInvoker(*as, *groups, *token)
	if usageErr {
		_, _ = fmt.Fprintln(out, "gateway provision: AGENTHOF_OIDC_ISSUER must be set in the environment to authenticate --token")
		return 2
	}
	// The root's integrity posture, before the ledger-writable check: its
	// fault is exit 2 and the command's own; the helper's contract (false ⇒
	// exit 1) is untouched.
	if _, err := loadIntegrity(*controlLog); err != nil {
		_, _ = fmt.Fprintf(out, "gateway provision: %v\n", err)
		return 2
	}
	if !controlLedgerWritable("gateway provision", *controlLog, out) {
		return 1
	}

	// record appends this invocation's terminal event and returns code. The
	// chain is known writable, so the only way the recorded outcome and the
	// exit can disagree is an append that itself fails here — after a success
	// that is the install-then-record class, printed as such.
	record := func(outcome string, reason *control.Reason, hash string, code int) int {
		head, appendErr := control.Append(*controlLog, control.Event{
			Action:     "provision",
			Outcome:    outcome,
			Reason:     reason,
			Invoker:    inv,
			AssertedAs: assertedAs,
			Witness:    control.CaptureWitness(),
			ConfigHash: hash,
		})
		if appendErr != nil {
			_, _ = fmt.Fprintln(out, appendErr)
			if outcome == "success" {
				_, _ = fmt.Fprintln(out, msgProvisionNotRecorded)
			}
			return 1
		}
		_, _ = fmt.Fprintf(out, "control head: seq=%d sha256=%s\n", head.Count, head.Hash)
		return code
	}

	// Recorded errors name files relative to these; the printed line keeps the
	// full error.
	roots := rootsFor(*controlLog, "", "", "")

	if refused {
		// The recorded reason is fixed: the OIDC error can echo claim values
		// from the unverified token, so only the printed line shows it.
		_, _ = fmt.Fprintf(out, "gateway provision: token authentication failed: %v\n", verifyErr)
		return record("refused", &control.Reason{Code: control.CodeTokenVerificationFailed, Message: "token verification failed"}, "", 1)
	}

	// The one and only read of the installed configuration — pointer, roles,
	// and the ledger's vouch — under installed.lock SHARED, so it sees the
	// consistent pair a writer publishes and never an in-flight install.
	// Released before anything is recorded or minted: provision writes
	// nothing under the store. Lock order store → ledger, as every reader.
	store := installedStore(*controlLog)
	unlock, lockErr := ledger.LockFileShared(installedLock(*controlLog))
	if lockErr != nil {
		if errors.Is(lockErr, ledger.ErrLockHeld) {
			_, _ = fmt.Fprintf(out, "gateway provision: %s\n", msgLockBusy)
			return 1
		}
		_, _ = fmt.Fprintln(out, lockErr)
		return record("error", &control.Reason{Code: control.CodeIOError, Message: roots.recordedReason(lockErr)}, "", 1)
	}
	installedRoles, hash, installed, refusal, instErr := func() (roles []config.RoleDef, hash string, installed bool, refusal *verifyRefusal, err error) {
		defer unlock()
		roles, hash, installed, err = config.InstalledRoles(store)
		if err != nil || !installed {
			return roles, hash, installed, nil, err
		}
		_, _, refusal = vouchInstalled(*controlLog, hash)
		return roles, hash, installed, refusal, nil
	}()
	if instErr != nil {
		// A pointer that is present but cannot be honored: nobody can be
		// authorized. Fail closed, recorded, the hatch named.
		_, _ = fmt.Fprintln(out, instErr)
		_, _ = fmt.Fprint(out, installedHatch("gateway provision", "provision", store))
		return record("error", &control.Reason{Code: control.CodeIOError, Message: roots.recordedReason(instErr)}, "", 1)
	}
	if !installed {
		// No roles, so nobody is authorized; provision consumes roles, it
		// never creates them, so there is no bootstrap case.
		_, _ = fmt.Fprintf(out, "gateway provision: %s\n", msgNothingInstalled)
		_, _ = fmt.Fprintf(out, "%s under %s; run: agenthof apply --config <dir> --control-log %s\n", msgNoConfigInstalled, store, *controlLog)
		return record("refused", &control.Reason{Code: control.CodeNotAuthorized, Message: msgNothingInstalled}, "", 1)
	}
	if refusal != nil {
		switch {
		case refusal.Transient():
			_, _ = fmt.Fprintf(out, "gateway provision: %s\n", msgLockBusy)
			return 1
		case refusal.Kind != verifyNotOnRecord:
			_, _ = fmt.Fprintf(out, "gateway provision: %s\n", refusal.Error())
			return 1
		}
		_, _ = fmt.Fprintf(out, "gateway provision: %s\n", refusal.Error())
		return record("refused", vouchRefused(refusal), hash, 1)
	}
	if !authz.ControlAllows(installedRoles, inv, "provision") {
		reason := control.NotAuthorized("provision")
		_, _ = fmt.Fprintf(out, "gateway provision: %s\n", reason.Message)
		return record("refused", reason, hash, 1)
	}

	p := gateway.Provisioner{AdminBase: *adminBase, MasterKey: masterKey, HTTP: http.DefaultClient}
	for _, role := range installedRoles {
		// A control-only role runs nothing, so it needs no provider key: a
		// key with budget $0 would be a credential nothing consumes.
		if len(role.Workflows) == 0 {
			_, _ = fmt.Fprintf(out, "role %s: owns no workflows; no key provisioned\n", role.Name)
			continue
		}
		created, err := p.EnsureRoleKey(".", role)
		if err != nil {
			// Partial, not transactional: keys minted for earlier roles persist
			// and a re-run finds them valid. The upstream text (an external
			// API's status and transport) is printed only; the ledger gets a
			// fixed message naming the role.
			_, _ = fmt.Fprintf(out, "role %s: %v\n", role.Name, err)
			return record("error", &control.Reason{Code: control.CodeIOError, Message: truncateErr(fmt.Errorf("provisioning failed for role %s", role.Name))}, hash, 1)
		}
		if created {
			_, _ = fmt.Fprintf(out, "provisioned key for role %s (budget $%g); reserved model gateway, not consumed by a run\n", role.Name, role.BudgetUSDMonth)
		} else {
			_, _ = fmt.Fprintf(out, "role %s: key ok\n", role.Name)
		}
	}
	return record("success", nil, hash, 0)
}

// The completeness axis's exit codes for audit <run-id> and audit verify
// <run-id>: fresh numbers (3 is the control ledger's taint verdict, 4
// --expect-head, 5 installed, 6–10 anchor/sink). A watcher tells "investigate
// now" (11) from "re-check later" (12) without parsing text.
const (
	exitGap          = 11
	exitUnterminated = 12
)

// cmdAudit implements `agenthof audit <run-id>`: render the run's ledger
// (events, integrity, completeness, anchor), the control-ledger join line
// that names the apply that put its config in place, and the subtree lines
// for every descendant reached through spawn events. The anchor line is
// offline under the pin, always: the sidecar's proof is verified under
// anchor.pub beside the control ledger (or --anchor-key) and the log is never
// asked, so an anchored run with no pin reads unverifiable and exits 7 —
// audit verify <run-id> is the form that may ask the log. Exit, by precedence
// 1 > 6 > 11 > 12 > 7 > 0: 1 torn/broken/IO (the run's own chain, or a
// descendant's); 6 an anchor mismatch anywhere in the tree; 11 a completeness
// gap anywhere in the tree; 12 an unterminated run anywhere in the tree; 7 an
// anchor that cannot be decided; 0 otherwise. Computed from the run ledgers,
// their sidecars and the pin alone — never from integrity.yaml.
func cmdAudit(args []string, out io.Writer) int {
	if len(args) < 1 {
		_, _ = fmt.Fprintln(out, "audit needs a run id")
		return 2
	}
	// "verify" is disambiguated from a run id up front: run ids are always
	// of the form "r-<hex>" (see engine.NewRunID), which "verify" can never
	// match, so there's no ambiguity to parse around.
	if args[0] == "verify" {
		return cmdAuditVerify(args[1:], out)
	}
	// "control" is likewise disambiguated up front: it, like "verify", can
	// never collide with a run id's "r-<hex>" form.
	if args[0] == "control" {
		return cmdAuditControl(args[1:], out)
	}
	// "repair" is disambiguated the same way: a run id is always
	// "r-<hex>" (engine.NewRunID), which "repair" can never match. Only
	// "repair control" exists today (there is no run-log repair), so the
	// "control" sub-dispatch lives inside cmdAuditRepairControl itself
	// rather than a separate cmdAuditRepair layer.
	if args[0] == "repair" {
		return cmdAuditRepairControl(args[1:], out)
	}
	// "restore" is disambiguated the same way: a run id is always "r-<hex>"
	// (engine.NewRunID), which "restore" can never match. Only "restore
	// control" exists (a sealed segment of the control ledger, from its
	// protected copy), so the "control" sub-dispatch lives inside
	// cmdAuditRestoreControl as repair's does.
	if args[0] == "restore" {
		return cmdAuditRestoreControl(args[1:], out)
	}
	// "anchor" is disambiguated the same way: a run id is always "r-<hex>"
	// (engine.NewRunID), which "anchor" can never match.
	if args[0] == "anchor" {
		return cmdAuditAnchor(args[1:], out, io.Discard)
	}
	// "seal" is disambiguated the same way: a run id is always "r-<hex>"
	// (engine.NewRunID), which "seal" can never match.
	if args[0] == "seal" {
		return cmdAuditSeal(args[1:], out)
	}
	// "report" is disambiguated the same way: a run id is always "r-<hex>"
	// (engine.NewRunID), which "report" can never match.
	if args[0] == "report" {
		return cmdAuditReport(args[1:], out)
	}
	runID := args[0]
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	logDir := fs.String("log-dir", ".agenthof/runs", "run log directory")
	controlLog := fs.String("control-log", ".agenthof/control.jsonl", "control-plane ledger path")
	anchorKey := fs.String("anchor-key", "", "pin the transparency log's checkpoint key at this path (PEM, ECDSA P-256) instead of anchor.pub beside the control ledger; absent or unreadable fails closed")
	server := fs.String("server", "", "read the audit from an agenthof serve API at this base URL (env AGENTHOF_SERVER)")
	token := fs.String("token", "", "bearer for --server (env AGENTHOF_TOKEN)")
	fs.SetOutput(out)
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if base := clientenv.ServerBase(*server); base != "" {
		// A pinned key is a trust input, not a path hint: silently ignoring
		// the pin the operator named would let them believe a verdict they
		// did not get.
		if *anchorKey != "" {
			_, _ = fmt.Fprintln(out, "audit: --anchor-key is local-only; the server pins anchor.pub beside its own ledger")
			return 2
		}
		tok := clientenv.ServerToken(*token)
		// A point run is read through the admitted-invoker gate; an id the
		// server does not know as one is a plain run, audited as before.
		clientenv.WarnInsecureServer(base, os.Stderr)
		if outcome, code := auditPointRun(base, tok, runID, out); outcome != pointRunNotPoint {
			return code
		}
		// The point route also rejects ids over 128 characters, which the plain
		// route does not; a minted id is 16 hex characters, so no real id is
		// lost to the fallback.
		return auditPlainViaServer(base, tok, runID, out)
	}
	events, head, err := engine.ReadLog(*logDir, runID)
	if err != nil {
		var te *ledger.TornError
		var be *ledger.ChainBrokenError
		if !errors.As(err, &te) && !errors.As(err, &be) {
			// Open/IO failure: no ledger at all to render.
			_, _ = fmt.Fprintln(out, err)
			return 1
		}
	}
	tree := completeness.VerifyTree(*logDir, runID, events, err)
	// A torn or broken chain is judged on nothing else: no anchor is checked.
	anchors := sidecar.VerifyTree(*logDir, runID, tree, err == nil,
		func() (*ecdsa.PublicKey, error) { return pinnedLogKey(*controlLog, *anchorKey) },
		verifyBackendFactory, true, 0)
	anchorLine := ""
	if err == nil {
		anchorLine = sidecar.Lines(anchors.Root, sidecar.RenderOptions{Pinned: anchors.Pinned, Offline: true, OfflineOnly: true, RunID: runID})
	}
	_, _ = fmt.Fprint(out, audit.Render(events, head, err, tree.Root.Report, anchorLine))
	_, _ = fmt.Fprint(out, tree.SubtreeLinesWith(anchors.Suffix))
	for _, e := range events {
		if e.Type == "workflow_started" && e.ConfigHash != "" {
			cev, verdict, _ := investigate.LoadControl(*controlLog)
			_, _ = fmt.Fprintln(out, investigate.ConfigJoin(cev, verdict, e.ConfigHash, e.Time))
			break
		}
	}
	if err != nil {
		// A torn/broken chain, whether or not a valid prefix was
		// recovered — the rendered output already names the failure,
		// but the exit code must not lie about a corrupted ledger.
		return 1
	}
	return runExitCode(completeness.ExitCode(tree), runAnchorExit(anchors.Root, anchors.Children), false)
}

// cmdAuditVerify implements `audit verify <run-id> [--expect-head <hex>]`,
// dispatching to cmdAuditVerifyControl when the next arg is "control": it
// reports the verified chain's head hash and event count, the run's anchor
// state, and, given --expect-head, compares it against a previously recorded
// head: <hex> is the current head, <count>:<hex> the head the chain must
// reproduce at that event (the "events=N sha256=H" line audit anchor --run
// prints). The anchor is checked from the run's sidecar beside its ledger,
// never from integrity.yaml: under the pin (anchor.pub beside --control-log,
// or --anchor-key) when there is one, else under the key the log serves (said
// to be not independent); --offline verifies from the stored proof alone and
// needs a pin. For a run (this function's own path): exit codes follow the
// precedence 1 > 6 > 11 > 12 > 4 > 7 > 0 — 0 clean (and, when given,
// --expect-head matches); 1 torn/broken ledger (the run's own chain or a
// descendant's) or an open/IO failure; 6 an anchor MISMATCH anywhere in the
// tree (a definitive content disagreement); 11 a completeness gap anywhere in
// the tree; 12 an unterminated run anywhere in the tree; 4 --expect-head
// mismatch; 7 an anchor that cannot be decided anywhere in the tree (no
// verdict, never tampering); 2 usage errors. 12 precedes 4 because a live
// run's head legitimately differs from any recorded expectation; 7 follows 4
// because it is the one transient verdict. Every line prints before the exit
// is chosen, so a watcher sees every fact. 3 (the taint verdict) is returned
// only via the "control" dispatch — see cmdAuditVerifyControl.
func cmdAuditVerify(args []string, out io.Writer) int {
	if len(args) < 1 {
		_, _ = fmt.Fprintln(out, "audit verify needs a run id")
		return 2
	}
	// "control" is disambiguated up front, same as cmdAudit does for its
	// own "verify"/"control" subcommands: a run id is always "r-<hex>"
	// (engine.NewRunID), which "control" can never match.
	if args[0] == "control" {
		return cmdAuditVerifyControl(args[1:], out)
	}
	runID := args[0]
	fs := flag.NewFlagSet("audit verify", flag.ContinueOnError)
	logDir := fs.String("log-dir", ".agenthof/runs", "run log directory")
	expectHead := fs.String("expect-head", "", "expected ledger head: <hex> (the current head) or <count>:<hex> (the head the chain must reproduce at event <count>)")
	controlLog := fs.String("control-log", ".agenthof/control.jsonl", "control-plane ledger path (used only to find anchor.pub beside it)")
	anchorKey := fs.String("anchor-key", "", "pin the transparency log's checkpoint key at this path (PEM, ECDSA P-256) instead of anchor.pub beside the control ledger; absent or unreadable fails closed")
	offline := fs.Bool("offline", false, "verify the run's anchor from its stored proof only: no served-key fetch, no presence check (needs a pinned key)")
	anchorTimeout := fs.Duration("anchor-timeout", 30*time.Second, "per-anchor bound on the log calls made while verifying anchors")
	fs.SetOutput(out)
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if *expectHead != "" && !expectHeadRE.MatchString(*expectHead) {
		_, _ = fmt.Fprintln(out, "audit verify: --expect-head must be <hex> or <count>:<hex> (64 lowercase hex)")
		return 2
	}
	events, head, err := engine.ReadLog(*logDir, runID)
	if err != nil {
		var te *ledger.TornError
		var be *ledger.ChainBrokenError
		if !errors.As(err, &te) && !errors.As(err, &be) {
			// Open/IO failure: no ledger at all to report a head for.
			_, _ = fmt.Fprintln(out, err)
			return 1
		}
	}
	_, _ = fmt.Fprintf(out, "head: %s (%d events)\n", head.Hash, head.Count)
	if err != nil {
		_, _ = fmt.Fprintln(out, err)
		return 1
	}
	tree := completeness.VerifyTree(*logDir, runID, events, nil)
	anchors := sidecar.VerifyTree(*logDir, runID, tree, true,
		func() (*ecdsa.PublicKey, error) { return pinnedLogKey(*controlLog, *anchorKey) },
		verifyBackendFactory, *offline, *anchorTimeout)
	_, _ = fmt.Fprint(out, tree.Root.Report.Line())
	_, _ = fmt.Fprint(out, sidecar.Lines(anchors.Root, sidecar.RenderOptions{Pinned: anchors.Pinned, Offline: *offline, RunID: runID}))
	_, _ = fmt.Fprint(out, tree.SubtreeLinesWith(anchors.Suffix))
	expectFailed := false
	if *expectHead != "" {
		// Only the <count>:<hex> form needs the chain's records; <hex> is
		// judged against the head already in hand.
		var records []ledger.Record
		if strings.Contains(*expectHead, ":") {
			var rerr error
			if records, _, rerr = ledger.ReadVerify(filepath.Join(*logDir, runID+".jsonl"), ledger.Unlocked); rerr != nil {
				_, _ = fmt.Fprintln(out, rerr)
				return 1
			}
		}
		if msg := expectHeadMismatch(*expectHead, records, head); msg != "" {
			_, _ = fmt.Fprintln(out, msg)
			expectFailed = true
		}
	}
	return runExitCode(completeness.ExitCode(tree), runAnchorExit(anchors.Root, anchors.Children), expectFailed)
}

// cmdAuditControl implements `audit control`: it renders the control
// ledger as a human-readable audit trail via control.RenderView,
// across every sealed segment and the active as one chain. A missing control
// log (nothing has ever been recorded there) is reported plainly rather than
// as a generic open error, and so is a missing active beside a manifest or
// segment files; any other segment-set fault still renders whatever valid
// prefix control.Read recovered, followed by the integrity line naming the
// failure, and exits nonzero. A seal whose rotation did not complete renders
// its state line and exits 0: this is a read, and audit verify control owns
// the exit code for it.
// After the integrity line it reports the installed pointer's standing:
// whether <dir of --control-log>/installed/current names the last recorded
// install — the last successful apply or kill-switch flip on record
// (nothing is printed when nothing was ever installed). That is
// informational here; audit verify control turns a mismatch into an exit
// code.
func cmdAuditControl(args []string, out io.Writer) int {
	fs := flag.NewFlagSet("audit control", flag.ContinueOnError)
	controlLog := fs.String("control-log", ".agenthof/control.jsonl", "control-plane ledger path")
	fs.SetOutput(out)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	v, err := control.Read(*controlLog, ledger.Locked)
	records := v.Records
	if err != nil && !isChainFault(err) {
		if os.IsNotExist(err) {
			_, _ = fmt.Fprintf(out, "no control ledger at %s — nothing recorded yet\n", *controlLog)
			return 1
		}
		// Some other open/IO failure, or a missing active with history (its
		// text names the remedy): no ledger to render.
		_, _ = fmt.Fprintln(out, err)
		return 1
	}
	_, _ = fmt.Fprint(out, control.RenderView(v, err))
	if se, ok := errors.AsType[*control.SetError](err); ok && se.Unwrap() == nil {
		// A set fault the integrity line only names (not the active's own
		// torn or broken chain, whose line is its whole story): the remedy is
		// the error's text.
		_, _ = fmt.Fprintln(out, err)
	}
	line, _ := installedPointerLine(*controlLog, records)
	_, _ = fmt.Fprint(out, line)
	if err != nil {
		// A torn/broken chain, whether or not a valid prefix was
		// recovered — the rendered output already names the failure, but
		// the exit code must not lie about a corrupted ledger.
		return 1
	}
	return 0
}

// cmdAuditVerifyControl implements `audit verify control [--control-log
// <path>] [--expect-head <hex>|<seq>:<hex>]`: the control-ledger counterpart
// to cmdAuditVerify. It computes EVERYTHING, prints every line, and only then
// picks the exit by precedence — unlike a check that returns at the first
// verdict, a repaired root still shows an --expect-head mismatch and a
// pointer mismatch. A missing log, any other open/IO failure, and any
// segment-set fault (a torn or broken segment, a boundary, a missing or
// unexpected segment, a manifest that disagrees) exit 1 first and stop,
// after the head of the valid prefix: such a chain has no positions to
// reproduce heads at. A set that verifies prints a line per sealed segment
// and the active (segmentLines), then — on a root that has sealed, or with
// --integrity — the sink pass (verifySink: every protected copy checked
// against the sink both ways, the posture read from --integrity or from
// integrity.yaml beside the ledger, in which case the summary says the
// address is not independent; skipped by --offline). Every recorded anchor
// is then checked (verifyAnchors: the structural check, then the stored
// proof under the pinned log key, then a presence check unless --offline)
// and its line printed. Then, in precedence order 1, 6, 9, 3, 4, 5, 7, 10,
// 8: 6 an anchor disagrees with the chain or the log; 9 a protected copy is
// missing, altered locally or under-locked, or the sink holds an object no
// local segment accounts for; 3 tainted (control.IsTainted — a "repair"
// record was ever appended); 4 --expect-head did not hold (either form:
// <hex> is the current head, <seq>:<hex> is the head the chain must
// reproduce at seq); 5 the installed pointer
// (<dir of --control-log>/installed/current) does not name the last recorded
// install (control.Installing) — an install whose event was never appended,
// or whose record was lost; 7 an anchor could not be decided (an unreachable
// log, a key the verifier does not hold) — never a tamper verdict, and
// outranked by every definitive one; 10 a protected copy could not be
// decided (a sink unreachable or refusing, no credential, a posture that
// could not be read) — the same doctrine; 8 a seal's rotation did not
// complete (the chain is intact; an operator step is owed — run audit seal),
// last, so every integrity verdict outranks it; 0 otherwise; 2 usage.
func cmdAuditVerifyControl(args []string, out io.Writer) int {
	fs := flag.NewFlagSet("audit verify control", flag.ContinueOnError)
	controlLog := fs.String("control-log", ".agenthof/control.jsonl", "control-plane ledger path")
	expectHead := fs.String("expect-head", "", "expected control ledger head: <hex> (the current head) or <seq>:<hex> (the head the chain must reproduce at seq)")
	anchorKey := fs.String("anchor-key", "", "pin the transparency log's checkpoint key at this path (PEM, ECDSA P-256) instead of anchor.pub beside the ledger; absent or unreadable fails closed")
	integrity := fs.String("integrity", "", "read the sink posture from this copy of integrity.yaml instead of the one beside the ledger — hold it off the box to verify independently; absent or unreadable makes every protected copy unverifiable")
	offline := fs.Bool("offline", false, "verify anchors from their stored proofs only: no served-key fetch, no presence check (needs a pinned key); the sink is not checked")
	anchorTimeout := fs.Duration("anchor-timeout", 30*time.Second, "per-anchor bound on the log calls made while verifying anchors")
	sinkTimeout := fs.Duration("sink-timeout", 60*time.Second, "bound on each call to the sink made while verifying protected copies")
	fs.SetOutput(out)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *expectHead != "" && !expectHeadRE.MatchString(*expectHead) {
		_, _ = fmt.Fprintln(out, "audit verify control: --expect-head must be <hex> or <seq>:<hex> (64 lowercase hex)")
		return 2
	}
	v, err := control.Read(*controlLog, ledger.Locked)
	records, head := v.Records, v.Head
	if err != nil && !isChainFault(err) {
		if os.IsNotExist(err) {
			_, _ = fmt.Fprintf(out, "no control ledger at %s — nothing recorded yet\n", *controlLog)
			return 1
		}
		// Some other open/IO failure, or a missing active with history: no
		// ledger to report a head for.
		_, _ = fmt.Fprintln(out, err)
		return 1
	}
	_, _ = fmt.Fprintf(out, "control head: seq=%d sha256=%s\n", head.Count, head.Hash)
	if err != nil {
		_, _ = fmt.Fprintln(out, err)
		return 1
	}
	for _, l := range segmentLines(v) {
		_, _ = fmt.Fprintln(out, l)
	}
	// The sink pass runs where the segment lines do (a root that has sealed
	// or whose rotation did not complete) and whenever --integrity names a
	// posture explicitly; a never-sealed root on the box prints nothing and
	// reads nothing, so its output is what it always was.
	var sinks sinkVerdicts
	if len(v.Sealed) > 0 || v.State != control.StateOpen || *integrity != "" {
		sinks = verifySink(*controlLog, *integrity, v, *offline, *sinkTimeout, out)
	}
	line, pointerMismatch := installedPointerLine(*controlLog, records)
	_, _ = fmt.Fprint(out, line)
	anchors := verifyAnchors(*controlLog, records, *anchorKey, *offline, *anchorTimeout, out)
	tainted, taintSeq := control.IsTainted(records)
	if tainted {
		_, _ = fmt.Fprintf(out, "control ledger TAINTED: repaired at seq %d\n", taintSeq)
	}
	expectFailed := false
	if *expectHead != "" {
		if msg := expectHeadMismatch(*expectHead, records, head); msg != "" {
			_, _ = fmt.Fprintln(out, msg)
			expectFailed = true
		}
	}
	switch {
	case anchors.mismatch > 0:
		return exitAnchorMismatch
	case sinks.definitive():
		return exitSinkMismatch
	case tainted:
		return 3
	case expectFailed:
		return 4
	case pointerMismatch:
		return exitInstalledMismatch
	case anchors.unverifiable > 0:
		return exitAnchorUnverifiable
	case sinks.undecided():
		return exitSinkUnverifiable
	case v.State != control.StateOpen:
		return exitRotationIncomplete
	}
	return 0
}

// isChainFault reports whether err from control.Read leaves a valid prefix
// to report: any segment-set fault except a missing active, which leaves no
// ledger at all (a root with history is never "nothing recorded yet").
func isChainFault(err error) bool {
	se, ok := errors.AsType[*control.SetError](err)
	return ok && se.Fault != control.FaultActiveMissing
}

// segmentLines are audit verify control's per-segment lines — printed only
// on a root that has sealed or whose rotation did not complete, so a
// never-sealed root's output is unchanged. They are a verifier input: an
// operator who ships them off the box can rewrite a damaged manifest from
// them.
func segmentLines(v control.View) []string {
	if len(v.Sealed) == 0 && v.State == control.StateOpen {
		return nil
	}
	var lines []string
	for _, s := range v.Sealed {
		lines = append(lines, fmt.Sprintf("segment %d: seq %d–%d sealed %s %s sha256=%s verified", s.N, s.FirstSeq, s.HeadSeq, s.SealedAt.UTC().Format(time.RFC3339), filepath.Base(s.Path), s.SHA256))
	}
	if v.Active.Records == 0 {
		lines = append(lines, fmt.Sprintf("active: empty (next seq %d)", v.Active.FirstSeq))
	} else {
		lines = append(lines, fmt.Sprintf("active: seq %d–%d (%d events)", v.Active.FirstSeq, v.Active.HeadSeq, v.Active.Records))
	}
	if v.State != control.StateOpen {
		lines = append(lines, fmt.Sprintf("control ledger: segment %d sealed, rotation not completed; run: agenthof audit seal", v.RotatingSegment()))
	}
	return lines
}

// cmdAuditRepairControl implements `audit repair control [--control-log
// <path>] [--config <dir>] [--as <user>] [--groups <a,b>] [--token <jwt>]`:
// it resolves the repairing operator's identity exactly as
// apply/registry do and authorizes that invoker against the installed
// configuration's roles — or, when nothing is installed yet, the --config
// dir's — (authz.ControlAllows, "repair"); a refusal — like an
// authentication refusal and like roles that cannot be read — is printed
// and exits nonzero WITHOUT writing any control event, because the ledger
// here may be exactly the torn file being repaired. Only an authorized
// invoker reaches control.Repair, which decides over the whole segment set:
// a torn tail of the active is moved aside, the active truncated, and the
// chained "repair" event appended; bytes after a successful seal in the
// active are moved aside and the rotation completed, the "repair" event
// opening the next segment. Either way the ledger is tainted forever
// (control.IsTainted; reported by a later `audit verify control` as exit
// 3). An incomplete rotation (state B or C), a fault in a sealed segment, a
// chain break and every structural fault are refused with their own remedy
// and nothing changes — only a damaged tail of the ACTIVE is ever truncated.
//
// The root's integrity posture is consumed, not just checked: on a sink:
// worm root the sink is built from sink_backend exactly as audit seal
// builds it (the seal's default 2m bound on each call; repair takes no
// flag) and handed to control.Repair, so a post-seal repair confirms the
// protected copy before it truncates and rotates — the one path that would
// otherwise rotate a worm root past an unprotected segment. A posture this
// build cannot honour exits 2 before the ledger is looked at.
//
// A missing control log is reported plainly rather than as a generic
// open error, matching cmdAuditControl/cmdAuditVerifyControl. An
// authentication refusal exits nonzero WITHOUT writing any control
// event: the ledger here may be exactly the torn/unwritable file being
// repaired, so there is no safe place to record the refusal, unlike
// apply/registry's refusal path against an already-known-writable
// chain.
func cmdAuditRepairControl(args []string, out io.Writer) int {
	if len(args) < 1 || args[0] != "control" {
		_, _ = fmt.Fprintln(out, "audit repair needs a subcommand: control")
		return 2
	}
	fs := flag.NewFlagSet("audit repair control", flag.ContinueOnError)
	controlLog := fs.String("control-log", ".agenthof/control.jsonl", "control-plane ledger path")
	cfgDir := fs.String("config", "./config", "config directory; its roles decide who may repair only until a configuration is installed")
	as := fs.String("as", "", "invoker identity (defaults to the OS user); ignored when --token is given")
	groups := fs.String("groups", "", "comma-separated groups asserted for the --as identity; DEV ONLY — self-asserted, not verified, ignored when --token is given")
	token := fs.String("token", "", "raw OIDC token (ID token, or an access token minted for AGENTHOF_OIDC_AUDIENCE) to authenticate the invoker (env AGENTHOF_TOKEN fallback); when set, identity comes from the token, not --as/--groups; it must carry a verified email")
	fs.SetOutput(out)
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}

	inv, assertedAs, refused, usageErr, verifyErr := resolveInvoker(*as, *groups, *token)
	if usageErr {
		_, _ = fmt.Fprintln(out, "audit repair control: AGENTHOF_OIDC_ISSUER must be set in the environment to authenticate --token")
		return 2
	}
	if refused {
		// An unauthenticated operator must not repair anything, and — since
		// the ledger being repaired may itself be the torn/unwritable file
		// in question — there is no known-writable chain to safely record
		// this refusal against, unlike apply/registry's refusal path. Print
		// and exit; do not attempt a control.Append here.
		_, _ = fmt.Fprintf(out, "audit repair control: token authentication failed: %v\n", verifyErr)
		return 1
	}

	// Authorize against the installed configuration's roles when one is
	// installed under this control root; else fall back to --config's roles,
	// read without validation (the ledger may be the torn one, so the config
	// is the only other input). Nothing in this stretch appends: a refusal —
	// or roles that cannot be read, installed or not — is printed and exits
	// nonzero, fail-closed, because the one ledger to record it in is the
	// damaged one. The check runs before the ledger is even looked at, so a
	// refused caller learns nothing about it. The integrity posture is read
	// after this check for the same reason.
	store := installedStore(*controlLog)
	roles, _, installed, instErr := config.InstalledRoles(store)
	if instErr != nil {
		_, _ = fmt.Fprintln(out, instErr)
		_, _ = fmt.Fprint(out, installedHatch("audit repair control", "repair", store))
		return 1
	}
	if !installed {
		cfg, loadErrs := config.LoadDir(*cfgDir)
		if len(loadErrs) > 0 {
			for _, e := range loadErrs {
				_, _ = fmt.Fprintln(out, e)
			}
			_, _ = fmt.Fprintf(out, "audit repair control: cannot read the configuration at %s; refusing to repair\n", *cfgDir)
			return 1
		}
		roles = cfg.Roles
	}
	if !authz.ControlAllows(roles, inv, "repair") {
		_, _ = fmt.Fprintf(out, "audit repair control: %s\n", control.NotAuthorized("repair").Message)
		return 1
	}

	// The root's integrity posture — read only now, after authorization and
	// before the ledger is looked at: loading it earlier would print the
	// root's posture and a root-local path to a caller who is not allowed to
	// learn either. Nothing between the check above and the read below
	// writes, so no repair ever runs on a root this build cannot honour. The
	// sink it names is built here (no network yet) and handed to Repair.
	in, err := loadIntegrity(*controlLog)
	if err != nil {
		_, _ = fmt.Fprintf(out, "audit repair control: %v\n", err)
		return 2
	}
	sink, err := sinkFor(in, 2*time.Minute)
	if err != nil {
		_, _ = fmt.Fprintf(out, "audit repair control: %v\n", err)
		return 2
	}

	// A root with nothing recorded has nothing to repair; a root with history
	// and no active file is a missing segment, never "nothing recorded", and
	// is not repaired either. Every other verdict is control.Repair's to make.
	if _, rerr := control.Read(*controlLog, ledger.Locked); rerr != nil {
		var se *control.SetError
		if !errors.As(rerr, &se) {
			if os.IsNotExist(rerr) {
				_, _ = fmt.Fprintf(out, "no control ledger at %s — nothing recorded yet\n", *controlLog)
				return 1
			}
			_, _ = fmt.Fprintln(out, rerr)
			return 1
		}
		if se.Fault == control.FaultActiveMissing {
			_, _ = fmt.Fprintln(out, rerr)
			return 1
		}
	}

	// installed.lock EXCLUSIVE around the repair: the post-seal case rotates
	// the set, and the lock keeps every pointer writer out of that window.
	// Lock order store → ledger, as every writer takes them.
	unlock, lockErr := ledger.LockFile(installedLock(*controlLog))
	if lockErr != nil {
		if errors.Is(lockErr, ledger.ErrLockHeld) {
			_, _ = fmt.Fprintf(out, "audit repair control: %s\n", msgLockBusy)
			return 1
		}
		_, _ = fmt.Fprintln(out, lockErr)
		return 1
	}
	res, err := control.Repair(*controlLog, inv, assertedAs, control.CaptureWitness(), sink)
	unlock()
	if err != nil {
		_, _ = fmt.Fprintln(out, err)
		return 1
	}
	if res.CompletedSegment > 0 {
		_, _ = fmt.Fprintf(out, "repaired: moved %d bytes (sha256=%s) to %s; rotation of segment %d completed; control ledger tainted\n",
			res.FragmentLen, res.FragmentSHA, latestTornFragmentPath(*controlLog), res.CompletedSegment)
	} else {
		_, _ = fmt.Fprintf(out, "repaired: moved %d bytes (sha256=%s) to %s; control ledger tainted\n",
			res.FragmentLen, res.FragmentSHA, latestTornFragmentPath(*controlLog))
	}
	v, verr := control.Read(*controlLog, ledger.Locked)
	if verr != nil {
		_, _ = fmt.Fprintln(out, verr)
		return 1
	}
	records, head := v.Records, v.Head
	_, _ = fmt.Fprintf(out, "control head: seq=%d sha256=%s\n", head.Count, head.Hash)
	if tainted, seq := control.IsTainted(records); tainted {
		_, _ = fmt.Fprintf(out, "control ledger TAINTED: repaired at seq %d\n", seq)
	}
	return 0
}

// latestTornFragmentPath finds the most recently created
// "<active>.torn-<unix-seconds>" sibling file, for the human-readable
// message printed after a successful control.Repair. control.Repair
// itself only returns the fragment's length and sha256, not the path it
// chose, so this glob-and-pick-newest reconstructs it beside the resolved
// active — where the fragment is written, like every file of the segment
// set; timestamps are decimal Unix seconds of equal length today, so the
// lexicographically greatest match is also the newest. A failure here never
// fails the repair itself — it already succeeded — so this just falls back
// to a glob pattern if, somehow, nothing matches.
func latestTornFragmentPath(controlLog string) string {
	resolved, err := filepath.EvalSymlinks(controlLog)
	if err != nil {
		resolved = controlLog
	}
	pattern := resolved + ".torn-*"
	matches, err := filepath.Glob(pattern)
	if err != nil || len(matches) == 0 {
		return pattern
	}
	sort.Strings(matches)
	return matches[len(matches)-1]
}

func cmdRuns(args []string, out io.Writer) int {
	if len(args) < 1 {
		_, _ = fmt.Fprintln(out, "runs needs a subcommand: prune")
		return 2
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "prune":
		return cmdRunsPrune(rest, out)
	default:
		_, _ = fmt.Fprintf(out, "unknown runs subcommand %q\n", sub)
		return 2
	}
}

// msgPrunedNotRecorded is printed when run logs and artifacts were removed
// but the success event could not be appended.
const msgPrunedNotRecorded = "runs pruned; event NOT recorded"

// cmdRunsPrune is `runs prune`: remove run logs and artifact bodies older
// than --older-than, authorized against the installed roles and recorded in
// the control ledger with a one-line summary of what it removed. Order: the
// --older-than usage checks first (exit 2, before identity and before the
// ledger is touched); the invoker; the root's integrity posture (exit 2,
// unrecorded); ledger writable (busy or damaged, unrecorded); a refused token (recorded); the installed read, pointer and
// the ledger's vouch, under installed.lock shared across the two reads
// (error recorded; busy or damaged ledger unrecorded; not on record refused,
// recorded without a hash); nothing installed (refusal recorded — prune reads
// no directory, so there are no roles to fall back to); authorize (refusal
// recorded); the
// run sweep (error recorded, nothing deleted); the artifact sweep (error
// recorded with the runs already removed in its detail); success recorded
// with the printed line as its detail. No record ever carries a
// config_hash: prune installs nothing and reads no configuration.
func cmdRunsPrune(args []string, out io.Writer) int {
	fs := flag.NewFlagSet("runs prune", flag.ContinueOnError)
	olderThan := fs.String("older-than", "", "prune runs older than this duration (e.g. 720h or 180d)")
	logDir := fs.String("log-dir", ".agenthof/runs", "run log directory")
	artifactDir := fs.String("artifact-dir", ".agenthof/artifacts", "artifact store directory")
	controlLog := fs.String("control-log", ".agenthof/control.jsonl", "control-plane ledger path; the installed configuration is read from installed/ beside it")
	as := fs.String("as", "", "invoker identity (defaults to the OS user); ignored when --token is given")
	groups := fs.String("groups", "", "comma-separated groups asserted for the --as identity; DEV ONLY — self-asserted, not verified, ignored when --token is given")
	token := fs.String("token", "", "raw OIDC token (ID token, or an access token minted for AGENTHOF_OIDC_AUDIENCE) to authenticate the invoker (env AGENTHOF_TOKEN fallback); when set, identity comes from the token, not --as/--groups; it must carry a verified email")
	fs.SetOutput(out)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	dur, err := parseRetentionDuration(*olderThan)
	if err != nil {
		_, _ = fmt.Fprintf(out, "invalid --older-than %q: %v\n", *olderThan, err)
		return 2
	}
	if dur <= 0 {
		_, _ = fmt.Fprintln(out, "--older-than must be a positive duration")
		return 2
	}
	inv, assertedAs, refused, usageErr, verifyErr := resolveInvoker(*as, *groups, *token)
	if usageErr {
		_, _ = fmt.Fprintln(out, "runs prune: AGENTHOF_OIDC_ISSUER must be set in the environment to authenticate --token")
		return 2
	}
	// The root's integrity posture, before the ledger-writable check (see
	// cmdGatewayProvision).
	if _, err := loadIntegrity(*controlLog); err != nil {
		_, _ = fmt.Fprintf(out, "runs prune: %v\n", err)
		return 2
	}
	if !controlLedgerWritable("runs prune", *controlLog, out) {
		return 1
	}

	record := func(outcome string, reason *control.Reason, detail string, code int) int {
		head, appendErr := control.Append(*controlLog, control.Event{
			Action:     "prune",
			Outcome:    outcome,
			Reason:     reason,
			Invoker:    inv,
			AssertedAs: assertedAs,
			Witness:    control.CaptureWitness(),
			Detail:     detail,
		})
		if appendErr != nil {
			_, _ = fmt.Fprintln(out, appendErr)
			if outcome == "success" {
				_, _ = fmt.Fprintln(out, msgPrunedNotRecorded)
			}
			return 1
		}
		_, _ = fmt.Fprintf(out, "control head: seq=%d sha256=%s\n", head.Count, head.Hash)
		return code
	}
	// Recorded errors name files relative to these (the control root, the run
	// log and artifact stores); the printed line keeps the full error.
	roots := rootsFor(*controlLog, "", *logDir, *artifactDir)
	ioError := func(err error, detail string) int {
		_, _ = fmt.Fprintln(out, err)
		return record("error", &control.Reason{Code: control.CodeIOError, Message: roots.recordedReason(err)}, detail, 1)
	}

	if refused {
		_, _ = fmt.Fprintf(out, "runs prune: token authentication failed: %v\n", verifyErr)
		return record("refused", &control.Reason{Code: control.CodeTokenVerificationFailed, Message: "token verification failed"}, "", 1)
	}
	// The one and only read of the installed configuration — pointer, roles,
	// and the ledger's vouch — under installed.lock SHARED, so it sees the
	// consistent pair a writer publishes and never an in-flight install.
	// Released before anything is recorded or removed: prune writes nothing
	// under the store. Lock order store → ledger, as every reader.
	store := installedStore(*controlLog)
	unlock, lockErr := ledger.LockFileShared(installedLock(*controlLog))
	if lockErr != nil {
		if errors.Is(lockErr, ledger.ErrLockHeld) {
			_, _ = fmt.Fprintf(out, "runs prune: %s\n", msgLockBusy)
			return 1
		}
		_, _ = fmt.Fprintln(out, lockErr)
		return record("error", &control.Reason{Code: control.CodeIOError, Message: roots.recordedReason(lockErr)}, "", 1)
	}
	installedRoles, _, installed, refusal, instErr := func() (roles []config.RoleDef, hash string, installed bool, refusal *verifyRefusal, err error) {
		defer unlock()
		roles, hash, installed, err = config.InstalledRoles(store)
		if err != nil || !installed {
			return roles, hash, installed, nil, err
		}
		_, _, refusal = vouchInstalled(*controlLog, hash)
		return roles, hash, installed, refusal, nil
	}()
	if instErr != nil {
		_, _ = fmt.Fprintln(out, instErr)
		_, _ = fmt.Fprint(out, installedHatch("runs prune", "prune", store))
		return record("error", &control.Reason{Code: control.CodeIOError, Message: roots.recordedReason(instErr)}, "", 1)
	}
	if !installed {
		_, _ = fmt.Fprintf(out, "runs prune: %s\n", msgNothingInstalled)
		_, _ = fmt.Fprintf(out, "%s under %s; run: agenthof apply --config <dir> --control-log %s\n", msgNoConfigInstalled, store, *controlLog)
		return record("refused", &control.Reason{Code: control.CodeNotAuthorized, Message: msgNothingInstalled}, "", 1)
	}
	if refusal != nil {
		switch {
		case refusal.Transient():
			_, _ = fmt.Fprintf(out, "runs prune: %s\n", msgLockBusy)
			return 1
		case refusal.Kind != verifyNotOnRecord:
			_, _ = fmt.Fprintf(out, "runs prune: %s\n", refusal.Error())
			return 1
		}
		_, _ = fmt.Fprintf(out, "runs prune: %s\n", refusal.Error())
		return record("refused", vouchRefused(refusal), "", 1)
	}
	if !authz.ControlAllows(installedRoles, inv, "prune") {
		reason := control.NotAuthorized("prune")
		_, _ = fmt.Fprintf(out, "runs prune: %s\n", reason.Message)
		return record("refused", reason, "", 1)
	}

	runsPruned, err := pruneRuns(*logDir, dur, *controlLog)
	if err != nil {
		// pruneRuns errors only before its delete loop: nothing was removed.
		return ioError(err, "")
	}
	// The control plane's point runs: a separate namespace beside the control
	// ledger, keyed on the witnessed admission time, not file age.
	pointRuns, pointErr := prunePointRuns(*controlLog, dur)
	runsPruned += pointRuns
	// The printed line and the recorded detail are one format string, so
	// they cannot disagree; <olderThan> is the flag's own text.
	summary := func(artifacts int) string {
		return fmt.Sprintf("pruned %d run(s) and %d artifact(s) older than %s", runsPruned, artifacts, *olderThan)
	}

	// Artifact bodies live outside the append-only ledger precisely so they
	// can be pruned independently; do that here too, rather than leaving
	// retention half-enforced. A missing artifact-dir is not an error (no
	// run has written one yet) — mirror the missing-log-dir case instead of
	// creating it just to prune nothing. An error here comes after the run
	// sweep, so the record says what was already removed.
	artifactsPruned := 0
	if _, statErr := os.Stat(*artifactDir); statErr == nil {
		artifacts, err := artifact.NewStore(*artifactDir)
		if err != nil {
			return ioError(errors.Join(err, pointErr), summary(0))
		}
		artifactsPruned, err = artifacts.Prune(dur)
		if err != nil {
			return ioError(errors.Join(err, pointErr), summary(0))
		}
	} else if !os.IsNotExist(statErr) {
		return ioError(errors.Join(statErr, pointErr), summary(0))
	}

	// A point-run failure comes after the artifact sweep, so one unprunable
	// witness never switches artifact retention off.
	if pointErr != nil {
		return ioError(pointErr, summary(artifactsPruned))
	}
	line := summary(artifactsPruned)
	_, _ = fmt.Fprintln(out, line)
	return record("success", nil, line, 0)
}

// statControlLog is pruneRuns' stat of the control ledger. It is a var so a
// test can make the identity check fail between the ledger-writable
// precheck and the sweep — through the filesystem alone the same path was
// just opened successfully.
var statControlLog = os.Stat

// pruneRuns removes run log files under logDir whose modification time is
// older than dur. A missing logDir is not an error — nothing has run yet —
// and prunes 0. The control ledger is never a run log: by name
// (control.jsonl and the <control-log>.torn-* repair fragments, wherever
// --log-dir points), and by identity — the exact file controlLog names,
// whatever it is called inside logDir, compared with os.SameFile over
// follow-stats on BOTH sides, so a symlink in either direction and a hard
// link all compare equal (DirEntry.Info is an lstat: it would describe a
// symlink, not the ledger, and the sweep would remove the link and the
// final append would re-create a fresh genesis chain). A controlLog that
// cannot be stat'd is a hard error before anything is read or removed: a
// guard that cannot establish the ledger's identity must not delete. A
// per-entry stat failure (vanished, or a dangling link) skips that entry —
// it is not a resolvable run log and cannot be the ledger, whose own stat
// succeeded. investigate.Timeline and serve's run listing carry the same
// skips.
//
// The sweep is tree-aware: a ledger whose first event names a parent that
// is also under logDir is never removed on its own — a verifier that
// follows spawn events to child ledgers must not find them gone while the
// parent stands; a root (no parent, or a parent not under logDir) past the
// cutoff is removed together with every descendant, whatever their own
// ages. Discovery is completeness.Parents' one-line read.
//
// A run's anchor proof (<run-id>.anchor) and any transient
// <run-id>.anchor.tmp-* go with its ledger, and a proof whose ledger is
// already gone is cleaned in one pass at the end. The anchor lock never fits
// the proof's name and survives. The count is of ledgers removed: proofs,
// temps and orphans are not runs.
func pruneRuns(logDir string, dur time.Duration, controlLog string) (int, error) {
	ctlInfo, err := statControlLog(controlLog)
	if err != nil {
		return 0, fmt.Errorf("control log %s: %w", controlLog, err)
	}
	cutoff := time.Now().Add(-dur)
	entries, err := os.ReadDir(logDir)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	parents, err := completeness.Parents(logDir)
	if err != nil {
		return 0, err
	}
	children := map[string][]string{}
	for id, parent := range parents {
		if _, present := parents[parent]; parent != "" && present {
			children[parent] = append(children[parent], id)
		}
	}
	isRoot := func(id string) bool {
		parent := parents[id]
		_, present := parents[parent]
		return parent == "" || !present
	}
	pruned := 0
	removed := map[string]bool{}
	var remove func(id string)
	remove = func(id string) {
		if removed[id] {
			return
		}
		removed[id] = true
		for _, c := range children[id] {
			remove(c)
		}
		path := filepath.Join(logDir, id+".jsonl")
		target, serr := os.Stat(path)
		switch {
		case serr == nil:
			if os.SameFile(target, ctlInfo) {
				return
			}
			if err := os.Remove(path); err == nil {
				pruned++
			} else if !os.IsNotExist(err) {
				return
			}
		case os.IsNotExist(serr):
			// A dangling link is not "gone": the entry is still there.
			if _, lerr := os.Lstat(path); !os.IsNotExist(lerr) {
				return
			}
		default:
			return
		}
		// The ledger is gone (removed here or found already gone): its anchor
		// proof and any transient temp go with it. Temps match by prefix on
		// the directory listing, never by glob.
		_ = os.Remove(sidecar.Path(logDir, id))
		tmpPrefix := id + sidecar.Suffix + ".tmp-"
		for _, e := range entries {
			if !e.IsDir() && strings.HasPrefix(e.Name(), tmpPrefix) {
				_ = os.Remove(filepath.Join(logDir, e.Name()))
			}
		}
	}
	for _, entry := range entries {
		if entry.Name() == "control.jsonl" || strings.Contains(entry.Name(), ".torn-") {
			continue
		}
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".jsonl") {
			continue
		}
		id := strings.TrimSuffix(entry.Name(), ".jsonl")
		if !isRoot(id) {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		if info.ModTime().Before(cutoff) {
			remove(id)
		}
	}
	// Orphan pass: a proof whose run ledger is already gone is cleaned. Only
	// the exact <run-id>.anchor shape matches — .anchor.lock and the temps of
	// a live run do not — and a run with a ledger present is never an orphan.
	for _, entry := range entries {
		id, ok := strings.CutSuffix(entry.Name(), sidecar.Suffix)
		if !ok || entry.IsDir() || !sidecar.RunIDRE.MatchString(id) {
			continue
		}
		if _, live := parents[id]; live {
			continue
		}
		_ = os.Remove(sidecar.Path(logDir, id))
	}
	return pruned, nil
}

// parseRetentionDuration parses a Go duration string, plus a "d" suffix
// meaning days (e.g. "180d" = 180*24h). A day count outside the duration's
// range is rejected rather than wrapped: a wrapped value can come out
// positive and set a cutoff nowhere near what was asked.
func parseRetentionDuration(s string) (time.Duration, error) {
	if before, ok := strings.CutSuffix(s, "d"); ok {
		n, err := strconv.Atoi(before)
		if err != nil {
			return 0, fmt.Errorf("not a valid day count: %s", s)
		}
		const maxDays = int(math.MaxInt64 / (24 * time.Hour))
		if n > maxDays || n < -maxDays {
			return 0, fmt.Errorf("day count out of range: %s", s)
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	return time.ParseDuration(s)
}

// cmdInvestigate implements `agenthof investigate`: it builds an
// investigate.Filter from the flags, asks investigate.Timeline to merge and
// normalize every run log under --log-dir plus --control-log into one
// timeline, then renders it as text or (with --json) the investigate/1 JSON
// contract. The exit code always comes from investigate.ExitCode — --json
// changes only the rendering, never the exit code. Every success anchor
// record carries an offline verdict under the pinned log key (--anchor-key,
// else anchor.pub beside the control ledger); the verdict is shown, never
// gated on. --anchor-key with a server is a usage error.
func cmdInvestigate(args []string, out io.Writer) int {
	fs := flag.NewFlagSet("investigate", flag.ContinueOnError)
	since := fs.String("since", "", "only events at/after this time: a duration (e.g. 1h, 30d) meaning \"ago\", or an RFC3339 timestamp")
	until := fs.String("until", "", "only events before this time: a duration (e.g. 1h, 30d) meaning \"ago\", or an RFC3339 timestamp")
	invoker := fs.String("invoker", "", "filter: exact invoker subject or verified email")
	agent := fs.String("agent", "", "filter: exact agent name")
	outcome := fs.String("outcome", "", "filter: exact outcome")
	run := fs.String("run", "", "filter: exact run id")
	configHash := fs.String("config-hash", "", "filter: exact config hash")
	jsonOut := fs.Bool("json", false, "render as the investigate/1 JSON contract instead of text")
	logDir := fs.String("log-dir", ".agenthof/runs", "run log directory")
	controlLog := fs.String("control-log", ".agenthof/control.jsonl", "control-plane ledger path")
	anchorKey := fs.String("anchor-key", "", "pin the transparency log's checkpoint key at this path (PEM, ECDSA P-256) instead of anchor.pub beside the control ledger; absent or unreadable makes every anchor unverifiable, never a usage error; local only (exit 2 with --server)")
	server := fs.String("server", "", "investigate against an agenthof serve API at this base URL (env AGENTHOF_SERVER)")
	token := fs.String("token", "", "bearer for --server (env AGENTHOF_TOKEN)")
	fs.SetOutput(out)
	if err := fs.Parse(args); err != nil {
		return 2
	}

	f := investigate.Filter{
		Invoker:    *invoker,
		Agent:      *agent,
		Outcome:    *outcome,
		Run:        *run,
		ConfigHash: *configHash,
	}
	if *since != "" {
		t, err := parseTimeBound(*since)
		if err != nil {
			_, _ = fmt.Fprintf(out, "investigate: invalid --since %q: %v\n", *since, err)
			return 2
		}
		f.Since = &t
	}
	if *until != "" {
		t, err := parseTimeBound(*until)
		if err != nil {
			_, _ = fmt.Fprintf(out, "investigate: invalid --until %q: %v\n", *until, err)
			return 2
		}
		f.Until = &t
	}

	if base := clientenv.ServerBase(*server); base != "" {
		// A pinned key is a trust input, not a path hint: --log-dir and
		// --control-log yield to the server's own answer, but silently
		// ignoring a pin the operator named would let them believe a verdict
		// they did not get.
		if *anchorKey != "" {
			_, _ = fmt.Fprintln(out, "investigate: --anchor-key is local-only; the server pins anchor.pub beside its own ledger")
			return 2
		}
		q := apiclient.InvestigateQuery{Invoker: f.Invoker, Agent: f.Agent, Outcome: f.Outcome, Run: f.Run, ConfigHash: f.ConfigHash}
		if f.Since != nil {
			q.Since = f.Since.Format(time.RFC3339)
		}
		if f.Until != nil {
			q.Until = f.Until.Format(time.RFC3339)
		}
		return investigateViaServer(base, clientenv.ServerToken(*token), q, *jsonOut, out)
	}

	res, err := investigate.Timeline(*logDir, *controlLog, f, investigateOptions(*controlLog, *anchorKey))
	if err != nil {
		_, _ = fmt.Fprintln(out, err)
		return 1
	}

	var s string
	if *jsonOut {
		s, err = investigate.RenderJSON(res, f)
		if err != nil {
			_, _ = fmt.Fprintln(out, err)
			return 1
		}
	} else {
		s = investigate.RenderText(res)
	}
	_, _ = fmt.Fprint(out, s)
	return investigate.ExitCode(res)
}

// parseTimeBound parses a --since/--until value the same way runs prune
// interprets --older-than: try a Go duration (plus the "d" suffix) first, and
// when that succeeds treat it as "this long ago" — mirroring runs prune's
// cutoff := time.Now().Add(-dur) at pruneRuns above. On failure, fall back to
// an absolute RFC3339 timestamp. Both results are normalized to UTC.
func parseTimeBound(s string) (time.Time, error) {
	if dur, err := parseRetentionDuration(s); err == nil {
		return time.Now().Add(-dur).UTC(), nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("not a valid duration or RFC3339 timestamp: %q", s)
	}
	return t.UTC(), nil
}
