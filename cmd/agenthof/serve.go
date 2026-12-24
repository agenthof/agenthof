package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/agenthof/agenthof/internal/artifact"
	"github.com/agenthof/agenthof/internal/broker"
	"github.com/agenthof/agenthof/internal/config"
	"github.com/agenthof/agenthof/internal/engine"
	"github.com/agenthof/agenthof/internal/identity"
	"github.com/agenthof/agenthof/internal/obs"
	"github.com/agenthof/agenthof/internal/refspawn"
	"github.com/agenthof/agenthof/internal/rungateway"
	"github.com/agenthof/agenthof/internal/serve"
)

// cmdServe runs the control-plane API: governed runs over HTTP, every
// call authenticated with the invoker's OIDC token, both ledgers readable
// back, and the installed configuration pullable by the execution points
// it governs. ctx ending (SIGINT/SIGTERM from dispatch) starts a graceful
// shutdown: new runs and applies are refused, in-flight runs are cancelled
// and waited for — applies are waited for — up to --shutdown-timeout, then
// the listener closes.
func cmdServe(ctx context.Context, args []string, out, stderr io.Writer) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	addr := fs.String("addr", "127.0.0.1:8080", "listen address; a non-loopback address needs --allow-non-loopback")
	allowNonLoopback := fs.Bool("allow-non-loopback", false, "serve a non-loopback address (put TLS in front; see docs/reference/serve.md)")
	allowAPIBootstrap := fs.Bool("allow-api-bootstrap", false, "permit POST /v1/config/apply while nothing is installed (the first authenticated caller then owns the configuration); off, such an apply is a recorded refusal — bootstrap locally instead")
	addrFile := fs.String("addr-file", "", "after binding, write the actual host:port to this file (for a :0 port)")
	fs.String("config", "./config", "accepted for compatibility; runs execute the installed configuration beside --control-log")
	logDir := fs.String("log-dir", ".agenthof/runs", "run log directory")
	artifactDir := fs.String("artifact-dir", ".agenthof/artifacts", "artifact store directory")
	controlLog := fs.String("control-log", ".agenthof/control.jsonl", "control-plane ledger path; the installed configuration is read from installed/ beside it, per run, and the ledger itself for audit's config-join and investigate")
	maxRuns := fs.Int("max-concurrent-runs", 8, "runs in flight at once; further POST /v1/runs answer 429")
	shutdownTimeout := fs.Duration("shutdown-timeout", 0, "how long a graceful shutdown waits for in-flight runs (default: the config's step timeout)")
	logLevel := fs.String("log-level", "", "operational log level: debug|info|warn|error (default info; env "+envLogLevel+")")
	logFormat := fs.String("log-format", "", "operational log format: text|json (default text; env "+envLogFormat+")")
	fs.SetOutput(out)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	level, format, err := resolveLogConfig(*logLevel, *logFormat, os.Getenv)
	if err != nil {
		_, _ = fmt.Fprintf(out, "serve: %v\n", err)
		return 2
	}
	logger := obs.New(stderr, level, format)

	// The control root's integrity posture, read once at startup. Unlike an
	// unusable or unvouched install (warned about below and fixable live by
	// an apply), a posture this build cannot honour has no live fix: a
	// server that started at the floor on such a root would write every API
	// apply unanchored for its whole life. So it is a hard refusal, exit 2,
	// like an unset AGENTHOF_OIDC_ISSUER. A change to the file takes effect
	// on restart. The readers do not load it, so audit keeps working.
	if _, err := loadIntegrity(*controlLog); err != nil {
		_, _ = fmt.Fprintf(out, "serve: %v\n", err)
		return 2
	}

	issuer := os.Getenv("AGENTHOF_OIDC_ISSUER")
	if issuer == "" {
		_, _ = fmt.Fprintln(out, "serve: AGENTHOF_OIDC_ISSUER must be set — serve authenticates every call with OIDC")
		return 2
	}
	if !*allowNonLoopback && !loopbackAddr(*addr) {
		_, _ = fmt.Fprintf(out, "serve: --addr %q is not loopback; pass --allow-non-loopback to serve it (and put TLS in front)\n", *addr)
		return 2
	}
	if *maxRuns <= 0 {
		_, _ = fmt.Fprintln(out, "serve: --max-concurrent-runs must be positive")
		return 2
	}
	if *shutdownTimeout == 0 {
		// The installed configuration is resolved per run; it is read once
		// here only for the step timeout the shutdown deadline should cover.
		// With nothing usable installed the zero GatewayConfig's default
		// applies, and serve says so once — it starts either way, because
		// apply is a separate command and every run is refused until one
		// lands. The read vouches the install against the control ledger (and,
		// with a key pinned beside it, verifies the signature too —
		// verifyOnly: it writes no floor) and warns once when it cannot;
		// serve starts either way, since every run vouches for itself in
		// Prepare. The timeout is read once: a later apply with
		// a longer step_timeout does not move this deadline
		// (--shutdown-timeout does).
		cfg, _, _, installed, errs, unverified := resolveRunConfig(*controlLog, "", verifyOnly)
		switch {
		case len(errs) > 0:
			logger.Warn("installed configuration unusable; every run will be refused until apply", "store", installedStore(*controlLog), "err", errs[0].Error())
			cfg = config.Config{}
		case unverified != nil && unverified.Transient():
			// Another process holds the lock at this instant: not a verdict,
			// say nothing (as signingStartupWarning says nothing on a busy
			// ledger). Every run verifies for itself.
		case unverified != nil:
			// The reason carries its own remedy where one exists; the
			// startup line adds none. cfg loaded fine: its step timeout is
			// the right deadline — startup executes nothing under it. The
			// kind is the honest discriminator: not-on-record names no key;
			// a pin (or a pin fault — that fault IS the verdict) takes the
			// pinned line; anything else unpinned is a lock or ledger fault.
			pinned, _, pinErr := pinnedKeyPath(*controlLog, "")
			switch {
			case unverified.Kind == verifyNotOnRecord:
				logger.Warn("installed configuration is not on record in the control ledger; every run will be refused until it is",
					"store", installedStore(*controlLog), "reason", unverified.Error())
			case pinned || pinErr != nil:
				logger.Warn("installed configuration does not verify against the pinned key; every run will be refused until it does",
					"store", installedStore(*controlLog), "reason", unverified.Error(), "pinned_key", verifyPubPath(*controlLog))
			default:
				logger.Warn("installed configuration cannot be vouched for; every run will be refused until the cause is fixed",
					"store", installedStore(*controlLog), "reason", unverified.Error())
			}
		case !installed:
			logger.Warn("no configuration installed; every run will be refused until apply", "store", installedStore(*controlLog))
		default:
			// Installed and usable: say once whether the pull will serve it
			// signed. No reconcile, no signing — audit verify control and
			// config sign are the operator's tools.
			if msg := signingStartupWarning(*controlLog); msg != "" {
				logger.Warn(msg, "store", installedStore(*controlLog))
			}
		}
		*shutdownTimeout = cfg.Gateway.EffectiveStepTimeout()
	}
	clientID := os.Getenv("AGENTHOF_OIDC_CLIENT_ID")
	if clientID == "" {
		clientID = "agenthof"
	}
	// The provider cache outlives every request and the shutdown itself:
	// reads keep being served while runs drain. An explicit client with a
	// timeout is required: nil falls back to http.DefaultClient, which has
	// none, so a black-holed issuer would park discovery — and every call
	// waiting on it — forever, and the base context deliberately does not
	// end with the shutdown.
	auth := identity.NewCachedOIDC(context.Background(), identity.OIDC{IssuerURL: issuer, ClientID: clientID,
		Audience: os.Getenv("AGENTHOF_OIDC_AUDIENCE"), HTTP: &http.Client{Timeout: 30 * time.Second}})

	if pa := os.Getenv("AGENTHOF_POINT_AUDIENCE"); pa != "" && pa == os.Getenv("AGENTHOF_OIDC_AUDIENCE") {
		_, _ = fmt.Fprintln(out, "serve: AGENTHOF_POINT_AUDIENCE must differ from AGENTHOF_OIDC_AUDIENCE: a shared audience lets an invoker token verify as a point")
		return 1
	}

	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		_, _ = fmt.Fprintf(out, "serve: %v\n", err)
		return 1
	}
	host := &runHost{controlLog: *controlLog, logDir: *logDir, artifactDir: *artifactDir, logger: logger, broker: newBroker(subjectTokenTypeFromEnv(os.Getenv))}
	cfgHost := &configHost{controlLog: *controlLog, allowBootstrap: *allowAPIBootstrap, logger: logger}
	srv, err := serve.New(serve.Config{
		Auth: auth, Host: host, Config: cfgHost, LogDir: *logDir, ArtifactDir: *artifactDir, ControlLog: *controlLog,
		Investigate: investigateOptions(*controlLog, ""),
		// PointAudience is DISTINCT from AGENTHOF_OIDC_AUDIENCE on purpose: a
		// person's invoker token must never verify as an execution point.
		PointAuth: auth, PointAudience: os.Getenv("AGENTHOF_POINT_AUDIENCE"), Admit: &admitHost{host: host},
		MaxConcurrentRuns: *maxRuns, ServerHost: ln.Addr().String(), Logger: logger,
	})
	if err != nil {
		_ = ln.Close()
		_, _ = fmt.Fprintf(out, "serve: %v\n", err)
		return 1
	}
	if *addrFile != "" {
		if err := os.WriteFile(*addrFile, []byte(ln.Addr().String()+"\n"), 0o600); err != nil {
			_ = ln.Close()
			_, _ = fmt.Fprintf(out, "serve: %v\n", err)
			return 1
		}
	}
	_, _ = fmt.Fprintf(out, "serving on %s\n", ln.Addr())
	logger.Info("serve started", "addr", ln.Addr().String(), "max_concurrent_runs", *maxRuns, "shutdown_timeout", shutdownTimeout.String())

	// ReadTimeout bounds the whole request read, not just headers: a slot is
	// reserved before the body is read, so without it an authenticated caller
	// could hold every slot by trickling (or never sending) a body — with no
	// ledger trace. The body is <= 1 MiB, so 30s is generous. IdleTimeout
	// reaps idle keep-alive connections.
	hs := &http.Server{
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	served := make(chan error, 1)
	go func() { served <- hs.Serve(ln) }()
	select {
	case <-ctx.Done():
		// The first signal cancelled ctx and begins the drain (up to
		// --shutdown-timeout). Restore the default disposition so a second
		// Ctrl-C / SIGTERM terminates immediately instead of being swallowed.
		signal.Reset(os.Interrupt, syscall.SIGTERM)
	case err := <-served:
		_, _ = fmt.Fprintf(out, "serve: %v\n", err)
		return 1
	}
	logger.Info("shutting down", "timeout", shutdownTimeout.String())
	sctx, cancel := context.WithTimeout(context.Background(), *shutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(sctx); err != nil {
		// A run cut off mid-step may have left its ledger without a final
		// event; the status view reports it as incomplete — honestly.
		logger.Warn("in-flight runs or applies did not finish before the deadline", "err", err)
	}
	if err := hs.Shutdown(sctx); err != nil && !errors.Is(err, context.DeadlineExceeded) {
		logger.Warn("listener shutdown", "err", err)
	}
	return 0
}

// loopbackAddr reports whether addr names a loopback host. The default
// bind is loopback; anything else is an explicit choice, because serve
// speaks plain HTTP and the operator owns TLS.
func loopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	return loopbackHost(host)
}

// runHost is serve.RunHost over this process: the control root (whose
// installed snapshot every run executes), the ledger and artifact
// locations, one broker for the process, and the supervisor the config
// names. Prepare is `cmdRun`'s config sequence — resolveRunConfig, then the
// supervisor — bound to one invoker's token, resolved per run so an apply
// or a kill-switch flip takes effect on the next run with no restart.
// Every Prepare vouches the install against the control ledger, pinned or
// not (the execution read: the pointer must be the last recorded install;
// with a key pinned, the signature and the floor on top, a pass advancing
// verify.floor); a verdict is a recorded 422; a held lock is the unrecorded
// 503.
type runHost struct {
	controlLog, logDir, artifactDir string
	logger                          *slog.Logger
	broker                          broker.Broker
}

func (h *runHost) Prepare(_ identity.Invoker, subjectToken string) (serve.Prepared, error) {
	cfg, reg, hash, installed, errs, unverified := resolveRunConfig(h.controlLog, "", verifyAndAdvance)
	// The reasons built here are recorded in the run ledger and re-served by
	// the status view: they name files relative to the roots serve works under.
	roots := runRoots(h.controlLog, "", h.logDir, h.artifactDir, "")
	if len(errs) > 0 {
		// Before the installed flag, as in cmdRun: a damaged install is
		// "configuration invalid", never "nothing installed".
		// The operator's log keeps the full cause; the recorded reason names
		// files relative to the roots only.
		h.logger.Warn("installed configuration invalid", "err", errs[0])
		return nil, fmt.Errorf("%w: %s", serve.ErrConfigInvalid, roots.recordedReason(errs[0]))
	}
	if unverified != nil {
		// Before the installed flag too: busy carries installed=false. serve
		// stays taxonomy-agnostic — two strings, or the busy sentinel.
		if unverified.Transient() {
			return nil, serve.ErrConfigBusy
		}
		h.logger.Warn("installed configuration not verified", "err", unverified.Error())
		return nil, &serve.ConfigNotVerifiedError{Headline: unverified.Headline(), Reason: roots.scrub(unverified)}
	}
	if !installed {
		return nil, serve.ErrNoConfigInstalled
	}
	var sup refspawn.Provisioner
	if ep := cfg.Gateway.SpawnSupervisor; ep != "" {
		client, err := refspawn.New(ep, h.logger)
		if err != nil {
			return nil, err
		}
		sup = client
	}
	return preparedRun{deps: newRunDeps(cfg, reg, h.broker, h.logger, h.logDir, h.artifactDir, hash, subjectToken, sup)}, nil
}

// preparedRun is one run's deps. Admit is cmdRun's gate in cmdRun's order:
// the on-behalf-of check, then the engine's registry gate.
type preparedRun struct{ deps *runDeps }

func (p preparedRun) Admit(role, workflow string, inv identity.Invoker) (string, engine.RefusalKind, bool) {
	if reason, refused := preRunRefusal(p.deps.cfg, p.deps.reg, workflow, inv); refused {
		return reason, engine.RefuseAuthorization, false
	}
	if reason, kind, ok := engine.AdmitKind(p.deps.reg, role, workflow, inv); !ok {
		return reason, kind, false
	}
	// A served run is always a root run, so a spawn-only agent is refused
	// here, synchronously, like every other policy refusal.
	if reason, refused := engine.RefuseSpawnOnlyRoot(p.deps.reg, workflow); refused {
		return reason, engine.RefuseAuthorization, false
	}
	return "", engine.RefuseAuthorization, true
}

// ConfigHash is the vouched hash of the snapshot this run resolved, the one
// Admit runs against.
func (p preparedRun) ConfigHash() string { return p.deps.configHash }

// AdmitAsk is the ask-only synchronous gate that follows Admit: the
// orchestrator executes, and it is resolved by name rather than named by a
// step of the ask workflow, so Admit does not see it. A plain run of the ask
// workflow never executes the orchestrator and is not subject to this.
func (p preparedRun) AdmitAsk(identity.Invoker) (string, engine.RefusalKind, bool) {
	if orch, ok := p.deps.reg.Agent(orchestratorAgent); ok {
		if reason, refused := refuseDisabledOrchestrator(orch); refused {
			return reason, engine.RefuseConfigState, false
		}
	}
	return "", engine.RefuseAuthorization, true
}

func (p preparedRun) Run(ctx context.Context, runID, role, workflow, input string, inv identity.Invoker, origin *engine.Origin) (engine.Result, error) {
	// deps is this run's alone (one Prepare per POST), so setting the
	// origin here reaches every child the run spawns through options().
	p.deps.origin = origin
	opts := p.deps.options(nil)
	opts.RunID = runID
	return engine.Run(ctx, p.deps.reg, role, workflow, input, inv, p.deps.executor(), opts)
}

// RunAsk is `agenthof ask`'s orchestration over this process: the same
// assembly cmdAsk builds, bound to the request's run id, origin and invoker,
// with consent decided by pause instead of a terminal. The ask run writes its
// own ledger (workflow_started through workflow_finished); its Result carries
// no output sha — an ask's step_succeeded has none, as summarizeOnDisk reads
// it. Admit has already passed the orchestrator's own gate.
func (p preparedRun) RunAsk(ctx context.Context, runID, prompt string, inv identity.Invoker, origin *engine.Origin, pause serve.AskPause) (engine.Result, error) {
	d := p.deps
	orch, ok := d.reg.Agent(orchestratorAgent)
	if !ok {
		return engine.Result{RunID: runID, Status: "failed"}, fmt.Errorf("the installed configuration has no %q agent", orchestratorAgent)
	}
	menu := projectMenu(orch, d.reg)
	if len(menu) == 0 {
		return engine.Result{RunID: runID, Status: "failed"}, fmt.Errorf("the %q agent's may_spawn lists no workflow to route to", orchestratorAgent)
	}
	store, err := artifact.NewStore(d.artifactDir)
	if err != nil {
		return engine.Result{RunID: runID, Status: "failed"}, err
	}
	// deps is this run's alone (one Prepare per POST): the origin set here
	// reaches every leaf the orchestrator spawns through options().
	d.origin = origin
	bind := engine.Binding{Invoker: inv, Role: orchestratorRole, Workflow: askWorkflow, RunID: runID}
	log, err := engine.OpenLog(d.logDir, runID)
	if err != nil {
		return engine.Result{RunID: runID, Status: "failed"}, err
	}
	defer func() { _ = log.Close() }()
	gw := rungateway.New(d.cfg.Gateway, ".", d.broker, d.logger, d.subjectToken).WithSpawner(d)
	var served servedLeaf
	// runAsk's reason and exit code are dropped on purpose: its finish step
	// writes the reason on workflow_finished (the ledger serve's finishReason
	// reads back) and the code is the CLI's exit status. The one path where a
	// reason never reaches the ledger is a ledger write failure, which serve
	// reports as the fixed "run error".
	status, _, _ := runAsk(ctx, askAssembly{
		reg: d.reg, gw: gw, orch: orch, configHash: d.configHash, store: store, log: log, bind: bind,
		prompt: prompt, resolver: servePauseResolver{runID: runID, pause: pause}, origin: origin,
		menu: menu, admitted: admittedMenu(d.reg, menu, inv),
		out: io.Discard, msg: logWriter{logger: d.logger, runID: runID}, in: strings.NewReader(""),
		logger: d.logger, served: &served,
	})
	announceAnswer(pause, runID, status, served)
	return engine.Result{RunID: runID, Status: status}, nil
}

// announceAnswer tells the pause seam which artifact is the run's answer, so
// the answer endpoint can serve it. Only a run that succeeded with a leaf that
// answered has one; a denied, no-match or failed run announces nothing.
func announceAnswer(pause serve.AskPause, runID, status string, served servedLeaf) {
	if status == "succeeded" && served.answerSHA != "" {
		pause.Answered(runID, served.answerSHA)
	}
}

// logWriter routes an ask run's progress and failure lines (classification and
// spawn errors) to the run's logger, so a served run's failures are
// observable server-side instead of dropped.
type logWriter struct {
	logger *slog.Logger
	runID  string
}

func (w logWriter) Write(b []byte) (int, error) {
	if line := strings.TrimSpace(string(b)); line != "" {
		w.logger.Info("ask", "run", w.runID, "line", line)
	}
	return len(b), nil
}

// servePauseResolver decides a consent request by handing it to the run's
// pause seam, which blocks until the request is resolved.
type servePauseResolver struct {
	runID string
	pause serve.AskPause
}

func (r servePauseResolver) resolve(ctx context.Context, req approvalRequest, requestID string) resolution {
	granted, mode, approver := r.pause.Pause(ctx, r.runID, requestID, req.Subject, req.Reason)
	return resolution{Granted: granted, Mode: mode, Approver: approver, RequestID: requestID}
}
