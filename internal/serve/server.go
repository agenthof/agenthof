// Package serve hosts governed runs behind an authenticated HTTP API:
// every request except GET /healthz carries a bearer verified per call;
// a run executes in a goroutine under the server's own context (a client
// hanging up never cancels a run); the two ledgers are read back over the
// same API; and the installed configuration is read back for distribution
// to the execution points that enforce it. It is a control surface over
// the existing doors — no new door, no new containment claim.
package serve

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/agenthof/agenthof/internal/apiclient"
	"github.com/agenthof/agenthof/internal/engine"
	"github.com/agenthof/agenthof/internal/identity"
	"github.com/agenthof/agenthof/internal/investigate"
	"github.com/agenthof/agenthof/internal/obs"
)

// Authenticator verifies one bearer per call. identity.CachedOIDC is the
// production implementation.
type Authenticator interface {
	Authenticate(ctx context.Context, rawToken string) (identity.Invoker, error)
}

// PointAuthenticator verifies an execution point's own token — a machine
// identity with no email — against a required audience.
// identity.CachedOIDC is the production implementation.
type PointAuthenticator interface {
	VerifyWorkload(ctx context.Context, raw, audience string) (identity.Workload, error)
}

// RunHost is what serve needs from the process hosting it. Prepare
// resolves the configuration for one run — the INSTALLED snapshot beside
// the control ledger, loaded in full and validated — exactly as `agenthof
// run` does, bound to the invoker's verified token for on-behalf-of
// exchange. It is read per run, so an apply or a kill-switch flip takes
// effect on the next run with no restart. A load or validation failure
// wraps ErrConfigInvalid; nothing installed is ErrNoConfigInstalled; a
// configuration the host's control ledger does not vouch for — or that does
// not verify against the key the host pins — is a *ConfigNotVerifiedError;
// a host that could not read the configuration
// consistently because another process holds its lock returns
// ErrConfigBusy; anything else is the host's own failure.
type RunHost interface {
	Prepare(inv identity.Invoker, subjectToken string) (Prepared, error)
}

// AdmitHost is the control plane's admission authority: it decides whether an
// enrolled execution point may start a root run, and on admission opens the
// run's witness ledger.
type AdmitHost interface {
	AdmitRoot(req AdmitRootRequest) AdmitRootResult
	// AdmitChild decides an enrolled point's request to start a child of one
	// of its own admitted runs. The point's token is the only credential: the
	// invoker is the one the parent run was admitted for, never the request's.
	AdmitChild(req AdmitChildRequest) AdmitChildResult
	// ResolvePoint maps an authenticated execution-point client and a run id to
	// one of the client's own enrolled point names: the one that holds the
	// run's witness when there is one, else the client's current name (or its
	// most recent, if revoked) so a refusal is recorded against the right
	// point. runID must already
	// be validated by the caller: it becomes part of a path. Unlike admission,
	// a revoked point resolves (revoked=true): its report for a run admitted
	// before the revocation is accepted and marked. status says whether the
	// answer stands; on anything but ResolveOK the other results are unset.
	ResolvePoint(wl identity.Workload, runID string) (pointName string, revoked bool, status ResolveStatus)
}

// ResolveStatus is the outcome of resolving an execution point for a run.
type ResolveStatus int

const (
	// ResolveOK: the point resolved to a name.
	ResolveOK ResolveStatus = iota
	// ResolveUnknown: an unenrolled caller. The request is refused with a
	// fixed 401 and nothing is ledgered.
	ResolveUnknown
	// ResolveAdopted: the host's configuration is adopted, so its enrolled
	// set is not authoritative. Answered like ResolveUnknown.
	ResolveAdopted
	// ResolveBusy: the control ledger is locked; the point can retry.
	ResolveBusy
	// ResolveUnreadable: the control ledger could not be read.
	ResolveUnreadable
)

// AdmitRootRequest is one admission request, already authenticated: Invoker
// is the verified human, Point the verified client identity of the execution
// point, and StatedConfigHash the configuration hash the point says it holds.
type AdmitRootRequest struct {
	Invoker          identity.Invoker
	Point            identity.Workload
	Role, Workflow   string
	IsAsk            bool // an ask root: Role and Workflow are ignored for the fixed ask pair
	StatedConfigHash string
	Origin           *engine.Origin
	SubjectToken     string
}

// AdmitRootResult is a tagged outcome, read in order: OK, then AuthRefused,
// then Refused.
type AdmitRootResult struct {
	// OK: admitted; the run's witness record is durable and closed.
	// ConfigHash is the host's vouched hash, never the one the request stated.
	OK         bool
	RunID      string
	ConfigHash string
	PointName  string
	Binding    engine.Binding
	ExpiresAt  time.Time

	// Status is the HTTP status of either refusal below.
	Status int

	// AuthRefused: the caller is not an admissible point (unknown, revoked,
	// an invoker that is itself a point, an adopted host) or the host could
	// not decide. Logged by the caller, never ledgered.
	AuthRefused bool
	LogReason   string

	// Refused: a policy refusal, recorded as a run_refused naming the point
	// under RecordedRunID.
	Refused       bool
	Reason        string
	Kind          engine.RefusalKind
	RecordedRunID string
}

// AdmitChildRequest is one child-admission request, already authenticated by
// the point's own token. It carries no invoker, no configuration hash and no
// subject token: the host takes the invoker and the structure from the
// parent's witnessed admission.
type AdmitChildRequest struct {
	Point                    identity.Workload
	ParentRunID              string
	ChildRole, ChildWorkflow string
	Origin                   *engine.Origin
}

// AdmitChildResult is a tagged outcome, read in order: OK, then AuthRefused,
// then Refused.
type AdmitChildResult struct {
	// OK: admitted; the child's witness record is durable and closed.
	// ConfigHash is the ROOT's structure hash, propagated down the tree;
	// InstallHash is the current install that supplied the enabled-state.
	OK          bool
	ChildRunID  string
	Binding     engine.Binding
	Depth       int
	InstallHash string
	ConfigHash  string
	ExpiresAt   time.Time

	// Refused: a policy refusal. RecordedOnParent: it was written to the
	// parent's witness as a child_refused; a refusal past the per-parent bound
	// is answered but not recorded, so this can be false. Reason is a fixed
	// string.
	Refused          bool
	Reason           string
	RecordedOnParent bool

	// AuthRefused: the caller is not an admissible point, the parent is not
	// one of its admitted runs, or the host could not decide. Logged by the
	// caller, never ledgered.
	AuthRefused bool
	LogReason   string

	// Status is the HTTP status of either refusal.
	Status int
}

// Prepared is one run's resolved config and dependencies.
type Prepared interface {
	// Admit is the pre-run gate: the host's own checks (an on-behalf-of
	// workflow needs a verified token) and then engine.Admit. It returns
	// the reason to record and false on refusal, with the refusal's kind
	// from the decision that produced the reason: RefuseConfigState (a
	// disabled agent) answers 422, anything else 403.
	Admit(role, workflow string, inv identity.Invoker) (reason string, kind engine.RefusalKind, ok bool)
	// ConfigHash is the vouched hash of the installed snapshot this Prepared
	// resolved: the same snapshot Admit runs against.
	ConfigHash() string
	// AdmitAsk is the ask-only gate that runs after Admit succeeds for the
	// ask door: checks that apply to the orchestrator an ask executes but not
	// to a plain run of the ask workflow.
	AdmitAsk(inv identity.Invoker) (reason string, kind engine.RefusalKind, ok bool)
	// Run executes the run under runID with origin stamped, blocking until
	// it is over. ctx is the run's context: cancel it to cancel the run.
	Run(ctx context.Context, runID, role, workflow, input string, inv identity.Invoker, origin *engine.Origin) (engine.Result, error)
	// RunAsk runs the ask orchestration (classify, then dispatch the pick)
	// under runID with origin stamped, blocking until it is over. A pick that
	// needs consent is decided by pause. ctx is the run's context.
	RunAsk(ctx context.Context, runID, prompt string, inv identity.Invoker, origin *engine.Origin, pause AskPause) (engine.Result, error)
}

// AskPause is the seam a consent-gated ask pick waits on. Pause blocks until
// the request is resolved (a resume, a timeout or a cancel) and returns the
// decision; mode is the ledger's decision mode and approver is set only when
// an identity actually decided (a resume, or the invoker cancelling the paused run). It carries primitives only so the host's
// orchestration does not depend on serve's run bookkeeping.
type AskPause interface {
	// Answered records the digest of the answer the picked leaf produced; it
	// is never called for a run that routed nowhere or whose leaf did not answer.
	Answered(runID, sha string)
	Pause(ctx context.Context, runID, requestID, subject, reason string) (granted bool, mode string, approver *identity.Invoker)
}

// servePause is the real AskPause: it parks the run on the table's arbiter
// and waits for a resume, the timeout or a cancel — whichever the arbiter
// accepts first. Every resolver resolves the request under the table lock
// through resolveLocked (resume, timer and context cancel via
// resolvePending; the invoker's paused-cancel via cancelRun; finish drains a
// waiter still parked at teardown separately), so a resume
// racing the timer (or a cancel) can never resolve one request twice:
// a loser reads the winner's decision off the buffered channel instead of
// inventing its own.
type servePause struct {
	runs       *runTable
	timeout    time.Duration
	maxPending int
	logger     *slog.Logger
}

func (sp servePause) Answered(runID, sha string) { sp.runs.setAnswer(runID, sha) }

func (sp servePause) Pause(ctx context.Context, runID, requestID, subject, reason string) (bool, string, *identity.Invoker) {
	p := &pendingApproval{requestID: requestID, subject: subject, reason: reason, resolve: make(chan decision, 1)}
	if !sp.runs.pause(runID, p, sp.maxPending) {
		sp.logger.Warn("approval not paused; recorded as denied", "run", runID, "subject", subject)
		return false, ModeNoConsent, nil
	}
	sp.logger.Info("run paused for approval", "run", runID, "subject", subject)
	timer := time.NewTimer(sp.timeout)
	defer timer.Stop()
	select {
	case d := <-p.resolve:
		return d.granted, d.mode, d.approver
	case <-timer.C:
		if sp.runs.resolvePending(runID, requestID, decision{mode: ModeTimeout}) {
			return false, ModeTimeout, nil
		}
	case <-ctx.Done():
		if sp.runs.resolvePending(runID, requestID, decision{mode: ModeCancelled}) {
			return false, ModeCancelled, nil
		}
	}
	// Lost the claim: another resolver (a resume, or the run finishing) won
	// and its decision is on the buffered channel.
	d := <-p.resolve
	return d.granted, d.mode, d.approver
}

// ConfigHost is what serve needs to apply, and to read for distribution, a
// configuration: the same apply the CLI runs, over the control root this
// process serves, serialized by the host against every other writer (its
// store-level writer lock); and the same read the CLI's local pull runs.
// Apply returns an outcome, never an error: every failure is a recorded (or
// deliberately unrecorded) outcome with an HTTP status of its own. via is
// the request channel's account of itself (origin), which the host records
// on the control event.
type ConfigHost interface {
	Apply(inv identity.Invoker, files map[string][]byte, pre apiclient.Precondition, via *engine.Origin) apiclient.ApplyResult
	// Pull reads the installed configuration for distribution: authorized
	// against the installed roles (pull, or apply, which includes it),
	// verified over the bytes returned, with the control ledger's account
	// of the install and, when the host signs, the operator's signature
	// over it. An outcome, never an error, and never recorded.
	Pull(inv identity.Invoker) PullResult
	// Grant is the two-phase registry grant/revoke over the installed
	// configuration. verb is "grant" or "revoke". With accept and ifMatch both
	// empty it is a dry-run disclosure that installs nothing (only a governance
	// refusal is recorded, in either phase); with
	// both set (accept = the disclosed digest, ifMatch = the disclosed
	// installed hash) it commits through the one apply path. An outcome, never
	// an error.
	Grant(inv identity.Invoker, verb string, req apiclient.GrantRequest, accept, ifMatch string, via *engine.Origin) apiclient.GrantResult
}

// PullResult is the host's answer to Pull; Status is one of the Pull*
// constants and the handler maps it to an HTTP status and a fixed body.
// Snapshot is set only on PullOK.
type PullResult struct {
	Status   string
	Snapshot apiclient.ConfigSnapshot
}

// Pull statuses.
const (
	PullOK               = "pulled"
	PullNothingInstalled = "nothing_installed"
	PullRefused          = "refused"
	PullStoreUnusable    = "store_unusable"
	PullNotBundleable    = "not_bundleable"
	PullLedgerDamaged    = "ledger_damaged"
	PullBusy             = "busy"
	PullNotRecorded      = "not_recorded"
	PullNotSigned        = "not_signed"
	PullAdopted          = "adopted"
)

// ErrConfigInvalid marks a Prepare failure that is the configuration's:
// the run is refused (recorded, 422) with "configuration invalid: <first
// error>", the same text the CLI ledgers.
var ErrConfigInvalid = errors.New("configuration invalid")

// ErrNoConfigInstalled marks a Prepare that found nothing installed under
// the control root: the run is refused (recorded, 422) with the fixed
// reason "no configuration installed", the same text the CLI ledgers.
var ErrNoConfigInstalled = errors.New("no configuration installed")

// ConfigNotVerifiedError marks a Prepare failure that is the installed
// configuration's operator signature, judged against the key this host pins:
// the run is refused (recorded, 422) with Reason in the ledger — the same
// text the CLI ledgers — and Headline, the reason without its detail, in the
// body, as the CLI prints it. serve carries the two strings; it does not know
// the host's kinds.
type ConfigNotVerifiedError struct{ Headline, Reason string }

func (e *ConfigNotVerifiedError) Error() string { return e.Reason }

// ErrConfigBusy marks a Prepare that could not read the installed
// configuration consistently because another process holds its lock: the
// run is not a refusal and not recorded — 503 with Retry-After, as a busy
// pull or an apply's 409.
var ErrConfigBusy = errors.New("installed configuration is busy; retry")

// Config is everything a Server needs. MaxConcurrentRuns is required —
// there is no unbounded default.
type Config struct {
	Auth Authenticator
	// PointAuth verifies an execution point's token on an admission
	// request. Unset (or with PointAudience empty) the point/admission leg
	// is unavailable and refuses by construction.
	PointAuth PointAuthenticator
	// PointAudience is the audience a point token must carry. Unset (or with
	// PointAuth nil) the point/admission leg is unavailable.
	PointAudience string
	// Admit decides an execution point's admission request. Unset, the
	// admission leg is unavailable.
	Admit AdmitHost
	Host  RunHost
	// Config applies configurations; required, like Host.
	Config     ConfigHost
	LogDir     string
	ControlLog string
	// ArtifactDir is the artifact store GET /v1/runs/{id}/answer reads an
	// ask's answer body from — the same store the run's leaf wrote it to.
	// Empty disables the read (500: not configured).
	ArtifactDir string
	// Investigate is what GET /v1/investigate may use beyond the two
	// ledgers: the pinned log key and the verify-side backend for the
	// anchor verdicts. Resolved per request. The zero value is a complete,
	// unpinned, offline reader.
	Investigate investigate.Options
	// MaxConcurrentRuns caps runs in flight; a POST beyond it answers 429.
	MaxConcurrentRuns int
	// ServerHost is the host:port the server answers on, recorded as
	// Origin.ServerHost on every run it starts.
	ServerHost string
	Logger     *slog.Logger
	// ApprovalTimeout bounds how long a paused ask waits for a decision
	// before it is recorded as denied (mode "timeout"); zero means
	// DefaultApprovalTimeout. Stated limit: the default assumes the
	// invoker's token lifetime exceeds it — the token's own expiry is not
	// yet plumbed into the pause (reserved).
	ApprovalTimeout time.Duration
	// MaxPendingPerInvoker caps how many paused runs one invoker may hold at
	// once; a request beyond it is a recorded denial with no pause. Zero
	// means DefaultMaxPendingPerInvoker. A paused run keeps its
	// MaxConcurrentRuns slot for up to ApprovalTimeout, so this cap bounds
	// the slots one invoker can park only when it is below MaxConcurrentRuns.
	MaxPendingPerInvoker int
	// FollowPoll is how often a followed run-event stream (?follow=1) looks
	// for new records; zero means DefaultFollowPoll.
	FollowPoll time.Duration
	// FollowMaxIdle ends a followed stream of a run this process does not
	// host once its ledger has not grown for this long; zero means
	// DefaultFollowMaxIdle. It never applies to a run this process hosts
	// (a paused ask can sit silent past it). The default is well above
	// DefaultApprovalTimeout; New does not enforce a relation.
	FollowMaxIdle time.Duration
	// MaxFollowConns caps followed streams (?follow=1) in flight; a follow
	// beyond it answers 429 with Retry-After and no stream. It is a SEPARATE
	// pool from MaxConcurrentRuns — a follow is a read and must never consume a
	// run slot, so a flood of readers cannot starve the governed write path.
	// Zero means DefaultMaxFollowConns.
	MaxFollowConns int
	// FollowWriteTimeout bounds one followed-stream frame write: a client that
	// stalls past it errors the write, which stops the stream and returns the
	// goroutine rather than wedging it on a dead socket. Zero means
	// DefaultFollowWriteTimeout.
	FollowWriteTimeout time.Duration
	// FollowHeartbeat is how often a followed stream emits an SSE comment while
	// the run is silent, so a paused ask (silent up to ApprovalTimeout) keeps
	// the connection and its proxies alive. Zero means DefaultFollowHeartbeat.
	FollowHeartbeat time.Duration
	// FollowFileWait bounds how long a followed stream of a run this process
	// hosts waits for the run's ledger to appear before it is served — the run
	// is registered in the table before its log is created, so a just-started
	// run must not 404. Zero means DefaultFollowFileWait.
	FollowFileWait time.Duration
}

// Defaults for the pause bounds in Config.
const (
	DefaultApprovalTimeout      = 5 * time.Minute
	DefaultMaxPendingPerInvoker = 4
	DefaultFollowPoll           = 200 * time.Millisecond
	DefaultFollowMaxIdle        = 10 * time.Minute
	DefaultMaxFollowConns       = 128
	DefaultFollowWriteTimeout   = 10 * time.Second
	DefaultFollowHeartbeat      = 20 * time.Second
	DefaultFollowFileWait       = 2 * time.Second
)

// Server is the API over one log directory and one control ledger.
type Server struct {
	cfg    Config
	logger *slog.Logger
	// base is the context every run derives from — never a request's.
	base   context.Context
	cancel context.CancelFunc
	runs   *runTable
	slots  chan struct{}
	// followSlots caps followed streams in flight, SEPARATE from slots: a
	// follow is a read and must never consume a run slot.
	followSlots chan struct{}
	mux         *http.ServeMux

	// lifecycle orders reserve() against Shutdown: a run either starts
	// before the drain (and is cancelled with the rest) or sees it.
	lifecycle sync.RWMutex
	draining  bool
	wg        sync.WaitGroup

	// applyMu admits one API apply at a time: a second is answered 409 at
	// once instead of parking a handler goroutine on the host's writer lock
	// for its timeout. It covers only this process; the host's lock covers
	// every writer.
	applyMu sync.Mutex
}

// New validates cfg and builds the server; call Handler to serve it.
func New(cfg Config) (*Server, error) {
	if cfg.Auth == nil || cfg.Host == nil || cfg.Config == nil {
		return nil, errors.New("serve: Auth, Host and Config are required")
	}
	if cfg.LogDir == "" {
		return nil, errors.New("serve: LogDir is required")
	}
	if cfg.MaxConcurrentRuns <= 0 {
		return nil, errors.New("serve: MaxConcurrentRuns must be positive; there is no unbounded default")
	}
	if cfg.ApprovalTimeout < 0 || cfg.MaxPendingPerInvoker < 0 {
		return nil, errors.New("serve: ApprovalTimeout and MaxPendingPerInvoker must not be negative (zero means the default)")
	}
	if cfg.FollowPoll < 0 || cfg.FollowMaxIdle < 0 {
		return nil, errors.New("serve: FollowPoll and FollowMaxIdle must not be negative (zero means the default)")
	}
	if cfg.MaxFollowConns < 0 {
		return nil, errors.New("serve: MaxFollowConns must not be negative (zero means the default)")
	}
	if cfg.FollowWriteTimeout < 0 || cfg.FollowHeartbeat < 0 || cfg.FollowFileWait < 0 {
		return nil, errors.New("serve: FollowWriteTimeout, FollowHeartbeat and FollowFileWait must not be negative (zero means the default)")
	}
	if cfg.FollowPoll == 0 {
		cfg.FollowPoll = DefaultFollowPoll
	}
	if cfg.FollowMaxIdle == 0 {
		cfg.FollowMaxIdle = DefaultFollowMaxIdle
	}
	if cfg.MaxFollowConns == 0 {
		cfg.MaxFollowConns = DefaultMaxFollowConns
	}
	if cfg.FollowWriteTimeout == 0 {
		cfg.FollowWriteTimeout = DefaultFollowWriteTimeout
	}
	if cfg.FollowHeartbeat == 0 {
		cfg.FollowHeartbeat = DefaultFollowHeartbeat
	}
	if cfg.FollowFileWait == 0 {
		cfg.FollowFileWait = DefaultFollowFileWait
	}
	if cfg.ApprovalTimeout == 0 {
		cfg.ApprovalTimeout = DefaultApprovalTimeout
	}
	if cfg.MaxPendingPerInvoker == 0 {
		cfg.MaxPendingPerInvoker = DefaultMaxPendingPerInvoker
	}
	base, cancel := context.WithCancel(context.Background())
	s := &Server{
		cfg: cfg, logger: obs.OrDiscard(cfg.Logger), base: base, cancel: cancel,
		runs: newRunTable(), slots: make(chan struct{}, cfg.MaxConcurrentRuns),
		followSlots: make(chan struct{}, cfg.MaxFollowConns), mux: http.NewServeMux(),
	}
	s.routes()
	return s, nil
}

func (s *Server) routes() {
	s.mux.HandleFunc("GET /healthz", s.healthz)
	s.mux.HandleFunc("POST /v1/runs", s.authed(s.startRun))
	s.mux.HandleFunc("POST /v1/ask", s.authed(s.startAsk))
	s.mux.HandleFunc("GET /v1/runs", s.authed(s.listRuns))
	s.mux.HandleFunc("GET /v1/runs/{id}", s.authed(s.getRun))
	s.mux.HandleFunc("GET /v1/runs/{id}/events", s.authed(s.getEvents))
	s.mux.HandleFunc("GET /v1/runs/{id}/audit", s.authed(s.getAudit))
	s.mux.HandleFunc("GET /v1/runs/{id}/receipt", s.authed(s.getReceipt))
	s.mux.HandleFunc("GET /v1/runs/{id}/answer", s.authed(s.getAnswer))
	s.mux.HandleFunc("POST /v1/runs/{id}/cancel", s.authed(s.cancelRun))
	s.mux.HandleFunc("POST /v1/runs/{id}/resume", s.authed(s.resumeRun))
	s.mux.HandleFunc("GET /v1/investigate", s.authed(s.investigate))
	s.mux.HandleFunc("POST /v1/config/apply", s.authed(s.applyConfig))
	s.mux.HandleFunc("POST /v1/config/grant", s.authed(s.grantConfig("grant")))
	s.mux.HandleFunc("POST /v1/config/revoke", s.authed(s.grantConfig("revoke")))
	s.mux.HandleFunc("GET /v1/config", s.authed(s.getConfig))
	s.mux.HandleFunc("GET /v1/config/hash", s.authed(s.getConfigHash))
	if s.cfg.Admit != nil {
		s.mux.HandleFunc("POST /v1/admit", s.authed(s.admitRoot))
		// The child door is point-only: the point's own token is the whole
		// credential, so it is registered without the invoker bearer gate.
		s.mux.HandleFunc("POST /v1/admit/child", s.admitChild)
		// A point run is readable by the invoker it was admitted for only.
		s.mux.HandleFunc("GET /v1/points/runs/{id}", s.authed(s.getPointRun))
		// The ingest doors are point-only like the child door: the point's own
		// token is the whole credential, and a point reaches only its own runs.
		s.mux.HandleFunc("POST /v1/points/runs/{id}/report", s.reportPointRun)
		s.mux.HandleFunc("GET /v1/points/runs/{id}/cursor", s.pointRunCursor)
	}
}

// Handler is the server's HTTP handler.
func (s *Server) Handler() http.Handler { return s.mux }

// healthz is the one unauthenticated route: liveness, and nothing else —
// no version, no counts, no paths.
func (s *Server) healthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(w, "ok\n")
}

// admit registers one unit of work with the WaitGroup, or says the server
// is draining. The returned release is safe to call once from any path.
// Shutdown waits for every admitted unit — a run, or an apply, whose
// install-then-record window the drain deadline must not cut.
func (s *Server) admit() (release func(), ok bool) {
	s.lifecycle.RLock()
	defer s.lifecycle.RUnlock()
	if s.draining {
		return nil, false
	}
	s.wg.Add(1)
	var once sync.Once
	return func() { once.Do(s.wg.Done) }, true
}

// reserve is admit plus a run slot: 503 while draining, 429 when every slot
// is held. The returned release gives both back; it is safe to call once
// from whichever path ends the run — a failed POST or the finished
// goroutine.
func (s *Server) reserve() (release func(), code int) {
	done, ok := s.admit()
	if !ok {
		return nil, http.StatusServiceUnavailable
	}
	select {
	case s.slots <- struct{}{}:
	default:
		done()
		return nil, http.StatusTooManyRequests
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			<-s.slots
			done()
		})
	}, 0
}

// Shutdown stops accepting new work (POST /v1/runs and POST /v1/config/apply
// answer 503), keeps serving reads, cancels every in-flight run, and waits
// for every admitted unit of work — runs and applies — until ctx ends.
// A deadline shorter than the step timeout can return while a step is
// still finishing; the caller decides what that is worth.
func (s *Server) Shutdown(ctx context.Context) error {
	s.lifecycle.Lock()
	s.draining = true
	s.lifecycle.Unlock()
	s.cancel()
	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("serve: shutdown deadline passed with work still in flight: %w", ctx.Err())
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
