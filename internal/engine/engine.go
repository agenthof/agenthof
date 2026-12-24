package engine

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/agenthof/agenthof/internal/artifact"
	"github.com/agenthof/agenthof/internal/config"
	"github.com/agenthof/agenthof/internal/identity"
	"github.com/agenthof/agenthof/internal/obs"
	"github.com/agenthof/agenthof/internal/registry"
)

type StepResult struct {
	Artifact string
	Success  bool
	Reason   string
	// Class and Cause are operator-only detail behind a failed step: they go
	// to the log and NEVER to the ledger, which carries only Reason. Class
	// is a stable error class; Cause, when set, must be a host-side error
	// (a *net.OpError naming the host's own socket), never text a peer
	// supplied and never a URL.
	Class string
	Cause error
}

type StepExecutor interface {
	Execute(ctx context.Context, binding Binding, agent config.AgentDef, input string, artifacts map[string]string) (StepResult, error)
}

// Result is what Run reports back: the run's id and final status, plus — on
// a succeeded run — the sha256 and capped preview of the last step's
// artifact, exactly what that step's step_succeeded event carries. The
// artifact body itself never travels here (Article III); it lives in the
// artifact store under OutputSHA.
type Result struct {
	RunID         string
	Status        string // succeeded | failed | refused | cancelled
	OutputSHA     string
	OutputPreview string
}

type Options struct {
	LogDir      string
	StepTimeout time.Duration
	ArtifactDir string
	ConfigHash  string
	// NewGateway returns the gateway for this run. The engine calls it once,
	// before the step loop, and reuses that instance across the run's steps.
	// Nil means this run has no gateway. A fresh return value per call keeps
	// one run from closing or overwriting another's listener.
	NewGateway func() ToolProxy
	// Logger receives operational diagnostics for this run — never audit
	// events, which go to the run ledger under LogDir. Nil means discard.
	Logger *slog.Logger
	// Parent, when set, links this run under a spawning parent: the run's
	// binding carries Parent.RunID as ParentRunID and Parent.Depth+1 as
	// Depth, and the invoker is expected to be the parent's, unchanged. Nil
	// means a root run.
	Parent *Binding
	// RunID, when set, is the id this run records under instead of a fresh
	// one. A caller that must name resources for the run before it starts
	// — a Spawner provisioning a child's compartments — mints it with
	// NewRunID and passes it here. Empty means mint one.
	RunID string
	// Origin, when set, is the request channel the run arrived on (an API
	// call). Run sanitizes it and stamps it on workflow_started and
	// run_refused only. Nil — every CLI run — leaves those events exactly
	// as before. A spawned child inherits its root's Origin through the
	// caller's options.
	Origin *Origin
	// Point, when set, names the enrolled execution point whose admission
	// request RecordRefused is recording a refusal for; it is stamped on that
	// run_refused only. Empty — every other caller — writes no point key.
	Point string
}

const defaultMaxBounces = 2

// reasonArtifactStoreWriteFailed is the fixed step_failed reason for a step
// whose agent reported success but whose artifact the store could not keep:
// storage failed, not the agent, and the step still gets its terminal
// (precedent: "tool proxy start failed" for a step whose agent never ran).
const reasonArtifactStoreWriteFailed = "artifact store write failed"

// reasonSpawnOnlyRoot is the fixed refusal for a root run of a workflow whose
// step names a spawn-only (enrolled) agent. Such an agent has no endpoint and
// is contained only as a spawned child, so a root run is refused outright.
const reasonSpawnOnlyRoot = "agent %q is spawn-only and may run only as a spawned child"

func Run(ctx context.Context, reg *registry.Registry, role, workflow, input string,
	inv identity.Invoker, exec StepExecutor, opts Options) (Result, error) {

	if opts.LogDir == "" {
		opts.LogDir = ".agenthof/runs"
	}
	if opts.StepTimeout == 0 {
		opts.StepTimeout = 5 * time.Minute
	}
	if opts.ArtifactDir == "" {
		opts.ArtifactDir = ".agenthof/artifacts"
	}
	opts.Origin = opts.Origin.Sanitized()
	runID := opts.RunID
	if runID == "" {
		runID = NewRunID()
	}
	bind := Binding{Invoker: inv, Role: role, Workflow: workflow, RunID: runID}.linkedTo(opts.Parent)
	logger := obs.OrDiscard(opts.Logger).With("run", runID, "role", role, "workflow", workflow)
	failed := func(err error) (Result, error) { return Result{RunID: runID, Status: "failed"}, err }
	log, err := OpenLog(opts.LogDir, runID)
	if err != nil {
		logger.Error("run ledger open failed", "err", err)
		return failed(err)
	}
	defer func() { _ = log.Close() }()
	store, err := artifact.NewStore(opts.ArtifactDir)
	if err != nil {
		logger.Error("artifact store open failed", "err", err)
		return failed(err)
	}
	now := func() time.Time { return time.Now().UTC() }
	var logErr error
	emit := func(e Event) {
		if logErr != nil {
			return
		}
		e.Time = now()
		e.Binding = bind
		logErr = log.Append(e)
	}
	// finishStep is the ONE place a step terminal is emitted. It picks the
	// type from ok and stamps doorCalls, so every step_succeeded and
	// step_failed carries door_calls — a step whose gateway never served
	// passes a literal 0 and never reads the gateway (a failed Start never
	// reaches the counter's reset, so a read there would return the
	// previous step's count). Both terminals ride the fail-closed emit.
	finishStep := func(ok bool, e Event, doorCalls int) {
		e.Type = "step_failed"
		if ok {
			e.Type = "step_succeeded"
		}
		e.DoorCalls = &doorCalls
		emit(e)
	}
	// ledgerFailed is the one exit for a failed ledger append: a local
	// filesystem error, so its text (a path, never a secret) may be logged.
	ledgerFailed := func() (Result, error) {
		logger.Error("ledger write failed", "err", logErr)
		return failed(fmt.Errorf("%w: %w", ErrLedgerWrite, logErr))
	}

	refuse := func(reason string) (Result, error) {
		refusalErr := fmt.Errorf("%s", reason)
		logger.Warn("run refused", "reason", reason)
		emit(Event{Type: "run_refused", Reason: reason, Origin: opts.Origin})
		if logErr != nil {
			logger.Error("ledger write failed", "err", logErr)
			return Result{RunID: runID, Status: "refused"}, errors.Join(refusalErr, fmt.Errorf("%w: %w", ErrLedgerWrite, logErr))
		}
		return Result{RunID: runID, Status: "refused"}, refusalErr
	}
	if reason, ok := Admit(reg, role, workflow, inv); !ok {
		return refuse(reason)
	}
	wf, _ := reg.Workflow(workflow) // Admit just confirmed it exists
	// Spawn re-enters Run with opts.Parent set, so this gate is on Parent, not
	// in Admit (which also admits children): a spawn-only agent may run only
	// as a spawned child, never as a root run.
	if opts.Parent == nil {
		if reason, refused := RefuseSpawnOnlyRoot(reg, workflow); refused {
			return refuse(reason)
		}
	}

	emit(Event{Type: "workflow_started", ConfigHash: opts.ConfigHash, Origin: opts.Origin, DoorAccounting: DoorAccountingAdmission})
	logger.Debug("run started", "steps", len(wf.Steps))
	var gw ToolProxy
	if opts.NewGateway != nil {
		gw = opts.NewGateway()
	}
	artifacts := map[string]string{}
	bounces := map[string]int{}
	// lastSHA/lastPreview track the most recent succeeded step's artifact;
	// on a succeeded run that is the final artifact Result reports.
	var lastSHA, lastPreview string
	i := 0
	for i < len(wf.Steps) {
		if logErr != nil {
			return ledgerFailed()
		}
		// A run whose context is already over — a spawned child whose parent
		// step was cancelled or timed out, or any caller that gave up — stops
		// here rather than starting the next step: without this, a cancelled
		// child would still walk its fail-back graph, each step paying the
		// gateway's connect timeouts before failing. The exit is bounded to
		// roughly one Start, not instant: the loop only checks between steps.
		if err := ctx.Err(); err != nil {
			logger.Warn("run cancelled", "class", "context")
			emit(Event{Type: "workflow_finished", Status: "cancelled", Reason: "run cancelled"})
			if logErr != nil {
				return ledgerFailed()
			}
			return Result{RunID: runID, Status: "cancelled"}, nil
		}
		step := wf.Steps[i]
		agent, _ := reg.Agent(step.Agent)
		execTier := agent.EffectiveExecution()
		// Defensive invariant: Admit refuses a workflow with any disabled step
		// agent before the loop starts, on the same reg, so a disabled agent
		// cannot reach here through Run. Should one ever arrive, fail the
		// workflow outright before step_started and before gw.Start (which
		// mints a token and makes credentialed upstream connects) — never run
		// it, and never bounce it to a prior step. The terminal pair mirrors
		// the configuration-error branch below. Because this is before
		// step_started, a step_failed it emits has no matching step_started;
		// a step_failed without a preceding step_started is a completeness gap —
		// acceptable only because this branch is unreachable given Admit.
		if reason, disabled := disabledStepReason(workflow, agent); disabled {
			logger.Error("disabled step agent reached the step loop", "step", step.Name, "agent", agent.Name)
			finishStep(false, Event{Step: step.Name, Agent: agent.Name, Reason: reason, Execution: execTier}, 0)
			emit(Event{Type: "workflow_finished", Status: "failed", Reason: reason})
			if logErr != nil {
				return ledgerFailed()
			}
			return failed(nil)
		}
		emit(Event{Type: "step_started", Step: step.Name, Agent: agent.Name, Execution: execTier, DeclaredGrounding: declaredGroundingToken(agent.Grounding)})
		logger.Debug("step started", "step", step.Name, "agent", agent.Name, "execution", execTier)

		stepCtx, cancel := context.WithTimeout(ctx, opts.StepTimeout)
		// Every fronted step gets the per-run listener. It serves whichever
		// doors this agent uses — tools, exec, the model proxy, or spawn — and
		// a listener with no traffic is cheap. The agent receives the proxy
		// URL and run token and ignores the doors it does not call.
		fronted := gw != nil && agent.EffectiveExecution() == "fronted"
		if fronted {
			// appendEvent writes door events on the same serialized ledger
			// writer but must NOT touch the engine-goroutine logErr var.
			appendEvent := func(e Event) {
				e.Time = now()
				e.Binding = bind
				_ = log.Append(e)
			}
			url, token, perr := gw.Start(stepCtx, bind, agent, appendEvent)
			if perr != nil {
				cancel()
				// perr is transport-derived (upstream connect / listen) and can
				// wrap a *url.Error carrying the resource URL, query string and
				// any injected credential included. The gateway already logged
				// the resource id and error class; the ledger reason stays a
				// fixed string so no URL or secret reaches an event (Article
				// III), mirroring the model door's fixed failure reason.
				logger.Error("tool proxy start failed", "step", step.Name, "agent", agent.Name)
				finishStep(false, Event{Step: step.Name, Agent: agent.Name, Reason: "tool proxy start failed", Execution: execTier}, 0)
				emit(Event{Type: "workflow_finished", Status: "failed", Reason: "tool proxy start failed"})
				if logErr != nil {
					return ledgerFailed()
				}
				return failed(nil)
			}
			stepCtx = WithProxyCoordinates(stepCtx, url, token)
		}
		res, execErr := exec.Execute(stepCtx, bind, agent, input, artifacts)
		cancel()
		doorCalls := 0
		if fronted {
			doorCalls = gw.Stop()
		}
		if execErr != nil {
			// Contract: a StepExecutor's error text is recorded raw, so an
			// executor must return path-free text (the in-tree AdapterExecutor
			// and childExecutor do; one that names host paths would leak them).
			if errors.Is(execErr, ErrStepConfig) {
				// Configuration errors can't be fixed by retrying: fail the
				// workflow outright instead of bouncing back to a prior step.
				logger.Error("step configuration error", "step", step.Name, "agent", agent.Name)
				finishStep(false, Event{Step: step.Name, Agent: agent.Name, Reason: execErr.Error(), Execution: execTier}, doorCalls)
				emit(Event{Type: "workflow_finished", Status: "failed", Reason: execErr.Error()})
				if logErr != nil {
					return ledgerFailed()
				}
				return failed(nil)
			}
			res = StepResult{Success: false, Reason: execErr.Error()}
		}

		if res.Success {
			preview, sha := "", ""
			if res.Artifact != "" {
				var perr error
				sha, preview, perr = store.Put(res.Artifact)
				if perr != nil {
					storeErr := fmt.Errorf("artifact store: %w", perr)
					logger.Error("artifact store write failed", "step", step.Name, "err", perr)
					finishStep(false, Event{Step: step.Name, Agent: agent.Name, Reason: reasonArtifactStoreWriteFailed, Execution: execTier}, doorCalls)
					emit(Event{Type: "workflow_finished", Status: "failed", Reason: reasonArtifactStoreWriteFailed})
					if logErr != nil {
						logger.Error("ledger write failed", "err", logErr)
						return failed(errors.Join(storeErr, fmt.Errorf("%w: %w", ErrLedgerWrite, logErr)))
					}
					return failed(storeErr)
				}
			}
			if agent.Output != "" {
				artifacts[agent.Output] = res.Artifact
			}
			lastSHA, lastPreview = sha, preview
			finishStep(true, Event{Step: step.Name, Agent: agent.Name, Artifact: preview, ArtifactSHA: sha, Execution: execTier}, doorCalls)
			logger.Debug("step succeeded", "step", step.Name, "agent", agent.Name)
			i++
			continue
		}
		// failure: resolve the fail-back target. The executor's reason goes
		// to the ledger (it may quote an adapter response); the log gets only
		// the class and, when the executor supplies one, a host-side cause.
		stepLog := []any{"step", step.Name, "agent", agent.Name}
		if res.Class != "" {
			stepLog = append(stepLog, "class", res.Class)
		}
		if res.Cause != nil {
			stepLog = append(stepLog, "cause", res.Cause)
		}
		logger.Warn("step failed", stepLog...)
		finishStep(false, Event{Step: step.Name, Agent: agent.Name, Reason: res.Reason, Execution: execTier}, doorCalls)
		// A step that failed because the RUN was cancelled is not a step to
		// bounce from: the run is over, and its honest outcome is cancelled,
		// not failed-with-a-transport-error. The discriminator is the run's
		// own context, never stepCtx — a StepTimeout expires stepCtx while
		// the run is live, and that stays a genuine fail-back below.
		if ctx.Err() != nil {
			logger.Warn("run cancelled", "class", "context", "step", step.Name)
			emit(Event{Type: "workflow_finished", Status: "cancelled", Reason: "run cancelled"})
			if logErr != nil {
				return ledgerFailed()
			}
			return Result{RunID: runID, Status: "cancelled"}, nil
		}
		target := step.OnFailure
		if target == "" && i > 0 {
			target = wf.Steps[i-1].Name
		}
		cap := step.MaxBounces
		if cap == 0 {
			cap = defaultMaxBounces
		}
		bounces[step.Name]++
		if target == "" || bounces[step.Name] > cap {
			reason := res.Reason
			why := "no fail-back target"
			if target != "" {
				reason = fmt.Sprintf("step %q exhausted its %d bounce(s): %s", step.Name, cap, res.Reason)
				why = "bounces exhausted"
			}
			logger.Warn("run failed", "step", step.Name, "reason", why)
			emit(Event{Type: "workflow_finished", Status: "failed", Reason: reason})
			if logErr != nil {
				return ledgerFailed()
			}
			return failed(nil)
		}
		logger.Warn("step bounced back", "step", step.Name, "target", target, "bounce", bounces[step.Name], "cap", cap)
		emit(Event{Type: "bounced_back", Step: step.Name, Status: target, Reason: res.Reason})
		for j, s := range wf.Steps {
			if s.Name == target {
				i = j
				break
			}
		}
		continue
	}
	emit(Event{Type: "workflow_finished", Status: "succeeded"})
	if logErr != nil {
		return ledgerFailed()
	}
	logger.Debug("run finished", "status", "succeeded")
	return Result{RunID: runID, Status: "succeeded", OutputSHA: lastSHA, OutputPreview: lastPreview}, nil
}
