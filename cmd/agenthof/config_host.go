package main

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"

	"github.com/agenthof/agenthof/internal/apiclient"
	"github.com/agenthof/agenthof/internal/config"
	"github.com/agenthof/agenthof/internal/control"
	"github.com/agenthof/agenthof/internal/engine"
	"github.com/agenthof/agenthof/internal/identity"
	"github.com/agenthof/agenthof/internal/origin"
	"github.com/agenthof/agenthof/internal/serve"
)

// configHost is serve.ConfigHost over this process's control root: the
// one apply (applyConfig), fed a bundle, with the server's bootstrap
// choice and the request's origin. The CLI's printed lines go to
// io.Discard; the outcome becomes the wire result.
type configHost struct {
	controlLog     string
	allowBootstrap bool
	logger         *slog.Logger
}

func (h *configHost) Apply(inv identity.Invoker, files map[string][]byte, pre apiclient.Precondition, via *engine.Origin) apiclient.ApplyResult {
	return applyResult(h.runApply(applyRequest{
		ControlLog:     h.controlLog,
		Invoker:        inv,
		Source:         bundleSource(files),
		Precondition:   &applyPrecondition{ExpectInstalled: pre.ExpectInstalled, ExpectNone: pre.ExpectNone},
		AllowBootstrap: h.allowBootstrap,
		Origin:         via,
	}))
}

// runApply is the one apply on the API path, shared by Apply and Grant: the
// CLI's printed lines go to io.Discard, and the causes a client must never see
// are logged here, where the operator who has the host reads them.
func (h *configHost) runApply(req applyRequest) applyOutcome {
	out := applyConfig(req, io.Discard)
	if out.Cause != nil {
		// The full cause, for the operator who has the host: the recorded reason
		// and the wire carry less. The API proposer shapes some of its text, so it
		// is cleaned as the recorded reason is.
		h.logger.Error("apply failed", "err", origin.Clean(out.Cause.Error()), "config_hash", out.ConfigHash)
	}
	if out.Kind == applyRejected && len(out.Errors) > 0 {
		// A load error can name the staging copy by its absolute path. The
		// operator's log keeps the full error; the wire list (read by Apply and
		// Grant alike) names files relative to the control root.
		roots := rootsFor(h.controlLog, "", "", "").with(out.Staging)
		scrubbed := make([]error, len(out.Errors))
		for i, e := range out.Errors {
			h.logger.Warn("apply rejected", "err", origin.Clean(e.Error()))
			scrubbed[i] = errors.New(roots.scrub(e))
		}
		out.Errors = scrubbed
	}
	if len(out.KillSwitchReverts) > 0 {
		// The client renders the full warning from the wire field; the host logs
		// that it happened, for the operator reading the server's own log. The
		// message states only what the diff proves — a kill-switch flip being
		// overwritten looks exactly like a declared enabled change.
		agents := make([]string, len(out.KillSwitchReverts))
		for i, c := range out.KillSwitchReverts {
			agents[i] = c.Agent
		}
		h.logger.Warn("apply overwrote the installed enabled-state of agents (kill-switch flip overwritten, or a declared enabled change)", "agents", agents, "config_hash", out.ConfigHash)
	}
	if len(out.PausedWorkflows) > 0 {
		// The client renders the advisory from the wire field; the host logs that
		// it happened, for the operator reading the server's own log — a
		// server-side apply that installs a disabled-but-referenced config is not
		// silent for older clients.
		wfs := make([]string, len(out.PausedWorkflows))
		for i, p := range out.PausedWorkflows {
			wfs[i] = p.Workflow
		}
		h.logger.Warn("apply installed a configuration whose workflows reference a disabled agent; those workflows are paused until it is enabled", "workflows", wfs, "config_hash", out.ConfigHash)
	}
	if out.Kind == applyLedgerDamaged {
		h.logger.Error("control ledger damaged; run: agenthof audit repair control --control-log " + h.controlLog)
	}
	if out.Kind == applyRotationIncomplete {
		h.logger.Error("control ledger rotation incomplete; run: agenthof audit seal --control-log " + h.controlLog)
	}
	if out.Kind == applyInstalledNotSigned {
		// The cause can name paths: logged here for the operator, never returned.
		h.logger.Warn(msgInstalledNotSigned+"; "+signRemedy(h.controlLog, out.SignCause), "config_hash", out.ConfigHash, "err", out.SignCause)
	}
	if out.Kind == applyInstalledCompanionFailed {
		h.logger.Error(msgInstalledCompanionNotRecorded, "config_hash", out.ConfigHash, "err", out.CompanionCause)
		if out.SignCause != nil {
			h.logger.Warn(msgInstalledNotSigned+"; "+signRemedy(h.controlLog, out.SignCause), "config_hash", out.ConfigHash, "err", out.SignCause)
		}
	}
	return out
}

// applyResult maps an applyOutcome to the wire shape, carrying the signing
// key id on an installed result. The 500 bodies are
// fixed strings (the recorded reason can name store paths); the 422 lines
// are cleaned the way their recorded reason is.
func applyResult(o applyOutcome) apiclient.ApplyResult {
	res := apiclient.ApplyResult{ConfigHash: o.ConfigHash, Agents: o.Agents, Workflows: o.Workflows, Roles: o.Roles}
	// The kill-switch advisory rides along on every installed-class outcome;
	// it is only ever set there, so the non-installed cases below that rebuild
	// res wholesale correctly drop an already-empty field.
	for _, c := range o.KillSwitchReverts {
		res.KillSwitchReverts = append(res.KillSwitchReverts, apiclient.ApplyEnabledChange{Agent: c.Agent, InstalledEnabled: c.WasEnabled, SourceEnabled: c.NowEnabled})
	}
	// The paused-workflows advisory rides along the same way: only ever set on
	// an installed-class outcome, so the non-installed cases below that rebuild
	// res wholesale correctly drop an already-empty field.
	for _, p := range o.PausedWorkflows {
		res.PausedWorkflows = append(res.PausedWorkflows, apiclient.ApplyPausedWorkflow{Workflow: p.Workflow, DisabledAgents: p.DisabledAgents})
	}
	if o.Head.Count > 0 {
		res.Head = &apiclient.Head{Hash: o.Head.Hash, Count: o.Head.Count}
	}
	if o.Reason != nil {
		res.Reason = o.Reason.Message
		if o.Reason.Code == control.CodeNotOnRecord {
			// The recorded message names two hashes; the wire carries a fixed body.
			res.Reason = apiclient.ReasonNotOnRecord
		}
	}
	switch o.Kind {
	case applyInstalled:
		res.Status = apiclient.ApplyInstalled
		res.Bootstrap = !o.Installed
		res.KeyID = o.KeyID
	case applyLedgerDamaged:
		res.Status = apiclient.ApplyLedgerDamaged
		res.Reason = apiclient.ReasonLedgerDamaged
	case applyBusy:
		res = apiclient.ApplyResult{Status: apiclient.ApplyBusy}
	case applyRotationIncomplete:
		res.Status = apiclient.ApplyRotationIncomplete
		res.Reason = apiclient.ReasonRotationIncomplete
	case applyRefused:
		res.Status = apiclient.ApplyRefused
	case applyAdopted:
		// A rejection the client can read: the code names the refusal, since
		// Errors (what a rejected apply otherwise prints) is empty here.
		res.Status = apiclient.ApplyRejected
		res.ReasonCode = control.CodeConfigAdopted
	case applyPreconditionFailed:
		res = apiclient.ApplyResult{Status: apiclient.ApplyPreconditionFailed, CurrentHash: o.CurrentHash}
	case applyRejected:
		res.Status = apiclient.ApplyRejected
		for _, e := range o.Errors {
			res.Errors = append(res.Errors, origin.Clean(e.Error()))
		}
	case applyError:
		res.Status = apiclient.ApplyError
		res.Reason = apiclient.ReasonStoreUnusable
	case applyAppendFailed:
		res = apiclient.ApplyResult{Status: apiclient.ApplyError, Reason: apiclient.ReasonNotRecorded}
	case applyInstalledNotRecorded:
		res.Status = apiclient.ApplyInstalledNotRecorded
	case applyInstalledNotSigned:
		res.Status = apiclient.ApplyInstalledNotSigned
	case applyInstalledCompanionFailed:
		// Only a door that sets a Companion can reach this (Grant, which maps
		// it itself); on the apply wire it is a recorded-install the record
		// of which is incomplete: the not-recorded status, never an empty one.
		res.Status = apiclient.ApplyInstalledNotRecorded
	}
	return res
}

// Pull is serve.ConfigHost's read: the one pull (pullConfig) on the API
// path, authorized against the installed roles. The cause of a store, ledger
// or bundle failure can name store paths, so it is logged here, where the
// operator who has the host reads it, and never returned to a client — the
// same rule applyResult applies to a 500. A not-signed verdict is logged at
// Warn with the config sign remedy, or at Info with none when the read
// merely raced an install.
func (h *configHost) Pull(inv identity.Invoker) serve.PullResult {
	out := pullConfig(pullRequest{ControlLog: h.controlLog, Authorize: true, Invoker: inv})
	status := pullStatus(out.Kind)
	switch out.Kind {
	case pullStoreUnusable:
		// Every store-unusable cause (malformed pointer, roles unreadable,
		// snapshot gone, bytes that do not hash as the pointer) is the
		// rm-current hatch; config vouch refuses those states, so it is not
		// named here.
		h.logger.Error("config pull failed", "status", status, "err", fmt.Sprintf("%v; remove %s and re-apply", out.Err, filepath.Join(installedStore(h.controlLog), config.InstalledPointer)))
	case pullNotBundleable:
		h.logger.Error("config pull failed", "status", status, "err", out.Err)
	case pullNotRecorded:
		h.logger.Info("config pull not on record; if the install is legitimate, run: agenthof config vouch --control-log "+h.controlLog, "status", status)
	case pullLedgerDamaged:
		h.logger.Error("config pull failed", "status", status, "err", out.Err)
		h.logger.Error("control ledger damaged; run: agenthof audit repair control --control-log " + h.controlLog)
	case pullAdopted:
		h.logger.Info("config pull refused: the installed configuration is adopted", "status", status)
	case pullNotSigned:
		if errors.Is(out.Err, errSignatureNewer) {
			// This read raced an install; a retry gets 200. No remedy — a
			// config sign hint here would be false.
			h.logger.Info("config pull not signed", "status", status, "err", out.Err)
		} else {
			h.logger.Warn("config pull not signed; run: agenthof config sign --control-log "+h.controlLog, "status", status, "err", out.Err)
		}
	}
	return serve.PullResult{Status: status, Snapshot: out.Snapshot}
}

// pullStatus maps a pull outcome to its wire status. An unknown kind falls
// through to store_unusable, the fail-closed answer.
func pullStatus(k pullKind) string {
	switch k {
	case pulled:
		return serve.PullOK
	case pullNothingInstalled:
		return serve.PullNothingInstalled
	case pullRefused:
		return serve.PullRefused
	case pullNotBundleable:
		return serve.PullNotBundleable
	case pullLedgerDamaged:
		return serve.PullLedgerDamaged
	case pullBusy:
		return serve.PullBusy
	case pullNotRecorded:
		return serve.PullNotRecorded
	case pullNotSigned:
		return serve.PullNotSigned
	case pullAdopted:
		return serve.PullAdopted
	}
	return serve.PullStoreUnusable
}
