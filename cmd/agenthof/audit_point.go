package main

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/agenthof/agenthof/internal/apiclient"
	"github.com/agenthof/agenthof/internal/points"
)

// pointRunOutcome is how auditPointRun ended: shown (exit code in code),
// notPoint (the id is no point run the server knows: use the plain path), or
// failed (already printed; code is the exit status).
type pointRunOutcome int

const (
	pointRunShown pointRunOutcome = iota
	pointRunNotPoint
	pointRunFailed
)

// auditPointRun reads a point run over the API as its admitted invoker and
// prints the two evidence classes. A 404 means the id is not a point run, so
// the caller falls back to the plain run audit.
func auditPointRun(base, token, runID string, out io.Writer) (pointRunOutcome, int) {
	v, err := apiclient.New(base, token, nil).ReadPointRun(context.Background(), runID)
	var retry *apiclient.RetryableError
	switch {
	case err == nil:
		renderPointRun(out, v)
		return pointRunShown, pointRunExit(v)
	case errors.Is(err, apiclient.ErrNotFound):
		return pointRunNotPoint, 0
	case errors.Is(err, apiclient.ErrForbidden):
		_, _ = fmt.Fprintln(out, "audit: this run was admitted for another invoker")
	case errors.Is(err, apiclient.ErrUnauthorized):
		_, _ = fmt.Fprintln(out, "audit: the server rejected the token; pass a current one with --token (or AGENTHOF_TOKEN)")
	case errors.As(err, &retry):
		reason := retry.Body
		if reason == "" {
			reason = fmt.Sprintf("server answered %d", retry.Code)
		}
		_, _ = fmt.Fprintf(out, "audit: %s; try again shortly\n", reason)
	default:
		_, _ = fmt.Fprintf(out, "audit: %v\n", err)
	}
	return pointRunFailed, 1
}

// pointRunExit maps the WITNESSED class to the exit codes the plain audit
// uses: broken integrity 1, gap exitGap, unterminated or in flight
// exitUnterminated, complete 0. An intact view with no recognised witnessed
// verdict fails closed as unterminated, never as success. The reported class never drives the exit code: it
// is the point's own claim, not a finding of the control plane.
func pointRunExit(v apiclient.PointRunView) int {
	if v.Witnessed.Integrity != points.IntegrityIntact {
		return 1
	}
	switch v.Witnessed.Verdict {
	case apiclient.CompletenessGap:
		return exitGap
	case apiclient.CompletenessComplete:
		return 0
	}
	return exitUnterminated
}

// renderPointRun prints the two evidence classes of a served point run, each
// under its own name. An absent reported class is shown as what it is, never
// as an error and never as a clean result.
func renderPointRun(w io.Writer, v apiclient.PointRunView) {
	p := func(format string, a ...any) { _, _ = fmt.Fprintf(w, format+"\n", a...) }
	wt := v.Witnessed
	p("run %s at point %s", v.RunID, v.Point)
	p("witnessed (recorded by the control plane):")
	p("  witness ledger: %s", wt.Integrity)
	line := fmt.Sprintf("  admitted: role %s, workflow %s", wt.Role, wt.Workflow)
	if wt.Class != "" {
		line += ", class " + wt.Class
	}
	if wt.ConfigHash != "" {
		line += ", config " + wt.ConfigHash
	}
	if wt.AdmittedAt != "" {
		line += ", at " + wt.AdmittedAt
	}
	p("%s", line)
	p("  received: %d report(s)", wt.Receipts)
	p("  refused reports: %d recorded", wt.Refusals)
	if wt.SuppressionRecorded {
		p("  further refusals were withheld (count not recorded)")
	}
	if wt.ChildRefusals > 0 {
		p("  refused child requests: %d", wt.ChildRefusals)
	}
	if wt.Verdict != "" {
		l := "  witness verdict: " + wt.Verdict
		if wt.VerdictDetail != "" {
			l += " - " + wt.VerdictDetail
		}
		p("%s", l)
	}
	if wt.Closed {
		p("  closed: point-reported status %q (not verified)", wt.TerminalStatus)
	} else {
		p("  closed: no")
	}

	rp := v.Reported
	p("reported (the point's own ledger; not verified as true):")
	switch rp.Status {
	case apiclient.PointReportedPresent:
		l := "  reported"
		if rp.State != "" {
			l += ": " + rp.State
		}
		p("%s (%d lines held)", l, rp.HeldLines)
		if rp.Integrity != "" {
			p("  reported ledger: %s", rp.Integrity)
		}
		if rp.Verdict != "" {
			l := "  reported verdict: " + rp.Verdict
			if rp.VerdictDetail != "" {
				l += " - " + rp.VerdictDetail
			}
			p("%s", l)
		}
	case apiclient.PointReportedMissing:
		p("  missing: %s", rp.Reason)
	default:
		p("  %s: the control plane has not heard from this point for the run", rp.Status)
	}
}
