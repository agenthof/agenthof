package points

import (
	"fmt"
	"io"
)

// Render prints the two evidence classes, each under its own name. The
// witnessed class is the control plane's own record; the reported class is
// the point's word, shown with what was and was not accepted. A short or
// cut-off reported ledger reads "incomplete (reported)", a point not heard
// from reads "silent", and neither is ever called tampered; only a chain that
// fails to verify or a held ledger that contradicts a receipt is.
func (r Result) Render(w io.Writer) {
	p := func(format string, a ...any) { _, _ = fmt.Fprintf(w, format+"\n", a...) }
	p("report for run %s at point %s", r.RunID, r.Point)

	wt := r.Witnessed
	a := wt.Admission
	p("witnessed (recorded by the control plane):")
	if wt.Integrity != IntegrityIntact {
		p("  witness ledger: %s", wt.Integrity)
	}
	if a.Kind == KindRunAdmitted {
		inv := a.Binding.Invoker.Display()
		p("  admitted: invoker %s, role %s, workflow %s, point %s, config %s", inv, a.Binding.Role, a.Binding.Workflow, a.Point, a.ConfigHash)
		if a.Binding.ParentRunID != "" {
			p("  child of %s at depth %d", a.Binding.ParentRunID, a.Binding.Depth)
		}
		for _, rc := range wt.Receipts {
			extra := ""
			if rc.Late {
				extra += " late"
			}
			if rc.AfterRevocation {
				extra += " after-revocation"
			}
			p("  received: through line %d, head %s%s", rc.ThroughIndex, rc.HeadAfter, extra)
		}
		if len(wt.Receipts) == 0 {
			p("  received: nothing")
		}
		p("  refused reports: %d recorded", wt.Refusals)
		if wt.SuppressionRecorded {
			p("  further refusals were withheld (count not recorded)")
		}
		if wt.ChildRefusals > 0 {
			p("  refused child requests: %d", wt.ChildRefusals)
		}
		if wt.Verdict != "" {
			line := "  witness verdict: " + wt.Verdict
			if wt.VerdictDetail != "" {
				line += " - " + wt.VerdictDetail
			}
			p("%s", line)
		}
		if wt.Closed {
			p("  closed: through line %d, head %s, point-reported status %q (not verified)", wt.FinalIndex, wt.FinalHead, wt.TerminalStatus)
		} else {
			p("  closed: no")
		}
	}

	rp := r.Reported
	p("reported (the point's own ledger; not verified as true):")
	switch rp.State {
	case StateSilent:
		p("  silent: the control plane has not heard from this point for the run")
	case StateMissing:
		p("  missing: %s", rp.Reason)
	case StateIncomplete:
		if rp.HeldLines < rp.ReceivedThrough {
			p("  incomplete (reported): %d lines accepted", len(rp.Events))
		} else {
			p("  incomplete (reported): %d lines accepted, no terminal event yet", len(rp.Events))
		}
	case StateFinished:
		p("  finished (reported): %d lines accepted through workflow_finished", len(rp.Events))
	case StateRefusedRun:
		p("  run refused (reported): the point reported exactly one run_refused")
	case StateRefused:
		p("  refused at line %d: %s", rp.Line, rp.Reason)
		p("  %d lines before it were accepted", len(rp.Events))
	case StateFork:
		p("  fork: %s", rp.Reason)
	case StateBroken:
		p("  broken: %s (line %d)", rp.Reason, rp.Line)
	default:
		p("  not judged: the witness ledger did not verify")
	}
	if rp.Present && rp.Integrity == IntegrityTorn {
		p("  torn: the held ledger ends mid-line; bytes after the accepted lines did not verify")
	}
	if rp.Present && rp.Completeness != "" {
		line := "  completeness (reported): " + rp.Completeness
		if rp.CompletenessDetail != "" {
			line += " - " + rp.CompletenessDetail
		}
		p("%s", line)
	}
	for _, n := range rp.Notes {
		p("  note: %s", n)
	}
	p("neither class is collapsed: witnessed shows what the control plane admitted and received; reported shows what the point said.")
}

// Failed reports whether the result shows evidence of wrong rather than
// absent or partial: a refused line, a fork, or a broken chain on either side.
func (r Result) Failed() bool {
	switch r.Reported.State {
	case StateRefused, StateFork, StateBroken, StateMissing:
		return true
	}
	return r.Witnessed.Integrity == IntegrityBroken
}
