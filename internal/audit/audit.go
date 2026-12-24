package audit

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/agenthof/agenthof/internal/completeness"
	"github.com/agenthof/agenthof/internal/engine"
	"github.com/agenthof/agenthof/internal/ledger"
	"github.com/agenthof/agenthof/internal/origin"
)

// integrityLine renders the "ledger integrity: ..." line shared by both the
// normal and the no-decodable-events render paths. verr is nil for a clean
// ledger, or the typed ledger error (*ledger.TornError /
// *ledger.ChainBrokenError) describing where verification stopped. head is
// the verified prefix's Head — Count is used rather than len(events) so the
// count stays correct even when Render is invoked with a nil/short events
// slice (e.g. an open/IO failure path with no decoded events at all).
func integrityLine(head ledger.Head, verr error) string {
	if verr == nil {
		return fmt.Sprintf("ledger integrity: verified (%d events)\n", head.Count)
	}
	if broken, ok := errors.AsType[*ledger.ChainBrokenError](verr); ok {
		return fmt.Sprintf("ledger integrity: BROKEN at event %d\n", broken.Line-1)
	}
	// A torn ledger has no repair hint here: that hint only makes sense for
	// the control ledger (E2), which can be regenerated; a run's event log
	// has no such recovery path, so the banner just names the failure.
	if _, ok := errors.AsType[*ledger.TornError](verr); ok {
		return "ledger integrity: TORN — last record incomplete\n"
	}
	return "ledger integrity: BROKEN at event 0\n"
}

// Render renders the given events (the valid prefix of a run's ledger) as
// a human-readable audit trail. head and verr are ReadLog's second and
// third return values. comp is the run's own completeness report
// (completeness.Check, or the zero Report when verr != nil — completeness
// is not judged on a torn or broken chain and prints no line).
//
// anchorLine is the run's anchor state, already rendered by the caller
// (sidecar.Lines): it is written right after the completeness line, and ""
// prints nothing. A caller passes it only for a chain that verified — a torn
// or broken one is judged on nothing else — so the no-events-with-an-error
// path below drops it.
//
// A torn/broken ledger can leave zero decodable events (e.g. the ledger
// crashed right after its very first, now-incomplete, write) — that must
// still surface the integrity failure rather than being mistaken for a
// genuinely empty run, so the verr check runs before the empty-events
// short-circuit.
func Render(events []engine.Event, head ledger.Head, verr error, comp completeness.Report, anchorLine string) string {
	if len(events) == 0 {
		if verr != nil {
			return integrityLine(head, verr)
		}
		return "no events for this run\n" + comp.Line() + anchorLine
	}
	b := events[0].Binding
	status := "incomplete"
	for _, e := range events {
		if e.Type == "workflow_finished" {
			status = e.Status
		}
		if e.Type == "run_refused" {
			status = "refused"
		}
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "run %s — %s (role %s)\n", b.RunID, b.Workflow, b.Role)
	fmt.Fprintf(&sb, "invoked by %s (%s, issuer %s)\n", b.Invoker.Display(), b.Invoker.Method, b.Invoker.Issuer)
	fmt.Fprintf(&sb, "status: %s\n", status)
	sb.WriteString(refusalHeadline(events))
	sb.WriteString(integrityLine(head, verr))
	sb.WriteString(comp.Line())
	sb.WriteString(anchorLine)
	fmt.Fprint(&sb, "\n")
	for _, e := range events {
		t := e.Time.UTC().Format("15:04:05")
		switch e.Type {
		case "workflow_started":
			fmt.Fprintf(&sb, "  %s  workflow started\n", t)
		case "step_started":
			fmt.Fprintf(&sb, "  %s  step %s (agent %s) started\n", t, e.Step, e.Agent)
		case "step_succeeded":
			sha := e.ArtifactSHA
			if sha == "" {
				sha = "-"
			} else if len(sha) > 8 {
				sha = sha[:8]
			}
			fmt.Fprintf(&sb, "  %s  step %s succeeded — artifact %s: %s\n", t, e.Step, sha, e.Artifact)
		case "step_failed":
			fmt.Fprintf(&sb, "  %s  step %s (agent %s) failed — %s\n", t, e.Step, e.Agent, e.Reason)
		case "bounced_back":
			fmt.Fprintf(&sb, "  %s  bounced back to %s\n", t, e.Status)
		case "workflow_finished":
			fmt.Fprintf(&sb, "  %s  workflow finished: %s\n", t, e.Status)
		case "run_refused":
			fmt.Fprintf(&sb, "  %s  run refused — %s%s\n", t, e.Reason, pointSuffix(e))
		case "exec":
			cmd := strings.Join(e.Command, " ")
			switch {
			case e.Status == "refused":
				fmt.Fprintf(&sb, "  %s  exec %s refused — %s\n", t, cmd, e.Reason)
			case e.Status == "failed" && e.Reason != "":
				// The door itself failed — the runtime was unreachable or its
				// answer was rejected — so there is no exit code and no
				// first-hand attestation to record, only why.
				fmt.Fprintf(&sb, "  %s  exec %s failed — %s\n", t, cmd, e.Reason)
			default:
				exit := "?"
				if e.ExitCode != nil {
					exit = strconv.Itoa(*e.ExitCode)
				}
				fmt.Fprintf(&sb, "  %s  exec %s — exit %s (%s)%s\n", t, cmd, exit, e.Mode, runtimeAttested(e))
			}
		case "model_call":
			switch e.Status {
			case "refused", "failed":
				fmt.Fprintf(&sb, "  %s  model %s %s — %s\n", t, e.Model, e.Status, e.Reason)
			case "started":
				fmt.Fprintf(&sb, "  %s  model %s — streaming (usage not captured)\n", t, e.Model)
			case "succeeded":
				pt := "?"
				if e.PromptTokens != nil {
					pt = strconv.Itoa(*e.PromptTokens)
				}
				// call_kind says what the call was; records written before it
				// existed fall back to the absent completion count.
				promptOnly := e.CallKind == "embeddings" || (e.CallKind == "" && e.CompletionTokens == nil)
				if promptOnly {
					// A prompt-only call (embeddings) has no completion count to show.
					fmt.Fprintf(&sb, "  %s  model %s — %s prompt tokens\n", t, e.Model, pt)
					break
				}
				ct := "?"
				if e.CompletionTokens != nil {
					ct = strconv.Itoa(*e.CompletionTokens)
				}
				fmt.Fprintf(&sb, "  %s  model %s — %s prompt / %s completion tokens\n", t, e.Model, pt, ct)
			default:
				fmt.Fprintf(&sb, "  %s  model %s %s\n", t, e.Model, e.Status)
			}
		case "tool_call":
			switch e.Status {
			case "refused", "failed":
				fmt.Fprintf(&sb, "  %s  tool %s %s — %s%s\n", t, e.Tool, e.Status, e.Reason, runtimeAttested(e))
			case "succeeded":
				sha := e.ArgsSHA
				if len(sha) > 8 {
					sha = sha[:8]
				}
				fmt.Fprintf(&sb, "  %s  tool %s — args %s (%s)%s\n", t, e.Tool, sha, e.AuthMode, runtimeAttested(e))
			default:
				fmt.Fprintf(&sb, "  %s  tool %s %s\n", t, e.Tool, e.Status)
			}
		case "spawn":
			target := e.ChildRole + "/" + e.ChildWorkflow
			run := "no child run"
			if e.ChildRunID != "" {
				run = "run " + e.ChildRunID
			}
			switch e.Status {
			case "succeeded":
				sha := e.OutputSHA
				if sha == "" {
					sha = "-"
				} else if len(sha) > 8 {
					sha = sha[:8]
				}
				fmt.Fprintf(&sb, "  %s  spawn %s → %s succeeded (depth %d) — artifact %s%s%s\n", t, target, run, e.Depth, sha, childConfinerNote(e), childArtifactNote(e))
			case "failed", "refused":
				reason := e.Reason
				if reason == "" {
					reason = "see the child run's ledger"
				}
				fmt.Fprintf(&sb, "  %s  spawn %s → %s %s (depth %d) — %s%s%s\n", t, target, run, e.Status, e.Depth, reason, childConfinerNote(e), childArtifactNote(e))
			default:
				fmt.Fprintf(&sb, "  %s  spawn %s → %s %s\n", t, target, run, e.Status)
			}
		case "approval_requested":
			fmt.Fprintf(&sb, "  %s  consent requested — %s (%s)\n", t, e.ConsentSubject, e.Reason)
		case "approval_resolved":
			by := ""
			if e.Approver != nil {
				by = " by " + e.Approver.Display()
			}
			fmt.Fprintf(&sb, "  %s  consent %s (%s) — %s%s\n", t, e.Decision, e.DecisionMode, e.ConsentSubject, by)
		default:
			fmt.Fprintf(&sb, "  %s  %s\n", t, e.Type)
		}
	}
	return sb.String()
}

// refusalHeadline surfaces every refusal in the run, so a door saying no is
// stated up front rather than left buried in the event list. A refusal is a
// run_refused event or a door event (tool_call, model_call, exec, spawn)
// whose status is "refused"; a door call that merely failed is not one.
// It is additive and never alters the run's status: a blocked door call does
// not fail an otherwise-succeeded run, and saying so is the point. A run with
// no refusal yields the empty string, leaving the render unchanged.
func refusalHeadline(events []engine.Event) string {
	var lines []string
	for _, e := range events {
		if d, ok := refusalDesc(e); ok {
			lines = append(lines, "  - "+d+"\n")
		}
	}
	switch len(lines) {
	case 0:
		return ""
	case 1:
		return "refused: 1 refusal in this run\n" + lines[0]
	}
	return fmt.Sprintf("refused: %d refusals in this run\n", len(lines)) + strings.Join(lines, "")
}

// refusalDesc names one refusal in the same terms the event list uses for
// it: the door, what was attempted, and the recorded reason.
func refusalDesc(e engine.Event) (string, bool) {
	switch e.Type {
	case "run_refused":
		return "run refused — " + e.Reason + pointSuffix(e), true
	case "exec":
		if e.Status == "refused" {
			return fmt.Sprintf("exec %s refused — %s", strings.Join(e.Command, " "), e.Reason), true
		}
	case "model_call":
		if e.Status == "refused" {
			return fmt.Sprintf("model %s refused — %s", e.Model, e.Reason), true
		}
	case "tool_call":
		if e.Status == "refused" {
			return fmt.Sprintf("tool %s refused — %s", e.Tool, e.Reason), true
		}
	case "approval_resolved":
		if e.Decision == "denied" {
			return fmt.Sprintf("consent %s denied (%s)", e.ConsentSubject, e.DecisionMode), true
		}
	case "spawn":
		if e.Status == "refused" {
			reason := e.Reason
			if reason == "" {
				reason = "see the child run's ledger"
			}
			return fmt.Sprintf("spawn %s/%s refused — %s", e.ChildRole, e.ChildWorkflow, reason), true
		}
	}
	return "", false
}

// pointSuffix names the execution point a run_refused was recorded for, or
// nothing when the event carries none. %q: the value is ledger data.
func pointSuffix(e engine.Event) string {
	if e.Point == "" {
		return ""
	}
	return fmt.Sprintf(" (execution point %q)", e.Point)
}

// runtimeAttested renders a trusted runtime's attestation on a tool_call or
// an exec line, if any: the party that ran it, its argv, the process it
// held, and that process's generation. Rendered on succeeded and failed
// lines alike — a non-zero exit is still a command the runtime ran. It is
// the runtime's first-hand word; a historical exec event tagged "attested"
// (an agent's own report, from before exec became first-hand only) carries
// none and renders its mode verbatim.
func runtimeAttested(e engine.Event) string {
	a := e.RuntimeAttestation
	if a == nil {
		return ""
	}
	return fmt.Sprintf(" [runtime-attested: %s %s pid %d spawn %d%s]", a.Runtime, strings.Join(a.Command, " "), a.PID, a.Spawn, confinerNote(a.Confiner, a.ConfinerOpts))
}

// confinerGrades states, per recorded confiner tier, what that tier does and
// does not guarantee. The ledger records the tier name the runtime reported,
// not the policy behind it, so each grade is unconditional: it describes the
// tier, never a configuration the ledger cannot confirm. A tier absent here is
// rendered by name alone, with no grade.
var confinerGrades = map[string]string{
	"podman":   "shared-kernel container tier (rootless podman, --userns=keep-id); below any VM/microVM tier",
	"seatbelt": "shared-kernel OS-sandbox tier (macOS Seatbelt): same trust basis as podman — shared kernel, below any VM/microVM tier; direct network denied; writes scoped; host-readable; no resource caps; process teardown best-effort",
}

// confinerOptQualifiers words the per-deployment loosenings a backend may
// record. An unrecognised token is rendered verbatim rather than dropped.
var confinerOptQualifiers = map[string]string{"shared-host-scratch": "shared host scratch"}

// confinerNote renders the recorded confiner tier and its opts onto a
// runtime-attested line: empty when no tier was recorded, otherwise
// "; confiner: <tier>", its grade when the tier is known, then each opt in
// order. An unknown tier is shown verbatim and ungraded.
func confinerNote(tier string, opts []string) string {
	if tier == "" {
		return ""
	}
	return "; confiner: " + confinerText(tier, opts)
}

// childConfinerNote renders the tier the child's runtime applied onto a spawn
// line, in the same terms as confinerNote.
func childConfinerNote(e engine.Event) string {
	if e.ChildConfiner == "" {
		return ""
	}
	return " [child-confiner: " + confinerText(e.ChildConfiner, e.ChildConfinerOpts) + "]"
}

// childArtifactNote renders the artifact each child agent's compartment was
// measured to run onto a spawn line: empty when none was recorded, otherwise
// " [child-artifact (runtime-reported, not proof): <agent>=<kind>:<v1>,<v2>; …]",
// agents in sorted order so the line is deterministic. It is what the runtime
// reported, recorded verbatim — not evidence the artifact is what the operator
// consented to, and not a guarantee about what actually ran.
func childArtifactNote(e engine.Event) string {
	if len(e.ChildArtifact) == 0 {
		return ""
	}
	agents := make([]string, 0, len(e.ChildArtifact))
	for a := range e.ChildArtifact {
		agents = append(agents, a)
	}
	sort.Strings(agents)
	parts := make([]string, 0, len(agents))
	for _, a := range agents {
		ref := e.ChildArtifact[a]
		parts = append(parts, origin.Clean(a)+"="+origin.Clean(ref.Kind)+":"+cleanJoin(ref.Values))
	}
	return " [child-artifact (runtime-reported, not proof): " + strings.Join(parts, "; ") + "]"
}

// cleanJoin comma-joins values in their recorded order, each origin.Clean'd:
// the ledger's writer may be hostile.
func cleanJoin(vals []string) string {
	out := make([]string, len(vals))
	for i, v := range vals {
		out[i] = origin.Clean(v)
	}
	return strings.Join(out, ",")
}

// confinerText is the shared body of both notes: the tier, " — <grade>" when
// the tier is known, then each opt introduced by "; " (its qualifier when
// known, else the token verbatim).
func confinerText(tier string, opts []string) string {
	var sb strings.Builder
	sb.WriteString(tier)
	if g, ok := confinerGrades[tier]; ok {
		sb.WriteString(" — " + g)
	}
	for _, o := range opts {
		q, ok := confinerOptQualifiers[o]
		if !ok {
			q = o
		}
		sb.WriteString("; " + q)
	}
	return sb.String()
}
