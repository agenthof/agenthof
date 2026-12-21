package engine

import (
	"fmt"
	"strings"

	"github.com/agenthof/agenthof/internal/authz"
	"github.com/agenthof/agenthof/internal/config"
	"github.com/agenthof/agenthof/internal/identity"
	"github.com/agenthof/agenthof/internal/registry"
)

// RefuseSpawnOnlyRoot is the root-run-only gate: it refuses a workflow with
// any step whose agent is spawn-only, because such an agent may run only as a
// spawned child. It is deliberately separate from Admit, which child spawns
// also pass; only a caller starting a ROOT run (Run with no Parent, or a
// server deciding synchronously before it accepts one) asks it.
func RefuseSpawnOnlyRoot(reg *registry.Registry, workflow string) (reason string, refused bool) {
	wf, ok := reg.Workflow(workflow)
	if !ok {
		return "", false
	}
	for _, st := range wf.Steps {
		if a, ok := reg.Agent(st.Agent); ok && a.SpawnOnly() {
			return fmt.Sprintf(reasonSpawnOnlyRoot, a.Name), true
		}
	}
	return "", false
}

// DisabledAgentReasonFormat is the fixed refusal recorded when a run is denied
// because a step of its workflow names an agent that is disabled in the
// registry. It is exported because both internal/engine and cmd/agenthof
// format it, and it carries no path or secret — only the workflow and agent
// names, already in the config.
const DisabledAgentReasonFormat = "workflow %q depends on agent %q, which is disabled in the registry"

// DisabledAgentReason builds the fixed refusal for a workflow that depends on
// a disabled agent.
func DisabledAgentReason(workflow, agent string) string {
	return fmt.Sprintf(DisabledAgentReasonFormat, workflow, agent)
}

// RefuseDisabled is the paused-workflow gate: it refuses a workflow any of
// whose step agents is disabled in the registry, naming the first such agent.
// It mirrors RefuseSpawnOnlyRoot and is the helper Admit's final check calls.
func RefuseDisabled(reg *registry.Registry, workflow string) (reason string, refused bool) {
	disabled := reg.WorkflowDisabledAgents(workflow)
	if len(disabled) == 0 {
		return "", false
	}
	return DisabledAgentReason(workflow, disabled[0]), true
}

// disabledStepReason is the per-step form of the disabled check, for the
// engine's defensive guard at the top of the step loop. It takes the step's
// already-resolved agent (no second registry lookup): a disabled agent yields
// its refusal reason and true, an enabled one — or the zero AgentDef of an
// agent the registry does not name — yields ("", false). A dangling reference
// is already fatal at build, so a named-but-missing agent never reaches the loop.
func disabledStepReason(workflow string, agent config.AgentDef) (reason string, disabled bool) {
	if agent.IsEnabled() {
		return "", false
	}
	return DisabledAgentReason(workflow, agent.Name), true
}

// Admit is the registry gate every run passes before it starts, asked in
// this order: the role exists, the workflow exists, the role owns the
// workflow, the role's allowed_groups admit the invoker, and — last — no
// step of the workflow names a disabled agent. The disabled check is last so
// an unauthorized invoker gets the groups reason, never a disclosure that the
// workflow is paused. It returns the reason to record and false on the first
// "no", or ("", true). Run calls it itself; a caller that must decide
// synchronously — a server choosing whether to accept a run before it starts
// the goroutine — calls it first and records the refusal with RecordRefused,
// which writes the same event Run would have. A root run also passes
// RefuseSpawnOnlyRoot, which Admit leaves out because child spawns pass Admit
// too.
func Admit(reg *registry.Registry, role, workflow string, inv identity.Invoker) (reason string, ok bool) {
	ro, ok := reg.Role(role)
	if !ok {
		return fmt.Sprintf("role %q is not in the registry", role), false
	}
	if _, ok := reg.Workflow(workflow); !ok {
		return fmt.Sprintf("workflow %q is not in the registry", workflow), false
	}
	if !reg.RoleOwnsWorkflow(role, workflow) {
		return fmt.Sprintf("role %q does not own workflow %q", role, workflow), false
	}
	if !authz.GroupsAllow(inv.Groups, ro.AllowedGroups) {
		return fmt.Sprintf(
			"role %q requires membership in one of its allowed groups (%s); the invoker's groups don't qualify",
			role, strings.Join(ro.AllowedGroups, ", ")), false
	}
	if reason, refused := RefuseDisabled(reg, workflow); refused {
		return reason, false
	}
	return "", true
}
