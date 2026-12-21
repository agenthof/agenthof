package config

// DisabledStepAgents returns the agents referenced by steps for which
// isEnabled reports false, in step order, each once. It is total: empty
// steps yield nil.
func DisabledStepAgents(steps []Step, isEnabled func(agent string) bool) []string {
	var out []string
	seen := map[string]bool{}
	for _, s := range steps {
		if seen[s.Agent] {
			continue
		}
		seen[s.Agent] = true
		if !isEnabled(s.Agent) {
			out = append(out, s.Agent)
		}
	}
	return out
}

// WorkflowDisabledAgents returns the disabled agents among the named
// workflow's steps. An unknown workflow, or a step naming an agent that is
// not defined, contributes nothing.
func WorkflowDisabledAgents(cfg Config, workflow string) []string {
	enabled := make(map[string]bool, len(cfg.Agents))
	for _, a := range cfg.Agents {
		enabled[a.Name] = a.IsEnabled()
	}
	for _, w := range cfg.Workflows {
		if w.Name != workflow {
			continue
		}
		return DisabledStepAgents(w.Steps, func(agent string) bool {
			e, ok := enabled[agent]
			return !ok || e
		})
	}
	return nil
}
