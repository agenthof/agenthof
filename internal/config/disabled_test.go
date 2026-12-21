package config

import (
	"slices"
	"testing"
)

func TestDisabledStepAgents(t *testing.T) {
	steps := []Step{{Name: "a", Agent: "x"}, {Name: "b", Agent: "y"}, {Name: "c", Agent: "x"}, {Name: "d", Agent: "z"}}
	off := func(disabled ...string) func(string) bool {
		return func(a string) bool { return !slices.Contains(disabled, a) }
	}
	cases := []struct {
		name  string
		steps []Step
		en    func(string) bool
		want  []string
	}{
		{"all enabled", steps, off(), nil},
		{"one disabled", steps, off("y"), []string{"y"}},
		{"same agent twice deduped", steps, off("x"), []string{"x"}},
		{"two disabled in step order", steps, off("z", "x"), []string{"x", "z"}},
		{"unknown reported enabled", steps, func(string) bool { return true }, nil},
		{"nil steps", nil, off("x"), nil},
	}
	for _, c := range cases {
		got := DisabledStepAgents(c.steps, c.en)
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}

func disabledCfg() Config {
	f := false
	return Config{
		Agents: []AgentDef{{Name: "x", Enabled: &f}, {Name: "y"}},
		Workflows: []WorkflowDef{
			{Name: "w", Steps: []Step{{Name: "a", Agent: "y"}, {Name: "b", Agent: "x"}, {Name: "c", Agent: "ghost"}}},
			{Name: "empty"},
		},
	}
}

func TestWorkflowDisabledAgents(t *testing.T) {
	cfg := disabledCfg()
	if got := WorkflowDisabledAgents(cfg, "w"); !slices.Equal(got, []string{"x"}) {
		t.Fatalf("got %v", got)
	}
}

func TestWorkflowDisabledAgents_UnknownWorkflow(t *testing.T) {
	if got := WorkflowDisabledAgents(disabledCfg(), "nope"); got != nil {
		t.Fatalf("got %v", got)
	}
}

func TestWorkflowDisabledAgents_NoSteps(t *testing.T) {
	if got := WorkflowDisabledAgents(disabledCfg(), "empty"); got != nil {
		t.Fatalf("got %v", got)
	}
}

func TestWorkflowDisabledAgents_MissingStepAgent(t *testing.T) {
	cfg := disabledCfg()
	cfg.Workflows = []WorkflowDef{{Name: "g", Steps: []Step{{Name: "c", Agent: "ghost"}}}}
	if got := WorkflowDisabledAgents(cfg, "g"); got != nil {
		t.Fatalf("got %v", got)
	}
}
