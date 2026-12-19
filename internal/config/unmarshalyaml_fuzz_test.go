package config

import (
	"testing"

	"gopkg.in/yaml.v3"
)

// uyRoot parses b on its own, independent of the UnmarshalYAML under test,
// and returns the root content node (nil when the input is empty or does not
// parse).
func uyRoot(b []byte) *yaml.Node {
	var doc yaml.Node
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return nil
	}
	if doc.Kind == yaml.DocumentNode && len(doc.Content) == 1 {
		return doc.Content[0]
	}
	return nil
}

// uyKeys returns the literal mapping keys of n (key node -> value node, in
// order). A merge key (<<) is reported as present via hasMerge.
func uyKeys(n *yaml.Node) (keys []*yaml.Node, vals []*yaml.Node, hasMerge bool) {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil, nil, false
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k := n.Content[i]
		if k.Value == "<<" {
			hasMerge = true
		}
		keys = append(keys, k)
		vals = append(vals, n.Content[i+1])
	}
	return keys, vals, hasMerge
}

func FuzzToolGrantUnmarshal(f *testing.F) {
	for _, s := range []string{
		"{resource: x, tools: [a, b], mode: read-only}",
		"{resource: x, tools: ['*'], mode: read-write}",
		"",
		"x",                                      // bare grant: retired
		"{resource: x}",                          // bare mapping: retired
		"{resource: x, tools: ['*'], mode: all}", // mode: all: retired
		"[1, 2]",
		"- a",
		"{resource: x, tools: [a], mode: bogus}",
		"{resource: x, tools: [a], extra: 1}",
		"{resource: x, !!merge tools: [a], mode: read-only}", // !!merge-tagged non-<< key: ordinary, accepted by the grant decoder; the loader's plain-key rule rejects the file first
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		var g ToolGrant
		err := yaml.Unmarshal(b, &g)
		if err != nil {
			return
		}
		root := uyRoot(b)
		if root == nil {
			return // empty input: the unmarshaler never ran
		}
		if root.Kind == yaml.ScalarNode && root.Tag == "!!null" {
			return
		}
		if root.Kind != yaml.MappingNode {
			t.Fatalf("accepted a non-mapping grant (kind %v): %q", root.Kind, b)
		}
		keys, vals, merged := uyKeys(root)
		var hasTools, hasMode bool
		for i, k := range keys {
			switch k.Value {
			case "tools":
				hasTools = true
			case "mode":
				hasMode = true
				if vals[i].Kind == yaml.ScalarNode && vals[i].Value == "all" {
					t.Fatalf("accepted retired mode: all: %q", b)
				}
			}
		}
		if merged {
			t.Fatalf("accepted a grant with a merge key: %q", b)
		}
		if !hasTools || !hasMode {
			t.Fatalf("accepted a bare grant (tools=%v mode=%v): %q", hasTools, hasMode, b)
		}
	})
}

func FuzzExecConfigUnmarshal(f *testing.F) {
	for _, s := range []string{
		"{runtime: refbox, url: 'unix:///x', timeout: 5s}",
		"",
		"{mode: attested}", // retired
		"{mode: runtime, runtime: refbox}",
		"scalar",
		"[a, b]",
		"{allow: [{exe: ls}]}",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		var e ExecConfig
		if err := yaml.Unmarshal(b, &e); err != nil {
			return
		}
		keys, _, _ := uyKeys(uyRoot(b))
		for _, k := range keys {
			if k.Value == "mode" {
				t.Fatalf("accepted retired exec.mode: %q", b)
			}
		}
	})
}

func FuzzGatewayConfigUnmarshal(f *testing.F) {
	for _, s := range []string{
		"{allow: [x]}",
		"",
		"{defaults: {model: m}}", // retired
		"{defaults: {}}",
		"scalar",
		"[a]",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		var g GatewayConfig
		if err := yaml.Unmarshal(b, &g); err != nil {
			return
		}
		keys, _, _ := uyKeys(uyRoot(b))
		for _, k := range keys {
			if k.Value == "defaults" {
				t.Fatalf("accepted retired gateway.defaults: %q", b)
			}
		}
	})
}

// TestUnmarshalYAMLRetiredSpellingsRejected drives each reject branch
// directly, independent of the fuzz oracle.
func TestUnmarshalYAMLRetiredSpellingsRejected(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   string
		into any
	}{
		{"grant bare scalar", "x", &ToolGrant{}},
		{"grant bare mapping", "{resource: x}", &ToolGrant{}},
		{"grant mode all", "{resource: x, tools: ['*'], mode: all}", &ToolGrant{}},
		{"exec mode", "{mode: attested}", &ExecConfig{}},
		{"exec scalar", "scalar", &ExecConfig{}},
		{"gateway defaults", "{defaults: {model: m}}", &GatewayConfig{}},
	} {
		if err := yaml.Unmarshal([]byte(tc.in), tc.into); err == nil {
			t.Errorf("%s: %q accepted, want rejected", tc.name, tc.in)
		}
	}
}

// TestUnmarshalYAMLValidSeedsAccepted pins that each valid seed of the three
// fuzz targets is accepted, so the corpus keeps exercising the accept path.
func TestUnmarshalYAMLValidSeedsAccepted(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   string
		into any
	}{
		{"grant list", "{resource: x, tools: [a, b], mode: read-only}", &ToolGrant{}},
		{"grant wildcard", "{resource: x, tools: ['*'], mode: read-write}", &ToolGrant{}},
		{"grant merge-tagged key", "{resource: x, !!merge tools: [a], mode: read-only}", &ToolGrant{}},
		{"exec runtime", "{runtime: refbox, url: 'unix:///x', timeout: 5s}", &ExecConfig{}},
		{"exec runtime mode-less", "{allow: [{exe: ls}]}", &ExecConfig{}},
		{"gateway allow", "{allow: [x]}", &GatewayConfig{}},
	} {
		if err := yaml.Unmarshal([]byte(tc.in), tc.into); err != nil {
			t.Errorf("%s: %q rejected: %v", tc.name, tc.in, err)
		}
	}
}
