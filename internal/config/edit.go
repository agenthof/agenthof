package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strconv"

	"gopkg.in/yaml.v3"
)

// ErrResourceExists is returned by InsertToolResource when the gateway's
// tools: map already has that id. The file is left untouched.
var ErrResourceExists = errors.New("tool resource already exists")

// ErrGrantExists is returned by InsertGrant when the agent already holds a
// grant for that resource. The file is left untouched.
var ErrGrantExists = errors.New("tool grant already exists")

// InsertToolResource adds res under tools.<id> in the gateway file at
// gatewayPath, preserving every existing comment and key order (the file is
// re-serialized, so indentation and blank lines may change). A missing
// file is created holding only this resource. An id already present is
// refused with ErrResourceExists, never overwritten.
func InsertToolResource(gatewayPath, id string, res ToolResource) error {
	val, err := toNode(res)
	if err != nil {
		return err
	}
	return editYAML(gatewayPath, true, func(root *yaml.Node) error {
		if err := refuseMergedTools(root); err != nil {
			return fmt.Errorf("%s: %w", gatewayPath, err)
		}
		tools, err := childOfKind(root, "tools", yaml.MappingNode)
		if err != nil {
			return fmt.Errorf("%s: %w", gatewayPath, err)
		}
		// A merge key inside tools supplies ids the direct-key scan below cannot
		// see, so a new id could shadow a merged resource: refuse rather than
		// guess, as the grant editors do for a merged grant.
		if hasMerge(tools) {
			return fmt.Errorf("%s: the gateway tools use a YAML merge key (<<); add the resource by hand", gatewayPath)
		}
		for i := 0; i+1 < len(tools.Content); i += 2 {
			if tools.Content[i].Value == id {
				return fmt.Errorf("%w: %q in %s", ErrResourceExists, id, gatewayPath)
			}
		}
		tools.Content = append(tools.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: id}, val)
		return nil
	})
}

// InsertGrant appends grant to the tools: list of the agent file at
// agentPath, preserving comments. A grant for the same resource already in
// the list is refused with ErrGrantExists. The agent file must exist.
func InsertGrant(agentPath string, grant ToolGrant) error {
	val, err := toNode(grant)
	if err != nil {
		return err
	}
	return editYAML(agentPath, false, func(root *yaml.Node) error {
		// An agent file with no name is not a usable agent; appending a grant
		// would write a nameless agent that only a later reload rejects. Refuse
		// here with a clear message instead.
		if scalarValue(mapValue(root, "name")) == "" {
			return fmt.Errorf("%s: the agent file has no name; add one before granting", agentPath)
		}
		if err := refuseMergedTools(root); err != nil {
			return fmt.Errorf("%s: %w", agentPath, err)
		}
		tools, err := childOfKind(root, "tools", yaml.SequenceNode)
		if err != nil {
			return fmt.Errorf("%s: %w", agentPath, err)
		}
		// findGrants reads the resource of every item (following merges), and
		// refuses an alias or merged item that is (or may be) this resource, so
		// a duplicate the direct-key scan cannot see is never appended.
		matches, err := findGrants(tools, grant.Resource)
		if err != nil {
			return fmt.Errorf("%s: %w", agentPath, err)
		}
		if len(matches) > 0 {
			return fmt.Errorf("%w: %q in %s", ErrGrantExists, grant.Resource, agentPath)
		}
		tools.Content = append(tools.Content, val)
		return nil
	})
}

// toNode serializes v with its struct tags and re-parses it into a Node, so
// the inserted subtree keeps the struct's field order.
func toNode(v any) (*yaml.Node, error) {
	b, err := yaml.Marshal(v)
	if err != nil {
		return nil, err
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return nil, err
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 {
		return nil, errors.New("internal: unexpected serialized node shape")
	}
	return doc.Content[0], nil
}

// childOfKind returns the value node of key in the top-level mapping root,
// creating it (empty, of the given kind) when absent or null. An existing
// value of another kind is an error.
func childOfKind(root *yaml.Node, key string, kind yaml.Kind) (*yaml.Node, error) {
	tag := "!!map"
	if kind == yaml.SequenceNode {
		tag = "!!seq"
	}
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value != key {
			continue
		}
		v := root.Content[i+1]
		switch {
		case v.Kind == yaml.AliasNode:
			return nil, fmt.Errorf("%q is a YAML alias; edit it by hand", key)
		case v.Kind == yaml.ScalarNode && v.Tag == "!!null":
			// "tools:" with no value: replace the null with an empty container,
			// keeping any comment attached to it.
			v.Kind, v.Tag, v.Value, v.Style = kind, tag, "", 0
		case v.Kind != kind:
			return nil, fmt.Errorf("%q is not a %s", key, tag[2:])
		}
		if len(v.Content) == 0 {
			v.Style &^= yaml.FlowStyle // "{}" / "[]": grow as block style
		}
		return v, nil
	}
	v := &yaml.Node{Kind: kind, Tag: tag}
	root.Content = append(root.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, v)
	return v, nil
}

// editYAML loads path into a yaml.Node, applies mutate to the top-level
// mapping, and atomically writes the result. With create set, a missing (or
// empty) file starts as an empty mapping; otherwise a missing file is an
// error. mutate failing leaves the file untouched.
func editYAML(path string, create bool, mutate func(root *yaml.Node) error) error {
	var doc yaml.Node
	data, err := os.ReadFile(path)
	switch {
	case err == nil:
		// The same byte-level rule the loader applies (plain keys, no binary or
		// null-element scalars, exactly one document), so the node the mutator
		// edits reads the same through the decoder and the node view, and no
		// later document is silently dropped by the rewrite.
		if err := CheckPlainKeys(data); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		if err := yaml.Unmarshal(data, &doc); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
	case errors.Is(err, os.ErrNotExist) && create:
	default:
		return err
	}
	if doc.Kind == 0 { // missing or empty file
		doc = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("%s: top level is not a mapping", path)
	}
	if err := mutate(doc.Content[0]); err != nil {
		return err
	}
	out, err := EncodeConfigDoc(&doc)
	if err != nil {
		return err
	}
	return writeFileAtomic(path, out)
}

// EncodeConfigDoc serializes a config document with the house indent, after
// normalizing merge keys to their short `<<` spelling: yaml.v3 otherwise emits
// a merge key as the long `!!merge <<:` form, cosmetic churn an edit should not
// introduce. It is shared by editYAML and the registry grant/revoke writer so
// both rewrite a merge-bearing file the same way.
func EncodeConfigDoc(doc *yaml.Node) ([]byte, error) {
	normalizeMergeKeys(doc)
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// normalizeMergeKeys clears the explicit !!merge tag on every merge key so the
// encoder writes `<<` rather than `!!merge <<`. An empty tag still decodes as a
// merge key (isMergeKey accepts it), so the meaning is unchanged.
func normalizeMergeKeys(n *yaml.Node) {
	if n == nil {
		return
	}
	if isMergeKey(n) {
		n.Tag = ""
	}
	for _, c := range n.Content {
		normalizeMergeKeys(c)
	}
}

// writeFileAtomic writes data to path via a temp file in the same directory,
// synced and renamed into place. An existing file keeps its mode; a new one
// is 0644.
func writeFileAtomic(path string, data []byte) error {
	mode := os.FileMode(0o644)
	if fi, err := os.Stat(path); err == nil {
		mode = fi.Mode().Perm()
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".edit-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer func() {
		if tmpPath != "" {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := os.Chmod(tmpPath, mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	tmpPath = ""
	return nil
}

// GrantChange describes one effective mutation of an agent's rights, as
// returned by the mutators (GrantTool/RevokeTool, SetAgentModel,
// GrantExec/RevokeExec, GrantSpawn/RevokeSpawn). It carries no file path and no
// front-end assumption, so the CLI, a control event and a disclosure can all
// share it.
//
// A change that altered nothing (an already-held grant, a revoke of something
// the agent does not hold) is the no-op value: Kind == "". Test it with NoOp;
// the caller then writes and records nothing. A no-op is not an error.
//
// For Kind "tool", Tools is the tool list the request named (nil means
// ["*"], also for a whole-grant revoke) and Mode the mode the request named
// ("" for a revoke that does not touch the mode). From and To are set for
// the scalar kinds "model" and "embedding" ("" means unset/cleared).
type GrantChange struct {
	Agent    string
	Kind     string   // "tool" | "model" | "embedding" | "exec" | "spawn"; "" = no change
	Resource string   // tool kind only
	Tools    []string // tool kind only; nil means ["*"]
	Mode     string   // tool kind only; "read-only" | "read-write"
	From, To string   // scalar kinds: previous/new value ("" = cleared/unset)
	Widened  bool     // true if the change adds reach (grant) vs removes it (revoke)
	Exe      string   // exec kind only: the allowlisted executable
	Args     []string // exec kind only: its required leading-argument prefix
	// spawn kind only: one may_spawn target.
	SpawnRole     string
	SpawnWorkflow string
}

// NoOp reports whether the change altered nothing.
func (c GrantChange) NoOp() bool { return c.Kind == "" }

const (
	modeReadOnly  = "read-only"
	modeReadWrite = "read-write"
)

// GrantTool widens the agent's rights on resource: it appends a new grant,
// adds tools to the existing grant(s) for that resource, or raises the mode
// read-only to read-write. A grant never narrows (asking read-only of a
// read-write grant leaves the mode alone). tools is ["*"] or a list of tool
// names; mode is "read-only" or "read-write". When the agent has several
// grants for one resource, the request is applied to each of them. A request
// that changes nothing returns the no-op change. agent is the top-level
// mapping of a loaded agent file; it is mutated in place on success and left
// untouched on error.
func GrantTool(agent *yaml.Node, resource string, tools []string, mode string) (GrantChange, error) {
	if resource == "" {
		return GrantChange{}, errors.New("grant: resource is required")
	}
	if mode != modeReadOnly && mode != modeReadWrite {
		return GrantChange{}, fmt.Errorf("grant: mode must be %q or %q, got %q", modeReadOnly, modeReadWrite, mode)
	}
	want, all, err := normTools(tools)
	if err != nil {
		return GrantChange{}, fmt.Errorf("grant: %w", err)
	}
	if len(want) == 0 {
		return GrantChange{}, errors.New("grant: at least one tool (or \"*\") is required")
	}
	if err := refuseMergedTools(agent); err != nil {
		return GrantChange{}, err
	}
	seq, err := childOfKind(agent, "tools", yaml.SequenceNode)
	if err != nil {
		return GrantChange{}, err
	}
	matches, err := findGrants(seq, resource)
	if err != nil {
		return GrantChange{}, err
	}
	change := GrantChange{
		Agent: agentName(agent), Kind: "tool", Resource: resource, Mode: mode, Widened: true,
	}
	if !all {
		change.Tools = want
	}
	if len(matches) == 0 {
		item, err := toNode(ToolGrant{Resource: resource, Tools: want, Mode: mode})
		if err != nil {
			return GrantChange{}, err
		}
		seq.Content = append(seq.Content, item)
		return change, nil
	}
	// Plan every edit before applying any, so a refusal leaves the node whole.
	type edit struct {
		item     *yaml.Node
		newTools []string
		setTools bool
		setMode  bool
	}
	var edits []edit
	for _, item := range matches {
		cur, curAll, err := grantTools(item)
		if err != nil {
			return GrantChange{}, err
		}
		e := edit{item: item}
		switch {
		case curAll:
		case all:
			e.newTools, e.setTools = []string{"*"}, true
		default:
			merged := append([]string(nil), cur...)
			for _, t := range want {
				if !contains(merged, t) {
					merged = append(merged, t)
				}
			}
			if len(merged) != len(cur) {
				e.newTools, e.setTools = merged, true
			}
		}
		if mode == modeReadWrite && scalarValue(mapValue(item, "mode")) != modeReadWrite {
			e.setMode = true
		}
		if e.setTools || e.setMode {
			edits = append(edits, e)
		}
	}
	if len(edits) == 0 {
		return GrantChange{Agent: change.Agent}, nil
	}
	for _, e := range edits {
		if e.setTools {
			setSeq(e.item, "tools", e.newTools)
		}
		if e.setMode {
			setScalar(e.item, "mode", modeReadWrite)
		}
	}
	return change, nil
}

// RevokeTool narrows the agent's rights on resource. With no tools and no
// mode (or tools ["*"]) it removes every grant for the resource; with tools it
// removes those tools (a grant left with none is removed); with mode
// "read-only" it lowers read-write grants to read-only. tools and mode are
// mutually exclusive. A request for something the agent does not hold is the
// no-op change, not an error. Named tools cannot be subtracted from a ["*"]
// grant (the remainder is not expressible): that is refused. Removing a grant
// drops any comment written above it. The node is left untouched on error.
func RevokeTool(agent *yaml.Node, resource string, tools []string, mode string) (GrantChange, error) {
	if resource == "" {
		return GrantChange{}, errors.New("revoke: resource is required")
	}
	if mode != "" && mode != modeReadOnly {
		return GrantChange{}, fmt.Errorf("revoke: mode can only narrow to %q, got %q", modeReadOnly, mode)
	}
	if mode != "" && len(tools) > 0 {
		return GrantChange{}, errors.New("revoke: name tools or a mode, not both")
	}
	drop, all, err := normTools(tools)
	if err != nil {
		return GrantChange{}, fmt.Errorf("revoke: %w", err)
	}
	if err := refuseMergedTools(agent); err != nil {
		return GrantChange{}, err
	}
	seq := mapValue(agent, "tools")
	if seq == nil || seq.Kind != yaml.SequenceNode {
		if seq != nil && seq.Kind == yaml.AliasNode {
			return GrantChange{}, errors.New(`"tools" is a YAML alias; edit it by hand`)
		}
		return GrantChange{Agent: agentName(agent)}, nil // nothing held
	}
	matches, err := findGrants(seq, resource)
	if err != nil {
		return GrantChange{}, err
	}
	change := GrantChange{Agent: agentName(agent), Kind: "tool", Resource: resource}
	removeAll := mode == "" && (len(drop) == 0 || all)
	if removeAll {
		if len(matches) == 0 {
			return GrantChange{Agent: change.Agent}, nil
		}
		removeItems(seq, matches)
		return change, nil
	}
	if mode != "" {
		// Narrowing to read-only touches only the read-write grants of this
		// resource; a grant already read-only (or carrying no explicit mode,
		// which is not read-write) is left as is, so a narrow that finds none
		// to lower is a no-op rather than an error.
		var narrow []*yaml.Node
		for _, item := range matches {
			if scalarValue(mapValue(item, "mode")) == modeReadWrite {
				narrow = append(narrow, item)
			}
		}
		if len(narrow) == 0 {
			return GrantChange{Agent: change.Agent}, nil
		}
		for _, item := range narrow {
			setScalar(item, "mode", modeReadOnly)
		}
		change.Mode = modeReadOnly
		return change, nil
	}
	type edit struct {
		item *yaml.Node
		left []string
	}
	var edits []edit
	var emptied []*yaml.Node
	var removed []string // the tools actually taken away
	for _, item := range matches {
		cur, curAll, err := grantTools(item)
		if err != nil {
			return GrantChange{}, err
		}
		if curAll {
			return GrantChange{}, fmt.Errorf("revoke: the grant for %q allows all tools (\"*\"); revoke the whole grant and grant the tools you want to keep", resource)
		}
		var left []string
		for _, t := range cur {
			if contains(drop, t) {
				if !contains(removed, t) {
					removed = append(removed, t)
				}
			} else {
				left = append(left, t)
			}
		}
		switch {
		case len(left) == len(cur):
		case len(left) == 0:
			emptied = append(emptied, item)
		default:
			edits = append(edits, edit{item, left})
		}
	}
	if len(edits) == 0 && len(emptied) == 0 {
		return GrantChange{Agent: change.Agent}, nil
	}
	for _, e := range edits {
		setSeq(e.item, "tools", e.left)
	}
	removeItems(seq, emptied)
	change.Tools = removed
	return change, nil
}

// SetAgentModel sets, changes or clears the agent's model (embedding false) or
// embedding_model (embedding true). A non-empty model is a widening; "" clears
// the key (the key and value are deleted, never written as an empty string)
// and is a narrowing. Setting the held value, or clearing an already-unset one,
// is the no-op change. Clearing a value a YAML merge key (<<) supplies is
// refused, since removing a direct key would expose the merged value rather
// than clear it.
func SetAgentModel(agent *yaml.Node, embedding bool, model string) (GrantChange, error) {
	key, kind := "model", "model"
	if embedding {
		key, kind = "embedding_model", "embedding"
	}
	change := GrantChange{Agent: agentName(agent)}
	// The effective current value is what the config decoder resolves: a direct
	// key — even an explicit empty or null one — overrides a merged value, and
	// aliases and merge keys (<<) are followed. Decoding the node (rather than
	// reading only the direct scalar) keeps From in step with what `apply`
	// would load, so a shadowing empty or null value is reported as empty.
	var dec AgentDef
	if err := agent.Decode(&dec); err != nil {
		return GrantChange{}, fmt.Errorf("the agent does not parse: %w", err)
	}
	cur := dec.Model
	if embedding {
		cur = dec.EmbeddingModel
	}
	if model == "" {
		if cur == "" {
			// Already unset: absent, or an explicit empty/null value shadowing
			// a merge. Deleting the direct key here would expose the merged
			// value — a widening — so leave the file untouched.
			return change, nil
		}
		if mergedHas(agent, key) {
			return GrantChange{}, fmt.Errorf("clearing %s cannot remove the value a YAML merge key (<<) supplies; remove it there by hand", key)
		}
		deleteKey(agent, key)
		return GrantChange{Agent: change.Agent, Kind: kind, From: cur}, nil
	}
	if cur == model {
		return change, nil
	}
	setScalar(agent, key, model)
	return GrantChange{Agent: change.Agent, Kind: kind, From: cur, To: model, Widened: true}, nil
}

// normTools validates a tool list: no empty names, "*" only on its own. It
// returns the de-duplicated list and whether it is the wildcard.
func normTools(tools []string) (list []string, all bool, err error) {
	for _, t := range tools {
		switch {
		case t == "":
			return nil, false, errors.New("empty tool name")
		case t == "*":
			all = true
		case !contains(list, t):
			list = append(list, t)
		}
	}
	if all {
		if len(list) > 0 || len(tools) > 1 {
			return nil, false, errors.New(`"*" cannot be combined with other tools`)
		}
		return []string{"*"}, true, nil
	}
	return list, false, nil
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

func agentName(agent *yaml.Node) string { return scalarValue(mapValue(agent, "name")) }

// isMergeKey reports whether a mapping key node is a YAML merge key ("<<").
// It mirrors the yaml.v3 decoder's own test (a scalar "<<" whose tag is empty,
// "!" or !!merge) so the editor and the decoder agree on which keys merge.
func isMergeKey(n *yaml.Node) bool {
	return n != nil && n.Kind == yaml.ScalarNode && n.Value == "<<" &&
		(n.Tag == "" || n.Tag == "!" || n.ShortTag() == "!!merge")
}

// CheckPlainKeys rejects config YAML whose node text and decoded value can
// diverge, which the editors (they read node text) would misread. Every
// mapping key must be a scalar: an alias key's text is the anchor name and a
// complex `? [..]` key has no literal name. No scalar, key or value, may be
// !!binary: it decodes to the base64-decoded string while the node text stays
// base64, and it has no legitimate use in these configs. A !!merge-tagged key
// must be "<<", which keeps the editor's merge test and the decoder's
// agreeing. No sequence element may be null (a bare `-`, `~`, `null`, or an
// alias to a null anchor): the decoder drops it from the list while the node
// view keeps it as "", so a list with one shifts between the two. Plain
// numeric, boolean and date keys are accepted. A null key (`null:`, `~:`) is
// accepted but ignored by the decoder; that is harmless, since the node view
// then sees more, never less. Value-position aliases are not followed except
// to test a sequence element for null. The file must hold exactly one YAML
// document: the loader reads only the first, so a later one would be silently
// ignored on load and dropped on rewrite. Key, binary and null-element errors
// are line-numbered; the multi-document error is a whole-file property and is
// not.
func CheckPlainKeys(data []byte) error {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil // empty or comment-only: no keys to check
		}
		return err
	}
	// A second document of any kind (including the null document a trailing
	// "---" yields, for which Decode returns a nil error) means more than one.
	var rest yaml.Node
	if err := dec.Decode(&rest); !errors.Is(err, io.EOF) {
		return errors.New("more than one YAML document; a configuration file holds exactly one")
	}
	return checkPlainKeyNode(&doc, true)
}

// checkDecodeKeys is the read-time subset of CheckPlainKeys: it rejects only
// the constructs that change how a file DECODES — a non-plain key and a binary
// scalar — not the ones that are decode-consistent (null list elements, a
// second document). An immutable, hash-verified installed snapshot is only
// ever decoded, never node-edited or rewritten, and the decoder drops a null
// element and reads only the first document exactly as at apply time; so those
// two rules protect nothing there and would only lock out an upgraded install.
// Key and binary divergence can still mislead how a trusted file (a role, for
// authz) decodes, so those stay enforced on every read.
func checkDecodeKeys(data []byte) error {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return err
	}
	return checkPlainKeyNode(&doc, false)
}

// checkPlainKeyNode is the key/binary (and, when strict, null-element) node
// walk. CheckPlainKeys calls it strict (admission and editing); checkDecodeKeys
// calls it non-strict (reading an installed snapshot).
func checkPlainKeyNode(n *yaml.Node, strict bool) error {
	switch n.Kind {
	case yaml.ScalarNode:
		if n.ShortTag() == "!!binary" {
			return fmt.Errorf("line %d: binary scalars are not allowed in configuration", n.Line)
		}
	case yaml.DocumentNode:
		for _, c := range n.Content {
			if err := checkPlainKeyNode(c, strict); err != nil {
				return err
			}
		}
	case yaml.SequenceNode:
		for _, c := range n.Content {
			// A null element (resolving aliases to their target) is dropped by
			// the decoder but kept as "" by the node view: reject it, where the
			// file may be edited, so a list cannot read differently through the
			// two. On a read-only snapshot it is decode-consistent, so skipped.
			if strict {
				if r := resolve(c); r != nil && r.Kind == yaml.ScalarNode && r.ShortTag() == "!!null" {
					return fmt.Errorf("line %d: a null list element is not allowed in configuration (it is dropped when decoded)", c.Line)
				}
			}
			if err := checkPlainKeyNode(c, strict); err != nil {
				return err
			}
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			k := n.Content[i]
			switch {
			case k.Kind != yaml.ScalarNode:
				return fmt.Errorf("line %d: key must be a plain scalar (an alias or complex key has no literal name)", k.Line)
			case k.ShortTag() == "!!binary":
				return fmt.Errorf("line %d: key must be a plain scalar (binary scalars are not allowed in configuration)", k.Line)
			case k.ShortTag() == "!!merge" && k.Value != "<<":
				return fmt.Errorf("line %d: key must be a plain scalar (a !!merge-tagged key must be \"<<\")", k.Line)
			}
			if err := checkPlainKeyNode(n.Content[i+1], strict); err != nil {
				return err
			}
		}
	}
	return nil
}

// resolve follows alias nodes to their target.
func resolve(n *yaml.Node) *yaml.Node {
	for n != nil && n.Kind == yaml.AliasNode {
		n = n.Alias
	}
	return n
}

// scalarValue is the string value of a scalar node (through aliases), or "".
func scalarValue(n *yaml.Node) string {
	if n = resolve(n); n != nil && n.Kind == yaml.ScalarNode && n.Tag != "!!null" {
		return n.Value
	}
	return ""
}

// mapValue returns the value node stored directly under key in mapping m
// (merge keys are not consulted), or nil.
func mapValue(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key && !isMergeKey(m.Content[i]) {
			return m.Content[i+1]
		}
	}
	return nil
}

// mergeSources returns the mappings a mapping merges in via "<<" keys.
func mergeSources(m *yaml.Node) []*yaml.Node {
	var out []*yaml.Node
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if !isMergeKey(m.Content[i]) {
			continue
		}
		v := resolve(m.Content[i+1])
		switch {
		case v == nil:
		case v.Kind == yaml.MappingNode:
			out = append(out, v)
		case v.Kind == yaml.SequenceNode:
			for _, e := range v.Content {
				if e = resolve(e); e != nil && e.Kind == yaml.MappingNode {
					out = append(out, e)
				}
			}
		}
	}
	return out
}

// hasMerge reports whether mapping m carries a "<<" merge key.
func hasMerge(m *yaml.Node) bool {
	if m == nil || m.Kind != yaml.MappingNode {
		return false
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if isMergeKey(m.Content[i]) {
			return true
		}
	}
	return false
}

// mergedHas reports whether a merge key supplies a non-empty value for key.
func mergedHas(m *yaml.Node, key string) bool {
	for _, src := range mergeSources(m) {
		if scalarValue(mapValue(src, key)) != "" || mergedHas(src, key) {
			return true
		}
	}
	return false
}

// refuseMergedTools refuses an edit when the top-level mapping (an agent file
// or the gateway root) has no direct tools: key but a merge key (<<) supplies
// one: the entries would be missed by a removal, and a new direct key would
// shadow them on an add.
func refuseMergedTools(root *yaml.Node) error {
	if mapValue(root, "tools") != nil {
		return nil
	}
	for _, src := range mergeSources(root) {
		if mapValue(src, "tools") != nil || refuseMergedTools(src) != nil {
			return errors.New("tools are supplied through a YAML merge key (<<); edit by hand")
		}
	}
	return nil
}

// findGrants returns the mapping items of the tools sequence whose resource is
// resource. An item that is an alias, or a mapping using a merge key, is not
// walked by the editor the way the decoder sees it; when such an item is (or
// may be) the grant being targeted the edit is refused rather than missed.
func findGrants(seq *yaml.Node, resource string) ([]*yaml.Node, error) {
	var out []*yaml.Node
	for _, item := range seq.Content {
		switch item.Kind {
		case yaml.AliasNode:
			if t := resolve(item); t != nil && grantResource(t) == resource {
				return nil, fmt.Errorf("the grant for %q is a YAML alias (*%s); edit it by hand", resource, item.Value)
			}
		case yaml.MappingNode:
			if grantResource(item) != resource {
				continue
			}
			if hasMerge(item) {
				return nil, fmt.Errorf("the grant for %q uses a YAML merge key (<<); edit it by hand", resource)
			}
			out = append(out, item)
		}
		// An item that is neither a mapping nor an alias to this resource is
		// not a grant for it; it is left for config validation to judge.
	}
	return out, nil
}

// grantResource is the resource of a grant mapping, looking through merge keys.
func grantResource(m *yaml.Node) string {
	if r := scalarValue(mapValue(m, "resource")); r != "" {
		return r
	}
	for _, src := range mergeSources(m) {
		if r := grantResource(src); r != "" {
			return r
		}
	}
	return ""
}

// grantTools reads a grant's tool list; it refuses a value it cannot edit.
func grantTools(item *yaml.Node) (list []string, all bool, err error) {
	v := mapValue(item, "tools")
	if v == nil || (v.Kind == yaml.ScalarNode && v.Tag == "!!null") {
		return nil, false, nil
	}
	if v.Kind == yaml.AliasNode {
		return nil, false, fmt.Errorf("the tools of grant %q are a YAML alias; edit it by hand", scalarValue(mapValue(item, "resource")))
	}
	if v.Kind != yaml.SequenceNode {
		return nil, false, fmt.Errorf("the tools of grant %q are not a list", scalarValue(mapValue(item, "resource")))
	}
	for _, e := range v.Content {
		s := scalarValue(e)
		if s == "*" {
			all = true
		}
		list = append(list, s)
	}
	return list, all && len(list) == 1, nil
}

// setScalar sets key to a string scalar in mapping m, replacing an existing
// value in place (keeping its comments) or appending the key.
func setScalar(m *yaml.Node, key, value string) {
	if v := mapValue(m, key); v != nil {
		v.Kind, v.Tag, v.Value, v.Style, v.Alias, v.Content = yaml.ScalarNode, "!!str", value, 0, nil, nil
		return
	}
	m.Content = append(m.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key},
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value})
}

// setSeq sets key to a sequence of string scalars in mapping m.
func setSeq(m *yaml.Node, key string, values []string) {
	items := make([]*yaml.Node, len(values))
	for i, s := range values {
		items[i] = &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: s}
	}
	if v := mapValue(m, key); v != nil {
		v.Kind, v.Tag, v.Value, v.Alias, v.Content = yaml.SequenceNode, "!!seq", "", nil, items
		return
	}
	m.Content = append(m.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key},
		&yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Content: items})
}

// deleteKey removes key and its value from mapping m.
func deleteKey(m *yaml.Node, key string) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key && !isMergeKey(m.Content[i]) {
			m.Content = append(m.Content[:i], m.Content[i+2:]...)
			return
		}
	}
}

// removeItems deletes the given items from seq. A comment written above a
// removed item goes with it; that is accepted.
func removeItems(seq *yaml.Node, items []*yaml.Node) {
	kept := seq.Content[:0:0]
	for _, it := range seq.Content {
		drop := false
		for _, d := range items {
			if it == d {
				drop = true
				break
			}
		}
		if !drop {
			kept = append(kept, it)
		}
	}
	seq.Content = kept
}

// WriteFileAtomic writes data to path via a temp file in the same directory,
// synced and renamed into place. An existing file keeps its mode; a new one
// is 0644. For callers that edit a configuration file from bytes they have
// already prepared and checked.
func WriteFileAtomic(path string, data []byte) error { return writeFileAtomic(path, data) }

// ExecAllowCovers reports whether any entry of allow subsumes the invocation
// (exe, args): the same executable and an args_prefix that is a prefix of
// args. A caller uses it to tell that a command is (still) runnable through
// an entry, e.g. after a narrowing revoke.
func ExecAllowCovers(allow []ExecEntry, exe string, args []string) bool {
	return ExecConfig{Allow: allow}.Allows(append([]string{exe}, args...))
}

func execArgsEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// refuseMergedExec refuses an exec edit when the exec rights cannot be read
// and edited plainly in the agent's own node: a merge key (<<) that supplies
// exec, an aliased exec: block, a merge-bearing exec: block, an aliased
// allow:, or an allow entry that is an alias or uses a merge key; and an
// anchor on the exec: node, the allow: node or any entry (another node may
// alias it, so editing it would change or dangle that holder). Policy: the
// mutators refuse to edit exec rights through a merge, alias or anchor; the
// operator edits those by hand.
func refuseMergedExec(agent *yaml.Node) error {
	exec := mapValue(agent, "exec")
	if exec == nil {
		if mergedExec(agent) {
			return errors.New("exec is supplied through a YAML merge key (<<); edit by hand")
		}
		// No literal exec: key and no merge, yet the decoder may still find
		// one: a key written as a YAML alias is invisible to the node view.
		cur, err := execState(agent)
		if err != nil {
			return err
		}
		if cur.Declared() {
			return errors.New(`"exec" is defined through a YAML alias key; edit by hand`)
		}
		return nil
	}
	if exec.Kind == yaml.AliasNode {
		return errors.New(`"exec" is a YAML alias; edit by hand`)
	}
	if hasMerge(exec) {
		return errors.New("exec uses a YAML merge key (<<); edit by hand")
	}
	if exec.Anchor != "" {
		return errors.New(`"exec" carries a YAML anchor (&` + exec.Anchor + `) that may be aliased elsewhere; edit by hand`)
	}
	allow := mapValue(exec, "allow")
	if allow == nil {
		// Same invariant: an allow: key written as an alias is invisible here
		// but live to the decoder.
		cur, err := execState(agent)
		if err != nil {
			return err
		}
		if len(cur.Allow) > 0 {
			return errors.New(`"exec.allow" is defined through a YAML alias key; edit by hand`)
		}
		return nil
	}
	if allow.Kind == yaml.AliasNode {
		return errors.New(`"exec.allow" is a YAML alias; edit by hand`)
	}
	if allow.Anchor != "" {
		return errors.New(`"exec.allow" carries a YAML anchor (&` + allow.Anchor + `) that may be aliased elsewhere; edit by hand`)
	}
	for _, item := range allow.Content {
		if item.Kind == yaml.AliasNode || hasMerge(item) {
			return errors.New("an exec.allow entry is a YAML alias or uses a merge key (<<); edit by hand")
		}
		if item.Anchor != "" {
			return errors.New("an exec.allow entry carries a YAML anchor (&" + item.Anchor + ") that may be aliased elsewhere; edit by hand")
		}
	}
	return nil
}

// mergedExec reports whether a merge key supplies an exec: block.
func mergedExec(m *yaml.Node) bool {
	for _, src := range mergeSources(m) {
		if mapValue(src, "exec") != nil || mergedExec(src) {
			return true
		}
	}
	return false
}

// execState decodes the agent and returns its effective exec config (merge
// keys followed, as apply would load it).
func execState(agent *yaml.Node) (ExecConfig, error) {
	var dec AgentDef
	if err := agent.Decode(&dec); err != nil {
		return ExecConfig{}, fmt.Errorf("the agent does not parse: %w", err)
	}
	return dec.Exec, nil
}

// GrantExec adds {exe, argsPrefix} to the agent's exec.allow. It only extends
// an exec block the agent already declares (runtime, url, timeout are not
// established here). A request an existing entry already subsumes (same exe,
// that entry's args_prefix a prefix of the request's) is the no-op change.
// Merged, aliased or anchored exec is refused. The node is untouched on error.
// The caller must still run the working-tree anchor checks (dangling alias,
// only-target-changed) before writing.
func GrantExec(agent *yaml.Node, exe string, argsPrefix []string) (GrantChange, error) {
	if exe == "" {
		return GrantChange{}, errors.New("grant: exec exe is required")
	}
	if err := refuseMergedExec(agent); err != nil {
		return GrantChange{}, err
	}
	cur, err := execState(agent)
	if err != nil {
		return GrantChange{}, err
	}
	if !cur.Declared() {
		return GrantChange{}, errors.New("grant: the agent declares no exec block; configure exec.runtime, url and timeout first")
	}
	change := GrantChange{Agent: agentName(agent)}
	if ExecAllowCovers(cur.Allow, exe, argsPrefix) {
		return change, nil
	}
	var entry *yaml.Node
	if len(argsPrefix) == 0 {
		// No args_prefix key at all: a bare grant adds no noise.
		entry = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: []*yaml.Node{
			{Kind: yaml.ScalarNode, Tag: "!!str", Value: "exe"},
			{Kind: yaml.ScalarNode, Tag: "!!str", Value: exe},
		}}
	} else if entry, err = toNode(ExecEntry{Exe: exe, ArgsPrefix: argsPrefix}); err != nil {
		return GrantChange{}, err
	}
	execNode, err := childOfKind(agent, "exec", yaml.MappingNode)
	if err != nil {
		return GrantChange{}, err
	}
	seq, err := childOfKind(execNode, "allow", yaml.SequenceNode)
	if err != nil {
		return GrantChange{}, err
	}
	seq.Content = append(seq.Content, entry)
	return GrantChange{Agent: change.Agent, Kind: "exec", Exe: exe, Args: argsPrefix, Widened: true}, nil
}

// RevokeExec removes the allow entry equal to {exe, argsPrefix} (exact match
// on both). An absent entry is the no-op change. Removing the last remaining
// entry is refused (apply rejects an empty allowlist; remove exec by hand).
// Merged, aliased or anchored exec is refused. The node is untouched on error.
// The caller must still run the working-tree anchor checks (dangling alias,
// only-target-changed) before writing.
func RevokeExec(agent *yaml.Node, exe string, argsPrefix []string) (GrantChange, error) {
	if exe == "" {
		return GrantChange{}, errors.New("revoke: exec exe is required")
	}
	if err := refuseMergedExec(agent); err != nil {
		return GrantChange{}, err
	}
	cur, err := execState(agent)
	if err != nil {
		return GrantChange{}, err
	}
	change := GrantChange{Agent: agentName(agent)}
	// Match structurally on the node items, so the removed node is always the
	// one that decodes to the requested entry. An item that is not a plain
	// mapping (e.g. a null, which the decoder silently drops) is unreadable.
	seq := mapValue(mapValue(agent, "exec"), "allow")
	if seq == nil {
		return change, nil
	}
	if seq.Kind != yaml.SequenceNode {
		return GrantChange{}, errors.New("revoke: exec.allow is not a list; edit by hand")
	}
	var match []*yaml.Node
	for _, item := range seq.Content {
		var e ExecEntry
		if item.Kind != yaml.MappingNode || item.Decode(&e) != nil {
			return GrantChange{}, errors.New("revoke: exec.allow has an entry that is not a plain mapping; edit by hand")
		}
		if e.Exe == exe && execArgsEqual(e.ArgsPrefix, argsPrefix) {
			match = append(match, item)
		}
	}
	if len(seq.Content) != len(cur.Allow) {
		return GrantChange{}, errors.New("revoke: exec.allow could not be read plainly; edit by hand")
	}
	if len(match) == 0 {
		return change, nil
	}
	if len(match) == len(seq.Content) {
		return GrantChange{}, errors.New("revoke: that is the last exec.allow entry; removing it would leave an empty allowlist; edit by hand")
	}
	removeItems(seq, match)
	return GrantChange{Agent: change.Agent, Kind: "exec", Exe: exe, Args: argsPrefix}, nil
}

// spawnTargets decodes the agent's may_spawn list (following aliases and merge
// keys as the config decoder would), so a caller sees what apply would.
func spawnTargets(agent *yaml.Node) ([]SpawnTarget, error) {
	var a AgentDef
	if err := agent.Decode(&a); err != nil {
		return nil, fmt.Errorf("the agent does not parse: %w", err)
	}
	return a.MaySpawn, nil
}

// mergedSpawn reports whether a merge key (<<), recursively, supplies a
// may_spawn list to the mapping.
func mergedSpawn(agent *yaml.Node) bool {
	for _, src := range mergeSources(agent) {
		if mapValue(src, "may_spawn") != nil || mergedSpawn(src) {
			return true
		}
	}
	return false
}

// refuseMergedSpawn refuses an edit when the agent's may_spawn list is reachable
// only in a way the node view cannot edit faithfully: supplied through a merge
// key, written as a YAML alias, carrying an anchor, or holding an alias/merge/
// anchored entry. Mirrors refuseMergedExec for the root-level may_spawn list.
func refuseMergedSpawn(agent *yaml.Node) error {
	ms := mapValue(agent, "may_spawn")
	if ms == nil {
		if mergedSpawn(agent) {
			return errors.New("may_spawn is supplied through a YAML merge key (<<); edit by hand")
		}
		// A may_spawn: key written as a YAML alias is invisible to the node view
		// but live to the decoder.
		cur, err := spawnTargets(agent)
		if err != nil {
			return err
		}
		if len(cur) > 0 {
			return errors.New(`"may_spawn" is defined through a YAML alias key; edit by hand`)
		}
		return nil
	}
	if ms.Kind == yaml.AliasNode {
		return errors.New(`"may_spawn" is a YAML alias; edit by hand`)
	}
	if ms.Anchor != "" {
		return errors.New(`"may_spawn" carries a YAML anchor (&` + ms.Anchor + `) that may be aliased elsewhere; edit by hand`)
	}
	for _, item := range ms.Content {
		if item.Kind == yaml.AliasNode || hasMerge(item) {
			return errors.New("a may_spawn entry is a YAML alias or uses a merge key (<<); edit by hand")
		}
		if item.Anchor != "" {
			return errors.New("a may_spawn entry carries a YAML anchor (&" + item.Anchor + ") that may be aliased elsewhere; edit by hand")
		}
	}
	return nil
}

// GrantSpawn adds the {role, workflow} target to the agent's may_spawn list: a
// widening. A target already present is the no-op change. role and workflow are
// both required. The node is left untouched on error or no-op.
func GrantSpawn(agent *yaml.Node, role, workflow string) (GrantChange, error) {
	if role == "" || workflow == "" {
		return GrantChange{}, errors.New("grant: a spawn target needs both a role and a workflow")
	}
	if err := refuseMergedSpawn(agent); err != nil {
		return GrantChange{}, err
	}
	cur, err := spawnTargets(agent)
	if err != nil {
		return GrantChange{}, err
	}
	change := GrantChange{Agent: agentName(agent)}
	for _, t := range cur {
		if t.Role == role && t.Workflow == workflow {
			return change, nil // already held
		}
	}
	entry, err := toNode(SpawnTarget{Role: role, Workflow: workflow})
	if err != nil {
		return GrantChange{}, err
	}
	seq, err := childOfKind(agent, "may_spawn", yaml.SequenceNode)
	if err != nil {
		return GrantChange{}, err
	}
	seq.Content = append(seq.Content, entry)
	return GrantChange{Agent: change.Agent, Kind: "spawn", SpawnRole: role, SpawnWorkflow: workflow, Widened: true}, nil
}

// RevokeSpawn removes the {role, workflow} target from the agent's may_spawn
// list: a narrowing. A target the agent does not hold is the no-op change.
// Unlike exec, the last entry MAY be revoked — an empty may_spawn is the valid
// default-deny state — and the emptied key is removed. The node is left
// untouched on error or no-op.
func RevokeSpawn(agent *yaml.Node, role, workflow string) (GrantChange, error) {
	if role == "" || workflow == "" {
		return GrantChange{}, errors.New("revoke: a spawn target needs both a role and a workflow")
	}
	if err := refuseMergedSpawn(agent); err != nil {
		return GrantChange{}, err
	}
	cur, err := spawnTargets(agent)
	if err != nil {
		return GrantChange{}, err
	}
	change := GrantChange{Agent: agentName(agent)}
	seq := mapValue(agent, "may_spawn")
	if seq == nil || (seq.Kind == yaml.ScalarNode && seq.Tag == "!!null") {
		return change, nil // absent or null: nothing held (the valid default-deny state)
	}
	if seq.Kind != yaml.SequenceNode {
		return GrantChange{}, errors.New("revoke: may_spawn is not a list; edit by hand")
	}
	// Match structurally on the node items, so the removed node is the one that
	// decodes to the requested target. Any item that is not a plain mapping is
	// unreadable to the node view the decoder would still read.
	var match []*yaml.Node
	for _, item := range seq.Content {
		var tgt SpawnTarget
		if item.Kind != yaml.MappingNode || item.Decode(&tgt) != nil {
			return GrantChange{}, errors.New("revoke: a may_spawn entry is not a plain mapping; edit by hand")
		}
		if tgt.Role == role && tgt.Workflow == workflow {
			match = append(match, item)
		}
	}
	if len(seq.Content) != len(cur) {
		return GrantChange{}, errors.New("revoke: may_spawn could not be read plainly; edit by hand")
	}
	if len(match) == 0 {
		return change, nil
	}
	if len(match) == len(seq.Content) {
		// The last target(s): removing them empties may_spawn, which is a valid
		// "spawns nothing" state. Drop the key rather than leave may_spawn: [].
		// But if a merge key also supplies may_spawn, deleting the direct key
		// would expose the merged list — a widening disguised as a revoke.
		if mergedSpawn(agent) {
			return GrantChange{}, errors.New("revoke: a YAML merge key (<<) also supplies may_spawn; removing the direct key would expose it; edit by hand")
		}
		deleteKey(agent, "may_spawn")
	} else {
		removeItems(seq, match)
	}
	return GrantChange{Agent: change.Agent, Kind: "spawn", SpawnRole: role, SpawnWorkflow: workflow}, nil
}

// SetAgentEnabled sets the top-level `enabled` key of the agent file at
// agentPath to the given bool, replacing only that value node (the key is
// added when absent). Every other value and comment is preserved; the file is
// re-serialized, so indentation and blank lines may change. An `enabled`
// supplied through a `<<` merge is overridden by the direct key.
//
// It fails closed: before anything is written, the edited document is encoded
// and decoded, the decoded agent must read the requested state, and the
// decoded document minus `enabled` must equal the original's minus `enabled`
// (so nothing but `enabled` changed). Otherwise an error is returned and the
// file is untouched. An `enabled` value that carries a YAML anchor is refused,
// since it may be aliased elsewhere and replacing it would orphan the alias.
func SetAgentEnabled(agentPath string, enabled bool) error {
	orig, err := os.ReadFile(agentPath)
	if err != nil {
		return err
	}
	var before map[string]any
	if err := yaml.Unmarshal(orig, &before); err != nil {
		return fmt.Errorf("%s: %w", agentPath, err)
	}
	delete(before, "enabled")
	return editYAML(agentPath, false, func(root *yaml.Node) error {
		val := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: strconv.FormatBool(enabled)}
		found := false
		for i := 0; i+1 < len(root.Content); i += 2 {
			if root.Content[i].Value != "enabled" || isMergeKey(root.Content[i]) {
				continue
			}
			old := root.Content[i+1]
			if old.Anchor != "" {
				return fmt.Errorf("%s: \"enabled\" carries a YAML anchor and may be aliased elsewhere; set enabled directly (not via an anchor) in the source config and re-apply", agentPath)
			}
			// Replace the value node (never edit through an alias), keeping
			// its comments.
			val.HeadComment, val.LineComment, val.FootComment = old.HeadComment, old.LineComment, old.FootComment
			root.Content[i+1] = val
			found = true
			break
		}
		if !found {
			root.Content = append(root.Content,
				&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "enabled"}, val)
		}
		// Verify the exact bytes that will be written decode to the requested
		// state, so the kill switch can never report success without flipping.
		out, err := EncodeConfigDoc(&yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{root}})
		if err != nil {
			return fmt.Errorf("%s: %w", agentPath, err)
		}
		var def AgentDef
		if err := yaml.Unmarshal(out, &def); err != nil {
			return fmt.Errorf("%s: the edited file does not decode: %w", agentPath, err)
		}
		if def.IsEnabled() != enabled {
			return fmt.Errorf("%s: the edit did not take effect (enabled would read %t); set enabled directly in the source config and re-apply", agentPath, def.IsEnabled())
		}
		var after map[string]any
		if err := yaml.Unmarshal(out, &after); err != nil {
			return fmt.Errorf("%s: the edited file does not decode: %w", agentPath, err)
		}
		delete(after, "enabled")
		if !reflect.DeepEqual(before, after) {
			return fmt.Errorf("%s: the edit would change more than \"enabled\"; set enabled directly in the source config and re-apply", agentPath)
		}
		return nil
	})
}
