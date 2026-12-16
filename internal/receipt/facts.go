// Package receipt builds and renders the ask receipt — the honest account of
// what a run did — from the run's own ledger alone, so it is reconstructable
// readily at any time (on the CLI, over serve, after a restart). It keeps two
// classes of fact strictly apart: OBSERVED facts (measured, recorded as the run
// happened, chain-verified) and OPERATOR-DECLARED labels (grounding and the
// tool read/write class, the operator's configuration recorded at run time —
// declarations, never measurements).
package receipt

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/agenthof/agenthof/internal/completeness"
	"github.com/agenthof/agenthof/internal/investigate"
)

// RouterRole and RouterWorkflow name the installed classifier the ask
// orchestrator spawns first; it is never a menu choice and is not the answering
// leaf. The receipt identifies the leaf as the non-router spawn.
const (
	RouterRole     = "router-chat"
	RouterWorkflow = "router-chat"
)

// doorKinds are the run-ledger event kinds that record a door call.
var doorKinds = map[string]bool{"model_call": true, "tool_call": true, "exec": true, "spawn": true}

// callCounts is what one run's ledger recorded for the model or tool calls
// under one label, by status. A streamed model call is recorded once as started
// and never as succeeded, so it is counted apart from both.
type callCounts struct {
	attempted, succeeded, streaming, refused int
}

// agentEvidence is what a run's ledger recorded about one agent's calls that
// bears on where an answer came from: whether it generated at all, and how many
// read-only tool calls of its own succeeded.
type agentEvidence struct {
	generated bool
	reads     int
}

// runFacts is the per-run door evidence the receipt reports, read from that
// run's ledger records. writes and reads use the OPERATOR-DECLARED tool_class
// recorded on each tool_call; classRecorded is true once any succeeded
// tool_call carried a class, so a pre-feature run (no class recorded) is told
// apart from a run that genuinely made no classified calls.
type runFacts struct {
	doors         map[string]int
	modelKinds    map[string]int
	calls         map[string]*callCounts
	writes        map[string]int
	succeededTool int // succeeded tool calls (whole run), classified or not
	classRecorded bool
	agents        map[string]*agentEvidence
}

func newRunFacts() *runFacts {
	return &runFacts{doors: map[string]int{}, modelKinds: map[string]int{}, calls: map[string]*callCounts{},
		writes: map[string]int{}, agents: map[string]*agentEvidence{}}
}

// add folds one run-ledger door record into the facts.
func (f *runFacts) add(r investigate.Record) {
	f.doors[r.Kind]++
	var label string
	switch r.Kind {
	case "model_call":
		f.modelKinds[r.CallKind]++
		label = "model " + kindLabel(r.CallKind)
	case "tool_call":
		label = "tool (no resource recorded)"
		if len(r.ResourcesTouched) > 0 {
			label = "tool resource " + strings.Join(r.ResourcesTouched, "+")
		}
	default:
		return
	}
	c := f.calls[label]
	if c == nil {
		c = &callCounts{}
		f.calls[label] = c
	}
	c.attempted++
	switch r.Status {
	case "succeeded":
		c.succeeded++
	case "refused":
		c.refused++
	case "started":
		if r.Kind == "model_call" {
			c.streaming++
		}
	}
	ev := f.agents[r.Agent]
	if ev == nil {
		ev = &agentEvidence{}
		f.agents[r.Agent] = ev
	}
	if r.Kind == "model_call" {
		if r.CallKind == "chat" && (r.Status == "succeeded" || r.Status == "started") {
			ev.generated = true
		}
		return
	}
	if r.Status != "succeeded" {
		return
	}
	f.succeededTool++
	// The read/write class is the operator-declared tool_class recorded on the
	// event. Absent means the run predates receipt recording: counted toward
	// succeededTool (so the degradation line is honest) but never as a write or
	// a read, so a pre-feature run never prints a false "0 writes" or an
	// inflated retrieval count.
	switch r.ToolClass {
	case "read_only":
		f.classRecorded = true
		ev.reads++
	case "write":
		f.classRecorded = true
		f.writes[r.Tool+" on "+strings.Join(r.ResourcesTouched, "+")]++
	}
}

func kindLabel(kind string) string {
	if kind == "" {
		return "(kind not recorded)"
	}
	return kind
}

func countList(counts map[string]int) string {
	names := make([]string, 0, len(counts))
	for n := range counts {
		names = append(names, n)
	}
	sort.Strings(names)
	parts := make([]string, len(names))
	for i, n := range names {
		parts[i] = fmt.Sprintf("%s ×%d", n, counts[n])
	}
	return strings.Join(parts, ", ")
}

func doorSummary(counts, modelKinds map[string]int) string {
	if len(counts) == 0 {
		return "none"
	}
	kinds := make([]string, 0, len(counts))
	for k := range counts {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	parts := make([]string, 0, len(kinds))
	for _, k := range kinds {
		if _, bare := modelKinds[""]; k != "model_call" || (bare && len(modelKinds) == 1) {
			parts = append(parts, fmt.Sprintf("%s x%d", k, counts[k]))
			continue
		}
		mk := make([]string, 0, len(modelKinds))
		for c := range modelKinds {
			mk = append(mk, c)
		}
		sort.Strings(mk)
		for i, c := range mk {
			part := fmt.Sprintf("%s x%d", kindLabel(c), modelKinds[c])
			if i == 0 {
				part = "model_call " + part
			}
			parts = append(parts, part)
		}
	}
	return strings.Join(parts, ", ")
}

// render prints the run's door facts under its receipt line. integrity (the
// run's chain verdict) and comp (its completeness verdict) qualify the counts.
func (f *runFacts) render(w io.Writer, integrity, comp string) {
	q := ""
	switch {
	case integrity != "verified":
		q = " (ledger integrity not verified)"
		_, _ = fmt.Fprintf(w, "    this run's ledger chain did not verify (%s): the counts below are from the records that could be read and may be partial\n", integrity)
	case comp == completeness.Gap:
		_, _ = fmt.Fprintln(w, "    ledger completeness gap: this ledger does not account for every door call the run made, so the counts below may be short")
	case comp == completeness.Unterminated:
		_, _ = fmt.Fprintln(w, "    ledger completeness unterminated: this ledger has no final record, so calls made after its last record are not counted below")
	}
	_, _ = fmt.Fprintf(w, "    door calls: %s%s\n", doorSummary(f.doors, f.modelKinds), q)
	labels := make([]string, 0, len(f.calls))
	for l := range f.calls {
		labels = append(labels, l)
	}
	sort.Strings(labels)
	refused, refusedBy := 0, map[string]int{}
	for _, l := range labels {
		c := f.calls[l]
		_, _ = fmt.Fprintf(w, "    %s: attempted ×%d (succeeded ×%d)", l, c.attempted, c.succeeded)
		if c.streaming > 0 {
			_, _ = fmt.Fprintf(w, ", streaming ×%d (started; the ledger does not record how a streamed call ended)", c.streaming)
		}
		_, _ = fmt.Fprintln(w, q)
		if c.refused > 0 {
			refused += c.refused
			refusedBy[l] = c.refused
		}
	}
	// The write/read split is the operator-declared tool_class. When a run
	// recorded no class (it predates receipt recording), its succeeded tool
	// calls are reported as not-recorded rather than as "0 writes".
	if f.classRecorded || f.succeededTool == 0 {
		writes := 0
		for _, n := range f.writes {
			writes += n
		}
		_, _ = fmt.Fprintf(w, "    write-tool calls succeeded: %d", writes)
		if writes > 0 {
			_, _ = fmt.Fprintf(w, " (%s)", countList(f.writes))
		}
		_, _ = fmt.Fprintln(w, q)
	} else {
		_, _ = fmt.Fprintf(w, "    %d tool calls succeeded; read/write not recorded for this run (it predates receipt recording)%s\n", f.succeededTool, q)
	}
	_, _ = fmt.Fprintf(w, "    refused model or tool calls: %d", refused)
	if refused > 0 {
		_, _ = fmt.Fprintf(w, " (%s)", countList(refusedBy))
	}
	_, _ = fmt.Fprintln(w, q)
	if f.doors["exec"]+f.doors["spawn"] > 0 {
		_, _ = fmt.Fprintln(w, "    exec and spawn refusals are not counted here")
	}
	if f.doors["spawn"] > 0 {
		_, _ = fmt.Fprintln(w, "    this leaf made spawn calls; a run it started has a ledger of its own, and that run's door calls are not counted here")
	}
}

// assertedLine is an agent's OPERATOR-DECLARED grounding beside what the leaf's
// ledger OBSERVED (reads: its succeeded read-only tool calls). A grounded or
// mixed declaration with no retrieval behind it is printed as declared only;
// an agent whose grounding token is "none" (or absent) has none declared. When
// the run predates receipt recording, retrieval is reported as not-recorded
// rather than as "no retrieval observed".
func assertedLine(name, grounding string, reads int, retrievalNotRecorded bool) string {
	observed := "no retrieval observed in the run ledger"
	if reads > 0 {
		observed = fmt.Sprintf("retrieval observed (read-tool call ×%d) in the run ledger", reads)
	} else if retrievalNotRecorded {
		observed = "retrieval not recorded for this run (it predates receipt recording)"
	}
	switch grounding {
	case "grounded":
		if reads == 0 {
			return fmt.Sprintf("%s: declared grounded; %s", name, observed)
		}
		return fmt.Sprintf("%s: grounded — declared to answer from your data; %s", name, observed)
	case "mixed":
		if reads == 0 {
			return fmt.Sprintf("%s: declared mixed; %s", name, observed)
		}
		return fmt.Sprintf("%s: mixed — declared to answer from your notes and the model; %s", name, observed)
	case "generated":
		return fmt.Sprintf("%s: agent-asserted: generated from the model's own knowledge — not your data; %s", name, observed)
	case "none":
		return fmt.Sprintf("%s: no provenance declared; %s", name, observed)
	case "":
		// An absent token means the run predates receipt recording.
		return fmt.Sprintf("%s: grounding not recorded for this run (predates receipt recording); %s", name, observed)
	}
	// A non-empty token this binary does not recognize (a future or tampered
	// value): render it verbatim, never as a known state.
	return fmt.Sprintf("%s: unrecognized grounding declaration %q; %s", name, grounding, observed)
}
