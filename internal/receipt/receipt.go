package receipt

import (
	"fmt"
	"io"
	"path/filepath"
	"sort"
	"strings"

	"github.com/agenthof/agenthof/internal/engine"
	"github.com/agenthof/agenthof/internal/investigate"
)

// Schema is the receipt JSON contract version. Additive-only thereafter
// (Article VIII), so a client may rely on a field once it ships.
const Schema = "receipt/1"

// Receipt is the structured account of one ask run, built from its ledger
// alone. Its two blocks ARE the evidence-class split the governance invariant
// requires: Observed holds measured facts recorded as the run happened;
// Declared holds what was declared, not measured — the operator's grounding
// configuration and the caller's asserted (unverified) invoker. It never
// carries an answer body, preview, or tool arguments.
type Receipt struct {
	Schema  string `json:"schema"`
	RunID   string `json:"run_id"`
	Outcome string `json:"outcome"`          // answered | no_route | failed | refused | unterminated
	Detail  string `json:"detail,omitempty"` // the ledger's terminal reason, for a non-answered outcome

	Observed Observed `json:"observed"`
	Declared Declared `json:"declared"`
}

// Observed is the "enforced by construction" block: measured, recorded as the
// run happened, chain-verified.
type Observed struct {
	NoAnswerLeafRunID string       `json:"no_answer_leaf_run_id,omitempty"`
	InvokerVerified   string       `json:"invoker_verified,omitempty"` // oidc display, when verified
	Spawns            []SpawnFact  `json:"spawns,omitempty"`
	Ledgers           []LedgerFact `json:"ledgers,omitempty"`
}

// Declared is the "agent-asserted" block: what was declared, not measured —
// declared in configuration (an agent's grounding) or by the caller (the
// asserted, unverified invoker) — beside the observed retrieval that does or
// does not stand behind a grounding declaration.
type Declared struct {
	InvokerAsserted string          `json:"invoker_asserted,omitempty"` // caller-asserted (unverified) invoker
	Agents          []AssertedAgent `json:"agents,omitempty"`
}

// SpawnFact is one child the run spawned, as the parent's spawn event recorded
// it. The per-run door facts are kept internal for now (rendered into text);
// the JSON exposes the identity, tier, output digest and ledger verdicts a
// client needs today (M3 — the door-count detail is added when a JSON consumer
// exists).
type SpawnFact struct {
	Role         string                             `json:"role"`
	Workflow     string                             `json:"workflow"`
	RunID        string                             `json:"run_id"`
	Tier         string                             `json:"containment_tier"`
	Artifacts    map[string]engine.ChildArtifactRef `json:"measured_artifact,omitempty"`
	OutputSHA    string                             `json:"output_sha,omitempty"`
	HaveLedger   bool                               `json:"have_ledger"`
	Integrity    string                             `json:"integrity,omitempty"`
	Completeness string                             `json:"completeness,omitempty"`
	facts        *runFacts
}

// LedgerFact is one run ledger's chain/completeness verdict and, for a verified
// chain, its head — the value to record off the machine and re-check.
type LedgerFact struct {
	ID           string `json:"id"`
	Integrity    string `json:"integrity"`
	Completeness string `json:"completeness"`
	HeadHash     string `json:"head_hash,omitempty"`
	HeadCount    int    `json:"head_count,omitempty"`
}

// AssertedAgent is one leaf agent's operator-declared grounding beside the
// observed retrieval, and the rendered line a text/TUI client shows.
// RetrievalRecorded is false on a run that predates receipt recording (no
// tool_class on its calls): then Reads is 0 because the classification is
// unavailable, NOT because no read happened — a JSON reader must not read that
// 0 as "zero reads".
type AssertedAgent struct {
	Name              string `json:"name"`
	Grounding         string `json:"declared_grounding"` // none|generated|grounded|mixed ("" = not recorded, pre-feature)
	Reads             int    `json:"reads_observed"`
	RetrievalRecorded bool   `json:"retrieval_recorded"`
	Line              string `json:"line"`
}

// Build assembles the receipt for runID from the run subtree's ledgers alone.
// A torn or broken root ledger is an error, never a partial receipt.
func Build(logDir, runID string) (Receipt, error) {
	res, err := investigate.Timeline(logDir, "", investigate.Filter{Run: runID}, investigate.Options{})
	if err != nil {
		return Receipt{}, err
	}
	events, _, err := engine.ReadLog(logDir, runID)
	if err != nil {
		return Receipt{}, fmt.Errorf("the run ledger could not be read in full: %w", err)
	}

	facts := map[string]*runFacts{}
	haveLedger := map[string]bool{}
	integrity := map[string]string{}
	complete := map[string]string{}
	for _, src := range res.Sources {
		if src.Kind == "run" {
			id := strings.TrimSuffix(filepath.Base(src.Path), ".jsonl")
			haveLedger[id] = true
			integrity[id] = src.Integrity
			complete[id] = src.Completeness
		}
	}
	for _, r := range res.Events {
		if r.Source == "run" && doorKinds[r.Kind] {
			if facts[r.RunID] == nil {
				facts[r.RunID] = newRunFacts()
			}
			facts[r.RunID].add(r)
		}
	}

	rcpt := Receipt{Schema: Schema, RunID: runID}

	// Invoker + terminal, from the root ledger.
	var terminal, terminalReason string // "succeeded" | "failed" | "refused" | "" (unterminated)
	for _, e := range events {
		switch e.Type {
		case "workflow_started":
			inv := e.Binding.Invoker
			if inv.Method == "oidc" {
				rcpt.Observed.InvokerVerified = inv.Display()
			} else {
				rcpt.Declared.InvokerAsserted = fmt.Sprintf("invoker: %s (%s by the caller, not verified)", inv.Display(), inv.Method)
			}
		case "workflow_finished":
			terminal, terminalReason = e.Status, e.Reason
		case "run_refused":
			terminal, terminalReason = "refused", e.Reason
		}
	}

	// The answering leaf is the spawn the orchestrator recorded that is not the
	// router. The menu excludes only the exact router-chat/router-chat pair, so
	// a leaf may legitimately carry the router's role under another workflow —
	// match both role and workflow, never role alone.
	leafRunID := ""
	for _, e := range events {
		if e.Type == "spawn" && e.ChildRunID != "" && (e.ChildRole != RouterRole || e.ChildWorkflow != RouterWorkflow) {
			leafRunID = e.ChildRunID
		}
	}
	answered := terminal == "succeeded" && leafRunID != ""
	switch {
	case terminal == "refused":
		rcpt.Outcome = "refused"
	case terminal == "":
		rcpt.Outcome = "unterminated"
	case terminal == "failed":
		rcpt.Outcome = "failed"
	case leafRunID != "":
		rcpt.Outcome = "answered"
	default:
		rcpt.Outcome = "no_route"
	}
	if leafRunID != "" && !answered {
		rcpt.Observed.NoAnswerLeafRunID = leafRunID
	}
	if rcpt.Outcome != "answered" {
		rcpt.Detail = terminalReason
	}

	// Per-spawn observed facts, in the root ledger's order.
	for _, e := range events {
		if e.Type != "spawn" || e.ChildRunID == "" {
			continue
		}
		tier := e.ChildConfiner
		if tier == "" {
			tier = "none recorded"
		}
		if len(e.ChildConfinerOpts) > 0 {
			tier += " (" + strings.Join(e.ChildConfinerOpts, ", ") + ")"
		}
		sf := SpawnFact{
			Role: e.ChildRole, Workflow: e.ChildWorkflow, RunID: e.ChildRunID, Tier: tier,
			Artifacts: e.ChildArtifact, OutputSHA: e.OutputSHA,
			HaveLedger: haveLedger[e.ChildRunID], Integrity: integrity[e.ChildRunID], Completeness: complete[e.ChildRunID],
		}
		if sf.HaveLedger {
			sf.facts = facts[e.ChildRunID]
			if sf.facts == nil {
				sf.facts = newRunFacts()
			}
		}
		rcpt.Observed.Spawns = append(rcpt.Observed.Spawns, sf)
	}

	// Ledger verdicts, in the timeline's source order.
	for _, s := range res.Sources {
		if s.Kind != "run" {
			continue
		}
		id := strings.TrimSuffix(filepath.Base(s.Path), ".jsonl")
		comp := s.Completeness
		if comp == "" {
			comp = "not checked"
		}
		lf := LedgerFact{ID: id, Integrity: s.Integrity, Completeness: comp}
		if s.Integrity == "verified" {
			if c, hash := ledgerHead(logDir, id); hash != "" {
				lf.HeadHash, lf.HeadCount = hash, c
			}
		}
		rcpt.Observed.Ledgers = append(rcpt.Observed.Ledgers, lf)
	}

	// Agent-asserted provenance, only for an answered leaf, from the leaf
	// ledger's step_started records (per agent, in step order, dups preserved)
	// beside the leaf ledger's observed retrieval.
	if answered {
		leafFacts := facts[leafRunID]
		if leafFacts == nil {
			leafFacts = newRunFacts()
		}
		retrievalNotRecorded := leafFacts.succeededTool > 0 && !leafFacts.classRecorded
		// One line per DISTINCT step, in first-occurrence order: a fail-back
		// bounce re-emits a step's step_started, and the old receipt printed one
		// line per workflow step (never per re-run). An agent used in two
		// distinct steps still prints twice.
		seenStep := map[string]bool{}
		for _, r := range res.Events {
			if r.Source != "run" || r.RunID != leafRunID || r.Kind != "step_started" {
				continue
			}
			if seenStep[r.Step] {
				continue
			}
			seenStep[r.Step] = true
			ev := leafFacts.agents[r.Agent]
			if ev == nil || !ev.generated {
				continue
			}
			line := assertedLine(r.Agent, r.DeclaredGrounding, ev.reads, retrievalNotRecorded)
			if integrity[leafRunID] != "verified" {
				line += " (leaf ledger integrity not verified)"
			}
			rcpt.Declared.Agents = append(rcpt.Declared.Agents, AssertedAgent{
				Name: r.Agent, Grounding: r.DeclaredGrounding, Reads: ev.reads, RetrievalRecorded: !retrievalNotRecorded, Line: line,
			})
		}
	}

	return rcpt, nil
}

// ledgerHead returns the hash-verified head of run id's ledger as (count,
// hex-hash), or (0, "") when the ledger cannot be read or its chain does not
// fully verify. Read straight from disk so the investigate/1 JSON contract is
// unchanged.
func ledgerHead(logDir, runID string) (int, string) {
	_, head, err := engine.ReadLog(logDir, runID)
	if err != nil {
		return 0, ""
	}
	return head.Count, head.Hash
}

// outcomeLine states a non-answered outcome in one line. An answered run has
// none, so its receipt stays byte-for-byte with what the ask command has
// always printed.
func (r Receipt) outcomeLine() string {
	d := ""
	if r.Detail != "" {
		d = " (" + r.Detail + ")"
	}
	switch r.Outcome {
	case "no_route":
		return "no agent matched the request; no leaf ran"
	case "refused":
		return "this run was refused" + d
	case "failed":
		return "the run failed" + d
	case "unterminated":
		return "this run has no final record (in flight or interrupted); what the ledger holds so far follows"
	}
	return ""
}

// RenderText writes the human receipt to w, byte-for-byte with what the ask
// command has always printed for an answered run.
func (r Receipt) RenderText(w io.Writer) {
	_, _ = fmt.Fprintf(w, "receipt for ask %s\n", r.RunID)
	if r.Observed.NoAnswerLeafRunID != "" {
		_, _ = fmt.Fprintf(w, "no answer was printed; run %s was recorded, and what the ledgers hold of it follows\n", r.Observed.NoAnswerLeafRunID)
	}
	if line := r.outcomeLine(); line != "" {
		_, _ = fmt.Fprintln(w, line)
	}
	_, _ = fmt.Fprintln(w, "enforced by construction (from the run ledgers — recorded as the run happened, the containment tier as the supervisor reported it — not the agents' own claims):")
	if r.Observed.InvokerVerified != "" {
		_, _ = fmt.Fprintf(w, "  invoker: %s (oidc, verified)\n", r.Observed.InvokerVerified)
	}
	for _, sp := range r.Observed.Spawns {
		_, _ = fmt.Fprintf(w, "  %s/%s  run %s: containment tier %s", sp.Role, sp.Workflow, sp.RunID, sp.Tier)
		if len(sp.Artifacts) > 0 {
			agents := make([]string, 0, len(sp.Artifacts))
			for a := range sp.Artifacts {
				agents = append(agents, a)
			}
			sort.Strings(agents)
			for _, a := range agents {
				ref := sp.Artifacts[a]
				_, _ = fmt.Fprintf(w, "; measured artifact %s %s:%s", a, ref.Kind, strings.Join(ref.Values, ","))
			}
		}
		_, _ = fmt.Fprintln(w)
		if sp.OutputSHA != "" {
			_, _ = fmt.Fprintf(w, "    output: artifact %s\n", sp.OutputSHA)
		}
		if !sp.HaveLedger {
			_, _ = fmt.Fprintln(w, "    door calls: no ledger found for this run")
			continue
		}
		if sp.facts == nil {
			// A receipt reconstructed from JSON carries no per-run door detail
			// (it is rendered server-side into the text form, not the struct).
			_, _ = fmt.Fprintln(w, "    door detail not carried in this form")
			continue
		}
		sp.facts.render(w, sp.Integrity, sp.Completeness)
	}
	for _, lf := range r.Observed.Ledgers {
		line := fmt.Sprintf("  ledger %s: chain %s, completeness %s", lf.ID, lf.Integrity, lf.Completeness)
		if lf.HeadHash != "" {
			line += fmt.Sprintf(", head %s (%d events)", lf.HeadHash, lf.HeadCount)
		}
		_, _ = fmt.Fprintln(w, line)
	}
	_, _ = fmt.Fprintln(w, "  door calls count every door the run opened, a refused or denied call included")
	_, _ = fmt.Fprintln(w, "  attempted and succeeded are the statuses the ledger recorded for each model or tool call; a call that failed or was refused may have been stopped at the door or may have reached the provider or resource first — the ledger does not say which")
	_, _ = fmt.Fprintln(w, "  a write-tool call is a tool call outside its resource's read_only_tools: that it happened and succeeded is the ledger's record, that it is a write is the operator's configuration")
	_, _ = fmt.Fprintln(w, "  limits: each record is hash-chained to the one before, so editing a record is caught by the next record's link — except the final record, which has none, and a rewrite that recomputes every later link to match. Those, with truncating or appending to a ledger, are caught only against the head shown on each verified ledger line, kept off this machine: record its hash and re-check later with `agenthof audit verify <run> --expect-head <hash>`. It is evidence, not a guarantee against someone who controls the ledger.")

	_, _ = fmt.Fprintln(w, "agent-asserted (declared in configuration or by the caller, not checked by agenthof):")
	if r.Declared.InvokerAsserted != "" {
		_, _ = fmt.Fprintf(w, "  %s\n", r.Declared.InvokerAsserted)
	}
	for _, a := range r.Declared.Agents {
		_, _ = fmt.Fprintf(w, "  %s\n", a.Line)
	}
	if len(r.Declared.Agents) > 0 {
		_, _ = fmt.Fprintln(w, "  an agent's line is printed only when its run ledger shows a chat model call that succeeded or was streamed; where the answer comes from is the agent's declaration, and the retrieval note counts the succeeded read-only tool calls in that ledger — it shows a read happened, not that the answer used what it returned")
	}
}
