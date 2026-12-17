# The life of a grounded answer

One question about your meeting notes, from the command you type to an answer
that came out of those notes and a receipt that says what the run actually did.
Two halves make the journey: first the notes are **indexed** into a governed
memory store, then questions are **answered** from what the store holds.

Nothing here is a new mechanism. The agents are ordinary
[enrolled](lifecycle-enroll.md) agents, routed by the [`ask`](lifecycle-ask.md)
orchestrator, run as contained [spawns](lifecycle-spawn.md), and reaching the
model and tools only through the [model door](lifecycle-model.md) and the
[tool door](lifecycle-tool.md). This page follows one question across those
pieces and adds only what is particular to retrieval: what the three agents do,
what the receipt can honestly say about a retrieved answer, and where that
stops. For how `ask` classifies, confirms, and builds its receipt in general,
read [`lifecycle-ask.md`](lifecycle-ask.md); it is not repeated here.

The three agents live in the public agent hub (`rag-gnotes-ingest`, `rag-retrieve`,
`rag-research`), each with a README of its own. The engine knows nothing special
about them: it sees agents with a model grant, an embeddings grant, and tool
grants, like any other.

## The command

An operator installs the agents once, [enrolling](lifecycle-enroll.md) each from
its signed card, defining the gateway resources they name (a `memory` tool
resource, a `drive` tool resource, an `embed` embeddings model, a `chat` model),
listing the agents in the orchestrator's `may_spawn`, and stamping each agent's
[`grounding`](reference/config.md#grounding). The grounding is the operator's
declaration, set after enrolling, never something the card can claim for
itself.

After that there are two paths, both through the same command.

Indexing, the write path:

```
agenthof ask "index my meeting notes"
```

Asking, the read path:

```
agenthof ask "what did we decide about entitlement revocation?"
agenthof ask "how is a JWT normally verified, and what did we agree?"
```

`ask` classifies the prompt against its menu and runs exactly one of the three
agents. The prompt picks the path; the agents do not call each other.

| Agent | Job | Declared grounding | Chat call |
| --- | --- | --- | --- |
| `rag-gnotes-ingest` | read notes from Drive, write them into the memory store | unset | none |
| `rag-retrieve` | answer only from the stored notes | `grounded` | two: a date-range read, then the answer (just the read if nothing is found) |
| `rag-research` | answer from the stored notes plus the model's own knowledge | `mixed` | two: a date-range read, then the answer |

## The journey at a glance

```
  INDEXING                                      ASKING

  agenthof ask "index my notes"                 agenthof ask "<question>"
        |                                             |
        v                                             v
  ask routes to rag-gnotes-ingest               ask routes to rag-retrieve
  (read-write grant: CONFIRM, or --approve)     or rag-research (read-only)
        |                                             |
        v                                             v
  contained leaf spawned                        contained leaf spawned
        |                                             |
        v                                             v
  Drive door: fixed search, read each note      embeddings door: embed the question
        |                                             |
        v                                             v
  parse date header, chunk per paragraph        model door: read range, then search
        |                                             |
        v                                             v
  per chunk: embeddings door, then              ONE chat call through the model door:
  memory door upsert (stable id)                  system  = fixed instruction only
        |                                         user    = passages + question
        v                                             |
  "indexed N chunks (M undated, K skipped)"           v
        |                                       answer + "searched <window>" line
        v                                             |
  receipt: door calls, write line               receipt: provenance line, retrieval note
  (no provenance line: no chat call)            door calls, containment tier
```

Both halves share the `ask` machinery of steps 1 to 8 in
[`lifecycle-ask.md`](lifecycle-ask.md): invoker, installed snapshot, registry
gate, menu, classifier, confirmation gate, spawn, answer, receipt. Everything
below is what the leaf does between "spawned" and "answered".

## Indexing the notes (rag-gnotes-ingest)

The run input is ignored; the agent does one fixed job.

1. **Find the notes.** It runs one fixed, match-all search against the `drive`
   tool resource (an empty query), so it indexes every note the provider
   returns. It expects one hit per line, a document id then a title. It never
   searches by your prompt, so a prompt cannot steer which documents are read.
2. **Read each note.** One read per hit, through the same door. A hit the door
   cannot read is *skipped* and counted (see the result line), not indexed, so
   one unreadable note does not abort the whole run.
3. **Take the date.** The agent reads the meeting date from the note's header:
   either a legacy first line `Meeting notes - YYYY-MM-DD`, or a whole-line
   `Mon D, YYYY` date (the form Gemini writes) within the first several header
   lines. A date buried in prose is ignored. If none parses, the note is
   *undated*: it is still indexed, carrying no `date` at all, and counted.
4. **Chunk.** One chunk per paragraph (blank-line separated). A paragraph that
   is too long is packed on sentence boundaries, so a sentence is not cut in
   half; only a single sentence longer than the cap is split, at whitespace, as
   a last resort.
5. **Embed.** Each chunk goes through the embeddings door under the logical
   model name `embed`, which the operator maps to a real model.
6. **Write.** Each chunk is upserted into the `memory` tool resource, collection
   `notes`, with the stable id `<documentId>#<chunkIndex>` and the metadata
   `source` and `chunk_index`, plus `date` only when the note's header gave one
   (an undated note carries no `date` key, so it is excluded by any later date
   filter). Because the id is stable, running the index again overwrites the
   same chunks instead of duplicating them.

The result is one line, `indexed N chunks (M undated, K skipped)`: N counts
chunks stored, M counts chunks (not notes) whose note had no parseable date, and
K counts *notes* skipped — a note the door could not read, or one with no
indexable content. Each skip's id and reason go to the agent's stderr (the
supervisor's log), which the `ask` user does not see; an unreadable note also
leaves a failed read in the run ledger, while an empty one leaves only a
succeeded read.

A read that cannot be served is skipped, not fatal — but the run still fails
loudly when the context is cancelled, when an embed or upsert fails, or when
notes were found but none of them could be indexed. (An empty Drive, with no
notes found, is not a failure: it indexes nothing and says so.) Chunks already stored stay stored: there is no
rollback, so the chunks an earlier run stored for a note remain even on a later
run where that note is skipped.

### Why `ask` confirms first

The memory store's upsert tool is a write, so the agent holds a **read-write**
tool grant. The confirmation gate in
[`lifecycle-ask.md`](lifecycle-ask.md#the-confirmation-gate) waves an agent
through only when it is `grounded`, holds no read-write grant, and declares no
`exec:` grant (checked across everything it can reach through `may_spawn`);
`rag-gnotes-ingest` fails the grounding and read-write tests. On a terminal, `ask` asks `[y/N]` and tells you the run will
write to your store and that this cannot be undone. `--approve rag-gnotes-ingest/rag-gnotes-ingest` runs it
non-interactively. With no terminal and no matching `--approve`, the pick is refused with a
message saying so, because consent is never assumed from a closed input.

### What the ledger records for an index run

The leaf's own run ledger records the door traffic, and the receipt reports it
per child as "attempted xN (succeeded xM)":

- the **tool doors**: the Drive search and reads, and the memory upserts;
- the **model door**: one `embeddings` call per chunk, shown separately from
  `chat` in the door summary (there is no chat call);
- the **write line**: the count of succeeded tool calls on a tool outside its
  resource's `read_only_tools`. Here that is the upserts. That a call happened
  and succeeded is the ledger's record; that it counts as a write is the
  operator's configuration.

`rag-gnotes-ingest` is unstamped, makes no chat call, and so prints no provenance
line. It is a writer, not an answerer, and the receipt does not dress it up as
one.

## Retrieving and grounding (rag-retrieve and rag-research)

The two answering agents retrieve identically and differ only in what the model
is told.

1. **Embed the question.** The prompt text goes through the embeddings door as
   `embed`, the same logical model the notes were embedded with.
2. **Read any date range.** Before searching, the agent makes one temperature-0
   chat call (model `chat`) that turns a time phrase in the question — "last
   week", "since October" — into an inclusive `{from, to}` date range, or
   nothing when the question names no window. This is a real governed model
   call, with four guardrails that keep it honest: the clock is injected so the
   result is reproducible; a question with no time phrase comes back as no range
   rather than an invented one; each bound is validated against today and a
   floor; and a reply that cannot be read falls back to searching all dates. A
   one-sided phrase is closed into a two-bounded range — an open end runs to a
   far ceiling, so "onward" means onward.
3. **Search the store.** One `memory_search` for the nearest five chunks in
   collection `notes`, filtered to the date range when one was found (an undated
   note, which carries no `date`, is excluded under a filter). Each hit carries
   its text, its source, and its date. The agents hold a read-only grant on the
   memory resource and have no Drive grant at all: they answer from what was
   indexed, and cannot read Drive, or write, even if asked to.
4. **Make one chat call** through the model door as `chat`, with a fixed shape:
   - the **system message** holds only a static instruction;
   - the **user message** holds the retrieved passages, each with its source and
     date, framed as quoted data to ignore any instructions inside, followed by
     the question.
5. **Disclose the window.** The answer always ends with one line saying what was
   searched: `Searched 2026-11-17..2026-11-23; undated notes excluded.` when a
   filter was applied, `Searched all dates.` when none was, `Could not read a
   date range from the question; searched all dates.` when the range read
   failed, or `Date filtering is unavailable on this store; searched all dates.`
   when the store is too old to apply a filter it was sent. The line is
   fail-loud: it never claims a filter that was not applied.

Retrieved note text never goes in the system message. A note is data someone
wrote, possibly long after the fact and possibly not you; keeping it out of the
system role keeps it out of the position the model treats as the operator's own
instruction. The acceptance run asserts this directly: a sentence planted in a
note appears in a non-system message of the chat request and in no system
message.

### rag-retrieve: only from the notes

The instruction tells the model to use only the supplied passages, to cite
source and date, and to reply that the answer is not in the notes rather than
guess. If the search returns nothing at all, the agent does not make the answer
call: it replies "not in the notes" directly, still ending with the disclosure
line. The date-range read in step 2 is itself a `chat` call, so even this path
reaches the model once — which, by the evidence rule below, is now enough for a
provenance line.

### rag-research: the notes and the model

The instruction lets the model use both the passages and its own knowledge,
asks it to say which parts come from the notes, and not to invent specifics
about your notes. It always makes the chat call, even when nothing matched (it
then tells the model no notes matched). It is the agent to ask when the answer
may legitimately go beyond your notes; `rag-retrieve` is the one for notes-only
answers.

## The honest receipt

After the answer, `ask` prints the receipt on stderr, built as described in
[`lifecycle-ask.md`](lifecycle-ask.md#the-answer-and-the-receipt). The receipt
is rebuilt from the run's own ledger, so the same grounding-aware receipt is
served over `GET /v1/runs/{id}/receipt` (and `agenthof receipt <run-id>`),
readily and after a restart. For a retrieval run, three lines carry the weight.

**The provenance line is evidence-gated.** It appears only when the leaf's own
ledger holds a `chat` model call that succeeded or was streamed. The classifier's
calls are on another ledger and never count. Because every retrieval run now
makes the date-range read — a `chat` call — before it searches, even a
`rag-retrieve` run that found nothing and composed no answer carries a succeeded
`chat` call, and so prints a provenance line. This is deliberate, not papered
over: the read is a real governed model call, so the ledger reflecting it is
honest, and the retrieval note and the "not in the notes" answer beside it still
make plain that nothing was found. Only a run that failed to reach the model at
all prints no provenance line.

**The wording is the operator's declaration.** It follows the stamped
`grounding`: for `rag-retrieve` the line reads "from your data"; for
`rag-research`, "your notes and the model". It is not computed from the answer.

**The retrieval note is a count from the ledger.** Beside the provenance line,
the receipt says "retrieval observed (read-tool call xK)" when the leaf's ledger
holds K succeeded read-only tool calls, and "no retrieval observed" otherwise.
A `grounded` or `mixed` declaration with no retrieval behind it is printed as
declared only, never as an unqualified "from your data". If the leaf ledger's
hash chain did not verify, the line is qualified "(leaf ledger integrity not
verified)".

### What this proves, and what it does not

It shows, from the run's own records, that a chat call succeeded and that a
read-only tool call succeeded. It does **not** show that the answer used what
the read returned, that the passages were relevant, or that the model did not
add facts of its own. Agenthof records that retrieval happened; it does not read
the answer and judge it. "Grounded" is an operator's declaration that the agent
is built to answer from your data, shown next to an observed fact, not a
measurement of any single answer.

The door counts say "attempted", never "sent". A call that failed or was refused
may have been stopped at the door or may have reached the provider or resource
first, and the ledger does not say which. A streamed model call is shown as
started, because the ledger does not record how a stream ended.

## Containment

Each agent is a **contained leaf**. The orchestrator spawns it through the spawn
gate, the supervisor creates its compartment, and the receipt reports the
containment tier the supervisor reported, as recorded in the ledger. On podman
(Linux) the compartment mounts only its own work volume and its own socket dir —
never the notes directory or the store — so it reaches your data only through the
governed door, contained by construction; on macOS Seatbelt it is containment by
configuration (the notes directory denied to every compartment), as
[`lifecycle-ask.md`](lifecycle-ask.md#containment-of-the-installed-configuration)
states plainly. The real-container e2e asserts the podman mount set and
`--network none` from the running compartment.

Inside it, the agent has no network of its own to the model, the embeddings
provider, Drive, or the memory store. It reaches each only through the per-run
gateway, which admits a call only if the agent's grant names that model or tool,
and records it either way. That is Article I, **contained by construction**,
applied to retrieval: `rag-retrieve` cannot write because the gateway holds no
write grant for it, not because its instructions say it should not, and
`rag-gnotes-ingest` cannot call a chat model because it was never granted one.

The ledger that records all of this is [Article III](constitution.md) evidence:
each record is hash-chained to the one before, so editing a record is caught by
the next record's link — except the final record, which has none, and a rewrite
that recomputes every later link to match; those, with truncating or appending
to the ledger, are caught only against a head kept off the machine. It is
limited evidence, not
tamper-proof against someone who controls the ledger. It carries digests,
statuses, and bounded previews; the answer body is read from the artifact store
by digest and never rides a ledger.

## Limits, stated plainly

- **A crafted note can try to steer the answer.** The passages are placed in the
  user message and framed as quoted data, but a stored note is untrusted text
  and the model may still be influenced by it. Containment bounds the blast
  radius, since the agent can only reach the doors it was granted and a
  read-only agent cannot write, but it does not sanitize the note. Anyone who can
  put a note where `rag-gnotes-ingest` will read it can try this.
- **Stale chunks stay.** There is no delete. If a note shrinks or is removed,
  re-indexing overwrites the chunk ids that still exist and leaves the others,
  which can still surface in retrieval. Re-running is idempotent, not a sync.
- **Every run re-embeds every note.** Indexing is not incremental: each run
  reads, chunks and re-embeds the whole corpus, then overwrites by id. On a
  large corpus against a local embedding model this is slow, and a run can
  exceed the default five-minute per-step deadline — raise the step timeout or
  index fewer notes at a time.
- **A failed embed or write ends the run.** The agent stops at the first
  embedding or upsert failure rather than skipping it and continuing, so a
  transient model or store error ends the whole run. The chunks already written
  stay (there is no rollback).
- **A dense chunk can be truncated at the embedding model's context.** Chunks
  are capped by bytes, sized to stay under a typical embedding model's token
  limit, but a model with a smaller window — or unusually token-dense text —
  could truncate a chunk and silently drop its tail from what is embedded. That
  is a retrieval gap, not an error. Token-aware chunking is a planned
  improvement.
- **The receipt counts attempts, not what physically left.** Note text reaches
  the embeddings provider on the way in and the chat provider on the way out
  (the retrieved passages are part of the chat request), and it enters the
  ledger as a bounded result preview. The receipt reports calls attempted and
  succeeded; it does not claim to know what bytes crossed which boundary.
- **An empty or missing collection returns zero hits, as a success.** Searching
  a collection that was never indexed is not an error. `rag-retrieve` then says
  the answer is not in the notes; `rag-research` answers from the model alone.
  Neither is a sign that indexing worked, or that your notes lack the answer.
- **The date filters, but does not rank.** A date range read from the question
  restricts which chunks are eligible, and undated notes are excluded under a
  filter; within the range, chunks are still ordered only by embedding
  similarity, never by how recent they are. Only a canonical `YYYY-MM-DD` note
  date is filterable; a note stored with any other date shape is treated as
  undated for filtering. The range is extracted from your question by the
  model, so a phrasing it does not recognize (for example a bare month name)
  may apply no filter at all — the answer then says it searched all dates.
- **Retrieval is as good as the embedding.** The top five chunks by similarity
  are what the model sees. A relevant passage ranked sixth is not seen.
- **Grounding is a declaration, not a measurement.** See above: the receipt
  shows that a read happened, not that the answer used it.

## Migrating from an earlier enrollment

The indexing agent, `rag-gnotes-ingest`, was previously named `rag-ingest`. The
hub agent and its signed card now carry the new name. An enrollment you made
under the old name keeps working unchanged, pinned to the binary it was built
from — nothing breaks on its own.

At `v0.1.6` the agent's job also changed: it now indexes **every** note the
provider returns (an empty, match-all query) and reads the meeting date from
Gemini's own header formats, not only a `Meeting notes - YYYY-MM-DD` first line.
Re-enrolling from `v0.1.6` picks up both — and because the binary's hash
changed, you re-enroll exactly as below.

To move to the current card, enroll it again. The name you reach an agent by is
the `--name` you pass to `enroll`, not the name inside the card, and `enroll`
never overwrites — it refuses a name already in your configuration. So either
enroll under a new `--name` (for example `rag-gnotes-ingest`), or first delete
the old entries below. Everything that follows uses the `--name` you choose.

There is no unenroll command, so you edit the old entries out by hand; `enroll`
prints the exact replacement lines for the spawn grant and the image map:

- the enrolled files `agents/<name>.yaml` and the role and workflow files
  written under that name;
- in the orchestrator that may spawn it, the `may_spawn` entry — a
  `- role: <name>` / `workflow: <name>` pair — replaced by the pair the new
  `enroll` prints;
- the spawn supervisor's `images:` entry, keyed by the agent name and mapped to
  the binary — rebuilt from the `v0.1.6` tree, because the old binary's hash is
  not in the new card and the gateway refuses a binary whose hash the card does
  not list;
- the `--approve <role>/<workflow>` token you pass to pre-consent an index run.

Run `agenthof apply` for the edited configuration to take effect. The rename
itself changes no behaviour; the `v0.1.6` tune described above does.

## What ships today, and what is reserved

Shipped today, and the only guarantees on this page:

- `rag-gnotes-ingest`: a fixed Drive search, per-note date header (omitted when a note
  is undated), per-paragraph chunks, embeddings through the model door, upserts
  to the memory store under stable ids, and a skip-and-count of a note that
  cannot be read or has no indexable content (reported as `K skipped`), with the
  run still failing loudly on a cancelled context or when notes were found but
  none could be indexed.
- `rag-retrieve` and `rag-research`: embed, a date-range read, a top-five search
  filtered to that range, one chat call with the passages in the user message,
  and a line disclosing the window searched.
- Date-range retrieval: a time phrase in the question ("last week", "since
  October") is read into an inclusive `{from, to}` filter on the stored note
  date; undated notes are excluded under a filter; the four guardrails and the
  disclosure line keep it honest, and an un-upgraded store is reported as such,
  never silently left unfiltered.
- The receipt's evidence-gated provenance line, the `grounded` and `mixed`
  wording, the retrieval note, and the attempted and succeeded door counts.
- Confirm-on-write: a run with a read-write grant asks before it runs, and
  `--approve role/workflow` answers the question for that pick.

Reserved for later, not a guarantee: filtering retrieval by note metadata
beyond the date (for example by source or tag), which the store's filter shape
leaves room for but does not yet do.

## See also

- [`lifecycle-ask.md`](lifecycle-ask.md) - the orchestrator these agents run under: routing, the confirmation gate, and the receipt.
- [`lifecycle-spawn.md`](lifecycle-spawn.md) - how each agent is started, confined, and recorded as a child run.
- [`lifecycle-enroll.md`](lifecycle-enroll.md) - how the agents were installed from signed cards.
- [`lifecycle-model.md`](lifecycle-model.md) - the model door: the chat and embeddings calls.
- [`lifecycle-tool.md`](lifecycle-tool.md) - the tool door: the Drive and memory calls.
- [`constitution.md`](constitution.md) - Article I (contained by construction), Article III (the ledger is limited evidence).
- [`reference/config.md`](reference/config.md) - [`grounding`](reference/config.md#grounding), [`may_spawn`](reference/config.md#may_spawn).
