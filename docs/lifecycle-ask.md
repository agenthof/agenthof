# The life of an ask

One question in plain language, from the command you type to the answer and
the receipt you read back. `ask` is the orchestrator: it does not answer
anything itself. It asks an installed classifier which of its agents fits your
request, runs that agent as a governed child, and hands you its answer with a
receipt of how it was produced.

`ask` is a trusted command, not a contained agent. Like
[`run`](lifecycle.md), it establishes a governed run of its own from the
installed configuration and is attributed to a human invoker. Unlike `run`, it
chooses the workflow for you, by asking a classifier — and every agent it ends
up running, the classifier included, is a [spawn](lifecycle-spawn.md): a child
run in its own compartment. So this page is `run` and `spawn` composed, with
two things of its own on top — the menu it offers the classifier, and the
receipt it prints.

For the subsystems underneath, see [`lifecycle.md`](lifecycle.md) (the run
`ask` establishes), [`lifecycle-spawn.md`](lifecycle-spawn.md) (how the
classifier and the leaf are run and confined), and
[`lifecycle-enroll.md`](lifecycle-enroll.md) (how the agents it routes to were
installed). For an executable proof — a real two-agent ask with the agents
confined — see [`scripts/e2e-ask-seatbelt.sh`](../scripts/e2e-ask-seatbelt.sh)
(`make acceptance-ask`, macOS Seatbelt, the installed configuration denied to
the compartments). The same loop with a real model runs under macOS Seatbelt
(`make acceptance-ask-model`) or the Linux rootless-podman tier
(`make acceptance-ask-model-podman`, the leaf bound by image digest).

## Try it locally

You can run this whole loop on one machine with no cloud account: a real engine,
the four doors, the classifier and the leaf each in its own compartment, and a
real model served by a local Ollama. One script does it end to end; see
[`local-round-trip.md`](local-round-trip.md). It runs on macOS/arm64 (the
Seatbelt tier, each agent a hash-bound host-program binary) or on Linux (the
rootless-podman tier, each agent a digest-bound OCI image), and the model is
real, not a stub.

### The local topology

```
  your terminal
      |  agenthof ask "..."
      v
  agenthof (trusted)  -->  refspawn (supervisor: Seatbelt tier on macOS,
      |                        |         rootless-podman tier on Linux)
      |                        |- compartment: router-chat   (classifier)
      |                        '- compartment: generic-chat  (leaf)
      |  model door
      v
  LiteLLM  (container: Docker Compose on macOS, podman-compose on Linux; 127.0.0.1:4000)
      |
      v
  Ollama  (on the host, llama3.2:3b)
```

The agents reach the model only through the model door, which presents a
gateway key for LiteLLM; the provider key is never given to an agent. LiteLLM
runs in a container purely as a development convenience: it is not part of the
containment and not a production artifact. The containment is the tier the
supervisor applies around the agents — Seatbelt on macOS, rootless podman on
Linux, where each agent is admitted only if the running image's digest set
carries the one its signed card consented to.

### Two planes, and `serve`

Agenthof has two planes. The **control plane** governs and records: apply,
enroll, the registry, the control ledger. The **data plane** runs and
egresses: the spawned agents and their doors. `agenthof serve` is an HTTP
transport over both, so that remote callers can drive them. It is not a third
plane, and `ask` does not need it: the local loop above is the `ask` command
working with the supervisor and the gateway directly, with no `serve` running.
`ask` can also be driven *through* `serve`, from a client; see
[Over `serve`](#over-serve).

## The command

```
agenthof ask "summarise what changed in the payments service this week"
```

Flags precede the prompt, which is the single trailing argument:

```
agenthof ask --as dana@example.com "…"
```

The prompt is exactly one positional argument. A flag written *after* the
prompt is a usage error, never folded into the prompt — so a `--token` or
`--as` placed after the prompt can neither leak into the model nor be silently
dropped. A prompt that itself begins with `-` must be preceded by `--`.

Only the answer is written to stdout. Every status line, refusal, and the
receipt go to stderr, so a piped `ask … | …` carries the answer alone.

## The journey at a glance

```
  agenthof ask "<prompt>"
      │
      ▼
  1. Who is asking?        authenticate  ──►  Invoker {subject, issuer, method, groups}
      │
      ▼
  2. What is installed?    vouch the installed snapshot (not --config)  ──►  invalid / none ──► refused
      │
      ▼
  3. Are you allowed?      registry gate on {orchestrator, ask}  ──►  no ──► ask_refused (recorded, stop)
      │ yes
      ▼
  4. What can I offer?     project the orchestrator's may_spawn into a menu  ──►  empty ──► say so, no spawn
      │
      ▼
  5. Which one fits?       spawn the classifier (router-chat) with {menu, prompt}
      │                       └─ answer read from the artifact store by digest: a pick, or null
      ▼
  6. Act on the pick       null / off-menu ──► print what I can do (succeed)
      │                     on-menu, not grounded, can write, or can run allowlisted exec commands (or can spawn an agent that does) ──► confirm (or --approve role/workflow), else stop
      │ confirmed
      ▼
  7. Run the agent         spawn the leaf as a governed child  ──►  read its answer from the store by digest
      │
      ▼
  8. Answer + receipt      answer to stdout; receipt (subtree rollup) to stderr, after the run's terminal
```

Steps 5 and 7 are ordinary spawns — the classifier and the leaf each get a
compartment, a ledger, and the full door treatment described in
[`lifecycle-spawn.md`](lifecycle-spawn.md). Everything else is `ask`'s own.

## Trusted, but bounded by configuration

`ask` is core command code, so it is trusted to read the answer back and to
mediate the confirmation — things a contained agent could not be trusted to do.
What it is *allowed* to route to is not a matter of trust but of configuration:
the installed `orchestrator` agent's
[`may_spawn`](reference/config.md#may_spawn) list is its whole authority. It
can start the agents on that list and nothing else, and the spawn gate
re-checks every one of them against that list (step 5 and step 7 both go
through it), so a thin or even a forged menu changes nothing about what may
actually run.

The orchestrator agent's own `endpoint:` is never dialled — `ask` drives its
children directly rather than running the orchestrator as a workflow step, so
the endpoint may be any placeholder. The one caveat: `run orchestrator ask`
*would* front that endpoint and hand whatever listens there the orchestrator's
`may_spawn` authority, so the orchestrator agent is meant to be run only
through this command.

## What `ask` checks before it routes

1. **Who is asking.** The invoker is resolved exactly as at `run`: a verified
   `--token` (OIDC) when present, otherwise the `--as` identity (and its
   self-asserted `--groups`, which are a development convenience, never
   verified). A token that fails verification is a recorded refusal.
2. **What is installed.** `ask` runs the **installed snapshot** — the
   configuration vouched under the control ledger — never the raw `--config`
   directory. A missing, invalid, or unverifiable snapshot is refused, and the
   message points at `agenthof apply`. Config is law: `ask` obeys what was
   installed, not what is lying in a source directory.
3. **Are you allowed.** The orchestrator run passes the same registry gate
   every run passes — the `orchestrator` role must exist, own the `ask`
   workflow, and admit the invoker's groups — before any spawn. Without this
   the role's `allowed_groups` would be decorative. The same stage also refuses
   a run that would reach an on-behalf-of resource without a verified human,
   exactly as at `run`. A no is recorded as a refusal with the classifying
   reason, and nothing is spawned. The orchestrator itself must also be enabled:
   a disabled orchestrator agent is refused up front, after authorization (so a
   caller who is not admitted learns nothing about its state). Natively that is
   a recorded refusal on the ask ledger; over `serve` it is a synchronous 422
   (a configuration-state refusal, not an authorization one) with the same
   refusal recorded.

A refused route is written to a ledger of its own before `ask` stops, so even a
request that never routes anywhere leaves an auditable record. (A few early
stops — a busy configuration lock, no installed `orchestrator` agent, or an
orchestrator with nothing to route to — report the error and exit without
recording a refusal, because no run was established to attribute one to.)

## The menu and the classifier

The menu offered to the classifier is the orchestrator's `may_spawn` list,
projected in order, each entry carrying its `{role, workflow}` and a
description drawn from the workflow (or its first agent). An agent
[enrolled](lifecycle-enroll.md) from a signed card carries the card's
description into that menu entry, with unprintable characters dropped and its
length capped, because the text is untrusted. The classifier's own
target is never a menu choice. Separately, the **invoker-admitted subset** of
that menu — the entries whose role would admit *this* invoker — is what the
"here is what I can do" listing shows; the gate, not the listing, is the
authority over any pick.

The classifier is the installed `router-chat` agent, and `ask` spawns it like
any other child: through the spawn gate, subject to the same `may_spawn` check,
caps, and parent-ledger record. It is told the menu and the prompt under the
keys its signed card fixes:

```json
{ "menu": [ { "role": "...", "workflow": "...", "description": "..." } ],
  "utterance": "<the prompt>" }
```

Its answer is read from the artifact store by the digest its spawn recorded
(the answer body never rides the ledger — see Article III below). The answer is
either a pick — `{ "role": "...", "workflow": "..." }` — or the literal `null`
when nothing fits. A classifier spawn that did not succeed, or an answer that
is neither a complete pick nor `null`, is an error: `ask` stops rather than
guess a route. The classifier runs contained and its text is untrusted, so a
pick that names a target not on the offered menu is recorded with a fixed
reason — never the classifier's own words — and treated as "nothing fits".

## The confirmation gate

When the pick is on the menu, `ask` decides whether the run needs a human's
go-ahead before it runs the agent. The test covers the picked workflow's agents
**and every agent they can reach through `may_spawn`**: a helper the leaf may
spawn runs under the same human's go-ahead, so it is read too. An agent is waved
through only if its configuration declares
[`grounding: grounded`](reference/config.md#grounding) (it answers from your
data), it holds no read-write tool grant, **and** it declares no `exec:` grant.
Any other grounding (`generated`, `mixed`, or unset), a read-write grant, a
declared `exec:` grant, or an agent or workflow the registry cannot find means
`ask` confirms: the answer could be the model's own invention, the run could
change your store and a write cannot be taken back, or the agent can run
allowlisted commands through its exec runtime. A grounded leaf that can spawn an
ungrounded, writing, or exec-capable helper therefore still confirms.

Before any consent is asked for, the picked workflow must pass the same
admission every run passes. A pick that can never run — for example because a
step's agent is disabled, which pauses that workflow — is stopped there: the
run finishes `failed` and no confirmation prompt is shown.

When more than one reason is present, the order is write, then exec, then
grounding, and **only the single most serious reason is named** in the prompt.
Confirming the run covers every capability it and its reachable spawn tree hold,
not just the one the prompt names.

`--approve role/workflow` pre-consents to that one pick (repeatable, or a
comma-separated list): it answers the question for that pick and no other, so a
different pick is still asked about. Without it, on a terminal, `ask` asks
`[y/N]` and runs only on an explicit yes; an interrupt ends the prompt rather than blocking,
and is recorded as its own outcome (a `cancelled` resolution), distinct from a
human's decline. When the workflow can write, the question says so ("It will write
to your store; this cannot be undone"). When the reason is a reachable child
rather than the chosen agent itself, the question names the first agent the
chosen one can spawn on the path to that reason (not necessarily the deepest
one): `Run role/workflow? It can spawn role/workflow, which can write to your store,
directly or through an agent it spawns; this cannot be undone`, `... which can run
allowlisted commands through its exec runtime, directly or through an agent it
spawns`, or `... which can give an ungrounded answer, directly or through an agent
it spawns`. When the chosen agent itself can run commands, the question reads
`Run role/workflow? It can run allowlisted commands through its exec runtime.`
With no terminal to ask on and no matching `--approve`, the pick is refused with a message telling you to re-run with `--approve role/workflow` —
consent is never assumed from a closed input. A terminal whose input is closed
is refused the same way, and the message names the reason the question was
asked: the write when the workflow (or a helper it can spawn) can write, the exec
capability when it (or a helper) can run allowlisted commands, the ungrounded
answer otherwise.

## The consent record

Whenever the gate above fires, the orchestrator's own ledger records the
question and its answer as two events, in this order, before the leaf is
spawned (or not):

- **`approval_requested`** — consent is being asked for. It carries the subject
  (the pick as `role/workflow`, or `role/workflow via role/workflow` when the
  gate fired on an agent the pick can spawn), the reason the gate fired, and
  that the reason came from the computed risk of the configuration.
- **`approval_resolved`** — how it ended. It carries the decision (`granted` or
  `denied`), the **mode**, the same subject, the hash of the request it
  resolves, and — only where a person's identity actually decided — that
  identity as the approver.

The mode says how the decision was reached, and the receipt and the audit text
show it verbatim:

| Mode | Meaning | Approver recorded |
|---|---|---|
| `interactive` | answered `y` at the terminal prompt | yes |
| `pre_consented` | a matching `--approve role/workflow` | yes |
| `declined` | an explicit no at the prompt | yes |
| `no_consent` | nobody could be asked (no terminal and no `--approve`, or a served run's cap on paused runs) | no |
| `cancelled` | the prompt was interrupted, or a served run was cancelled while paused | only when its own invoker cancelled it over the API |
| `resume` | resolved over the API by the run's invoker | yes |
| `timeout` | a served run's pause expired with no decision | no |

An approver appears only when someone decided; a timeout or a closed input
names nobody, because nobody decided.

Over `serve`, a decision a client makes programmatically is still a decision
by the invoker who ran that client: a non-interactive `ask --server` that has
no matching `--approve` sends a denial, and the ledger records it as resolved
over the API (`resume`) by that invoker. That differs from the local
`no_consent` case, where nobody was asked and no approver is recorded.

The gate is **fail-closed**. If the request cannot be recorded on the ledger,
the run fails and the leaf is not started: consent that left no record is not
asked for. A denied, timed-out, or cancelled request likewise ends the run
without starting the leaf. The completeness check reads the pair as a unit — a
request left without its resolution, or a resolution with no request, is a gap.

## Running the agent, and reading the answer

The chosen leaf is spawned through the very same gate the HTTP `/spawn` door
uses — one shared authorization-and-spawn path, so the door and `ask` cannot
drift apart in what they permit. The leaf runs as a governed child in its own
compartment ([`lifecycle-spawn.md`](lifecycle-spawn.md)), and its spawn result
carries the **digest** of its final artifact and a capped preview — never the
answer body.

**Article III holds here as everywhere: the answer body never travels on a
ledger or in a spawn result.** `ask` reads the full body from the host's
content-addressed artifact store, by the digest the spawn recorded. A leaf that
produced no artifact, an artifact missing from the store, and an empty answer
are each a recorded failure, not a blank success.

## The orchestrator's own ledger

Because `ask` spawns, it keeps a ledger of its own, exactly as a spawning agent
does — so each child it starts is recorded on a parent. That ledger accounts
for itself the way any governed run's does:

- a `workflow_started` that promises door accounting;
- **one** step window (`orchestrate`) that every spawn sits inside;
- a step terminal carrying the count of door calls the gate admitted;
- a `workflow_finished` whose status matches the step's.

There is a single exit after `workflow_started`, and every path reaches it, so
the step terminal and the workflow terminal always agree. The result is that
`agenthof audit <ask-run>` reports the orchestrator run **complete**, not a
false gap — the flagship command audits clean like any other run.

When a pick needs confirmation, the run also records the consent. An
`approval_requested` event names the pick and why it needs confirming, and an
`approval_resolved` event records the decision and how it was reached:
`interactive` (answered yes on the terminal), `pre_consented` (`--approve`),
`declined` (answered no), `no_consent` (no consent was given: no terminal and no
matching `--approve`, or the input ended with no answer), or `cancelled` (the
prompt was interrupted or could not be read). The identity that decided is
recorded for an interactive answer, a pre-consent and a decline; a
`no_consent` or `cancelled` resolution at the terminal names none, because
nobody decided. The same holds for a timeout or shutdown under `serve`; but
when the run's own invoker cancels a run paused on consent, the denial names
that invoker. If
the consent cannot be recorded, the leaf does not run. For script authors:
`--approve` grants the specific pick it names, even if a later configuration
change would raise that pick's risk.

`ask` fails closed on a spawn whose record could not be written: if the spawn
event does not land on the ledger, that spawn's answer is never printed and the
run ends with a ledger-write failure. This covers the path up to and including
the answer. A failure writing the run's *own* terminal events — which are
appended after the answer has already gone to stdout — still yields a non-zero
exit and a `run ledger write failed` message, but cannot recall an answer
already released.

## The answer and the receipt

The answer goes to **stdout**. When stdout is a pipe or a file it is the answer
exactly as stored, with a final newline added. When stdout is a terminal it is
first stripped to graphic runes plus newline and tab — dropping the control,
format, and separator characters a contained leaf could otherwise use to drive
the cursor, recolour, or clear the screen and forge the trust signals around it.
(Graphic runes — accented letters, CJK, non-breaking spaces — are kept, so real
text in any language is untouched.)

The **receipt** follows on stderr, after the run's own terminal event is on the
ledger, so its verdicts cover the whole run. It is printed once a leaf run was
started, whether that run answered or failed: a leaf that fails after writing
to your store has still written, and the receipt of a failed run says that no
answer was printed and then reports what the leaf's ledger recorded, its
succeeded writes included. A run that started no leaf — a refusal, a no-match,
a declined confirmation, a failed classification, or a spawn the gate refused —
ends with its own message on stderr and no receipt. The kinds of refusal
differ here: a child refused by policy has a run id and a ledger of its own
holding that refusal, so it still gets a receipt, while a spawn refused at the
gate has no child run and gets none. A third kind is a pick refused at
admission (for example, its workflow is paused by a disabled agent): the ask
run finishes `failed` with no child run and no receipt. Such a pick carries the
full admission reason — including, where that is the cause, the role's allowed
groups — in the message and in the run's `workflow_finished`, rather than the
masked access-policy wording a spawn refusal records. That is not a leak: the
authenticated invoker would see the same text from a direct `run`. It is a rollup of the run
subtree — the orchestrator's ledger and every child's — in two deliberately
separated parts. Every fact in it is derived from the run ledgers (the records
written as the run happened), never from an agent's grants or from the text of
the answer.

- **Enforced by construction**, read from the run ledgers: the invoker, but
  only when it is an OIDC-verified token; for each child, its containment tier
  as the supervisor reported it and, for an enrolled agent, the measured
  artifact; and per ledger, the hash-chain integrity, the completeness verdict,
  and — for a verified chain — the head to record off the machine. For each
  child it also reports the door calls that child's run fired:
  - a **door summary** counting the doors opened, with model calls split by
    their [`call_kind`](lifecycle-model.md#what-the-ledger-records) (`chat`,
    `embeddings`);
  - for each model kind and tool resource, **"attempted ×N (succeeded ×M)"** —
    the statuses the ledger recorded. It says *attempted*, not *sent*: a call
    that failed or was refused may have been stopped at the door or may have
    reached the provider or resource first, and the ledger does not say which.
    A streamed model call is shown as started, because the ledger does not record
    how a stream ended;
  - a **write line**, counted from succeeded tool calls on a tool outside its
    resource's `read_only_tools`. That the call happened and succeeded is the
    ledger's record; that it counts as a write is the operator's configuration;
  - the number of **refused** calls.

  These counts are only as good as the ledger they are read from, and the
  child's block says so where it matters. When that child's hash chain did not
  verify, a line under the child says the counts come from the records that
  could be read and may be partial, and every count in the block is qualified
  "(ledger integrity not verified)". When the chain verifies but the ledger
  reports a completeness gap or has no final record, a line says the counts may
  be short. A block counts that run's own ledger only: when the run made spawn
  calls of its own, a line says a run it started has its own ledger and is not
  counted there.

  It carries digests and verdicts only — never an artifact body.
- **Agent-asserted**, declared in configuration or by the caller and **not
  checked** by Agenthof: an invoker that is not an OIDC token (an `--as`
  identity, shown as asserted by the caller and not verified), and where the
  leaf agent says its answer comes from.

The leaf's provenance line is **evidence-gated**: it appears only when the
leaf's answer was printed and the leaf
agent's own ledger shows a `chat` model call that succeeded or was streamed (the
classifier's calls, on another ledger, never count). The wording follows the
operator's `grounding`:

| Declared | Line |
| --- | --- |
| `grounded` | from your data |
| `mixed` | your notes and the model |
| `generated` | the model's own knowledge |
| unset | no provenance declared |

Each line sits beside an observed-retrieval note: "retrieval observed
(read-tool call ×K)" when the leaf's ledger holds K succeeded read-only tool
calls, or "no retrieval observed". A `grounded` or `mixed` declaration with no
retrieval behind it is printed as declared only, never as an unqualified "from
your data". When the leaf ledger's hash chain did not verify, the provenance
line is qualified "(leaf ledger integrity not verified)", as the counts in the
leaf's block are qualified above.

The grounding the provenance line reports is **recorded on the ledger** at run
time, as a `declared_grounding` field on each agent's `step_started` event
(`none` | `generated` | `grounded` | `mixed`). It is the operator's
declaration, recorded as the run happened — not a measurement — so the receipt
is rebuilt from the run's own ledger alone, the same whether the local `ask`
prints it or the server serves it over `GET /v1/runs/{id}/receipt`, and the
same after a server restart. A run recorded before this field existed carries
no `declared_grounding` and its grounding is reported as not-recorded, never
guessed.

The receipt reuses the honest wording of
[Article III](constitution.md): each record is hash-chained to the one before
it, so editing a record is caught by the next record's link — except the final
record, which has none, and a rewrite that recomputes every later link to
match. Those, with truncating or appending to a ledger, are caught only against
the head printed on each verified ledger line, kept off the machine: record its
hash and re-check later with `agenthof audit verify <run> --expect-head
<hash>`. The chain is evidence, not a guarantee against someone who controls the
ledger.
"Door calls" count every door a run opened, a refused or denied call included.

## Containment of the installed configuration

The classifier and the leaf run in compartments the operator's supervisor
creates ([`lifecycle-spawn.md`](lifecycle-spawn.md)). On podman they have no
host filesystem access by construction. On macOS Seatbelt a compartment can
read most of the host unless a subtree is denied, so the operator denies the
control root — where the installed snapshot, the operator signing key, and the
run ledgers and artifact store live — through the supervisor's
[`deny_read`](../deploy/refspawn/README.md) list. The `acceptance-ask` proof
asserts exactly this: a compartment cannot read the installed `gateway.yaml`,
while an ordinary host file stays readable, so the deny is specific. This is
containment *by configuration* on Seatbelt, not by construction — stated
plainly where it is claimed.

## Over `serve`

The same orchestrator can be driven by a client against a running
`agenthof serve`, instead of in your own terminal. Run it with `--server`
(and a token, `--token` or `AGENTHOF_TOKEN`):

```
agenthof ask --server https://agenthof.example.com --token "$TOKEN" "…"
```

The loop is the one above; `serve` hosts it and the client steers it:

```
  client                                   serve
    |  POST /v1/ask {prompt}                  |   authenticate, registry gate on
    |---------------------------------------->|   {orchestrator, ask}; refused = recorded
    |<--- 202 {run_id}                        |   the orchestrator runs on the server
    |  GET /v1/runs/{id}  (poll)              |
    |<--- running ...                         |
    |<--- approval_required + pending         |   a confirm-required pick PAUSES the run
    |     {subject, reason, request_id}       |
    |  POST /v1/runs/{id}/resume              |
    |     {request_id, decision: grant|deny}  |   only the run's own invoker
    |---------------------------------------->|   approval_resolved (mode: resume)
    |  GET /v1/runs/{id}  ... succeeded       |   the leaf runs
    |  GET /v1/runs/{id}/answer               |   the answer body, to the invoker only
    |  GET /v1/runs/{id}/receipt              |   the ask receipt (grounding)
    |  GET /v1/runs/{id}/audit                |   the audit text (with the consent pair)
```

- **Who is asking.** The invoker is the verified OIDC identity of the token:
  its subject and issuer, with a verified email required. It is not the
  unauthenticated `--as` of the local command. The run is attributed to that
  identity, and only that identity may steer it.
- **The pause.** When the pick needs consent, the run does not stop; it parks
  in the `approval_required` state and `GET /v1/runs/{id}` shows a `pending`
  block: the picked `subject` (`role/workflow`, or `role/workflow via
  role/workflow` when the gate fired on an agent the pick can spawn), the
  `reason` the gate fired, and a `request_id`. The client decides as the local
  command does: a `--approve role/workflow` matching the pick (the part of the
  subject before any ` via `) grants, an interactive prompt asks you, and with
  neither the client records a denial. It answers with
  `POST /v1/runs/{id}/resume` carrying that `request_id` and a decision of
  `grant` or `deny`.
- **Exactly once, by the invoker only.** A resume from anyone but the run's
  own invoker is refused (403) and writes nothing to the ledger. A request id
  is a name, not a capability. The decision, the cancel, and the pause's own
  timer race for one claim: whichever wins resolves the request; every loser is
  refused (409). A paused run left undecided is denied by the server's timeout
  (five minutes by default), and one invoker may hold only a few paused runs at
  once (four by default) — a request beyond that is denied and recorded as
  `no_consent`. Cancelling a paused run is likewise allowed only to its own
  invoker; any other authenticated caller is refused.
- **The answer.** `GET /v1/runs/{id}/answer` returns the answer body, and
  **only to the asking invoker**. It reads the body from the artifact store by
  the digest the run recorded, and answers a conflict while the run is still
  going or produced no answer. Everyone else who may read runs sees the same
  run through the read API — `GET /v1/runs/{id}`, the audit and the events —
  and there the answer is only its SHA-256 and a capped preview (about 200
  characters), never the body — though an answer at or under that cap fits
  wholly in the preview, so a short answer is readable by any authenticated
  caller. This is Article III again: the body never
  travels on a ledger or in a read-API result; it has one door, scoped to the
  person who asked.
- **The receipt.** Two read surfaces carry the run's account, both rendered
  from the server's ledgers. `GET /v1/runs/{id}/receipt` is the **ask receipt** —
  the same grounding-aware receipt the local `ask` prints after an answered run,
  its enforced-by-construction and agent-asserted blocks; on success the served
  client prints it inline exactly as the local command does, and like `/audit`
  it is open to any authenticated caller (it is run evidence — grounding, door
  counts, verdicts — never the answer body). On a deny or a no-match the served
  client prints the **audit text** instead, `GET /v1/runs/{id}/audit` — what
  `agenthof audit <run-id>` prints — which is where the consent pair rides, with
  its mode and the approver (for example, `consent granted (resume) — … by
  dana@example.com`); the local command shows no inline receipt on those paths
  and leaves the consent record to `audit`. The ask receipt does not carry the
  consent pair, local or served; the audit text does. Both are distinct from the
  constitution's other sense of "receipt" — a run's anchored ledger head
  (`audit anchor --run`); this page's "receipt" is always the ask provenance
  summary.

Honest limits of this topology:

- **The pause is held in the server's memory.** It is process-local. If the
  server restarts, a paused or finished-but-unread run is no longer hosted:
  `resume`, `cancel` and `answer` for it answer 404, and the run's ledger stays
  as it was written. A durable pause that survives a restart is reserved for
  later; today the answer can be read only while the server still hosts the
  run.
- **A verified identity is not a vouched-for answer.** The invoker being
  authenticated says who asked and who consented. It does not say the answer is
  correct, and the receipt's evidence is limited in the same way as the local
  command's.
- **The read API is not per-run private.** An authenticated caller may read any
  run's status, audit and events (the SHA and preview, not the body); only
  `resume`, a paused run's cancel, and `answer` are scoped to the invoker.

## Limits, stated plainly

- **`ask` itself is trusted and not contained.** It is core command code
  running as the operator; the containment boundary is around the agents it
  spawns, not around `ask`. What it may route to is bounded by the
  orchestrator's `may_spawn`, re-checked at the gate on every spawn.
- **The classifier's text is untrusted.** A pick is honoured only if it names
  an offered menu entry; anything else is recorded as misbehaviour with a fixed
  reason and treated as "nothing fits". The classifier never widens what can
  run.
- **The gate does not walk the classifier's own spawn tree.** The classifier runs
  before any confirmation, so what it can spawn is bounded by its own grants and
  the spawn gate, not by a prompt.
- **Grounding is an operator's declaration, not a measurement.** The confirm
  gate trusts the agent's configured `grounding`, and the receipt shows it beside
  what the ledger observed. A retrieval note shows that a read-only tool call
  succeeded, not that the answer used what it returned; Agenthof does not verify
  that a "grounded" agent actually answered from your data.
- **The answer's integrity rests on the store and the recorded digest.** `ask`
  trusts that the artifact at the recorded digest is the leaf's answer; the
  spawn subtree's ledgers are the evidence for how that answer was produced.
- **The terminal defence stops escape-sequence forgery, not a look-alike.**
  Stripping control characters prevents a leaf from driving the cursor to
  overwrite the receipt; it cannot stop a leaf from emitting plain text that
  merely reads like a receipt. The answer is on stdout and the genuine receipt
  on stderr, so a pipe separates them and a terminal still prints the real
  receipt, after a blank line, below the answer.

## What ships today, and what is reserved

Today `ask` is single-shot: one prompt, one classification, one leaf, one
answer, one receipt, run locally or through `serve`. The classifier is `router-chat` and the routable agents
are whatever the operator installed and listed in the orchestrator's
`may_spawn`. Reserved for later, and marked as such wherever it matters: a
multi-turn/interactive client over the same orchestrator; grounded retrieval
agents (so "grounded" in the receipt becomes an earned property, not only a
declaration); and richer menus. Only the shipped behaviour is a guarantee.

## See also

- [`local-round-trip.md`](local-round-trip.md) — run this whole loop locally against Ollama, with one command.
- [`lifecycle.md`](lifecycle.md) — the life of a run, which the orchestrator and every child it spawns are.
- [`lifecycle-spawn.md`](lifecycle-spawn.md) — how the classifier and the leaf are run, confined, and recorded.
- [`lifecycle-enroll.md`](lifecycle-enroll.md) — how the agents `ask` routes to were installed from a signed card.
- [`constitution.md`](constitution.md) — Article II (three identities), Article III (the ledger is limited evidence).
- [`reference/config.md`](reference/config.md) — [`may_spawn`](reference/config.md#may_spawn), [`grounding`](reference/config.md#grounding), the gateway [`spawn`](reference/config.md#spawn) caps, [`spawn_supervisor`](reference/config.md#spawn_supervisor).
- [`deploy/refspawn/README.md`](../deploy/refspawn/README.md) — the reference supervisor and its `deny_read` config isolation.
