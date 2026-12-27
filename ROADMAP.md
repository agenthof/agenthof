# Roadmap

These are the directions Agenthof is building toward, grouped by horizon, not
by date. **Only the "Now" items are guarantees** — everything else is intent
that will change as the project and its users learn. Each item is a capability,
not a promise of when.

Agenthof is pre-1.0. Expect the config schema to grow (additively — existing
fields keep their meaning); where a shipped shape conflicts with a
constitutional rule it can be retired by amendment, rejected at apply with its
replacement named. Expect "Next" items to land before "Later" ones without a
fixed cadence.

## Now — shipped (pre-release)

The governed core is real and runnable today:

- **Config as law** — roles, workflows, and agents are declarative YAML,
  validated by `apply` before anything runs; every problem is reported with the
  file and entity it came from.
- **The registry & kill switch** — agents carry identity, privileges, and an
  enabled/disabled state; disabling an agent pauses only the workflow(s) that
  reference it — other workflows keep running and `apply` still succeeds —
  and no new run (via run, serve, ask, or a child spawn) can start the agent
  until it is re-enabled; a run already in flight finishes under the
  configuration it started with.
- **Event-sourced engine** — workflows execute with success/failure handoffs
  (linear + fail-back today) and bounded retries.
- **Hash-chained ledger, honestly scoped** — every action and every refusal is
  an event, attributed to the human who invoked it; `audit` verifies the chain
  and `audit verify --expect-head` checks it against a head you record
  off-machine. The docs are precise about what the chain does and does not
  prove.
- **Completeness beside integrity** — `audit <run-id>` and `audit verify`
  report a second line: whether the ledger accounts for itself — every
  step's final event carries the number of door calls its gateway
  admitted, and exactly that many door events are recorded inside the step
  — with `GAP`, `UNTERMINATED` and `no claim` verdicts and their own exit
  codes (`11`, `12`), rolled up across a run's spawned children. Judged
  against the gateway's own count: it catches an honest source's
  accidental loss, not a dishonest source, and says so.
- **Identity & RBAC** — invokers are established by a pluggable authenticator
  (`static` for dev, OIDC for production); roles gate access by group.
- **Fronted agents** — every agent is an external HTTP endpoint, governed at
  the tool/MCP, exec, model, and sub-agent-spawn doors. The agent runs in an operator-provided
  sandbox; that sandbox's network and exec confinement is required, and
  Agenthof does not verify it. `execution: fronted` (the default when the
  field is empty) is stamped on every step event.
- **Isolated agents — reference sandbox runtime** (`deploy/refbox`) — runs a
  fronted agent with **no network at all**, reaching Agenthof only over a
  bind-mounted Unix socket, so credential-starvation and no-egress hold *by
  construction* on the operator's host. It is the operator's sibling runtime —
  Agenthof still executes nothing — and its guarantees and limits are stated
  plainly, not assumed.
  Two reference images run there today: a Go echo agent and a Python
  LangChain agent whose model call reaches Agenthof through the gateway
  socket in that same directory — a framework agent governed with no
  provider key and no network. That same LangChain agent can also drive the
  tool/MCP (via the official MCP SDK), exec, and sub-agent-spawn doors
  through that one gateway — a single framework agent exercising every door.
  With `--driver llm` that agent lets a real model choose the doors itself;
  [`docs/showcase.md`](docs/showcase.md) shows how to run it against your own
  provider and read the audit.
- **Model gateway** — a fronted agent reaches models through Agenthof. The
  per-role provider key is injected and is not passed through to the agent.
  The logical model is authorized, the provider model is rewritten on the
  way out, and each call is a `model_call`. Non-streaming calls record token
  counts. A provisioned role key lets the upstream gateway enforce
  `budget_usd_month`. Streamed calls are recorded without token counts.
  Agenthof does not itself cap spend. An agent with a declared
  `embedding_model` can also call `/v1/embeddings` through the same door,
  recorded as a `model_call` with prompt tokens. The gateway is default-deny
  at the door: an agent reaches a class of model only by naming a model of
  that class (`model:` for chat, `embedding_model:` for embeddings); for a
  class it names none of, that route stays closed — there is no gateway-wide
  default.
- **Reference vector-store MCP** — `examples/memory-store` is a stdio MCP server
  (`memory_upsert`, `memory_search`) over an embedded file-backed index or
  Qdrant, fronted by `deploy/refbridge` and governed like any other tool
  resource: per-tool grants, a read-only search-only mode, and a first-hand
  attested `tool_call` for every call that returns a result. It is a reference
  payload — bring your own vector-store MCP in production — and its README
  states the limits plainly (macOS file readability, a bounded result preview
  in the ledger, per-tool rather than per-collection authorization).
- **Governed Google Drive read** — a Drive MCP you choose is fronted through
  the tool door with a named read-only grant of two tools (`search`,
  `readGoogleDoc`), so a contained agent with no network reads documents only
  through a recorded door while the rest of the MCP's much larger tool surface is
  never offered and is refused if called. Agenthof ships no Drive integration, only
  a CI test double (`examples/fake-drive-mcp`) and a guide to fronting a real one.
  The guide states the limits plainly: the MCP holds your Google token (vet it, pin
  it, confine its egress; the door bounds it but does not vet it), a credential file
  needs the confiner's `deny_read` on the macOS Seatbelt tier (the MCP's environment is
  not exposed to the agent), the ledger keeps a bounded
  result preview and up to 200 runes of an upstream tool's error-result text, and capability is the
  MCP's, so a dedicated Google account is the way to narrow it. The official
  Google-hosted Drive MCP is a later production target (see Next).
- **Retention** — `runs prune` ships in the core, not behind a paywall; it is authorized against the installed roles' `prune`
  grant and recorded in the control ledger.
- **Auditable control plane** — *who applied config* and *who flipped the
  kill switch* is recorded to its own hash-chained control ledger, so "who
  changed the setup on the 14th, and who approved what's running?" is
  answerable; `audit control`, `audit verify control`, and `audit repair
  control` read, verify, and recover it. `agenthof investigate` merges this
  control ledger with the run ledgers into one timeline — human-readable or
  `--json` — each source carrying its own verification verdict.
  Those control actions are themselves **authorized, default-deny**: a
  role's `control:` grant names which of `apply`, `enable`, `disable`,
  `repair`, `provision`, `prune` and `pull` its groups may perform — each named explicitly, no wildcard,
  nothing by omission except that a grant of `apply` includes `pull` — and a caller no role grants is refused and the
  refusal recorded (a refused ledger repair is printed, not recorded, since
  the ledger it would go to is the damaged one).
  Those decisions are made against the **installed** configuration — the
  snapshot the last successful `apply` put in place — never against the
  change being proposed, so a change cannot grant its own applier the right
  to make it; the first `apply` on a fresh control root bootstraps, and
  `audit control` says so. That authorization read verifies the snapshot's
  bytes against the pointer and requires the control ledger to record the
  pointer as its last install — a pointer it does not vouch for refuses every
  control action, recorded (`audit repair control` excepted: it verifies the
  bytes but does not consult the ledger it repairs; a pull, being a read,
  answers a retryable `503` and records nothing). `config vouch` puts an
  install whose record never landed back on record without touching the
  configuration — a recovery act open to any identity on the host, always
  recorded as its own event. A configuration that grants `apply` to no named
  group is rejected rather than installed.
- **`run` executes the installed configuration** — a run (command line or
  `serve`) resolves the snapshot the last successful `apply` or kill-switch
  flip installed beside its control ledger, never the configuration
  directory, and stamps that snapshot's hash; nothing installed is a recorded
  refusal that names the `apply` to run. The kill switch re-installs the
  configuration with the one bit flipped — the directory is untouched, and an
  `apply` re-asserts what the directory declares. `audit <run-id>` names the
  install a run executed under, `apply`, flip, or vouch. The installed bytes
  are verified against the pointer before a run, a control command's
  authorization, or a kill-switch flip reads them, and `run` and `serve`
  execute — as the control commands authorize against — only a snapshot the
  control ledger records as its last install: a pointer the ledger does not
  vouch for (re-aimed by hand, a dropped-in snapshot, an install whose record
  never landed) is a recorded refusal, and a damaged ledger refuses runs until
  it is repaired. What remains
  undefended is a consistent rewrite of both the pointer and the ledger, which
  a head saved off the machine catches today (`audit verify control
  --expect-head`), a pinned key refuses unless the writer also holds the
  signing key, and external anchoring to a transparency log (`anchor: tlog`)
  proves to a third party.
- **Tool / MCP gateway** — an allowlisted, logged catalog: fronted agents
  reach declared MCP tool resources only through Agenthof, which mirrors a
  whole resource (written `tools: ["*"], mode: read-write` — every-tool
  access is always an explicit marker, never what a resource id or a missing
  `mode` grants by omission), only the tools an agent's grant names, or —
  with `mode: read-only` — only the tools the operator lists as
  `read_only_tools` (the upstream's own read-only hint does not decide this),
  authorizes each call against that per-agent
  allowlist, injects the resource credential (a static bearer, an OAuth
  `client_credentials`-minted token, or — on behalf of the invoking human —
  a per-user token exchanged from their verified OIDC token via RFC 8693)
  the agent never sees, and records every
  call — and every denied attempt.
  A stdio-only MCP server is governed the same way through `deploy/refbridge`,
  a reference bridge that fronts it over a Unix socket only Agenthof dials,
  starts it once per session with a clean environment plus the injected
  credential, respawns it when a rotating credential changes, and ends it
  with the session. Agenthof still runs nothing — and because the bridge is
  the party that runs the server, it attests first-hand on every call what
  it ran, which the ledger records on the `tool_call` event when the
  resource declares `runtime: refbridge`. The server's launch spec
  (`command`, `env_passthrough`, `egress`) can be declared on the tool
  resource itself, so it is part of the governed configuration; the launcher
  projects the applied configuration on the host and mounts only that one
  resource's slice into the bridge's compartment, never the full
  `gateway.yaml`, and the gateway fails a call whose attested command differs
  from the applied one.
- **Exec gateway, first-hand** — allowlisted commands, run by a trusted
  operator-side runtime. The agent asks, and `deploy/refexec` — a reference
  operator-side runtime on the host — runs the allowlisted command in a
  confined compartment with direct network access denied (rootless podman, or
  macOS Seatbelt — see the confinement backends below) on a workspace shared
  with the agent's compartment, and attests what ran; Agenthof authorizes the command
  against the config allowlist and records that account on the `exec` event.
  Agenthof itself runs no command, and an agent's own report of one is
  refused and recorded. Historical agent-reported exec events in old ledgers
  still verify and render.
- **Sub-agent spawn, a separate set per child** — a fronted agent asks its per-run
  gateway for a governed child run of a `{role, workflow}` its `may_spawn`
  lists, and gets the child's result back as a hash and a preview. Each
  child is a full run under the same human — its own ledger, linked to the
  parent by run id and depth — nested and parallel within three required
  caps (`max_depth`, `max_parallel`, `max_total_spawns`) plus an optional
  static cycle check at `apply`, and torn down with its parent's step;
  `investigate --run` shows the tree. A child runs in compartments of its
  own: `deploy/refspawn`, a reference operator-side supervisor on the host,
  gives it one workspace, one confined compartment per agent in its workflow
  (a rootless-podman refbox container, or a macOS Seatbelt sandbox), and one
  `refexec` bound to that workspace, and removes them in order when the
  child is over. With no supervisor a child
  is refused, never run beside its parent. Agenthof itself still runs
  nothing.
- **Confinement backends, selected per host** — the reference runtimes'
  confinement is a selection seam. `deploy/refexec` and `deploy/refspawn`
  choose a backend from their config, or the host's default: rootless podman
  on Linux, macOS Seatbelt on macOS. The choice is fail-closed: a runtime
  probes its backend before it serves and refuses to start if the probe
  fails, and a key the chosen backend does not use is refused rather than
  ignored — a command never runs outside the selected backend. The ledger names the tier each
  exec and each spawned child ran under, and `audit` states what that tier
  does and does not guarantee. The tiers are honestly different: both share
  the host kernel and sit below any VM, and Seatbelt is the weaker of the
  two — host-readable, with no resource caps and best-effort process
  teardown.
- **Enrolling a governed agent from a signed card** — `agenthof enroll` installs
  a third-party agent from an A2A agent card signed by a signer you trust. It
  shows what the card requests and the exact files it would create, writes
  nothing until you accept that card's digest, and records the enrollment on
  the control ledger. The agent comes in spawn-only, with a dedicated role and
  workflow, and only what your gateway already defines can be granted: a
  request is a proposal, never a grant. The artifact the card pins (an image
  digest or a host program's content hashes) is enforced at launch: the
  confiner refuses a compartment that is not the consented artifact, the
  gateway refuses to admit a mismatch, and the receipt records the measured
  artifact (runtime-reported, not proof). A curator makes a signing key and
  signs a card with `agenthof card`.
  The first such agents are published in a **public hub** — `agenthof/hub` — that
  you install from by URL (`agenthof enroll https://…/agents/<name>/card.json`):
  each is a least-privilege, reproducibly built program the card pins by content
  hash, which your engine verifies at enrollment and your confiner runs
  contained. The hub distributes the signed card and the
  program, never a grant — your gateway still decides what the agent may do, and
  your confiner still refuses any bytes but the ones the card pins — so you can
  install an agent you do not have to trust. For the Linux container tier, the
  hub also **publishes each agent's image to a registry** (`ghcr.io/agenthof`),
  pinned by digest in the signed card, so an operator pulls the image and enrolls
  it instead of building from source; the digest is the trust anchor, so the
  registry is a convenience, not something you must trust, and the engine itself
  never pulls (the confiner runs offline-by-construction). The hub's first
  retrieval agents
  put this to work: one indexes your meeting notes into a governed memory store,
  and two answer questions from them — strictly from the notes, or from the notes
  plus the model's own knowledge. A time phrase in the question ("last week",
  "since October") narrows the search to that date range, and every answer
  discloses the window it searched; the write is confirmed before it runs, and
  the receipt shows whether retrieval was observed behind the answer.
  The same ceremony also brings an **operator-vetted local MCP tool resource**
  under governance (`agenthof enroll mcp`), with no signed card: it discloses
  the exact command, environment variable names, egress and read-only tools,
  writes nothing until you accept the digest, edits your working configuration
  in place, and records the enrollment. With no `--grant` the resource is
  inert. The pin is your vetted install path, not a measurement of the MCP's
  code. Remote MCP enrollment, a secret store beyond environment variables
  and launch attestation are later.
- **Editing an agent's rights, one grant at a time** — `agenthof registry grant`
  and `agenthof registry revoke` widen or narrow a single agent's tool grants,
  chat model, embedding model, exec allowlist entries or `may_spawn` targets in
  your working configuration, without hand-editing YAML. A grant shows the effective before and after and the digest
  of the edited file, and writes nothing until you re-run it accepting that
  digest; a revoke narrows without a prompt. Each is authorized as its own
  control operation, so a role can be allowed to narrow without being allowed to
  widen, and each is recorded on the control ledger. Locally, neither installs
  anything: the change is law only once you run `agenthof apply`. An edit that
  a YAML anchor or merge key would spread to a second field is refused rather
  than guessed at. The same edits also work **over `serve`**
  (`--server`): a client with no file access discloses the change, then commits
  it with the disclosed digest and installed-configuration hash; a commit
  installs, and is refused if the installed configuration moved in between.
- **Routing a prompt to an installed agent** — `agenthof ask "…"` is an
  orchestrator that answers nothing itself: it establishes a governed run of
  its own, asks an installed classifier which of the operator's agents fits the
  request, and runs the chosen one as a spawned child in its own compartment. It
  routes only to the orchestrator's `may_spawn` list — re-checked at the spawn
  gate, so the classifier cannot widen what runs — and runs an answer that is
  not grounded, that can write to your store, or that declares an `exec:`
  grant — directly or through an agent it can spawn — only after a human
  confirms (or `--approve role/workflow`). The answer comes back read from the artifact store by digest, never
  riding a ledger, and is printed with a receipt that separates what is enforced
  by construction — the invoker, each child's containment tier and door calls
  (attempted and succeeded, counted from the ledger), each ledger's chain and
  completeness — from what the agent only asserts, which is shown only when the
  agent's own ledger records a chat model call, beside whether any retrieval was
  observed. On macOS Seatbelt the
  installed configuration is denied to the compartments by the supervisor's
  `deny_read`; on podman a compartment mounts only its own work volume and socket
  dir, so the configuration is out of reach by construction.
- **A local round trip, no cloud** — `scripts/local-round-trip.sh --ask "…"`
  stands up the whole `ask` loop on one machine: the real engine and doors, the
  classifier and answering agent from the agents hub each run as a governed
  child, and a real model served by a local Ollama through LiteLLM (or your own
  provider key). It runs under the macOS Seatbelt tier (each agent a hash-bound
  host-program binary) or the Linux rootless-podman tier (each agent a
  digest-bound OCI image). `--rag` runs the retrieval family (ingest, retrieve,
  research) instead, grounding the answer in your own notes through a governed
  memory store — on both tiers. It is a development convenience: the container-run
  LiteLLM is not a containment or production artifact. See
  [`docs/local-round-trip.md`](docs/local-round-trip.md).
- **Served runs and a read API** — `agenthof serve` hosts concurrent
  governed runs behind an HTTP API where every call carries the human's
  own OIDC token: start a run, poll it, read its ledger with an honest
  integrity verdict, fetch the same audit text the CLI prints, and run
  `investigate` across both ledgers. A served run records where the
  request came from (`origin`) as provenance beside the verified
  identity. `run`, `audit` and `investigate` take `--server`, so the CLI
  is a client of the same API.
  A run's ledger can also be followed live over the same API
  (`GET /v1/runs/{id}/events?follow=1`, Server-Sent Events, resumable), ending
  with the ledger's own integrity and completeness verdict.
  Configuration changes over the same API: `apply --server` posts the
  configuration with a compare-and-swap on the installed hash, is
  authorized against the installed roles, and is recorded with where it
  came from.
  An execution point pulls the installed configuration over the same API
  (`GET /v1/config`, `config pull --server`): authorized by a `pull` grant
  (or `apply`, which includes it), served only when its bytes hash as the
  installed pointer and the control ledger records the install that put it
  there, re-applies to the same hash, and — as a read — is not recorded.
- **A read-first terminal client** — `agenthof-tui` is a separate binary that
  is a pure client of `serve`: it lists runs, opens one, follows its events
  live over the streaming endpoint, and shows its audit text, receipt and
  answer, with the server's integrity and completeness verdict. `--plain`
  prints the same for a non-terminal. It takes an already-issued bearer token
  (`--token` or `AGENTHOF_TOKEN`) and is read-only; the engine binary does not
  link the terminal UI libraries.
- **Asking over the served API, with the human in the loop** — the `ask`
  orchestrator is also reachable through `serve`: `agenthof ask --server`
  drives a governed run over the HTTP door under the caller's own OIDC
  identity. When the run reaches a step that needs a person's go-ahead — the
  same ungrounded / store-writing / `exec:`-granting cases as the local path —
  it pauses instead of proceeding; the client shows what is waiting and who it
  would run, and the person grants or denies it with a decision the server
  records on the run. The final answer is read back only by the invoker who
  asked; another identity reading the same run over the API sees its receipt
  and a short preview, never the full answer.
- **Operator-signed configuration snapshots** — with an Ed25519 key on the
  install host (`config keygen`; the operator keeps the private key there),
  every install signs the configuration over a payload binding its hash to the
  control ledger's identity, the install's version, and its time. `serve`
  returns that signature on the pull and verifies it against the bytes as it
  serves them, answering only when the ledger vouches for the pointer **and** a
  matching signature verifies; `config pull` names the signer. Signing is
  opt-in; `config sign` (re)signs an install. It is evidence of origin, as
  strong as the private key's custody on the host — not a vault.
- **Verifying the installed configuration against a pinned key** — an execution
  point pins the operator's public key (`agenthof run --verify-key <path>`, or
  `verify.pub` beside the control ledger), and `run` and `serve` verify the
  installed configuration's signature against it **before executing** — refusing
  an unsigned, wrong-key, tampered, or (by a persisted staleness floor) replayed
  or rolled-back older install; a held configuration lock answers a retryable
  busy, not a refusal. Pinning is opt-in and fail-closed: with a key pinned,
  verification is mandatory. It is tamper-evident at the execution point, not a
  vault — it catches a tampered or partially-restored installed store, but not a
  restore of the whole control root from backup (which restores the floor too);
  exclude `verify.floor` from the backup set if it must survive one. The
  signature is bound to the control root that made the install: a configuration
  pulled and applied on another host is signed there with that host's own key.
  To run the operator's own signature on another host, adopt it (next item).
- **Adopting a pinned, operator-signed configuration** — a separate host pins the
  operator's public key (`verify.pub`), pulls the signed snapshot (from a running
  `serve`, or a saved `config pull --json`), and `agenthof config adopt` installs
  it **unaltered**, with the operator's signature, after checking that the files
  hash as stated, the signature verifies under the pin, and the version is not
  below what the host has already verified. The host records an `adopted` event
  in its own control ledger naming the operator's ledger, the version and the
  install time, and `run`, `ask` and `serve` then execute it only pinned. A host
  in that state is a pure consumer: it refuses to author, vouch for or sign a
  configuration locally, and `serve` there answers `422` on its configuration
  doors. Honest limits: such a host has no local per-agent kill switch (disabling
  is done at the control plane and the host adopts again); the pin is the host
  operator's own guardrail and proves nothing to the control plane; the evidence
  is tamper-evident, and no more than that.
- **Running under a remote control plane** — with `agenthof run --control-plane
  <url>` (and `ask --control-plane`), an execution point no longer self-authorizes
  its runs: before anything executes it asks the control plane to admit the run,
  and it admits every spawned child the same way, first-hand. The run then executes
  locally under the run ids the control plane minted, so the control plane keeps
  its own hash-chained record of every run and child it admitted — including ones
  executing on another host. The point authenticates with its own machine
  credential (OAuth2 client credentials, configured through the `AGENTHOF_POINT_*`
  environment), separate from the invoker's token; the flag requires a verified
  invoker, refuses a self-asserted `--as` identity, is mutually exclusive with
  `--server`, and refuses to start on a host with no pinned key or a locally-applied
  (non-adopted) configuration. A refused or unreachable control plane fails closed —
  nothing runs.
- **Streaming an admitted run back** — a `run --control-plane` streams its own
  ledger to the control plane as it executes. The control plane checks each line
  against the admission, keeps the bytes as received, and chains a receipt for
  each batch into its own witness ledger; the run closes on its terminal line.
  `agenthof point report <run-id>` recovers a run whose reporting did not finish,
  an outage never changes the run's outcome, and a crash-torn tail of the reported
  copy heals on the next report once the run has at least one receipt. `audit <run-id> --server` reads it back as two
  classes kept apart — witnessed (the control plane's own record) and reported
  (the point's ledger as sent). Honest limits: a report is evidence of what the
  point said, not of what it did, and the evidence is hash-chained, not
  tamper-proof. A run that spawns children, and `ask --control-plane`, report
  every run in the tree, children live as they are admitted and the whole tree on
  `point report <root-run-id>`; an admitted child that never created a ledger is
  not reported (a known limit).
  A reported run the control plane witnessed closing can also be anchored
  (`audit anchor --pending`, proof `<run-id>.anchor`; the witness ledger is
  never anchored), and `runs prune` removes a point run's whole set once it is
  old enough and can admit no more children.
  See [`docs/lifecycle-point-run.md`](docs/lifecycle-point-run.md).
- **External anchoring of the control-ledger head** — `agenthof audit anchor`
  pins the current head into a transparency log the operator names
  (`anchor: tlog` in `integrity.yaml`, signed with an ephemeral per-anchor key),
  and `audit verify control` checks every recorded anchor against the live
  chain — failing only on a head the chain no longer reproduces, and reporting
  an unreachable log or a rotated key as *unverifiable*, never as tampering.
  This makes a determined whole-root rewrite — the one gap the local hash chain
  cannot close — provable to a third party.
  `agenthof investigate` shows each anchor's facts and the verdict
  `audit verify control --offline` reaches, decided offline from the stored
  proof, on its event in the timeline and the
  `investigate/1` document, locally and over `serve` — informational, with
  `audit verify control` as the gate. The guarantee is bounded and stated
  plainly: between anchors the head rests on the chain alone (cadence is the
  operator's cron); independence holds only when the log's key and address do
  not both come from the root being verified; and a public-good log exposes
  opaque head hashes and their timing. `sink: worm` (below) keeps a protected
  copy of each sealed segment; a non-erasable storage sink for the whole
  ledger (`sink: external`) and `anchor: signed` remain reserved.

- **Anchoring a run's audit, not only the control ledger** — with
  `anchor_runs: on-demand` beside `anchor: tlog`, `agenthof audit anchor --run
  <run-id>` pins a finished run's final head into the same transparency log,
  and `--pending` does so for every run not yet anchored, each once. The proof
  is written beside the run's ledger as `<run-id>.anchor` — never inside it — and
  the act is recorded, with the run named, on the control ledger under the same
  `anchor` grant. `audit <run-id>` and `audit verify <run-id>` report one of five
  states (not anchored, verified under the key the log served, independently
  verified, mismatch, unverifiable) and exit `6` or `7` on the last two; `serve`
  reports the same on its read routes and never anchors. A run's receipt is now
  checkable against something off the machine, not only as an unedited local
  chain. The guarantee is bounded and stated plainly: it is independently
  verifiable only when the verifier pins the log's key themselves, and a log the
  same party runs is only as independent as its trust domain; a run is
  unanchored until someone files it; the proof is a second file to keep with the
  receipt; only a fingerprint leaves the machine, but on a public log each
  anchored run is one permanent public entry; and an unreachable log or a
  rotated key reads *unverifiable*, never as tampering.

- **Sealing and rotating the control ledger** — `agenthof audit seal` closes the
  active log into a sealed segment and opens a fresh one, so a long-running
  control ledger becomes an ordered set of sealed segments plus a live active
  segment — read, verified, and appended as one continuous hash chain. The seal
  is itself a recorded, authorized control action, and the rotation is
  crash-safe: an interrupted seal is *completed* by re-running `audit seal`,
  never left in a broken state. `audit verify control` verifies every segment as
  one chain and reports a rotation caught mid-flight distinctly from tampering;
  `audit repair control` recovers a torn tail of the active segment and refuses
  to touch a sealed segment — a cleanly interrupted rotation it declines, naming
  `audit seal` as the way to finish it. An incomplete rotation blocks new
  writes; reads of the ledger continue. A ledger that is never sealed behaves
  exactly as before. The limit is stated plainly: a sealed segment is a regular
  file whoever owns the host can still rewrite — the chain detects a dropped,
  duplicated, reordered, or inconsistently edited segment, not a consistent
  rewrite of the whole set. Pinning sealed segments into write-once storage
  ships as `sink: worm`, built on this foundation: each seal also writes the
  sealed segment's exact bytes to S3 Object Lock storage the operator brings,
  under a compliance-mode retention lock the provider enforces, and does not
  complete until that copy is confirmed; `audit verify control` checks every
  protected copy, `audit restore control` puts a damaged sealed segment back
  from it, and `audit restore control --rebuild` reconstructs the whole sealed
  set and its manifest from the sink. The bound is stated plainly: the active
  segment and every local file stay ordinary files, and the copy is protected
  for the retention period alone, by the provider's compliance mode. `sink:
  external` remains reserved.

## Next

- **Streamed model usage and Agenthof-side budgets** — record token counts
  from a streamed completion, and cap spend inside Agenthof rather than only
  at the upstream gateway. A per-role list of models, and OAuth-protected
  model providers, sit with this.
- **More harness adapters** — first-class support for registering and governing
  agents built on other runtimes and frameworks, not just an HTTP endpoint.
- **Every control-plane action over the API** — provisioning a role's
  model-gateway key and pruning run ledgers are authorized and recorded from
  the command line today; the same two operations over the API, under the same
  default-deny `control:` authorization, and a structured record of what a
  prune removed, are still to come.
- **More of adopting** — a host that has adopted configuration serving it onward
  to others, admitting a run under an older adopted snapshot by its hash, and a
  maximum age for what a host will adopt. Today an adopted host does not
  re-serve, and the staleness bound is the version floor.
- **The official Google Drive MCP as a remote tool resource** — front the
  Google-hosted Drive MCP over HTTP, with no bridge, once Agenthof can run a
  per-user OAuth consent flow for a remote resource (distinct from the token
  exchange that ships today) and the service leaves preview. It trades a
  third-party package's supply-chain risk for weaker provenance: no first-hand
  attestation of what ran.
- **Further confinement backends** — more tiers behind the same selection
  seam (for example Linux Landlock, Windows through WSL2, and a VM-class
  tier), each named in the ledger with its own honest statement of what it
  does and does not guarantee.

## Later

- **Governed skills & capabilities** — named capability bundles an agent may
  load, enabled or disabled per agent, workflow, or role.
- **Finer-grained privileges** — per-agent scoping of what an agent may
  touch, beyond today's per-tool, read-only, exec, and spawn grants, plus
  per-object ownership in RBAC (an object's creator-owner alongside the admin).

## Exploring

Earlier-stage ideas we're thinking through; the least settled tier.

- **Multi-resource governance** — agents that span more than one repository or
  data source, with per-resource read/write scope and per-resource provenance.
- **Agent discovery** — surfacing agents running across an organization that
  aren't yet in the registry ("the registry as radar").

---

Have a use case or a priority you'd like to see move up? Open an issue — the
roadmap will grow a discussion thread for exactly that.
