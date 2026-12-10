# Concepts

This page explains the ideas behind Agenthof: what the pieces are, why they
are arranged this way, and which guarantees are enforced by code rather than
by convention. For the field-level mechanics of configuration, see
[`docs/reference/config.md`](reference/config.md). For the invariants every
change to Agenthof must honor, see [`docs/constitution.md`](constitution.md);
where this page and the constitution disagree, the constitution wins.

## The shape: roles, workflows, agents

Agenthof fixes a one-way reference direction: **roles → workflows → agents →
tools**. A role owns one or more workflows, or grants control operations such as
`apply` and `repair` (a control-only role owns no workflows); a workflow is composed of agents
that hand off to each other on success and bounce back on failure; an agent
is deliberately unconstrained in kind — a retrieval agent, a coder, and a
classifier are all the same schema.

The **registry** is not a folder on disk but a behavior: the loaded,
validated union of the `agents/`, `workflows/`, and `roles/` config
directories plus `gateway.yaml`. Reference resolution, enabled/disabled
state, and privileges all live there. `apply` validates everything at once
and reports every problem it finds, each naming the file and the entity it
came from. Disabling an agent that a workflow still depends on is itself a
validation failure, and it names every dependent workflow. That is
deliberate: governance you can see.

## Two planes

The runtime separates a control plane from a data plane.

- **Control plane** — `registry/` (load, validate, resolve, enable and
  disable, privileges), `engine/` (event-sourced execution), `identity/`
  (authenticators and the delegation binding), and `audit/` (ledger write
  and read). This is the layer that decides what is allowed to run, and
  records what did.
- **Data plane** — `gateway/`, which resolves logical model names to real
  endpoints and provisions per-role keys, and `rungateway/`, the per-run
  listener an agent's model calls, declared tools, and allowlisted commands
  are reached through
  (see [`docs/lifecycle.md`](lifecycle.md#how-an-agent-actually-runs)).

The agent runtime in `agentrt/` is the HTTP adapter that hands each step to
the agent's endpoint. It is driven by the control plane. The agent's own
work happens in the operator's process, outside Agenthof.

## The governed surfaces

These doors are first-class in the design. Designing one in is not the same
as building every mode of it now:

1. **Model gateway** — the door a fronted agent uses for inference. The
   agent calls the per-run listener with the run token and a logical model
   name. Agenthof allows only the model that agent names (the chat route is closed to an agent that names none), injects the
   per-role provider key (never the run token), forwards to the configured
   endpoint, and records a `model_call` whose `call_kind` says whether it was a
   chat or an embeddings call. A provisioned role key carries
   `budget_usd_month` to the upstream gateway, which enforces it; with no
   role key, the route's `api_key_env` is used and no budget applies.
   Agenthof does not itself cap spend. A streamed call is recorded without
   token counts. The prompt and the completion are not written to the
   ledger. See [`lifecycle-model.md`](lifecycle-model.md). When `agenthof ask`
   prints its receipt, the facts in it, including where an agent says its
   answer comes from, are read from these recorded calls rather than from the
   agent's grants or the answer text; see
   [`lifecycle-ask.md`](lifecycle-ask.md#the-answer-and-the-receipt).
2. **Tool/MCP gateway** — the inbound MCP proxy an agent's declared tools
   (`tools:` entries naming `gateway.yaml` tool resources — a whole resource,
   or only named tools within it) are reached through (see
   [`lifecycle.md`](lifecycle.md#how-an-agent-actually-runs)).
   The broker behind it gets that credential one of two ways: a static
   bearer token read straight from an environment variable, or, for an
   OAuth-protected resource, a separate upstream token it mints itself via
   the `client_credentials` grant and reuses until shortly before it
   expires. Either way the gateway injects the value outbound; the agent
   never holds it, and its own inbound run token is never forwarded upstream
   in its place. See [`lifecycle-tool.md`](lifecycle-tool.md).
3. **Exec gateway** — the door an agent uses to run an allowlisted command.
   Agenthof checks the argv against the agent's config allowlist and hands it
   to the operator's declared runtime (the reference one is `refexec`), which
   runs the command and attests first-hand what ran; Agenthof records that
   account. Agenthof itself never runs the command and does not contain it;
   an agent's own report of a command is refused at the door, and the refusal
   is recorded. Allowlisting an executable trusts that program's full
   capability surface. See [`lifecycle-exec.md`](lifecycle-exec.md).
4. **Control tower** — the platform itself: the config directory, `apply`,
   and the registry. Unlike the network doors this is not a facade; it is
   the config, validation, and registry path described above.

## How an agent runs

Every agent is an external HTTP service reachable at its registry entry's
`endpoint` — any agent, in any language or framework, that serves one HTTP
route. `execution` is `fronted`, or empty, which means the same thing. The
value `contained` is rejected at apply: that tier was removed. Set
`execution: fronted` (or leave it empty) and declare an `endpoint`.

Because the agent's own code runs outside Agenthof, Agenthof does not
confine that process. The agent is **governed at the doors it has to pass
through to act as an agent of the platform**: identity, the ledger, and —
where it calls them — the model, tool, and exec gateways. Its internals are *attested*,
not *enforced*. Agenthof governs what crosses the boundary — the call in,
the result out, and the identity and ledger entries around it — not what
the external service does internally. The call in carries the run's
identity as `X-Agenthof-*` request headers (see
[`docs/lifecycle.md`](lifecycle.md#how-an-agent-actually-runs) for the list)
— attested like the rest of the boundary, not enforced. The agent runs in
an operator-provided sandbox; a reference runtime that satisfies the contract —
a no-network compartment the agent reaches Agenthof from only over a
bind-mounted local socket — ships in `deploy/refbox`, making
credential-starvation and no-egress hold by construction on the operator's
host. That sandbox's network and exec confinement is required, and Agenthof
does not verify that the operator runs the agent inside it.

An agent may declare `tools`, each naming a `gateway.yaml` tool resource —
a grant names a resource and may limit it to named tools or to the
resource's read-only tools; for
the duration of its step it reaches those tools only through Agenthof's
inbound MCP proxy, which mirrors just the granted tools, authorizes each
call against that allowlist, and injects the resource's credential, so the
agent itself never holds one (see
[`docs/lifecycle.md`](lifecycle.md#how-an-agent-actually-runs) for the full
flow). It may also declare `exec`, an allowlist of commands it may run in
the operator's sandbox; that door lives on the same per-run listener;
Agenthof authorizes the command and records the declared runtime's
first-hand account of running it, without running or containing the command
itself (see [`lifecycle-exec.md`](lifecycle-exec.md)). Its model calls go
through the same listener: the agent sends the logical name, and Agenthof
resolves it (see [`lifecycle-model.md`](lifecycle-model.md) and
[`docs/reference/config.md`](reference/config.md#execution) for how
`execution` and `endpoint` interact). A timeout or error from the
endpoint is an ordinary step failure with the same fail-back semantics as
any other step.

`execution` is **stamped on every step event the engine writes to the
ledger** — `fronted`, on `step_started`, `step_succeeded`, and
`step_failed`. An audit shows that the step was handed to the agent's
endpoint. No cross-referencing against the config is required.

## Identity: three identities per action

Every action carries three identities.

1. **Invoker** (human) — subject, issuer, and groups, established by a
   pluggable authenticator: `static` for development (`--as user@example.com`
   or the OS user; the ledger records `method: asserted`) or `oidc` for
   production, which validates a JWT from any OIDC identity provider and
   records `method: oidc`.
2. **Agent** (workload) — its entry in the registry. The registry is the
   agent's identity provider: no agent gets an external identity object,
   which makes an agent identity free, instant, and revocable with
   `enabled: false`.
3. **Delegation binding** (per run) — `invoker → role → workflow → agent →
   run-id`, stamped on every ledger event and every gateway call.

Taken together this is an inversion of the usual arrangement. Agents draw
identity from the registry rather than from an external identity provider, the
external credentials Agenthof injects live only in gateways and never in an
agent. A key a non-conforming agent obtains outside those gateways is the
operator's, outside Agenthof. Attribution rides the ledger rather than the
credential: authenticate as the machine, attribute to the human, per action. It
is also what keeps the integration surface small — only mature, universally
supported standards are load-bearing, namely OIDC login and machine-to-machine
client credentials. Emerging agent-identity standards are optional federation
upgrades, never prerequisites for a release: RFC 8693 token exchange ships as
one such upgrade, chosen per tool resource, so an agent can reach a per-user
service as the invoking human; SPIFFE/WIMSE and identity-provider agent-SSO
products remain optional the same way.

## Containment

Capability reaches an agent only through governed, logged doors: the tool/MCP
gateway for declared tools, the exec gateway for allowlisted commands, and
the model gateway for inference. Agents hold no provider or resource
credentials in Agenthof config. The model gateway injects the per-role
provider key, and the tool gateway injects the resource credential. A
non-conforming agent that already holds a key can still call a provider
directly; the operator's sandbox is what prevents that, and Agenthof does
not verify it.

What this guarantees is self-enforcement plus containment: the agent cannot
exceed its grant without the gateway agreeing, and the gateway is the
operator's own. It is not independent, third-party enforcement, and the
ledger it writes is the operator's own record of that enforcement. A
refusal is the visible proof that a door can say no, so `agenthof audit`
states every refusal in a run up front, separately from the run's status: a
blocked call does not by itself fail an otherwise-successful run. Independent
corroboration of the gateway's decisions is a reserved future direction, not
something Agenthof claims today.

Allowlisted commands run in a trusted operator-side runtime — the reference
one is `refexec`, which confines each command on the operator's host: in a
rootless podman container on Linux, or under a macOS Seatbelt OS-sandbox
profile; both share the host kernel, and the ledger names the tier the
runtime reports — that runs each command on the agent's behalf and attests
first-hand what ran; Agenthof authorizes the command against the allowlist
and records that account. There is no agent-asserted exec: an agent's own report of a command
is refused at the door, and the refusal is recorded. Agenthof itself never
runs the command: exec has no credential to starve, so containment is the
operator's runtime's job, and the first-hand record trusts that runtime, as
the tool door trusts a declared bridge. The agent runs in an operator-provided sandbox.
That sandbox's network and exec confinement is required, and Agenthof does
not verify it. A call that reaches the proxy for a tool the run cannot reach
is recorded as a refusal too — the tool name and a fingerprint of the
arguments, never the arguments themselves. A command the exec allowlist does
not match is recorded as a refused `exec` event carrying the argv. An
allowlisted command the declared runtime ran is recorded as an `exec` event
tagged `runtime`: the argv, the exit code, the runtime's hash of the output
it returned, and that runtime's first-hand account as `runtime_attestation`
— the event never carries the output body. Ledgers written before exec
became first-hand only may hold `exec` events tagged `attested` — an agent's
own report; they still verify and render as written. Every one of those doors writes to
the ledger. No change may add an unmediated network call, or a credential
stored where an agent's config or runtime can read its value.

### Windows via WSL2 (unverified)

On Windows, the agent-execution core runs inside a WSL2 Linux distro: the
`agenthof` binary that hosts the gateway, the `deploy/` runtimes, podman, and
the compartment all live in the distro. It is served by the existing rootless
podman confinement, not by a separate tier, and the ledger names the tier
`podman`. A client UI may stay native Windows. The confined runtimes refuse a remote
podman engine on every OS: the engine must be local.

Everything the execution core binds or stores must sit on the distro's native
Linux disk, never on a Windows-bridged mount such as `/mnt/c`: the runtime and
gateway socket directories, the `spawn_root`, and podman's rootless storage
(its graphroot under the distro home). A runtime socket authenticates its
caller only by its directory being mode `0700` and owned by the invoking user,
and a bridged mount may not enforce that. Agenthof refuses to bind a runtime
or gateway socket whose directory is on a filesystem outside a short
allow-list of local kernel filesystems (ext4, xfs, btrfs, tmpfs, overlayfs,
f2fs, zfs), and `refspawn` refuses a `spawn_root` on one at startup, each with an
error identifying the detected filesystem. This check is not specific to WSL2: it
applies on any Linux host, and WSL2's `/mnt` mounts are the motivating case.
It is checked for socket and `spawn_root` directories; podman's storage
location is a requirement you configure, not something Agenthof checks.

Its limits are plain. The check catches a misconfigured directory; it does not
defend against someone who already has access to the distro. A WSL2 distro is
a single-user environment: any Windows user who can run `wsl.exe` for it is
effectively root inside it, and can read the distro's native disk through
`\\wsl$`. Against other users of the same Windows machine, "reachable only by
Agenthof" is therefore weak, and the filesystem check does not change that.

Status: **unverified.** The Linux behavior this relies on is covered by
Agenthof's tests, but the end-to-end run on real Windows with WSL2 has not yet
been done. Treat Windows as unsupported until it is.

## The ledger

Every action an agent takes, and every refusal, is an event in the ledger,
and every event carries the full delegation binding. The ledger is
hash-chained: each event carries the SHA-256 of the exact bytes of its
predecessor's line (genesis: empty string), and `audit` verifies the chain.
The chain's guarantee is honest but limited: it catches accidents (a disk
error, a botched migration) and lazy tampering — any edit, deletion, or
reordering of committed events that does not recompute every later hash.
It does not by itself catch a careful attacker who truncates the tail and
re-forges a new, internally consistent chain from that point; checking for
that requires a chain head recorded somewhere off the machine, which
Agenthof does not store. `audit verify --expect-head` performs exactly
that check when handed a previously recorded head — the limitation is that
Agenthof itself keeps no such record, not that the check is unavailable (an
operator can have a finished run's head pinned into a transparency log
instead, below).
Once an attacker has write access to the ledger file, nothing recorded
after the point of compromise can be trusted on the strength of the chain
alone. No Agenthof document may describe the ledger as tamper-proof.
Artifact bodies never enter the append-only ledger — only a SHA-256 hash
and a preview of at most 200 characters, with bodies in a separate,
prunable store. Secrets and full artifact bodies are never written to an
event, under any circumstance.

Integrity and completeness are two different claims, and `audit` reports
them on two lines. **Integrity** — `ledger integrity: verified (N events)`
— says the recorded events are unedited and the chain is unbroken.
**Completeness** — `ledger completeness: …` — says the recorded set
accounts for itself: every step has its final event, every door event sits
inside the step that made it, and the door events recorded for a step are
as many as the step's gateway admitted. The gateway counts a door call at
the moment it admits one (a request answered before admission — a bad
token, a wrong method, an unreadable body — never acted and is not a door
call), and the engine stamps that count as `door_calls` on the step's
final event; `audit` compares. A door event whose write failed, or a door
that acted without recording, shows as `GAP`, naming the step and both
numbers. A ledger with no final event is `UNTERMINATED`: the run is still
going or its tail was lost, and the file alone cannot tell which (`serve`
can, for a run it is hosting). A ledger recorded before door accounting
existed reads `no claim` and is judged on integrity alone. The limits are
stated plainly: the count is the gateway's own, so this detects an honest
source's accidental loss, not a source that both mis-counts and
mis-records; an action that never reached a door is containment's concern,
not the ledger's; nothing here makes the ledger tamper-proof; and
completeness says nothing about whether a door *can* refuse — only that
what it did is on record.

A finished run's receipt may also be **anchored**. Where the control root's
`integrity.yaml` declares `anchor_runs: on-demand`, an operator — or a cron —
runs `agenthof audit anchor --run <run-id>`, or `--pending` for every run not
yet anchored, and the run's final head is entered into a transparency log the
operator names. The proof is written beside the run's ledger as
`<run-id>.anchor`, never inside it: a run's ledger has one writer, and nothing
follows its final event. Ship the two files together; a `.jsonl` alone reads
`not anchored`. `audit <run-id>` and `audit verify <run-id>` then report one of
five states — not anchored, anchored but verified only under the key the log
served, independently verified, a mismatch, or unverifiable — and the run
commands exit `6` or `7` on the last two. The honest condition is the same one
the control ledger carries: the anchor is independently verifiable only when
the verifier holds the log's key from somewhere other than the log or the
receipt (`anchor.pub` or `--anchor-key`), and a log the same party runs is only
as independent as its trust domain. Only a SHA-256 fingerprint leaves the
machine, but on a public log every anchored run is one permanent public entry,
so which runs to anchor, and when, is the operator's choice. A key the
verifier cannot reach or does not trust reads `unverifiable`, never tampering.
See [`reference/config.md`](reference/config.md#anchoring-a-runs-receipt) and
[`lifecycle.md`](lifecycle.md#5a-anchor-it--on-demand-or-by-the-sweep).

Refusals and failures are different things, and the distinction is visible
in the ledger:

- A **refusal** happens before any execution and is recorded as a single
  `run_refused` event. An invalid or expired token, an invoker whose groups
  do not satisfy the role's `allowed_groups`, and a run against invalid
  configuration are all refusals — denials are audit events too, not silent
  exits.
- A **step failure** is ordinary execution that did not succeed, including
  a timeout or a non-success response from the agent's endpoint. It is
  handled by the workflow's fail-back graph rather
  than refused; only once bounces are exhausted does the run finish with
  `workflow_finished{status: failed}`. The whole chain stays in the ledger,
  so a failed run is as legible afterwards as a successful one.

### Control-plane audit

`apply` and the `registry enable|disable` kill switch write to a second,
separate ledger — the **control log** — rather than to any run's own event
log: control actions are not tied to a run, and "who applied this config"
or "who disabled the coder agent, and when" must stay answerable even when
no run ever happens. It uses the same append-only, hash-chained mechanism
described above, with the same honest limits: it catches suppression or
alteration of a committed record, not a truncated tail or a wholesale
re-forge from a clean point, which is detectable only against a head
recorded off the machine. Agenthof prints that head after every successful
append — `control head: seq=N sha256=<hex>` — but does not store it; saving
it somewhere off-machine (a CI log, a git note, a message) is what makes
`agenthof audit verify control --expect-head <hex>` meaningful later. See
[`docs/reference/config.md`](reference/config.md#control-plane-cli) for the
exact flags and exit codes.

The control log's integrity posture — where its bytes live, and whether its
head is pinned to an off-machine anchor — is declared in an `integrity.yaml`
beside the control log (not a run's log); absent means the default, the local
hash-chained file described here (sink `local`, anchor `none`). Setting
`anchor: tlog` turns on external anchoring: `agenthof audit anchor` pins the
current head into a transparency log you name, and `audit verify control` then
checks every recorded anchor against the chain — so a determined whole-root
rewrite becomes detectable by a third party, not just locally, within the
bounds Article III states (independence holds only when the log's key and
address do not both come from the root being verified; an unreachable log or a
rotated key reads as unverifiable, never as tampering). Setting `sink: worm`
adds a protected copy: each `audit seal` also writes the sealed segment's
exact bytes to write-once storage you bring (S3 Object Lock, compliance mode),
under a retention lock the provider enforces for the period the posture
declares, and the seal does not complete until that copy is confirmed; the
seal record names where the copy is and the date its lock lasts to.
`audit verify control` fails on a copy that is missing, locked less strongly
or less long than recorded, or holding other bytes, and `audit restore
control` puts a damaged sealed segment back from it. The bounds are stated:
within the retention period that copy cannot be deleted, altered or shortened
by any storage operation, whoever issues it, the account's owner included —
the provider's one escape is closing the account, which is outside Agenthof's
view and is not silent — a claim that describes that copy alone, for that
period alone, on the strength of the provider's compliance mode, which
Agenthof does not run and verifies only by reading what the provider reports;
the active segment and every local file stay ordinary files; and when the
period ends the copy is a file like any other. `sink: external` and
`anchor: signed` are named but reserved — refused, never silently treated as
the floor.

The default path is `.agenthof/control.jsonl`, resolved relative to the
current working directory — run
these commands from the repository root, or pass `--control-log`
explicitly. It is never written under `--log-dir`, and `runs prune` skips
it and any `*.torn-<timestamp>` repair fragment (below) by name, and the exact file `--control-log` names by identity, whatever it is
called. `audit seal` may close the control log's active segment into a sealed file and
open the next, the chain continuing across segments; every segment is kept in full,
indefinitely, as the compliance record, not run ephemera — nothing is pruned. A
sealed segment is a file like any other: whoever can write the control root can
still rewrite it, and the chain detects a dropped, duplicated, reordered or
inconsistently edited segment, not a consistent rewrite of the whole set — the
same bound as the single file, narrowed the same way: by a head kept off the
machine or an anchor, and, under `sink: worm`, by the sink, which catches such a
rewrite only where the rewritten set no longer accounts for what the sink holds
(the active segment, and any segment sealed before the root declared the sink,
have no protected copy). Its invoker
subjects are personal data like any other identity the ledger records, so
the self-hosting operator is the data controller for it, same as for the
run ledger.

Every control event carries the invoker and a witness — the local OS user
and hostname, captured independently of the asserted identity, the same
oidc-is-evidence / asserted-is-a-claim / witness-is-corroboration framing
as [identity](#identity-three-identities-per-action) above. A successful
`apply`, a rejected `apply`, an `apply` refused because no role grants it to
the invoker, a successful flip, and a `config vouch` each also carry a `config_hash` — over the
applied, rejected, or refused bytes, the hash of the snapshot the flip
installed (or, before anything is installed, of the directory as flipped), or
the installed snapshot the vouch put on record — so
"who approved what's running", or
what a rejected config looked like, needs no cross-referencing. A denial is an event too: a failed token, an invoker
no role grants the operation, an installed pointer the control ledger does not
record as its last install (`not_on_record`), a rejected config, and an unknown agent name
are all recorded, each with a reason code. The one exception is a control log
that itself cannot be written — torn or broken — where the refusal is loud
(naming the repair command to run) but unrecorded, since there is no
known-good chain left to safely record it against; for the same reason a
refused ledger repair is printed, never recorded. A second, narrower
exception exists on
`enable`/`disable`: if the enabled bit is flipped but appending the event
then fails (or, before anything is installed, hashing the edited directory
fails), the command prints "state changed; event NOT recorded" and exits
nonzero — the one case where the registry's state and the control log can
disagree, and it is treated as an incident to investigate by hand, not a
bug the ledger papers over. Once something is installed, that gap is also
fail-closed: every run and every control action under the unrecorded pointer
is refused as not on record until `config vouch` puts the flipped snapshot on
record (bytes untouched, the agent still disabled).

A torn control log — the tail of an interrupted write — is recovered with
`agenthof audit repair control`. The damaged bytes are moved, verbatim, to
a sibling `<log>.torn-<timestamp>` file, never pruned automatically and
kept as the sole remaining copy of what was there; the live log is
truncated back to its last valid record; and the repair itself is appended
as an ordinary, attributed control event. That last step **taints the
ledger permanently** — repair restores availability, it does not erase
what happened — and `agenthof audit verify control` reports that taint
from then on, on every future invocation, cleared by nothing. A chain
break (a well-formed record that disagrees with its neighbor, rather than
an interrupted write) is not something repair can fix at all. Repair touches
only the **active** segment: when the bytes to move aside follow a seal record
(a seal whose rotation was interrupted and then written after — a torn write,
or records a binary older than sealing appended), repair also completes that
rotation, and the repair record opens the next segment. A seal that was simply
interrupted, with nothing written after it, is not damage and not repair's to
fix: every writer refuses with the remedy, `agenthof audit seal`, which
completes it, while reads and runs continue. A damaged sealed segment is never
repaired in place — it is restored from a copy whose hash the manifest records.

## The consent gate

When a run would do something that needs a person's say-so (for `ask`, running a
pick that can write, run commands, or give an ungrounded answer), the gate asks
for consent before the leaf starts. The request and its resolution are events on
the run's own ledger, recording the decision, how it was reached, and the one
identity that decided. Consent is a single identity's decision; approval by a
role or a group is reserved for later. A consent that cannot be recorded is not
acted on: the run does not proceed.

## Config is law

Roles, workflows, and agents are declarative data, validated by `apply`
before anything runs, and the engine executes only what validated config
permits — no hidden capability, and no implicit behavior that cannot be
traced to a config file. Schema changes are additive only, never a breaking
change to an existing field's meaning. Engine capability may still grow —
linear plus fail-back today, DAG execution later, since the workflow schema
is already graph-shaped — without the schema changing shape for existing
users.
