# The life of a run

This page follows a single `agenthof run` from the command you type to the
audit trail you read back — every subsystem it touches, in the order it touches
them. If [`concepts.md`](concepts.md) is the *nouns* (what the pieces are) and
[`constitution.md`](constitution.md) is the *law* (the invariants), this page is
the *verbs*: how the pieces move together over time.

Everything below describes what ships **today**. Where something is reserved for
a later version, it says so — only shipped behavior is a guarantee.

For an executable walk through every door in one run — a model call, a
first-hand command, an on-behalf-of tool call, a bridged stdio tool call, and
parallel sub-agent runs, on one audited timeline — see
[`scripts/e2e-acceptance-local.sh`](../scripts/e2e-acceptance-local.sh). It
runs without a container runtime, so it demonstrates governance and audit,
not containment. The same combined run on real rootless podman —
[`scripts/e2e-acceptance.sh`](../scripts/e2e-acceptance.sh), run with
`make acceptance-podman` — is the containment proof for the combination:
every compartment is started with no network; the long-lived ones are
reached only through the socket directory mounted into them, and a first-hand
command's compartment has direct network access denied; its result returns through the gateway.
The per-door podman proofs
(`scripts/e2e-refbox.sh`, `e2e-refexec.sh`, `e2e-refbridge.sh`,
`e2e-refspawn.sh`) cover each compartment on its own, and
`scripts/e2e-refexec-seatbelt.sh` covers the exec door's macOS Seatbelt
backend — direct network access denied, writes scoped to the workspace,
host-readable — with the real `sandbox-exec`.

## The command

```
agenthof run software-engineer fix-bug --input "fix the login bug" --as dana@example.com
```

That one line sets five things in motion:

- **the invoker** — the human the run is attributed to (`dana@example.com`);
- **the role** — `software-engineer`, which owns workflows and gates who may use them;
- **the workflow** — `fix-bug`, an ordered list of steps;
- **the agents** — each step names one, an external HTTP service;
- **the ledger** — where every step and every refusal is recorded as it happens.

## The journey at a glance

```
  agenthof run
      │
      ▼
  1. Who is asking?     authenticate  ──►  Invoker {subject, issuer, method, groups}
      │
      ▼
  2. Are you allowed?   registry gate  ──►  no ──►  run_refused  (recorded, then stop)
      │ yes
      ▼
  3. Start the run      create run-id + delegation binding; write workflow_started
      │
      ▼
  4. For each step:     step_started ─► POST the agent's endpoint ─► step_succeeded / step_failed
      │                          │
      │                          └─ fronted: external HTTP service (attested)
      │                             declared tools and exec go through Agenthof's doors
      │
      ▼
  5. Finish             workflow_finished { succeeded | failed }
      │
      ▼  (optional — when the operator or their cron asks)
  5a. Anchor it         workflow_finished ─► audit anchor --run | --pending ─► fingerprint ─► log ─► <run-id>.anchor beside the receipt
      │
      ▼
  6. Read it back       agenthof audit <run-id>  ──►  who asked → what ran → integrity
```

## 1. Who is asking? (authentication)

The first thing that happens is establishing *who the human is* — the
**invoker**. There are two ways in:

- **Development:** `--as dana@example.com` (or your OS user if omitted). Groups
  can be asserted with `--groups`, but these are **self-asserted and not
  verified** — dev only. The ledger records the method as `asserted`.
- **Production:** `--token <id-token>` (or the `AGENTHOF_TOKEN` env var). The
  token is a real OIDC ID token, verified against your identity provider (issuer
  and client id come from the environment). The ledger records the method as
  `oidc`.

Either way the result is one small, immutable value — the `Invoker`
(`subject`, `email`, `issuer`, `method`, `groups`) — and that is *all* that flows
downstream. If a token fails verification, the run never starts: it is recorded
as a refusal and stops. (The token itself is verified and then discarded; it is
never stored and never written to the ledger.)

### Over the network: `agenthof serve`

The same run can be started by a program instead of a person at a
terminal. `agenthof serve` is a long-lived process that accepts
`POST /v1/runs {role, workflow, input}` and hosts the run exactly as `run`
would — same engine, same gateway, same doors, same ledger. Two things
differ, and both are about *who* and *where from*:

- **Every call carries the human's token.** There is no `--as` over the
  network and no service account in the middle: the server verifies the
  bearer on each request against the configured identity provider, and
  the verified identity is the invoker on every event, as with
  `run --token`. A missing or bad token is answered `401` and *nothing is
  written* — a network caller must not be able to fill the log directory.
- **The ledger records where the request came from.** A served run's
  `workflow_started` (or `run_refused`) carries an `origin`: `via: api`,
  the remote address, the user agent, the server's own address, and any
  `X-Forwarded-For`, copied as received. This is provenance, not a second
  witness: the token is the *who*, `origin` is the *way in*, and
  `forwarded_for` is unverified by construction.

The decision "are you allowed?" (section 2) is made *before* the server
answers: a refused run comes back with the recorded reason and
has a ledger like any other: `403` for an authorization refusal, `422` when
the workflow is paused because a step's agent is disabled (see
[`reference/serve.md`](reference/serve.md)). An accepted run comes back `202` with its
id; the ledger is the progress view — `GET /v1/runs/{id}` for status,
`/events` for the chain (with an honest `in_flight` while a record is
mid-write), `/audit` for the same text `audit` prints. The command line
is a client of all this too: `run`, `audit` and `investigate` take
`--server`. See [`reference/serve.md`](reference/serve.md).

## 2. Are you allowed? (the registry gate)

Before anything runs, the engine asks the **registry** a series of yes/no
questions, in order:

1. Is the role in the registry?
2. Is the workflow in the registry?
3. Does the role own that workflow?
4. Do the role's `allowed_groups` admit the invoker — either the public
   marker `"*"`, or one of the invoker's actual groups?

The config must also be valid — `apply`-style validation runs first — and it is
the **installed** configuration that is validated and executed: the run resolves
the snapshot beside its control ledger (`--control-log`), never the `--config`
directory, verifies its bytes against the pointer's hash before reading them,
checks that the pointer is the install the control ledger records last — a
pointer the ledger does not vouch for is refused, recorded — and stamps that
hash on `workflow_started`; with nothing
installed the run is refused, recorded, and told which `apply` to run. Invalid
config is itself a refusal. Any "no" produces a single **`run_refused`**
event and the run stops. Refusals are audit events, not silent exits: a denial
is as visible in the ledger as a success.

> Authorization is **default-deny**: every role must declare
> `allowed_groups`, and a role with none — the key omitted, or an empty
> list — is rejected at `apply` before it can ever be invoked, not treated
> as open. To make a role invokable by any authenticated invoker, declare
> that on purpose with the explicit public marker, `allowed_groups: ["*"]`;
> anything else in the list is a real group name checked against the
> invoker's groups. There is no config that grants access by omission.

If every check passes, the engine mints the **run-id** and the **delegation
binding** — `invoker → role → workflow → agent → run-id` — and from here on
that binding is stamped on *every* event the run writes. This is the heart of
the model: **authenticate as the machine, attribute to the human, per action.**

## 3–4. Running the workflow, step by step

The engine writes `workflow_started`, then walks the workflow's steps in order.
For each step it writes `step_started` (naming the step, the agent, and the
agent's execution tier), runs the agent, and then records the outcome.

### How an agent actually runs

Every agent is an external HTTP service. `execution` is `fronted`, or empty,
which means the same thing, and that value is **stamped on every step
event**. The value `contained` is rejected at apply: that tier was removed.

Agenthof POSTs the step to the agent's `endpoint`. The agent's own code runs
outside Agenthof, so Agenthof does not confine that process. The agent is
**governed at the doors it must pass through** — the call in, the result
out, and the identity and ledger entries around it. It runs in an
operator-provided sandbox. That sandbox's network and exec confinement is
required, and Agenthof does not verify it.

As part of the call in, Agenthof forwards the agent name and the run's
delegation binding — the invoker's subject, issuer, and method, the role,
the workflow, and the run id — as request headers, so the agent can see who
and what it is acting for. The headers, and what each carries, are:

  | Header | Carries |
  | --- | --- |
  | `X-Agenthof-Agent` | the agent name |
  | `X-Agenthof-Invoker` | the invoker's subject |
  | `X-Agenthof-Invoker-Issuer` | the invoker's issuer |
  | `X-Agenthof-Invoker-Method` | the invoker's authentication method |
  | `X-Agenthof-Role` | the role the run is acting under |
  | `X-Agenthof-Workflow` | the name of the running workflow |
  | `X-Agenthof-Run-Id` | the run's id |

  The agent is *attested, not enforced*: it can read those headers, ignore
  them, or do anything else it likes with the request, and Agenthof records
  the call as `fronted` either way. The request body is JSON with `input`,
  `artifacts` (prior named artifacts, when any), and `agent`. A 200 response
  is JSON with `artifact`, `success`, and `reason`. Anything else — a
  non-200, a transport error, a timeout, or a body over 1 MiB — is a failed
  step. The client does not follow redirects. An empty endpoint never
  reaches this call: `apply` rejects it.

  Every fronted step also receives two headers, present only for the
  duration of this step:

  | Header | Carries |
  | --- | --- |
  | `X-Agenthof-Proxy-URL` | the address of a listener started just for this step |
  | `X-Agenthof-Run-Token` | a token minted just for this step |

  Agenthof mints a fresh run token and starts a listener. By default that
  listener is bound to `127.0.0.1` on an ephemeral port, reachable only from
  the same host Agenthof itself runs on. When `gateway.refbox_socket_dir` is
  set, the listener is a Unix domain socket in that directory and
  `X-Agenthof-Proxy-URL` is `unix://` plus the socket path — the path names
  the socket only, and the HTTP routes stay the fixed ones (`/`,
  `/exec/run`, `/v1/chat/completions`, `/v1/embeddings`, `/spawn`). Either way the
  run token travels in the header, not in the URL. That listener is the model door
  ([`lifecycle-model.md`](lifecycle-model.md)) and, when declared, the tool
  and exec doors. An agent uses the doors it needs and ignores the rest.

  When the agent declares `tools`, those headers point it at Agenthof's
  inbound MCP proxy rather than at the tools directly — the agent holds no
  credential for any tool it uses. For the life of the step:

  1. it connects, as an MCP client, to each of the agent's declared tools
     (each one a `gateway.yaml` tool resource) and injects that resource's
     broker-resolved credential into its own outbound calls — a credential
     the agent never sees. For a resource declared with `grant_type:
     client_credentials`, that credential is not read verbatim from the
     environment: the broker mints a separate upstream OAuth token from the
     resource's token endpoint on the first outbound call, reuses it until
     shortly before it expires, and mints a fresh one once it's due to. The
     run token minted for this step is a different token, and it is never
     forwarded upstream in the minted token's place — the agent's inbound
     credential and the tool's outbound credential never mix
     (no-passthrough);
  2. it mirrors those upstream tools onto the proxy's inbound MCP server,
     gated behind the run token: a request without the matching
     `Authorization: Bearer <token>` header is rejected before any tool
     call is even parsed;
  3. a tool outside the agent's declared allowlist is never exposed by the
     proxy in the first place — listing tools will not show it. If the agent
     calls such a name anyway, the call fails, and the ledger records the
     attempt first-hand as a refused `tool_call`: the tool name, and a
     SHA-256 fingerprint of the raw arguments (`args_sha`), never the
     arguments themselves. That line is evidence the attempt reached this
     door. A path that never reaches the gateway — an agent that ignores the
     proxy and acts on its own — still leaves no such record. When the agent
     calls a tool it can see, Agenthof re-checks the call against the
     agent's declared tools, forwards it to the real MCP server over the
     credentialed connection from step 1, and appends one `tool_call` event
     recording the tool name, that same arguments fingerprint, which
     resource was touched, whether the call succeeded or failed, and a
     SHA-256 hash plus a short preview of the result — never the call's
     arguments, the full result body, or any credential;
  4. once the step finishes, Agenthof shuts the proxy down and closes its
     upstream connections; the run token stops working and is never written
     to the ledger or placed on the delegation binding — it exists only in
     the `Authorization` header of the agent's proxied calls, for as long as
     the step runs.

  This is governed and recorded, not a guarantee about the upstream MCP
  server's own behavior: what that server does with a call, once Agenthof has
  forwarded it, is outside Agenthof's control. And a proxy that fails to
  start — its upstream unreachable, or two of the agent's declared tools
  exposing a tool of the same name — fails the step outright (`step_failed`
  then `workflow_finished{failed}`) rather than bouncing back to a prior
  step, the same treatment as a configuration error.

  The same listener, and the same two headers, also serve the exec door when
  the agent declares `exec`. See [`lifecycle-exec.md`](lifecycle-exec.md).
  They also serve the model door on every fronted step, including an agent
  that declares neither tools nor exec. See
  [`lifecycle-model.md`](lifecycle-model.md).

A minimal agent that implements the step contract — echoing `input` back as
`artifact` — ships at `examples/echo-agent`. It holds no credentials and
does not call the model door. `examples/model-agent` is the optional agent
that does.

### A reference compartment (refbox)

The sandbox in the paragraph above is the operator's. Agenthof does not
check a sandbox you assemble yourself. `deploy/refbox/` is one reference
recipe for that obligation, for a single agent:

- the agent is `examples/echo-agent`, built into a distroless image and
  serving its step endpoint on a Unix socket. A second image
  (`deploy/refbox/Containerfile.python`) does the same for
  `examples/langchain-agent`, a Python LangChain agent, from a distroless
  Python base with its pinned dependencies copied in — no shell, no package
  manager, nothing installed at run time. Both images also contain `/probe`,
  a small binary the CI job execs to dial a port and to write a marker on
  `/work`; it is not part of the agent;
- `deploy/refbox/refbox-run.sh` starts it with rootless podman: `--network
  none` (no interface but the compartment's own loopback), a read-only root,
  a tmpfs at `/work` which is also the agent's working directory, every Linux
  capability dropped, a memory / CPU / pid / wall-clock cap, and one bind
  mount — the socket directory, at the same path inside and out;
- Agenthof, on the host, listens in that directory when
  `refbox_socket_dir` is set, and dials the agent's `unix://` endpoint. The
  agent calls models, tools, and exec only through that gateway socket. The
  host process has the network; the compartment does not.

No credential environment is passed into the compartment. A file written on
`/work` dies with the compartment — unless the recipe is started with
`REFBOX_WORKSPACE_VOLUME`, which mounts a named volume there instead: the
workspace a first-hand exec compartment shares, living as long as the recipe.
The run token is not on a network.

What this does **not** do on its own: the compartment contains the agent's
own process, and a compromised agent can still run a command inside it. The
blast radius is the compartment (no network, no injected credentials, an
ephemeral filesystem) — but such a command is not an exec in Agenthof's
sense and leaves no exec line. Commands that need the network
(`npm install`, `pip install`, `git fetch`) do not work here. Offline
commands do.

The exec door is `refexec` (`deploy/refexec/`): an operator-side supervisor,
a host process next to Agenthof, runs each allowlisted command in its own
confined compartment with direct network access denied — rootless podman on
Linux (on a workspace volume the recipe shares with refbox), or the weaker
macOS Seatbelt tier — and attests to Agenthof what ran, naming the tier; the exec line
is that runtime's account, never the agent's. It is core, offline-only, and
trusts refexec. A narrow network allowlist for those commands is reserved. The CI job
`refbox` runs this recipe for both images and checks the perimeter: the
workflow finishes, a connect from inside the compartment to the internet
fails, a connect to an open host port fails, the container environment
carries no credential, and a file on `/work` is not left on the host. For the
LangChain image it also checks that the model call went through Agenthof and
nowhere else: the step's artifact equals the reply a provider running on the
host returned for that run, the run ledger records the `model_call`, and the
compartment cannot reach that provider's address directly. The provider key
was on the host, in the gateway; it was never in the compartment. The CI
job `refexec` runs the same recipe with the shared workspace and refexec
beside it, and checks that the agent's note is read first-hand, that a
command reaching for the network fails inside its compartment, that an
off-allowlist command is refused before refexec is asked, that the note is
on the volume and goes with it, and that no exec compartment is left behind.

### Model access

A conforming agent reaches models through the listener above. Agenthof
injects the per-role provider key and records a `model_call`. The walkthrough
is [`lifecycle-model.md`](lifecycle-model.md). An agent that never calls the
proxy does not get a model credential from Agenthof.

A step is not limited to one model call. Under an agentic driver — a model
offered the doors as tools, deciding round by round which to call — a single
step may be several governed model calls, with whatever doors the model chose
in between: an exec, a tool call, a spawn. Each of those is its own event on
the same run ledger, written as it happens, and the step succeeds or fails
once, at the end. The doors do not know or care that a model chose them; they
govern and record each call the same way.
In the project's hermetic CI run of such a driver, one step is four model
calls, one exec, two tool calls and two spawns. [`showcase.md`](showcase.md)
shows how to run one against a real model and how to read its audit.

Tool credentials use the hold-and-inject shape described
above: the credential is held and injected by Agenthof, resolved from an
environment variable named in `gateway.yaml` (never a value stored in
config), and the human is attributed through the ledger rather than through
the credential.

> Shipped: a tool resource's credential is a static bearer token read from
> an environment variable (`credential_source: static_env`, the default
> `grant_type: ""`), a separate upstream OAuth token the broker mints itself
> via the `client_credentials` grant, or — for a per-user upstream — a token
> obtained *on behalf of the invoker* by exchanging the invoker's own
> verified token (`grant_type: token_exchange`, RFC 8693), so the upstream
> sees the human. See [`reference/config.md`](reference/config.md) for the
> field-by-field rules and worked examples, and
> [`lifecycle-tool.md`](lifecycle-tool.md#on-behalf-of-the-invoker) for
> the life of an on-behalf-of call and its limits. Reserved for later:
> delegation with an actor token, and re-authentication when the inbound
> token expires mid-run.

### Success, artifacts, and handoff

On success the engine writes `step_succeeded`. If the step produced an artifact,
the artifact **body** is written to a separate, prunable store, while the ledger
records only a **SHA-256 hash and a short preview (at most 200 characters)** —
never the full body. A named artifact is then handed to later steps as prior
context. The engine moves to the next step.

### When a step fails

A step that doesn't succeed produces `step_failed`, and the workflow's
**fail-back** kicks in: control bounces to the step's `on_failure` target (or
the previous step), up to a bounce cap (default 2). Each bounce is a
`bounced_back` event. When the bounces are exhausted — or there is nowhere to
bounce — the run ends as `workflow_finished { failed }`. A *configuration* error
is different: it can't be fixed by retrying, so it fails the run immediately
without bouncing. A step whose proxy itself fails to start
— its declared upstream unreachable, or two of its declared tools exposing a
tool of the same name — is treated the same way: the step and the run fail
immediately, with no bounce.

Note the distinction the ledger preserves: a **refusal** happens *before*
execution (bad identity, failed authorization, invalid config); a **failure** is
ordinary execution that didn't succeed. Both are fully recorded.

## 5. Finish

When the last step succeeds, the engine writes `workflow_finished { succeeded }`
and the run is done. The whole story — who asked, what ran, what each step
touched — now lives in the run's ledger.

A run that is cancelled — over the API, or because the hosting server is
shutting down — finishes with `workflow_finished { cancelled }` at or
after the step that was running; it is never recorded as a failure it
did not have.

## The record (the life of a ledger event)

Every event above is one line in the run's append-only ledger, and every event
carries two things: the **full delegation binding** (so any single line tells
you who the run belongs to) and the **hash of the previous line** (genesis: the
empty string). That chain is what lets `audit` detect tampering.

Be precise about what the chain guarantees. It catches **accidents** (a disk
error, a botched edit) and **lazy tampering** — any edit, deletion, or
reordering that doesn't recompute every later hash. It does **not**, by itself,
catch a careful attacker who truncates the tail and re-forges a consistent chain
from that point; catching that needs a chain head recorded off the machine
(`audit verify --expect-head`), which Agenthof does not store for you — or an
anchor in a transparency log (step 5a). The
ledger is honestly tamper-**evident**, not tamper-**proof**, and no Agenthof
document should call it otherwise.

Door events (`tool_call`, `model_call`, `exec`, `spawn`) carry the agent,
not the step: a step's door events are the ones that land between its
`step_started` and its `step_succeeded`/`step_failed`, and the engine
guarantees that window — the gateway for a step is started after
`step_started` is written and stopped, waiting for every admitted call to
record, before the step's final event is written. The final event carries
`door_calls`, the number of calls the gateway admitted; `audit` compares
it with the door events inside the window.

## 5a. Anchor it — on demand or by the sweep

The ledger above is as independent as the machine it sits on. A finished run's
receipt can be checked against something off that machine too, if the
operator has asked for it: the control root's `integrity.yaml` says
`anchor: tlog` (naming a transparency log) and `anchor_runs: on-demand`. Nothing
anchors a run by itself — the command is the trigger, and cron, if any, is the
cadence. (Without that posture the commands below refuse, and nothing in this
step happens. `agenthof run` neither reads the posture nor waits.)

```
  workflow_finished ─► audit anchor --run | --pending ─► fingerprint ─► log ─► <run-id>.anchor beside the receipt
```

- **Who asks.** An operator at a terminal, or a cron presenting `--token`
  (`--as`/`--groups` are self-asserted and for development only). They need
  the control-plane `anchor` grant — the same one that anchors the control
  ledger — and they are the invoker on the record. There is no
  automatic actor.
- **What is anchored.** The run's **final head**: the number of events and
  the SHA-256 of the last record, once the run has ended (`workflow_finished`,
  or the single `run_refused` of a refused run). A run still running, or whose
  tail was lost, has no final event and is not anchored. `--run <run-id>`
  anchors one run (again, if it already was — a deliberate re-pin);
  `--pending` anchors every run under `--log-dir` that has no proof yet, each
  exactly once, up to `--limit` submissions a pass, children and refused runs
  included.
- **What leaves the machine.** One SHA-256 and a one-time public key — never
  an event, a prompt, an artifact or an identity. The log hands back a proof
  that the fingerprint was entered, and Agenthof checks that proof before it
  records anything. On a public log, though, every anchored run is one
  permanent public entry with the log's time on it, so the operator chooses
  which runs to anchor and when, and may name a log of their own.
- **Where the proof goes.** Beside the receipt, as `<run-id>.anchor`, written
  atomically — never into the run's ledger, which has one writer, the engine,
  and nothing after its last event. The act is also recorded in the control
  ledger, once per run, naming the run and the invoker (without the proof; that
  stays with the receipt). Ship the receipt's two files together: a
  `.jsonl` alone reads `not anchored`.
- **Overlap.** One pass at a time per log directory; a second exits busy and
  records nothing. Each run is filed once, so a frequent cron costs a
  directory read, not log traffic.

The bounds are stated plainly. The anchor is **tamper-evident and
independently verifiable only if the verifier supplies the log's key
themselves** (`anchor.pub` or `--anchor-key`) rather than taking it from the
log or the receipt; a log the same party runs is only as independent as its
trust domain. A run reads `not anchored` from its end until it is filed, and
nothing detects a rewrite made before then. The anchor covers the whole
recorded chain at that head, prevents nothing, and reports the log's time, not
a verified one. See [`reference/config.md`](reference/config.md#anchoring-a-runs-receipt)
for the flags, the output and the exit codes.

## 6. Reading it back

```
agenthof audit <run-id>
```

`audit` reads the run's ledger, verifies the chain, and prints the story in
plain form: the run id, workflow and role; **who invoked it** (subject, method,
issuer); the final status; and a **ledger integrity** line — `verified (N
events)`, or `TORN` (the last record was cut off mid-write), or `BROKEN at event
N` (a link doesn't match) — and, on a verified chain, a **ledger
completeness** line: `complete (K door call(s) accounted)` when every
step's final event carries the number of door calls its gateway admitted
and exactly that many door events sit inside the step; `GAP — step <name>:
N door call(s) admitted, M recorded` (or the structural violation) when it
does not; `UNTERMINATED` when there is no final event — still running or
tail lost, which the file alone cannot tell; `no claim` for a ledger
recorded before door accounting. Beside them, a **ledger anchor** line says
which of five things is true of the run's `.anchor` proof — `not anchored`;
`anchored — verified under the log key as served (not independent)`;
`independently verified` (the log's key was pinned by the reader); `MISMATCH`
(the ledger no longer reproduces the anchored head); or `unverifiable` (no key
to verify under, a log that does not answer, a rotated key — never
tampering, and the line names the fix). `audit <run-id>` is offline: it checks
the stored proof under the pinned key and never asks the log, so an anchored
run with no pinned key reads `unverifiable` there until the key is pinned;
`audit verify <run-id>` may ask the log. A parent run's audit adds one `subtree:`
line per child it spawned, and its exit code is the worst verdict in the
tree (`1` a damaged chain, `6` an anchor mismatch, `11` a gap, `12`
unterminated, `7` an anchor that cannot be decided, else `0`;
`audit verify` adds `4` for an `--expect-head` mismatch, ranked after `12`
and before `7`). Then it lists the timeline: workflow started, each
step started/succeeded/failed, any bounces, and how the run finished. That is
the full loop — *who asked → what ran → what it touched → whether the record can
be trusted* — with no cross-referencing required. When the run's
`workflow_started` carries a config hash, `audit <run-id>` also prints one
more line naming the control-plane install — the `apply`, kill-switch flip,
`config vouch`, or `config adopt` — that put that config on record (or
saying plainly that none is on record, or that the control ledger isn't
available right now) — see
[`reference/config.md`](reference/config.md#control-plane-cli) for the exact
wording.

### Investigating across runs

A single run's audit trail answers "what happened in this run." For "what
happened across everything, in this window" — an incident spanning several
runs and the control plane together — there's `agenthof investigate`. It
merges the control log and every run log under `--log-dir` into one
time-ordered timeline, filterable by time window, invoker, agent, outcome,
run, or config hash, rendered as plain text or (`--json`) the stable
`investigate/1` contract. Each source's own integrity is surfaced right
alongside the events it contributed — a torn or broken log still contributes
its valid prefix rather than silently dropping evidence. See
[`reference/config.md`](reference/config.md#control-plane-cli) for the full
flag and exit-code reference.

## What ships today vs what is reserved

| Shipped today | Reserved for later |
|---|---|
| fronted agents: every step is an HTTP call to the agent's endpoint, with identity headers and `execution: fronted` stamped on the step events. Every fronted step also receives the per-run listener coordinates. The listener is TCP loopback unless `refbox_socket_dir` is set, in which case it is a Unix socket | streamed model-call usage (a streamed call is recorded without token counts) |
| refbox reference compartment: a rootless-podman recipe (`deploy/refbox/`) with no network, no injected credentials, and an ephemeral workspace (or, with `REFBOX_WORKSPACE_VOLUME`, a named volume shared with `refexec`). The agent reaches Agenthof only over the socket directory; a Go echo agent and a Python LangChain agent both run there from their own images, the latter making its model call through the gateway socket in that directory. Exec is first-hand through `refexec` when the agent declares `exec` | a network allowlist for first-hand commands |
| model gateway: the agent calls `<proxy URL>v1/chat/completions`, or `<proxy URL>v1/embeddings` when it declares an `embedding_model`, with the run token; Agenthof authorizes the logical model, injects the per-role provider key, and records `model_call`. Non-streaming calls record token counts (an embeddings call records prompt tokens only). Budgets are the upstream gateway's, via the provisioned role key | Agenthof-side spend caps; a per-role list of models; OAuth-protected model providers |
| inbound MCP proxy for an agent's declared tools — allowlisted, credential-injecting, ledgered, able to mint its own upstream token via the `client_credentials` grant, and able to call a per-user upstream on behalf of the invoking human via RFC 8693 token exchange (`grant_type: token_exchange`) | delegation with an actor token; re-authentication when the invoker's token expires mid-run |
| exec, first-hand: the allowlist check, then `refexec` runs the command in a compartment with direct network access denied (rootless podman on Linux, Seatbelt on macOS) and Agenthof records its account as `exec` with `runtime_attestation`, naming the tier; the retired agent-asserted routes answer a recorded refusal. Agenthof itself never runs the command | Agenthof running a command itself; an agent-reported exec (retired — historical `mode: attested` events still verify and render) |
| spawn: an agent asks its gateway for a governed child run of a `may_spawn`-listed role/workflow; the child is a full run under the same invoker, with its own ledger linked to the parent, run in compartments of its own — one workspace shared by that child's agents, one confined compartment per agent (a rootless-podman refbox container on Linux, a Seatbelt sandbox on macOS), one `refexec` — provisioned by the operator's supervisor (`deploy/refspawn`) and torn down with the parent step; bounded by `max_depth`, `max_parallel`, `max_total_spawns`; `investigate --run` shows the tree | a shared or persistent child workspace; an asynchronous submit-and-await spawn; a separate acting-agent identity |
| hash-chained ledger + `audit` / `audit verify`; a finished run's receipt anchored into a transparency log on demand or by a sweep, its proof beside the ledger (`audit anchor --run` / `--pending`) | enforced capabilities beyond the tool allowlist (the proxy allowlists which tools an agent may reach; it does not otherwise constrain what the agent's own code does) |
| RBAC by group; linear workflow + fail-back | multi-resource / cross-repo scope |
| cross-run + control incident timeline (`investigate`) + config-join on `audit <run-id>` | DAG workflows |
| `agenthof serve`: runs over an authenticated API, every call attributed to the token's human; `origin` provenance on the run ledger; `/events`, server-rendered `/audit`, `investigate` over the API; `run`/`audit`/`investigate --server`; live event streaming (`?follow=1`) | config changes over the API; a finer read permission; token refresh for long runs; a client-certificate corroborator for `origin` |
| | SIEM / multi-org investigation at scale |

Only shipped behavior is a guarantee.

## See also

- [`lifecycle-exec.md`](lifecycle-exec.md) — the life of an exec: authorize, the operator's sandbox, attest, the ledger — and the first-hand door through `refexec`.
- [`lifecycle-model.md`](lifecycle-model.md) — the life of a model call: authorize the logical model, inject the provider key, record `model_call`.
- [`lifecycle-tool.md`](lifecycle-tool.md) — the life of a tool call: mirror the resource's tools, inject the resource credential, record `tool_call`.
- [`lifecycle-spawn.md`](lifecycle-spawn.md) — the life of a spawn: a governed child run in compartments of its own, linked to its parent, bounded by config.
- [`lifecycle-ask.md`](lifecycle-ask.md) — the life of an ask: the orchestrator that classifies a prompt, runs the chosen agent as a governed child, and returns its answer with a receipt.
- [`control-plane-lifecycle.md`](control-plane-lifecycle.md) — the life of a control action (the governance plane that decides what may run).
- [`control-plane-lifecycle.md`](control-plane-lifecycle.md#the-life-of-an-adopted-configuration) — the life of an adopted configuration: a host that runs the configuration an operator signed, pinned to the operator's key, instead of authoring its own.
- [`concepts.md`](concepts.md) — the pieces and why they're arranged this way.
- [`constitution.md`](constitution.md) — the invariants every run must honor.
- [`reference/config.md`](reference/config.md) — every field that shapes a run.
- [`quickstart.md`](quickstart.md) — build it and run one yourself.
