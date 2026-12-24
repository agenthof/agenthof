# Configuration reference

This is the field-by-field reference for the YAML config Agenthof loads and
validates. Every field name and semantic statement in the sections below,
up to [Control-plane CLI](#control-plane-cli), is drawn from two files, and
only those two: the struct comments in
[`internal/config/types.go`](../../internal/config/types.go) (what a field
means and its default) and the rules in
[`internal/registry/validate.go`](../../internal/registry/validate.go) (what
`agenthof apply` accepts or rejects). Behavior that lives elsewhere — how the
engine executes a workflow, how identity and the ledger work, how an
agent runs — is covered in [`docs/concepts.md`](../concepts.md),
not repeated here. The [Control-plane CLI](#control-plane-cli) section is
the one exception: it documents command-line flags and exit codes, drawn
from [`cmd/agenthof/main.go`](../../cmd/agenthof/main.go) — these commands
govern config, so their invocation is documented alongside it, while what
they record and why is covered in
[`docs/concepts.md`](../concepts.md#control-plane-audit).

Examples marked "from `examples/config/`" are real files that pass `apply`
(see the [quickstart](../quickstart.md)). Examples marked "illustrative" are
not present in `examples/config/` — they exist to show a rule from
`validate.go` that the shipped examples don't exercise.

Config keys must be plain text: a key written as a YAML alias, a `!!binary` scalar, a complex key, or a `!!merge`-tagged key other than `<<` is rejected at load, and `!!binary` scalar values are rejected too. A null list element (a bare `-`, `~`, `null`, or an alias to a null) is rejected, since the decoder drops it while the text keeps it. A configuration file must hold exactly one YAML document; a second one (after a `---`) is rejected rather than silently ignored. `<<` merge keys and anchors/aliases in value position are unaffected.

## Agents (`config/agents/*.yaml` → `AgentDef`)

| Field | YAML key | Type | Required | Default |
|---|---|---|---|---|
| Name | `name` | string | yes | — |
| Description | `description` | string | no | — |
| Enabled | `enabled` | bool | no | `true` |
| Model | `model` | string | no | — |
| EmbeddingModel | `embedding_model` | string | no | — |
| Grounding | `grounding` | string (`generated`, `grounded` or `mixed`) | no | unset: treated as `generated` by the `ask` confirmation gate, shown as "no provenance declared" in the receipt |
| Instruction | `instruction` | string | no | — |
| Tools | `tools` | list of tool grants ({resource, tools} or {resource, mode} objects) | no | none |
| Output | `output` | string | no | — |
| Execution | `execution` | string | no | `fronted` |
| Endpoint | `endpoint` | string | yes (omitted on spawn-only agents) | — |
| Exec | `exec` | object | no | none |
| MaySpawn | `may_spawn` | list of `{role, workflow}` objects | no | none (the agent spawns nothing) |
| Provenance | `provenance` | object (`image`, `registry`, `program`, `builds`, `card_sha256`, `card_version`) | no | none (not an enrolled agent) |

`provenance` records where an enrolled third-party agent came from. It carries
at least one well-formed artifact form: `image`, a digest-pinned image
reference (`name@sha256:...`), and/or a host program, `program` (its
identifier) plus `builds`, a list of entries with `os`, `arch`, and `sha256`, where
`sha256` is `sha256:` followed by 64 lowercase hex characters. `apply` refuses
a `provenance` with no well-formed form (`bad-provenance`), such as an empty
block or a tag-only `image`. `registry` is an optional second digest-pinned
image reference (for example `ghcr.io/agenthof/<name>@sha256:...`): the digest
the card names for the image when *pulled* from a registry, so an image pulled
from that registry is admitted as well as one *built* locally (the engine
admits an image carrying either digest; it does not check the two are the same
content). It must itself be digest-pinned and requires the build `image` form
beside it (`apply` refuses a tag-only or a lone `registry` with
`bad-provenance`). `card_sha256` is
the SHA-256 of the card's canonical body with its `signatures` removed (not of the card file, so `sha256sum` will not match it), and `card_version` is the version
the card declares. An agent that carries a `provenance` block is spawn-only:
it runs only as a spawned child, never as a root run (a root run of a
workflow naming it is refused), and the validator rejects an `endpoint`
(`spawn-only-endpoint`) or `exec` (`spawn-only-exec`) on it.

### `name`

Required. `apply` rejects an agent with no name (`missing-name`) and rejects
a second agent reusing a name already defined (`duplicate-name`).

### `description`

Optional, free text. Not checked by `apply`.

### `enabled`

Optional bool. Per the comment on `AgentDef.Enabled`, `enabled: null` (i.e.
the key is omitted, or set to `null`) means **enabled** — `nil` means `true`.
A workflow step whose agent resolves to a disabled agent is valid:
`apply` installs it and prints an `apply NOTE` naming each workflow that is now
paused. Only those workflows — the ones with a step on the disabled agent — are
refused at admission (`workflow "<name>" depends on agent "<agent>", which is
disabled in the registry`); every other workflow still runs. A kill-switch
`disable` installs the same state and prints a `registry NOTE`. A disabled
agent cannot be started through `run`, `serve`, `ask`, or a spawned child run.
A run already in flight when the agent is disabled — and the children it
spawns — finishes under the configuration it started with; a flip takes effect
on the next run. Re-enable it (in the source, or with `registry enable`) to resume the
paused workflows. A binary that predates per-workflow pausing refuses every run
on a snapshot installed this way (fail-closed), so upgrade every binary that
reads the same installed store.

### `model`

Optional string. The one logical model this agent may name on the chat route
of the model door. **Empty means that route is closed to the agent: the door
is default-deny and there is no gateway-wide default.** `apply` does not check that the name has a
route. At run time the model door allows a chat completion only when the
agent's request names this model, then resolves it through
[`models`](#models).

> **Upgrade note.** `gateway.defaults.model` is removed. A `gateway.yaml` that
> still has a `defaults:` key is rejected at load (`apply` and run); set
> `model:` on each agent instead. A configuration that was already installed
> with the key is rejected the same way: every run is refused
> `configuration invalid`, and `registry enable|disable` fails, until the
> edited configuration is re-applied. `audit control` and `config pull` still
> read it.

### `grounding`

Optional string: `generated`, `grounded` or `mixed`; any other value fails
`apply` validation. Declares whether the agent's answers are drawn from governed
sources (`grounded`), are free-form model output (`generated`), or draw on both
your data and the model's own knowledge (`mixed`). It is the operator's
declaration, not a measurement.

Two places read it, and they treat an empty value differently:

- **The confirm gate in `agenthof ask`** treats empty as `generated`. `ask`
  confirms before running an agent that is not `grounded` (so `generated`,
  `mixed` and unset all confirm) **or** that holds a read-write tool grant or
  declares an `exec:` grant, even if it is `grounded`. It also confirms when any
  agent the chosen one can reach through `may_spawn` is ungrounded, can write, or
  declares an `exec:` grant; the prompt names the single most serious reason
  (write, then exec, then grounding) and, for a reachable child, the child it can
  spawn. On a write the prompt reads "It will write to your store;
  this cannot be undone"; with no terminal and no matching `--approve` the run is refused with
  a message saying the same. See [the ask lifecycle](../lifecycle-ask.md#the-confirmation-gate).
- **The `ask` receipt** reports an empty value as "no provenance declared", never
  as a declared `generated`, and shows the declaration only beside what the
  agent's own run ledger recorded. See
  [the answer and the receipt](../lifecycle-ask.md#the-answer-and-the-receipt).

### `embedding_model`

Optional string. The one logical model this agent may name on
`POST <proxy URL>v1/embeddings`. **Empty means the agent cannot embed — there
is no fallback to `model`.** `apply` does not check that
the name has a route; a missing route is a recorded `failed` call at run time.
The name is resolved through [`models`](#models), like `model`. An enrolled
agent has none.

### `instruction`

Optional free text. Not checked by `apply`.

### `tools`

Optional list of tool grants. Each entry is an object naming a tool resource
declared under `gateway.yaml`'s `tools` map (see [`tools`](#tools-1) under
Gateway, below) and stating both axes of its scope — which tools, and whether
they may mutate:

| Field | YAML key | Type | Required | Default |
|---|---|---|---|---|
| Resource | `resource` | string | yes | — |
| Tools | `tools` | list of strings | yes: `["*"]` (every tool) or a non-empty list of tool names | — |
| Mode | `mode` | string | yes: `read-only` or `read-write` | — |

Neither axis has a default. A grant takes one of four forms (breadth ×
read/write):

```yaml
tools:
  - {resource: github, tools: ["*"],             mode: read-write}  # every tool github exposes
  - {resource: github, tools: ["*"],             mode: read-only}   # every tool in github's read_only_tools
  - {resource: db,     tools: [query, describe], mode: read-write}  # exactly these two
  - {resource: wiki,   tools: [search],          mode: read-only}   # exactly search, which must be in wiki's read_only_tools
```

- `tools: ["*"]` is the every-tool marker — the same token as a role's
  `allowed_groups: ["*"]`. Quote it: `["*"]`. An unquoted `[*]` is YAML alias
  syntax and is a YAML syntax error, not a grant. `"*"` must be the only
  entry; `["*", query]` is rejected.
- `mode: read-write` places no filter on the breadth set; `mode: read-only`
  intersects it with the resource's [`read_only_tools`](#tools-1) — for
  `["*"]` that is the whole classification, and a named read-only grant must
  name only tools that are in it (`apply` rejects any other name).

**How a grant spells its scope, across surfaces.** A widest marker (`["*"]`)
is offered only where another declared boundary already bounds the set: the
role's identity provider bounds groups (`allowed_groups: ["*"]` = any
authenticated invoker), the declared resource bounds tools (`tools: ["*"]` =
whatever that one resource advertises). Where the marker itself would be the
only bound — executables (`exec.allow`), control operations (`control`),
spawn targets (`may_spawn`) — the grant enumerates and there is no wildcard.
`mode` is a closed read/write axis, not a set, and is always stated.

These shapes are rejected with `bad-tool-grant`, each naming the offending
line and its remedy: a bare resource id on its own (`- ticket-search`), which
is no longer a grant; an object with neither `tools` nor `mode` (one message
names both); an absent, `null`, or empty `tools` list; `"*"` alongside other
entries; an absent or empty `mode`; any `mode` other than `read-only` or
`read-write`; and the retired `mode: all` — the error names its replacement,
`tools: ["*"], mode: read-write` for every tool, or `mode: read-only`. The
file loader also rejects an object with any key other than `resource`,
`tools`, and `mode`, or with an empty `resource`, so a misspelled key can
never widen a grant. A `mode: read-only` grant on a resource that declares no
`read_only_tools` is also `bad-tool-grant`. Every-tool access is therefore
always a deliberate, visible `tools: ["*"]` with an explicit `mode`, never
something a resource id grants by omission, and never what a missing `mode`
means.

`apply` rejects an entry whose resource is not declared in `gateway.yaml`
with `unknown-tool` ("agent references tool ..., which is not a declared
gateway tool resource") and an empty tool name with `bad-tool-grant`. A
resource granted more than once is `bad-tool-grant` ("resource ... is
granted more than once; a repeat is allowed only when every grant is the
every-tool read-write grant") unless every grant of it is
`tools: ["*"], mode: read-write`. `apply` does not check tool names against
the resource itself; a name a grant lists that the resource does not expose
fails the step at run time instead. The agent reaches its granted tools only
through Agenthof's inbound MCP proxy for the duration of its step — see
[`lifecycle-tool.md`](../lifecycle-tool.md) for the runtime flow; this
reference only covers what `apply` checks.

### `output`

Optional string. Not checked by `apply`.

### `execution`

Optional string; per the comment on `AgentDef.Execution`, the accepted
values are `""` or `"fronted"`, and `""` means `fronted` (see
`AgentDef.EffectiveExecution`). `apply` rejects `"contained"` with
`bad-execution` ("execution \"contained\" was removed; set execution:
fronted and an endpoint"). Any other value is rejected with `bad-execution`
("execution ... must be \"fronted\"").

### `endpoint`

Required, except on spawn-only agents (those with a `provenance` block),
which must omit it; per the comment on `AgentDef.Endpoint`, "the agent's HTTP
endpoint" (omitted on a spawn-only agent). `apply` rejects an empty endpoint with `fronted-needs-endpoint`.
The message is "agents are fronted and must declare an endpoint (the
contained tier was removed)" when `execution` is empty, and "fronted agents
must have an endpoint" when `execution` is `fronted`. A non-empty endpoint
must be `https`, `http` whose host is `localhost`, `127.0.0.1`, or `::1`, or
a `unix://` socket path (the path after `unix://` must be absolute; it names
only the socket, not an HTTP route). Anything else is rejected with
`bad-endpoint` ("endpoint must be https, loopback http, or unix:// socket").
A tool resource's `url` accepts the same `unix://` form (a bridge socket,
see [`tools`](#tools-1) below). `token_endpoint` stays on the stricter
https-or-loopback rule, because that call carries a client secret to a
remote host.

`endpoint` stays required for every agent, but under spawn it is not
consulted: a spawned child's agents are dialed at the compartments the
supervisor provisioned for that child, whatever this field names. See
[`spawn_supervisor`](#spawn_supervisor).

Every fronted step receives `X-Agenthof-Proxy-URL` and
`X-Agenthof-Run-Token`, whether or not the agent declares `tools` or `exec`.
The model door is `POST <proxy URL>v1/chat/completions` (and, for an agent with an
`embedding_model`, `POST <proxy URL>v1/embeddings`) with that run token.
An agent uses the doors it needs and ignores the rest. See
[`lifecycle-model.md`](../lifecycle-model.md).

### `exec`

Optional, and only on a `fronted` agent. Declares the commands the agent may
have run on its behalf. The exec door is first-hand: Agenthof authorizes
every command against `allow`, asks the declared operator-side runtime
(`refexec`) to run it over a `unix://` socket, and records that runtime's
first-hand account (`runtime_attestation`). Agenthof never runs the command
itself, and the agent never runs it either. The door requires an
operator-run runtime — on a Linux host with rootless podman, or a macOS host
using the weaker Seatbelt tier — and there is no exec without one.

| Field | YAML key | Type | Required | Default |
|---|---|---|---|---|
| Runtime | `runtime` | string | yes; `refexec` is the only value implemented | — |
| URL | `url` | string | yes; `unix://<absolute path>` of the runtime's socket | — |
| Timeout | `timeout` | duration string | yes; at least `1s`, such as `5m` | — |
| Allow | `allow` | list of objects | yes, non-empty | — |

`runtime` names the trusted operator-side runtime that runs the command —
only `refexec` is implemented — `url` is that runtime's Unix socket as
`unix://<absolute path>` (a trusted runtime is reached only over a local
socket, as `runtime: refbridge` on a tool resource; never a path under
`refbox_socket_dir`, which is mounted into agent compartments), and
`timeout` is the per-command deadline Agenthof enforces on its call to the
runtime: a duration string of at least `1s`, such as `5m`. Keep it below
the step timeout, which otherwise fails the step first. Under spawn `url`
is not consulted: a spawned child's exec door reaches the child's own
runtime, bound to the child's workspace.

The key `mode` is retired. An `exec` block that still carries it — `mode:
attested` or `mode: runtime` — is rejected at `apply` with
`bad-exec-config: line N: exec.mode is no longer supported; exec is always
first-hand via a runtime (set runtime/url/timeout)`. The key is never
silently dropped: exec is first-hand only, and a config that says otherwise
is refused, not reinterpreted. Ledgers written before this change may hold
`exec` events with `mode: attested`; they still verify and render — see
[`lifecycle-exec.md`](../lifecycle-exec.md#the-retired-agent-asserted-routes).

Each `allow` entry:

| Field | YAML key | Type | Required | Default |
|---|---|---|---|---|
| Exe | `exe` | string | yes | — |
| ArgsPrefix | `args_prefix` | list of strings | no | empty (any arguments) |

An argv matches an entry when `argv[0]` equals `exe` exactly (no glob) and
`args_prefix` is a prefix of the arguments that follow. The rest of the argv
is unconstrained. An empty `args_prefix` matches any invocation of that
`exe`. An argv shorter than the prefix does not match.

`apply` rejects, all with `bad-exec-config`:

- `exec` on an agent whose effective execution is not `fronted`;
- a `mode` key (retired; see above);
- `runtime` absent, or anything other than `refexec`;
- a `url` that is not an absolute `unix://` path, or one inside
  `refbox_socket_dir`;
- a `timeout` absent or below `1s`;
- an empty `allow`;
- an `allow` entry whose `exe` is empty.

Allowlisting an executable trusts that program's whole capability surface.
`exe: go` with `args_prefix: [test]` still permits `go test` with whatever
flags that program accepts. An entry whose `exe` is a shell or interpreter
and whose prefix is an eval flag (`sh -c`, `python -c`, and the like) makes
the allowlist match arbitrary commands while the ledger still records them as
allowlisted. Agenthof does not detect or reject those entries. Writing a
safe allowlist is the operator's obligation; the runtime's compartment is
what bounds the damage a bad entry can do.

**Example:**

```yaml
name: builder
execution: fronted
endpoint: https://builder.internal/run
exec:
  runtime: refexec
  url: unix:///run/agenthof-exec/refexec.sock
  timeout: 5m
  allow:
    - exe: go
      args_prefix: [test]
    - exe: rg
```

**Example (from `examples/config/agents/planner.yaml`):**

```yaml
name: planner
description: Turns a task into a short numbered plan
model: fast
instruction: |
  You are a planning agent. Produce a short numbered plan for the task.
output: plan
execution: fronted
endpoint: http://127.0.0.1:8080/
```

**Example (illustrative, with declared tools):**

```yaml
name: legacy-triage
description: Fronts an existing HTTP agent behind the registry
execution: fronted
endpoint: https://legacy.internal/agents/triage
tools:
  - resource: ticket-search
    tools: ["*"]
    mode: read-write                     # every tool ticket-search exposes
  - resource: billing-mcp
    tools: [get_invoice, list_invoices]
    mode: read-write                     # only these two of billing-mcp
# `model` is not checked. Each entry must name a resource under
# gateway.yaml's `tools` map (see `ticket-search` and `billing-mcp` in the
# Gateway examples below), or apply rejects the agent with unknown-tool.
```

**Example (illustrative, a read-only grant):**

```yaml
name: billing-reader
execution: fronted
endpoint: https://billing-reader.internal/run
tools:
  - resource: billing-mcp
    tools: ["*"]
    mode: read-only                      # only billing-mcp's read_only_tools
# A second grant of billing-mcp in this list would be bad-tool-grant: a
# resource may repeat only when every grant of it is tools: ["*"], mode: read-write.
```

### `may_spawn`

Optional list of `{role, workflow}` objects. Each names one child run the
agent may ask the **spawn door** (`POST <proxy-url>/spawn`) to start: the
`role` the child runs as and the `workflow` it runs. An agent with no
`may_spawn` spawns nothing — the door refuses and records the attempt. Both
values are matched exactly. A child run is a full governed run: it passes the
same registry gate as a root run (the role must own the workflow and admit the
invoker), under the **same invoker** as the parent — a child never gains
authority the invoking human does not have. Each child gets its own run id,
its own hash-chained ledger in the same run-log directory, and a binding that
names its parent (`parent_run_id`) and its depth (`depth`; a root run is 0).
The binding is forwarded to the agent as request headers; it is not signed.

`apply` rejects, with `bad-spawn-target`: an entry missing `role` or
`workflow`; a `role` that does not exist; a `workflow` that does not exist; a
pair the role does not own; the same pair listed twice. Declaring
`may_spawn` anywhere makes the gateway's [`spawn`](#spawn) block required.
See [the life of a spawn](../lifecycle-spawn.md).

## Workflows (`config/workflows/*.yaml` → `WorkflowDef` / `Step`)

`WorkflowDef` fields:

| Field | YAML key | Type | Required | Default |
|---|---|---|---|---|
| Name | `name` | string | yes | — |
| Description | `description` | string | no | — |
| Steps | `steps` | list of `Step` | yes (non-empty) | — |

`Step` fields:

| Field | YAML key | Type | Required | Default |
|---|---|---|---|---|
| Name | `name` | string | no (not checked by `apply`; used as the target for `on_success`/`on_failure`) | — |
| Agent | `agent` | string | yes | — |
| OnSuccess | `on_success` | string | no | next step (`finish` on the last step) |
| OnFailure | `on_failure` | string | no | previous step |
| MaxBounces | `max_bounces` | int | no | `2` |

### `name` (workflow) / `description` (workflow)

`name` is required: a workflow with no name is rejected with `missing-name`,
and a second workflow reusing a name is rejected with `duplicate-name`.
`description` is optional free text, not checked by `apply`.

### `steps`

Required to be non-empty: a workflow with zero steps is rejected with
`no-steps`.

### `name` (step) / `agent`

Each step names the agent that executes it. `apply` rejects a step whose
`agent` does not match any defined agent name with `dangling-agent-ref`. A
step whose agent exists but is disabled is accepted; that workflow is paused
(see `enabled` above). An omitted `agent` is itself a name that matches no
agent, so it is also caught by `dangling-agent-ref`.

### `on_success`

Per the comment on `Step.OnSuccess`: `""` means "next step, or `\"finish\"`
on last". `apply` accepts an explicit `on_success` only when it is exactly
the name of the following step, or when it is the literal `"finish"` and the
step is the last one in the workflow; anything else is rejected with
`bad-graph` ("on_success must be the next step (or \"finish\" on the last
step); branching is not yet supported").

### `on_failure`

Per the comment on `Step.OnFailure`: `""` means "previous step (\"fail\" if
first)" — i.e. on the first step there is no previous step to bounce back
to, so an empty `on_failure` there means the run fails. When `on_failure` is
set explicitly, `apply` requires it to name a step strictly earlier in the
list; an unknown name or a step at or after the current one is rejected with
`bad-graph` ("on_failure must name an earlier step; forward or unknown
targets are not supported"). `"fail"` is not itself a recognized
`on_failure` value — it is the described *outcome* of leaving the field
empty on the first step, not a literal you write in YAML.

### `max_bounces`

Per the comment on `Step.MaxBounces`: `0` means the default of `2`. `apply`
rejects any value outside `0`–`10` with `bad-bounces` ("max_bounces must be
between 0 and 10").

**Example (from `examples/config/workflows/fix-bug.yaml`):**

```yaml
name: fix-bug
description: Take a bug report from plan to reviewed patch
steps:
  - name: plan
    agent: planner
  - name: code
    agent: coder
    on_failure: plan
  - name: review
    agent: reviewer
    on_failure: code
    max_bounces: 2
```

## Roles (`config/roles/*.yaml` → `RoleDef`)

| Field | YAML key | Type | Required | Default |
|---|---|---|---|---|
| Name | `name` | string | yes | — |
| Description | `description` | string | no | — |
| Workflows | `workflows` | list of strings | yes, unless `control` grants an operation | — |
| AllowedGroups | `allowed_groups` | list of strings | yes (non-empty) | — |
| Control | `control` | list of strings | no | none — absent means no control-plane permission |
| BudgetUSDMonth | `budget_usd_month` | float | no | — |

### `name` / `description`

`name` is required: a role with no name is rejected with `missing-name`, and
a second role reusing a name is rejected with `duplicate-name`.
`description` is optional free text, not checked by `apply`.

### `workflows`

A role must own at least one workflow **or** grant at least one control
operation (see [`control`](#control)); a role with neither is rejected with
`no-capability`. A role that grants control operations and owns no workflows
is an operator role — it can change governance but run nothing. Every name in
the list must match a defined workflow, or `apply` rejects it with
`dangling-workflow-ref`.

### `allowed_groups`

Required, non-empty list of strings. Authorization is **default-deny**: a
role with no `allowed_groups` — the key omitted, or present but empty — is
rejected by `apply` with `no-access-floor` ("role has no allowed_groups;
list real groups or `["*"]` to declare it public"). There is no config that
grants access by omission. To open a role to any authenticated invoker,
list the literal string `"*"` as its own entry — `allowed_groups: ["*"]` —
the explicit marker for "public"; anything else in the list is treated as a
real group name and `apply` does not otherwise check group names against an
external source (see [`docs/concepts.md`](../concepts.md) for how identity
and groups are used outside of `apply`).

### `control`

Optional. The control-plane operations this role's `allowed_groups` members
may perform: any of `apply`, `enable`, `disable`, `repair`, `provision`, `prune`, `pull`, `anchor`, `seal`, `enroll`, `grant`, `revoke`, `point-enroll`, `point-revoke` — the fourteen fixed
operations, named individually. There is no wildcard spelling and no
operation is granted by omission — the one implication is that `apply`
includes `pull`; nothing else is implied: a role with no `control` key (or `control:`
left null) grants none, and a present-but-empty `control: []` is rejected by
`apply` with `control-empty`. An unknown token is rejected with
`control-bad-op`. A role that grants control operations must name real
groups — `allowed_groups: ["*"]` alongside a non-empty `control` is rejected
with `public-control-role`, because the control gate never honors the public
marker, so such a role would authorize no one — a silent no-op. A role may
grant control operations and own no
workflows (an operator role): see [`workflows`](#workflows). `provision` lets
its members run `gateway provision`, which mints provider keys for the
installed roles; `prune` lets them run `runs prune`. `pull` lets its members
read the installed configuration over the API — `config pull --server`,
`GET /v1/config` — so an execution point can enforce it; a grant of `apply`
includes it. `anchor` lets its members run `audit anchor`, which pins the
control-ledger head into the transparency log the root's `integrity.yaml`
names (see `audit anchor` below). `seal` lets its members run `audit seal`,
which closes the control ledger's active segment into a sealed file and opens
the next, the chain continuing unbroken (see `audit seal` below); completing an
interrupted seal needs the same grant. `vouch` is not a grantable operation (`control-bad-op`): `config
vouch` is authorized against no role by design, because the roles' own
provenance is what it restores.

How the grant is enforced — which command checks which operation, what a
refusal records, and the honest limits — is in
[`docs/control-plane-lifecycle.md`](../control-plane-lifecycle.md).

```yaml
name: platform-admin
allowed_groups: [platform-eng]
control: [apply, enable, disable, repair, provision, prune, anchor]
```

### `budget_usd_month`

Optional float. `apply` does not check its value. `gateway provision` reads
it from the **installed** roles and sends it to the upstream gateway as that
role's budget, writing the resulting key under `.agenthof/keys/<role>.key`
in the working directory. A run that
finds the key injects it on model calls, so the upstream gateway enforces
the budget (HTTP 429, recorded as a refused `model_call` with reason
`budget`). Agenthof does not itself cap spend. With no key file, model
calls use the route's `api_key_env` and no budget applies. See
[`models`](#models).

**Example (from `examples/config/roles/accountant.yaml`):**

```yaml
name: accountant
description: Financial operations and reconciliation
workflows: [reconcile-lite]
allowed_groups: [finance]
budget_usd_month: 20
```

## Gateway (`config/gateway.yaml` → `GatewayConfig` / `ModelRoute` / `ToolResource`)

`GatewayConfig` fields:

| Field | YAML key | Type | Required | Default |
|---|---|---|---|---|
| Models | `models` | map of string → `ModelRoute` | no | — |
| Tools | `tools` | map of string → `ToolResource` | no | — |
| RefboxSocketDir | `refbox_socket_dir` | string (absolute path) | no | empty (TCP loopback) |
| SpawnSupervisor | `spawn_supervisor` | string (`unix://<absolute socket path>`) | yes when any agent declares `may_spawn`; otherwise optional (a malformed value is still rejected) | — |
| Spawn | `spawn` | object (`max_depth`, `max_parallel`, `max_total_spawns`, `reject_cycles`) | yes when any agent declares `may_spawn`; otherwise optional (a malformed value is still rejected) | — |
| StepTimeout | `step_timeout` | duration string | no | `5m` |
| TrustedSigners | `trusted_signers` | list of `{kid, key}` objects | yes for `agenthof enroll`; otherwise optional | none (enroll refuses every card) |

`ModelRoute` fields:

| Field | YAML key | Type | Required | Default |
|---|---|---|---|---|
| Endpoint | `endpoint` | string | no (not checked by `apply`) | — |
| Model | `model` | string | no (not checked by `apply`) | — |
| APIKeyEnv | `api_key_env` | string | no (not checked by `apply`) | — |

`ToolResource` fields — a declared tool/MCP resource, reached through
Agenthof's inbound MCP proxy by any agent that lists its id under
`tools` (see [`tools`](#tools) under Agents, above, and
[`docs/lifecycle.md`](../lifecycle.md#how-an-agent-actually-runs)
for the runtime flow):

| Field | YAML key | Type | Required | Default |
|---|---|---|---|---|
| Kind | `kind` | string | yes | — |
| URL | `url` | string | yes; must be `https`, `http` to a loopback host, or `unix://` plus an absolute socket path | — |
| CredentialSource | `credential_source` | string | yes | — |
| TokenEnv | `token_env` | string | yes for the direct-bearer grant (`grant_type: ""`); must not be set for `token_exchange` | — |
| GrantType | `grant_type` | string | no | `""` (direct-bearer); the other accepted values are `client_credentials` and `token_exchange` |
| ClientAuth | `client_auth` | string | yes for `client_credentials` and `token_exchange` (must be `client_secret_basic`) | — |
| Issuer | `issuer` | string | yes for `client_credentials`; must not be set for `token_exchange` | — |
| TokenEndpoint | `token_endpoint` | string | yes for `client_credentials` and `token_exchange`; must be `https`, or `http` to a loopback host | — |
| ClientIDEnv | `client_id_env` | string | yes for `client_credentials` and `token_exchange` | — |
| ClientSecretEnv | `client_secret_env` | string | yes for `client_credentials` and `token_exchange` | — |
| Scope | `scope` | string | no (not checked by `apply`) | — |
| Audience | `audience` | string | yes for `token_exchange`; must not be set on other grants | — |
| ReadOnlyTools | `read_only_tools` | list of strings | no | empty (no read-only grant) |
| Runtime | `runtime` | string | no | `""` (no trusted runtime) |
| Command | `command` | list of strings | no; for `runtime: refbridge` | empty (the runtime's own side-file launch) |
| EnvPassthrough | `env_passthrough` | list of strings | no; for `runtime: refbridge` | empty |
| Egress | `egress` | list of strings | no; for `runtime: refbridge` | empty |

`read_only_tools` is the operator's list of the tools on this resource that
an agent grant with `mode: read-only` may use (`tools: ["*"]` for all of them, or a named subset). A tool whose name is not in the
list is treated as mutating. Entries must be non-empty and unique, or
`apply` rejects the resource with `bad-tool-resource` ("read_only_tools
entries must be non-empty and unique"). `apply` cannot check the names
against the upstream, since it makes no network call. At run time a listed
name the upstream does not expose is skipped with a warning, and a
`tools: ["*"], mode: read-only` grant that matches no exposed tool fails the step.

`runtime` declares that a trusted operator runtime fronts this resource and
attests first-hand, on every result, what it ran. The only accepted value is
`refbridge`, and it requires a `unix://` url — `apply` rejects
`runtime: refbridge` on an `https` or loopback `http` url with
`bad-tool-resource` ("runtime refbridge requires a unix:// url"), and any
other value with `bad-tool-resource` ("runtime ... is not implemented (only
refbridge)"). When set, every `tool_call` event that carries a result from
this resource carries the runtime's attestation (`runtime_attestation`: the
spawned command, the answering child's pid and generation, and environment
variable NAMES — never a value); a result that arrives without a well-formed
attestation fails the call with reason `runtime attestation missing` or
`runtime attestation malformed`. Leave it unset for an ordinary MCP server:
any such claim on its results is stripped and never recorded.

`command`, `env_passthrough` and `egress` optionally declare the launch spec
of a `runtime: refbridge` resource in the config rather than in the
runtime's side file. `command` is the argv to launch; when absent, the
runtime launches from its side file as before. `env_passthrough` lists
environment variable NAMES to pass to the process — never values. `egress`
is declared here: an empty list runs the compartment with no network, and a
non-empty list requires a podman network the operator restricts to those
hosts. Agenthof and the bridge do not filter egress by host themselves. The
operator-side launcher reads the installed (applied) `gateway.yaml` on the
host and hands the bridge a slice holding only this resource's launch spec;
the bridge and the process it spawns never read the full `gateway.yaml`.
When a resource declares `command`, the gateway also compares the argv the
bridge attests on each call with the applied `command`, and a call whose
attested argv differs fails with reason `runtime attestation command does not
match the governed launch spec`. A resource with no `command` is not checked.

`apply` checks the launch spec and rejects the resource with
`bad-tool-resource` when:

- any of `command`, `env_passthrough` or `egress` is set on a resource that is
  not `runtime: refbridge` ("command, env_passthrough and egress are only valid
  with runtime refbridge");
- `env_passthrough` or `egress` is set without `command` ("env_passthrough and
  egress require command: a launch spec without a command is not applied");
- `command[0]` is not an absolute path ("command[0] must be an absolute path to
  a pinned install");
- `command` launches code fetched at spawn time, such as `npx`, `npm`, `uvx`,
  `pipx` or `bunx` ("command must be a pinned install, not fetch-at-spawn
  ..."). This is a guard-rail, not an airtight check; the pin is the
  operator-vetted absolute path;
- an `env_passthrough` entry is not an environment variable name
  ("env_passthrough entries must be environment variable names"), or names the
  resource's `token_env`, `client_id_env` or `client_secret_env` ("env_passthrough
  must not include token_env", and likewise for the others);
- an `egress` entry is not a host or `host:port` ("egress entries must be a host
  or host:port").

`apply` requires `kind` to be exactly `"mcp"` and `url` to be set and
`https` (or `http` only to a loopback host — `localhost`, `127.0.0.1`, or
`::1`, or `unix://` plus an absolute socket path). The gateway injects a
credential on every call to that url, so a plaintext url on a remote host is
rejected at apply time, as for `token_endpoint` (which, unlike `url`, does
not admit `unix://`). A `unix://` url names a socket on Agenthof's own host
— a stdio MCP server fronted by the reference bridge, `deploy/refbridge` —
that never touches the network and is reachable only through that socket's
directory permissions; the path after `unix://` is the socket only (the MCP
route is the socket's root), and a relative path is rejected. A resource
that fails either check is rejected with `bad-tool-resource` ("tool resource
... must set kind: mcp", or "url must be set and https (or loopback http, or
a unix:// socket)"). `apply` separately requires
`credential_source` to be exactly `"static_env"`, rejecting anything else
(including empty) with `bad-tool-resource` ("credential_source ... is not
implemented (only static_env)"). `apply` also validates `grant_type`: the
empty value is the direct-bearer grant and requires `token_env` (read at the
moment a fronted step starts, when the proxy resolves the named environment
variable to a credential; naming a variable that isn't set fails that step,
not `apply`, with a broker error); `"client_credentials"` requires
`client_auth` to be exactly `"client_secret_basic"`, plus `issuer`,
`token_endpoint`, `client_id_env`, and `client_secret_env` all set, with
`token_endpoint` required to be `https` (or `http` only to a loopback host —
a client secret over plaintext http to a remote host is rejected at apply
time); `"token_exchange"` — a resource called *on behalf of the invoker*
(see [`lifecycle-tool.md`](../lifecycle-tool.md#on-behalf-of-the-invoker)) —
requires the same client coordinates plus
`audience` (the RFC 8693 audience the exchanged upstream token is for —
distinct from `AGENTHOF_OIDC_AUDIENCE`, which governs tokens presented to
Agenthof), and rejects `token_env` (an on-behalf-of resource has no direct
bearer) and `issuer` (the exchange is keyed by the invoker's token, not by
an issuer); any other `grant_type` is
rejected as not implemented. Setting `audience` on the direct-bearer or
`client_credentials` grant is rejected. `scope` is optional and not
validated or required by `apply`; when set on a `client_credentials` or
`token_exchange` resource, the broker forwards it verbatim, as a single
space-delimited string, in the token request's `scope` parameter (empty
means the request omits `scope` entirely and the authorization server's own
default applies). `TokenEnv`,
`ClientIDEnv`, and `ClientSecretEnv` hold the *name* of an environment
variable, never a credential value.

### `models`

A map from a logical model name to a `ModelRoute`. `apply` accepts the map
and does not validate its keys or the contents of each entry (`endpoint`,
`model`, `api_key_env`). The model door reads it on each chat completion and each embeddings call. An
embedding model is an ordinary entry in this map.

The agent sends the logical name. Agenthof rewrites the outbound `model` to
the route's `model` and sends the call to the route's `endpoint`
(`POST /v1/chat/completions`, or `POST /v1/embeddings` for an embeddings call;
the route's path is appended to the endpoint's, so an endpoint ending `/base` is
called at `/base/v1/embeddings`). The key is the role's provisioned key when
`.agenthof/keys/<role>.key` exists in the working directory — the same
directory `gateway provision` writes — and otherwise the value of
`api_key_env`. The run token is not forwarded. See
[`lifecycle-model.md`](../lifecycle-model.md).

### `tools`

A map from a tool-resource id to a `ToolResource` (fields above). An agent's
`tools` list (see [`tools`](#tools) under Agents) names ids from this map
inside a `{resource, ...}` object; `apply` rejects an agent entry
that doesn't resolve here with `unknown-tool`, and validates every declared
resource itself against the `ToolResource` rules above (`bad-tool-resource`).
At runtime, a step whose agent declares tools reaches them only through
Agenthof's inbound MCP proxy, never directly — see
[`lifecycle-tool.md`](../lifecycle-tool.md).

### `refbox_socket_dir`

Optional string. Empty — the default — leaves the per-run gateway on a TCP
loopback port, and the proxy URL stays `http://127.0.0.1:<port>/`. When set,
each fronted step's gateway listens on a Unix domain socket in this directory
instead, and the proxy URL is `unix://` plus that socket's path. The value
after `unix://` is the socket path only; the HTTP routes stay fixed (`/`,
`/exec/run`, `/v1/chat/completions`, `/v1/embeddings`, `/spawn`; the retired `/exec/authorize` and
`/exec/attest` answer only a recorded refusal). The run token
still travels in the `Authorization` header. The value must be an absolute
path (`bad-refbox-socket-dir` otherwise): it is mounted into agent
compartments at the same path inside and out, and it is what every socket's
placement is checked against. `apply` does not check that the
directory exists. Keep the directory's path short: a Unix socket path has a
small operating-system length limit, and a path that exceeds it fails the
step at listen time.

`deploy/refbox/` is a reference recipe. Its socket directory defaults to
`$XDG_RUNTIME_DIR/agenthof` (user-owned, so a rootless `mkdir` works; `/run`
itself is root-owned). Set `refbox_socket_dir` to that same directory, and
set the agent `endpoint` to `unix://` plus that directory, a `/`, and the
agent's socket file name — `unix:///run/agenthof/refbox-echo.sock` for the
default (`refbox-echo.sock`; the recipe's `REFBOX_SOCKET` variable names
another, such as `refbox-langchain.sock` for the Python agent). The adapter
dials the endpoint; the recipe's `-socket` flag only chooses where the
compartment listens. The checked-in demo config
uses `/run/agenthof` as a placeholder, because YAML cannot expand
`$XDG_RUNTIME_DIR`. The two paths must match. See
[the life of a run](../lifecycle.md#a-reference-compartment-refbox).

### `spawn_supervisor`

The compartment supervisor every spawned child is provisioned through, as
`unix://` plus the absolute path of its socket. **Required as soon as any
agent declares [`may_spawn`](#may_spawn)**: a child run is a full governed
run in compartments of its own, and with no supervisor there is nowhere to
start one, so `apply` rejects the config with `spawn-supervisor-required`
rather than letting a child run beside its parent. With no `may_spawn`
anywhere the field is not needed.

The value must be a `unix://` socket with an absolute path
(`bad-spawn-supervisor` otherwise), and its directory must not be inside
[`refbox_socket_dir`](#refbox_socket_dir), which is mounted into agent
compartments — an agent could otherwise reach the supervisor directly
(`bad-spawn-supervisor`). `apply` does not check that the socket exists.
When the spawn door dials it, the socket's directory must be mode `0700`
and owned by the user Agenthof runs as, the same gate every operator-side
runtime insists on; otherwise the spawn is refused and recorded as
`spawn compartment unavailable`.

The reference supervisor is `deploy/refspawn/`; see
[the life of a spawn](../lifecycle-spawn.md).

### `spawn`

The bounds of the delegation tree the spawn door may build. **Required as
soon as any agent declares [`may_spawn`](#may_spawn)** — including when there
is no `gateway.yaml` at all: config is law, and a missing cap is rejected at
`apply` with `spawn-policy-required`, never read as unbounded. With no
`may_spawn` anywhere the block is not needed.

| Field | YAML key | Type | Required | Default |
|---|---|---|---|---|
| MaxDepth | `max_depth` | integer ≥ 1 | yes when spawn is in use | — |
| MaxParallel | `max_parallel` | integer ≥ 1 | yes when spawn is in use | — |
| MaxTotalSpawns | `max_total_spawns` | integer ≥ 1 | yes when spawn is in use | — |
| RejectCycles | `reject_cycles` | bool | no | `false` |

- `max_depth` — how deep the tree may go. A root run is depth 0 and its
  children are 1; a spawn whose child would sit deeper than `max_depth` is
  refused. `max_depth: 1` lets a root run spawn and its children not.
- `max_parallel` — how many children one run may have in flight at once.
  Checked and reserved atomically, so N simultaneous requests cannot each
  see room for one more.
- `max_total_spawns` — how many children one run may start over its whole
  life, across all of its steps. A refused attempt starts nothing and does
  not count; a child that started counts whatever its outcome (it has a
  ledger of its own). The whole tree under one root is bounded by the sum
  over k = 1..`max_depth` of `max_total_spawns`^k.
- `reject_cycles` — when `true`, `apply` rejects (`spawn-cycle`) any cycle in
  the agent-type spawn graph: an edge A → B exists when A's `may_spawn` names
  a workflow with a step run by B; a self-loop counts. When `false` (the
  default) such reuse of a type deeper in the tree is allowed and `max_depth`
  bounds it. Because `may_spawn` fully determines what can be reached, this
  static check is complete; there is no runtime check.

A negative cap is rejected with `bad-spawn-policy` whether or not spawn is in
use. Every refusal at the door is recorded on the parent's ledger as a
`spawn` event with a fixed reason.

### `step_timeout`

Optional duration string, default `5m`; at least `1s` or `apply` rejects it
with `bad-step-timeout`. The deadline every step runs under — it is at once
the engine's per-step deadline and the timeout on the request Agenthof makes
to the agent's endpoint, one knob. A spawned child runs under the step that
asked for it, so a whole subtree shares the invoking step's deadline: size
`step_timeout` for the subtree, not for one step.

### `trusted_signers`

Optional list of the curator keys `agenthof enroll` trusts to sign an agent
card. Each entry is an object with two required string fields:

- `kid`: the key id a card signature names. 1 to 128 printable ASCII
  characters, no spaces; unique in the list.
- `key`: the Ed25519 public key, the raw 32 bytes in standard base64
  (44 characters).

`apply` rejects a malformed entry with `bad-trusted-signer`. `enroll` reads
the list from the installed configuration, so adding a signer is an applied,
recorded act. With no signers `enroll` refuses every card; there is no
trust by default and no way to skip the check. A curator makes a key pair
with `agenthof card keygen`, which prints the `kid` and `key` values to use.

```yaml
trusted_signers:
  - kid: acme-curator-2026
    key: <base64 of your curator's 32-byte Ed25519 public key>
```

**Example (from `examples/config/gateway.yaml`):**

```yaml
models:
  fast:
    endpoint: http://localhost:4000
    model: fast
    api_key_env: AGENTHOF_GATEWAY_KEY
```

**Example (illustrative, a `tools` entry for the `legacy-triage` agent
above):**

```yaml
tools:
  ticket-search:
    kind: mcp
    url: https://tickets.internal/mcp
    credential_source: static_env
    token_env: TICKETS_MCP_TOKEN
```

**Example (illustrative, a `client_credentials` tool resource): an
OAuth-protected MCP resource, where the credential the proxy injects is not
read verbatim from an environment variable but a separate token the broker
mints itself from a generic OAuth identity provider:**

```yaml
tools:
  billing-mcp:
    kind: mcp
    url: https://billing.internal/mcp
    credential_source: static_env
    grant_type: client_credentials
    client_auth: client_secret_basic
    issuer: https://idp.example.com/
    token_endpoint: https://idp.example.com/oauth2/token
    client_id_env: BILLING_MCP_CLIENT_ID
    client_secret_env: BILLING_MCP_CLIENT_SECRET
    scope: billing.read
    read_only_tools: [get_invoice, list_invoices]
```

`client_id_env` and `client_secret_env` name the environment variables
holding the client's id and secret; the broker reads them and calls
`token_endpoint` (HTTP Basic per RFC 6749 §2.3.1) at the moment a call to
this resource is actually due, never at `apply` time, and caches the minted
token until shortly before it expires rather than minting one per call.

**Okta note:** an Okta authorization server's `token_endpoint` has the shape
`https://<your-okta-domain>/oauth2/<authorization-server-id>/v1/token` (the
org's default authorization server uses the literal segment `default` in
place of an id). Okta custom scopes are declared on that authorization
server and requested the same way, as a space-delimited `scope` string.

**Example (illustrative, a `token_exchange` tool resource): a per-user
service — every human has their own account there — that the agent must
reach as the invoking human, not as a service identity. Agenthof exchanges
the invoker's verified token for one audienced to this upstream (RFC 8693)
and injects that:**

```yaml
tools:
  crm-mcp:
    kind: mcp
    url: https://crm.internal/mcp
    credential_source: static_env
    grant_type: token_exchange
    client_auth: client_secret_basic
    token_endpoint: https://idp.example.com/oauth2/token
    audience: https://crm.internal
    client_id_env: CRM_MCP_CLIENT_ID
    client_secret_env: CRM_MCP_CLIENT_SECRET
    scope: crm.read
```

The run must be invoked with `--token` (a token the configured
`AGENTHOF_OIDC_ISSUER` verifies): a run that would reach this resource with
a dev `--as` identity is refused before it starts, and the refusal is
recorded (`run_refused`, reason `obo requires a verified invoker token`).
The exchanged token is cached per resource and per invoker, and
re-exchanged, from the *same* inbound token, shortly before the exchanged
token expires — so a cached token stays in use until its own refresh point
even if the inbound token has expired by then, and it is the next exchange
that fails, recording the call `failed`. There is no refresh token and no re-authentication. The upstream,
not Agenthof, is what checks that the exchanged token's audience is itself.
See [`lifecycle-tool.md`](../lifecycle-tool.md#on-behalf-of-the-invoker) for
the life of an on-behalf-of call.

## Control-plane CLI

`agenthof apply`, `agenthof registry enable|disable` — the kill switch —
`agenthof registry grant|revoke` — fine-grained rights editing —
`agenthof gateway provision`, `agenthof runs prune` and `agenthof audit
anchor` record every attempt
to a hash-chained control log, and `agenthof audit`
gains three verbs to read and, if needed, recover it. See
[`docs/concepts.md`](../concepts.md#control-plane-audit) for what gets
recorded and why; this section is the flag-by-flag and exit-code reference.
`config pull` is a read (of the local store, or a server with `--server`) and
`config keygen` / `config sign` are host-local; none of the three is
recorded: a pull reads, and keygen/sign derive or attest the operator's
signature of an install the control ledger already records, gated by
possession of the signing key on the host (constitution, Article VI).
`config vouch` is host-local too but **is** recorded: it appends the install
event the ledger lacks for the snapshot already installed — a recovery act
authorized against no role, permitted for any identity the host resolves (see
[`docs/control-plane-lifecycle.md`](../control-plane-lifecycle.md#recovering-an-unrecorded-install)).
`config adopt` is recorded too: it installs, unaltered, a snapshot a control
plane signed, once the signature verifies under the key pinned at `verify.pub`
and the floor accepts it, and records an `adopted` event naming the control
plane's ledger, version and install time. `--server` takes the snapshot from a
running `serve` with its own bearer (`--server-token`, or
`AGENTHOF_SERVER_TOKEN`; never `--token`, which says who is adopting, and it
does not read `AGENTHOF_SERVER`); `--snapshot` takes a saved `config pull
--json` document; give exactly one. It is authorized against no role: the pinned
key bounds it, not the identity. A refusal is recorded with its reason
(`signature_failure` for a missing pin, an unsigned snapshot, a key other than
the pinned one, a signature that does not verify, a foreign ledger or a stale
version; `validation_failed` for files that do not hash as the snapshot says or
a host that holds a signing key; `token_verification_failed` for a `--token`
that fails), and a refused adoption changes nothing installed. At a host
running an adopted configuration every command that would author or sign one
(`apply`, `registry enable|disable|grant|revoke`, `enroll`, `enroll mcp`,
`config vouch`, `config sign`, `config keygen`) is
refused with `this host runs an adopted configuration; author it on the control
plane` — recorded, with reason `config_adopted`, by the commands that record —
`config pull` without `--server` answers that the host does not serve it, and
`serve` answers `422` on its configuration doors. See [the life of an adopted
configuration](../control-plane-lifecycle.md#the-life-of-an-adopted-configuration).

| Command | Flags |
|---|---|
| `agenthof apply --config <dir> [--control-log <path>] [--as <user>] [--groups <a,b>] [--token <jwt>] [--if-installed <sha256:hex\|none>] [--server <url> [--bundle <file\|->]]` | `--control-log`, `--as`, `--groups`, `--token`, `--if-installed`, `--server`, `--bundle` |
| `agenthof config pull [--server <url> [--token <jwt>]] [--control-log <path>] [--out <dir>] [--json]` | `--server`, `--token`, `--control-log`, `--out`, `--json` |
| `agenthof config adopt (--server <url> [--server-token <bearer>] \| --snapshot <file>) [--control-log <path>] [--as <user>] [--groups <a,b>] [--token <jwt>]` | `--server`, `--server-token`, `--snapshot`, `--control-log`, `--as`, `--groups`, `--token` |
| `agenthof config keygen [--control-log <path>]` | `--control-log` |
| `agenthof config sign [--control-log <path>]` | `--control-log` |
| `agenthof config vouch [--control-log <path>] [--as <user>] [--groups <a,b>] [--token <jwt>]` | `--control-log`, `--as`, `--groups`, `--token` |
| `agenthof registry enable\|disable <agent> --config <dir> [--control-log <path>] [--as <user>] [--groups <a,b>] [--token <jwt>]` | same |
| `agenthof registry grant <agent> (--tool <resource> [--tools <a,b>] [--mode read-only\|read-write] \| --model <m> \| --embedding <m> \| --exec <exe> [--exec-arg <token>]... \| --may-spawn <role>/<workflow>) [--accept sha256:<hex>] [--config <dir>] [--control-log <path>] [--as <user>] [--groups <a,b>] [--token <jwt>] [--server <url> [--if-installed sha256:<hex>]]` | `--tool`, `--tools`, `--mode`, `--model`, `--embedding`, `--exec`, `--exec-arg`, `--may-spawn`, `--accept`, `--config`, `--control-log`, `--as`, `--groups`, `--token`, `--server`, `--if-installed` |
| `agenthof registry revoke <agent> (--tool <resource> [--tools <a,b> \| --mode read-only] \| --model \| --embedding \| --exec <exe> [--exec-arg <token>]... \| --may-spawn <role>/<workflow>) [--config <dir>] [--control-log <path>] [--as <user>] [--groups <a,b>] [--token <jwt>] [--server <url> [--accept sha256:<hex> --if-installed sha256:<hex>]]` | `--tool`, `--tools`, `--mode`, `--model`, `--embedding`, `--exec`, `--exec-arg`, `--may-spawn`, `--config`, `--control-log`, `--as`, `--groups`, `--token`, `--server`, `--accept`, `--if-installed` |
| `agenthof audit <run-id> [--log-dir <dir>] [--control-log <path>] [--anchor-key <path>] [--server <url>] [--token <jwt>]` | `--log-dir`, `--control-log`, `--anchor-key`, `--server`, `--token` |
| `agenthof audit verify <run-id> [--expect-head <hex>\|<count>:<hex>] [--log-dir <dir>] [--control-log <path>] [--anchor-key <path>] [--offline] [--anchor-timeout <dur>]` | `--expect-head`, `--log-dir`, `--control-log`, `--anchor-key`, `--offline`, `--anchor-timeout` |
| `agenthof audit control [--control-log <path>]` | `--control-log` |
| `agenthof audit verify control [--control-log <path>] [--expect-head <hex>\|<seq>:<hex>] [--anchor-key <path>] [--integrity <path>] [--offline] [--anchor-timeout <dur>] [--sink-timeout <dur>]` | `--control-log`, `--expect-head`, `--anchor-key`, `--integrity`, `--offline`, `--anchor-timeout`, `--sink-timeout` |
| `agenthof audit repair control [--control-log <path>] [--config <dir>] [--as <user>] [--groups <a,b>] [--token <jwt>]` | `--control-log`, `--config`, `--as`, `--groups`, `--token` |
| `agenthof audit restore control [--control-log <path>] [--config <dir>] [--as <user>] [--groups <a,b>] [--token <jwt>] [--segment N]... [--integrity <path>] [--sink-timeout <dur>] [--rebuild --log-id <id>]` | `--control-log`, `--config`, `--as`, `--groups`, `--token`, `--segment`, `--integrity`, `--sink-timeout`, `--rebuild`, `--log-id` |
| `agenthof audit anchor [--control-log <path>] [--run <run-id> \| --pending [--limit <n>]] [--log-dir <dir>] [--as <user>] [--groups <a,b>] [--token <jwt>] [--timeout <dur>]` | `--control-log`, `--run`, `--pending`, `--limit`, `--log-dir`, `--as`, `--groups`, `--token`, `--timeout` |
| `agenthof audit seal [--control-log <path>] [--as <user>] [--groups <a,b>] [--token <jwt>] [--if-larger-than <size>] [--sink-timeout <dur>]` | `--control-log`, `--as`, `--groups`, `--token`, `--if-larger-than`, `--sink-timeout` |
| `agenthof enroll <card file\|https URL> --name <name> --role <role> [--accept sha256:<hex>] [--config <dir>] [--control-log <path>] [--as <user>] [--groups <a,b>] [--token <jwt>]` | `--name`, `--role`, `--accept`, `--config`, `--control-log`, `--as`, `--groups`, `--token` |
| `agenthof enroll mcp <name> (--command <abs argv> \| --from-paste) --socket <abs path> --token-env <NAME> --tools <a,b> [--env <N,..>] [--egress <h,..>] [--grant <agent>] [--accept sha256:<hex>] [--config <dir>] [--control-log <path>] [--as <user>] [--groups <a,b>] [--token <jwt>]` | `--command`, `--from-paste`, `--socket`, `--token-env`, `--tools`, `--env`, `--egress`, `--grant`, `--accept`, `--config`, `--control-log`, `--as`, `--groups`, `--token` |
| `agenthof point enroll --name <name> --issuer <iss> --subject <sub> --class org-operated\|user-operated [--invoker-issuer <iss> --invoker-subject <sub>] [--control-log <path>] [--as <user>] [--groups <a,b>] [--token <jwt>]` | `--name`, `--issuer`, `--subject`, `--class`, `--invoker-issuer`, `--invoker-subject`, `--control-log`, `--as`, `--groups`, `--token` |
| `agenthof point revoke --name <name> [--control-log <path>] [--as <user>] [--groups <a,b>] [--token <jwt>]` | `--name`, `--control-log`, `--as`, `--groups`, `--token` |
| `agenthof gateway provision [--control-log <path>] [--as <user>] [--groups <a,b>] [--token <jwt>] [--admin-base <url>]` | `--control-log`, `--as`, `--groups`, `--token`, `--admin-base` |
| `agenthof runs prune --older-than <duration> [--log-dir <dir>] [--artifact-dir <dir>] [--control-log <path>] [--as <user>] [--groups <a,b>] [--token <jwt>]` | `--older-than`, `--log-dir`, `--artifact-dir`, `--control-log`, `--as`, `--groups`, `--token` |
| `agenthof investigate [--since <dur\|ts>] [--until <dur\|ts>] [--invoker <id>] [--agent <name>] [--outcome <value>] [--run <run-id>] [--config-hash <sha256:…>] [--json] [--log-dir <dir>] [--control-log <path>] [--anchor-key <path>]` | `--since`, `--until`, `--invoker`, `--agent`, `--outcome`, `--run`, `--config-hash`, `--json`, `--log-dir`, `--control-log`, `--anchor-key` |

### `--control-log`

Path to the control-plane ledger. Default `.agenthof/control.jsonl`,
resolved relative to the current working directory — run these commands
from the repository root, or pass
`--control-log` explicitly. `runs prune` never removes a control log named `control.jsonl`, a `*.torn-*`
fragment, or — since prune records to it — the exact file `--control-log`
names, whatever it is called and wherever `--log-dir` points (by file
identity, so a symlink or hard link to it is spared too). The sweep under
`--artifact-dir` removes only content-addressed artifact bodies (the 64-hex
`sha256` names Agenthof writes there), so a control log, a `*.torn-*` fragment,
the installed-config store, or anything else left in a misconfigured
`--artifact-dir` is left untouched. Keeping the ledger out from under
`--log-dir`/`--artifact-dir` is still the tidy layout.

`runs prune` keeps a delegation tree whole: a run ledger whose first event
names a parent that is also under `--log-dir` is never removed on its own,
however old; a root older than `--older-than` is removed together with
every descendant, whatever their own ages (a child always finishes before
its parent's step does). A ledger naming a parent that is no longer under
`--log-dir` is the root of its own subtree. This is what lets `audit`
verify a parent's `spawn` events against its children's ledgers without a
routine prune reading as a gap.

Once `audit seal` has run, the ledger is a set of files beside the active one:
`control.jsonl.seg-000001`, `control.jsonl.seg-000002`, … (the sealed segments,
named `<log>.seg-NNNNNN`) and `control.jsonl.segments` (the manifest). They are
created beside the file a symlinked `--control-log` resolves to, never under
`--log-dir`, and never pruned: a segment or manifest name never ends in `.jsonl`,
which is the rule `runs prune`, `investigate` and `serve` use to tell a run log
from anything else. The chain and the sequence numbers continue across segments,
and every reader walks the whole set. Sealing is local: a sealed segment is a
regular file whoever owns the host can rewrite, and the chain detects an
inconsistent edit and a dropped, duplicated or reordered segment, not a
consistent rewrite of the whole set. **Standing rule: upgrade every binary that
shares the control root before the first seal, and never run an older one
against it afterwards**: every seal leaves an empty active segment that a binary
without sealing would start a fresh ledger in; the next read by a current binary
reports it (`does not chain from … a writer older than this root's seals`) and
names the remedy.

A sealed segment is never repaired in place. On a `sink: worm` root, `audit
restore control` puts one back from the protected copy its seal record names:
the version selected is the one the chain proves, and whatever was under the
segment's name is kept beside the ledger as
`control.jsonl.replaced-NNNNNN-<timestamp>` — the evidence of what was there,
never removed by Agenthof (the `.replaced-` name, like the restore's temp
`.control.jsonl.restore-*`, never begins with `control.jsonl.seg-`, so no
reader mistakes it for a segment). It runs under the `repair` grant and, like
repair, authorizes without consulting the ledger it is about to restore; unlike
repair it taints nothing — nothing is truncated, and every byte written is one
the manifest and the next segment already commit to — and it is recorded as a
`restore` event. `audit restore control --rebuild --log-id <id>` is the
whole-set form, for a root whose sealed segments and manifest are gone,
damaged beyond the manifest, or tidied short: it lists the ledger's keys in
the sink, fetches the oldest version at each and verifies the entire chain
before writing anything — a key with no version, or a copy that does not
chain, refuses the whole rebuild and changes nothing — then writes the
segments that are absent or differ (a differing file is kept as
`control.jsonl.replaced-NNNNNN-<timestamp>`), the manifest recomputed from
the fetched bytes (an old one that differs is kept as
`control.jsonl.replaced-segments-<timestamp>`), and an empty active segment
when none exists. The sink is read before the ledger is locked, so other
readers are not held off while the copies are fetched. `--log-id` is required: the ledger's identity names the
sink's prefix, and when the local set is gone the operator is its only honest
source (the `protected:` line's key, `audit control`'s header, or the sink's
own listing). A present active segment is
left as it is; records that were only ever in the active are not in the sink.

The **installed-configuration store** lives beside it: `<dir>/installed/`
(default `.agenthof/installed/`), holding one snapshot directory per applied
configuration, named by its `config_hash` — `apply` writes each snapshot once
and never rewrites one, and every read verifies its bytes against the pointer —
and a one-line pointer file
`current` (`sha256:<hex>`) naming the installed one. `apply` writes it; the
control commands read it to decide who may act (see `--config` below); `run`
reads the installed configuration from `installed/` beside it — this is the
only way `run` finds what to execute. `run` finds that snapshot under the same
`--control-log` you applied to; if you passed `--control-log` to `apply`, pass
the same path to `run`. Every read of a snapshot verifies its bytes against
the pointer before parsing them. `audit control` and `audit verify
control` report whether the pointer matches the last recorded install (an
`apply`, a kill-switch flip, a `config vouch`, or a `config adopt`) — and `run` and `serve`
**execute only when it does**, as the control commands **authorize only when
it does**: the execution read and the authorization read both check the
pointer against the control ledger and refuse, recorded, a pointer that is not
the last recorded install (`configuration not on record`) or a ledger they
cannot read (`configuration not verifiable: control ledger …`). The recorded
reason omits the host-layout paths the engine adds, which the command prints on
its own output; agent text and paths an operator wrote into configuration stay
as given (see [the life of a control action](../control-plane-lifecycle.md)). The remedy
depends on the fault: a pointer whose bytes verify but which the ledger does
not vouch for is healed by `agenthof config vouch --control-log <path>` — or, on a host
running an adopted configuration, by `agenthof config adopt` (`config vouch`
is refused there) — after `audit repair control` if the ledger is torn — a re-apply is refused
the same way until then; bytes that do not hash as the pointer are never
vouched for, and the remedy is to remove `installed/current` and `apply`. The
pointer, the ledger (and, with a key pinned, the
signature) are read under one shared hold of the configuration lock,
`<dir>/installed.lock` beside the ledger — a local `run` and `serve` open it,
and on a fresh root create it, so the control root must be writable by the user
they run as, as it already must be by default for the run logs and artifacts
under `--log-dir` and `--artifact-dir`; a fresh root touched only by `run`
holds an empty `installed.lock`. (`run --server` reads no local root; the
server does this on its own.) Snapshots are never pruned by any command today;
removing `current` makes the next `apply` a bootstrap — permitted for any
identity and recorded as such.

The **operator signing pair**, when present, lives beside the ledger too:
`<dir>/signing.key` (the Ed25519 private key, `0600` — keep it on this host)
and `<dir>/signing.pub` (the public key to pin at execution points). `config
keygen` writes them; an install signs with them; `config sign` (re)signs the
installed snapshot and writes `installed/<hash>.sig`. They are credentials, not
configuration — they are never part of a snapshot and never pulled. With
neither file, signing is off and installs are unsigned.

The **pinned verification key** turns that signature into a gate on execution.
Place the public key the installs on this root are signed with at
`<dir>/verify.pub` — a separate file from `signing.pub` on purpose: `verify.pub`
is the key this point *trusts*, `signing.pub` the key it signs *with* — or pass
`agenthof run --verify-key <path>` (ignored with `--server`, where the server
verifies against the key beside *its* control ledger). When a pinned key is
present, `run` and `serve` verify the installed configuration's signature
against it **before executing** and refuse otherwise: a run exits non-zero and
records the refusal (`serve` answers `422`). Verification is mandatory
once a key is pinned (fail-closed) and absent entirely otherwise. It is layered
on the check every execution read makes, pinned or not: the pointer must be the
install the control ledger records last, or the run is refused as
`configuration not on record` (recorded), and a ledger that is damaged or
cannot be read refuses it as `configuration not verifiable: control ledger …`
(recorded) — neither needs a pin; a configuration lock held past the timeout is
a retryable busy instead (`serve` `503`), pinned or not. A
sibling `<dir>/verify.floor` records the highest `(log_id, version)` this point
has verified, so a replayed or rolled-back older install is refused as *stale*,
and a different control ledger as *foreign* (reset by removing `verify.floor`).
A pinned key or floor that cannot be read is refused the same way (*not
verifiable*) and recorded;
a corrupt `verify.floor` is refused, not treated as absent — `rm` it to reset.
`verify.pub`/`verify.floor` are this point's own state, never part of a snapshot
and never pulled. The floor is restored with the root: a restore of the whole
control root from backup brings back the older floor too, and that rollback is
accepted — exclude `verify.floor` from the backup set if it must survive one.
On a single host, `cp signing.pub verify.pub` turns on self-verification against
your own key. The signature is bound to the ledger that made the install. A
configuration pulled to another host can reach it by two supported paths:
re-apply it and sign it locally (`config pull --out`, then `apply --config`; that
host's own key signs it over that host's own ledger, so the key to pin there is
the one its own installs carry), or **adopt** it — `config adopt` installs the
control plane's files and the control plane's signature, unaltered, which the
pull document carries (`config pull --json`, or `GET /v1/config`), and the host
pins the *control plane's* public key. The two do not mix on one root: a host
that has adopted does not author or sign a configuration (see `config adopt`).

The **integrity posture** of the control ledger, when one is declared, lives
beside it too: `<dir>/integrity.yaml`, operator-written — Agenthof never writes
it. It has two knobs — `sink` (where the ledger's bytes live) and `anchor`
(what pins its head) — and, absent, means the floor: `sink: local`, `anchor:
none`, which is exactly the hash-chained local file the control ledger is
today. Three postures are honored: the floor; `anchor: tlog` with an
`anchor_backend` naming a transparency log; and `sink: worm` with a
`sink_backend` naming an S3-compatible bucket with Object Lock, which the two
knobs let you layer. Every other value is reserved and refused by name:

| key | accepted | reserved — refused |
|---|---|---|
| `sink` | absent, `""`, `local`, `worm` | `external` (and `duplicate`, which when it ships is written as the `duplicate:` list, not as the sink) |
| `anchor` | absent, `""`, `none`, `tlog` | `signed` |
| `anchor_runs` | absent, `""`, `none`, `on-demand` (requires `anchor: tlog`): with `on-demand`, a run is anchored only when you ask, by `audit anchor --run <id>` or `--pending`; `none` is today's behaviour on every command | any other value; `on-demand` unless `anchor` is `tlog` |
| `duplicate` | absent, `null`, `[]` | any entry — a list of further sinks written in parallel with `sink` |
| `sink_backend` | with `sink: worm`: `kind: s3-object-lock`, `url` **required** — an absolute `http(s)` URL with no credentials, query or fragment whose path names the bucket and an optional prefix (`https://s3.<region>.amazonaws.com/<bucket>[/<prefix>]`; `http://` is accepted so a private store or MinIO works) — `mode: compliance` **required**, `retention` **required** (`<n>d` or `<n>y`, from `1d` to `100y`; a year is a fixed 365 days), an optional `region` (lower-case letters, digits and `-`; derived from an `amazonaws.com` host when absent), and a `credential` with `credential_source: static_env` (or absent), `client_auth: sigv4`, and `client_id_env` and `client_secret_env` naming the access key id and secret access key (plus an optional `token_env` for a session token) | any `kind` other than `s3-object-lock` (the other cloud-store kinds are reserved); `mode: governance` (a privileged user can lift a governance-mode lock) or any mode other than `compliance`; a `retention` outside the grammar or the bounds; `grant_type`; `issuer`, `token_endpoint`, `scope` or `audience`; a `credential_source` other than `static_env`; any set field unless `sink` is `worm` |
| `anchor_backend` | with `anchor: tlog`: `kind` absent or `transparency-log`, `url` **required** — an absolute `http(s)` URL with no credentials, query or fragment (the Sigstore public-good log is `https://rekor.sigstore.dev`; it is never defaulted, so nothing is published to a service you did not name) — and an optional `credential` (direct bearer via `token_env`, or `grant_type: client_credentials`) | `kind: rfc3161`; any other kind; `grant_type: token_exchange`; a `credential_source` other than `static_env`; `region`, `mode` or `retention` (those belong to a `sink_backend`); any set field while `anchor` is `none` |

A backend's `credential` is the same broker-reference vocabulary a tool
resource's credential uses — `credential_source`, `token_env`, `grant_type`,
`client_auth`, `issuer`, `token_endpoint`, `client_id_env`,
`client_secret_env`, `scope`, `audience` — environment-variable *names*, never
values: no field in this file can hold a secret. An unknown key at any level,
a document that is not a mapping, and a file holding more than one YAML
document are refused too, so a typo can never read as the floor. Every control
writer — `apply`, `registry enable|disable`, `config vouch`, `config adopt`, `gateway
provision`, `runs prune`, `audit repair control`, `audit anchor` — reads the
file before it
touches the ledger and, on a posture it cannot honor or a file it cannot read
or parse, prints `<command>: integrity <path>: <fault>` and exits 2, recording
nothing; `serve` reads it once at startup and refuses to start the same way (a
change to the file takes effect on restart). A missing file is the floor; a
present file that cannot be read is never treated as missing.

A `tlog` root is honored by every writer by **proceeding**: `apply`, the kill
switch, `config vouch`, `gateway provision`, `runs prune`, `audit repair
control` and `serve` write exactly as at the floor, unanchored — anchoring is a
separate, operator-triggered action, `agenthof audit anchor`, usually run from
cron.
Between anchors the chain is evidenced by its hash links alone. The
`credential` block is shape-checked only; a `client_credentials` grant
missing its endpoint or environment names fails when `audit anchor` runs,
recorded as an `anchor` `error`, never silently. The readers — `audit
control`, `audit verify control`, `audit <run-id>`, `audit verify <run-id>`,
`investigate` — never read this file: `audit verify control` verifies anchors
from the records themselves, and the run commands from the `.anchor` file beside
the run. Anchoring a run's receipt, enabled by `anchor_runs: on-demand`, is
described under [Anchoring a run's receipt](#anchoring-a-runs-receipt).

The **pinned log key**, when present, lives beside the ledger too:
`<dir>/anchor.pub` — the transparency log's checkpoint-signing public key
(PEM, ECDSA P-256 only; `verify.pub` is a different key for a different
purpose and is never read here), operator-written, obtained from the log's
own trust root or out of band — or passed as `--anchor-key <path>` to `audit
verify control`, `audit verify <run-id>`, `audit <run-id>` or `investigate` for a
verifier on another machine. With a key
pinned, anchors verify **offline from the proof stored on the record**, and
`audit anchor` refuses a log presenting any other key. Without one, the key the
log serves is used and recorded (`backend_key_id`), and every line says `as
served` / `unpinned`: that is trust in the log's own word, not independent
verification. A pinned key other than the one that signed is reported as
**unverifiable** (exit 7) with the fix named — never as tampering.
`investigate` reads the same pin, as a pin and never as a posture: every success
`anchor` record in its timeline carries the verdict reached offline under it
(see the `investigate` exit codes and the `investigate/1` contract below).

**The least a `sink: worm` credential needs.** The key pair `sink_backend`'s
`credential` names is used by `audit seal`, `audit verify control`, `audit
repair control` and `audit restore control`, and the whole of what they ask
of the bucket is six actions, scoped to the bucket and its objects — the
policy the shipped MinIO journey (`scripts/e2e-worm-minio.sh`) grants its
seal user:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": [
      "s3:PutObject",
      "s3:PutObjectRetention",
      "s3:GetObject",
      "s3:ListBucketVersions",
      "s3:GetObjectRetention",
      "s3:GetBucketObjectLockConfiguration"
    ],
    "Resource": ["arn:aws:s3:::<bucket>", "arn:aws:s3:::<bucket>/*"]
  }]
}
```

Each action is one thing the sink does. `s3:PutObject` writes the protected
copy; because that PUT carries the lock headers (compliance mode, a
retain-until date), the provider also judges it against
`s3:PutObjectRetention` — AWS states that setting a retention period requires
it — and under compliance mode that permission can only ever *extend* a lock,
never shorten or remove one. `s3:GetObject` reads a version back whole for
the byte comparison (`audit verify control`, a restore, a rebuild, and a seal
re-run that finds its copy already at the key). `s3:ListBucketVersions` lists
a key's versions (the oldest is the copy) and the ledger's prefix (the sink's
side of the verification). `s3:GetObjectRetention` reads a lock back — the
confirmation, without which nothing is called confirmed.
`s3:GetBucketObjectLockConfiguration` is the seal's preflight: the bucket
must report Object Lock enabled before anything is linked or recorded.
**Nothing grants `s3:DeleteObject`, `s3:DeleteObjectVersion` or
`s3:BypassGovernanceRetention`** — the sink never deletes, and a governance
bypass has no meaning under compliance mode. What such a credential can still
do is write further versions on top of a key and place delete markers;
neither touches the locked oldest version, which is the one every reader
judges, and `audit verify control` reports both as information. A permission
missing from the policy fails closed, and where it fails depends on which it
is. A permission the preflight needs — reading the bucket's lock
configuration, listing the seal's key — refuses the seal before anything is
linked or recorded (`status 403 … from <host> (<operation>)`, exit 1). A
missing `s3:PutObject` or `s3:PutObjectRetention` fails at the write itself,
after the seal record: the plain `status 403 … (PutObject)` cause, then
`sealed; protected copy NOT confirmed — rotation NOT completed; re-run:
agenthof audit seal`. A missing `s3:GetObjectRetention` lets the write land
and fails the lock read-back, leaving the copy `written but NOT confirmed`
with the remedy `grant s3:GetObjectRetention, s3:GetObject and
s3:ListBucketVersions, then re-run`. In both of the latter cases nothing is
lost: the seal is recorded, the rotation is owed, and the next `audit seal`
completes it once the permission is granted, confirming the copy already at
the key without writing again. `s3:GetObject` alone is not exercised by a
fresh seal — an empty key is written, then listed and its lock read — so a
policy missing only it surfaces later: on a re-run's byte comparison (the
same remedy), and in `audit verify control` (unverifiable, exit 10) and
`audit restore control` (its cause, nothing written). On AWS
itself add `s3:GetObjectVersion`: the sink always reads by version id, and
AWS's reference states that a read of a specific version requires it (and
that `s3:GetObject` is not required for that read). Confirm against your
provider's own action reference for any other store; the six above are what
the MinIO journey runs with.

### `--config`

`apply` validates and installs it. `run` accepts it but executes the installed
configuration; the value appears only in the hint `run` prints when nothing is
installed. `registry enable|disable` uses it to look up and flip the agent only
while nothing is installed (afterwards the installed snapshot is flipped and
re-installed; the directory is untouched). `serve` accepts it for compatibility
and reads it for nothing. `gateway provision` no longer takes it: it mints
for the installed roles. `registry list` still builds and lists `--config` —
it shows the directory, not what is installed. `audit repair control` takes it
too (default `./config`). For **authorization**
none of these commands reads it once a configuration is installed: the roles that
decide who may `apply`, `enable`, `disable`, `repair`, `provision`, or `prune` are the installed
snapshot's (`--control-log`'s `installed/current`). That read verifies the
snapshot's bytes against the pointer before parsing anything (a mismatch
authorizes nobody and names the hatch: remove `installed/current` to
re-bootstrap), and — for every command but `repair` — requires the control
ledger to record that pointer as its last install, or the action is refused,
recorded, `configuration not on record`; `audit repair control` verifies the
bytes but does not consult the ledger it is about to repair. The roles are
then parsed leniently, roles only, without the full validation `apply` runs.
Only while nothing is installed yet — a fresh control root — do
`enable|disable` and `repair` fall back to the roles in `--config`, read
without validating; a directory that cannot be read then means nobody can be
authorized, and repair prints `refusing to repair` and exits 1 without touching
the ledger. `apply` on a fresh control root is a **bootstrap**: permitted for
any invoker, installed, and recorded with `bootstrap: true`. A configuration
that grants `apply` to no role, or only to roles whose `allowed_groups` name
no real group, is rejected at apply (`no-apply-floor`); `config vouch`
re-checks the same floor over the installed roles before it vouches.

### `--as`, `--groups`, `--token`

The same invoker-identity flags `agenthof run` takes. `--as` asserts an
invoker identity (default: the OS user); `--groups` is a comma-separated
list recorded alongside it — self-asserted, not verified — and the groups
these commands authorize against: `apply`, `registry enable|disable`,
`audit repair control`, `audit restore control` (under the `repair` grant),
`gateway provision`, and `runs prune` each require
that some role **of the installed configuration** (before any apply: of
`--config`; `gateway provision` and `runs prune` have no such fallback and are
refused while nothing is installed) name one of the invoker's
groups in `allowed_groups` **and** list that operation in its
[`control`](#control) grant (`allowed_groups: ["*"]` never qualifies). A
caller no role grants is refused: `apply` and `registry enable|disable`
record it as a `refused` event with reason `not_authorized` (apply's carries
the `config_hash` of the config it tried to apply); `audit repair control`
and `audit restore control` print it and record nothing, since the only ledger
to write to may be the damaged one. Before any of them authorizes, the installed pointer must be the
install the control ledger records last; if it is not, the action is refused
with reason `not_on_record` — recorded, with the proposal's hash for `apply`
and the installed hash for `gateway provision` — and the text names `config
vouch` as the remedy. `config vouch` takes the same identity flags, so its
record carries the same three identities, but no role is consulted: it is
permitted for any identity the host resolves. Under `--as`/`--groups` the decision is computed on self-asserted
groups and is a recorded decision, not a wall — see
[`docs/control-plane-lifecycle.md`](../control-plane-lifecycle.md) for the
honest limits. `--token` authenticates the invoker from a raw
OIDC ID token instead (env `AGENTHOF_TOKEN` fallback); when given, identity
comes from the verified token rather than `--as`/`--groups`, and
`AGENTHOF_OIDC_ISSUER` must be set in the environment or the command exits
2 (a usage error, no control event recorded) before doing anything else.
Every OIDC invoker token must carry a verified email (`email` with
`email_verified: true`); a token without one — including a machine or service
token, or one from an identity provider that omits the claim — is rejected.
This is a deliberate floor, since the invoker is a human; configure the
provider's email scope accordingly.
`AGENTHOF_OIDC_CLIENT_ID` (default `agenthof`) is the audience a token must
name; `AGENTHOF_OIDC_AUDIENCE`, when set, is a second accepted audience —
the resource-server audience of an access token minted for Agenthof's API
rather than for the login client — and changes nothing when unset. Both
apply wherever `--token` does, `agenthof run` included. For `agenthof run`
only, `AGENTHOF_OIDC_SUBJECT_TOKEN_TYPE` names the kind of inbound token
this deployment presents when exchanging it on the invoker's behalf (RFC
8693 `subject_token_type`; default
`urn:ietf:params:oauth:token-type:access_token`; an ID-token deployment sets
`urn:ietf:params:oauth:token-type:id_token`). The verified token itself is
held only for the run and is never recorded. A
`--token` that fails verification does not fail silently: it is recorded
as a `refused` control event (reason `token_verification_failed`) and the
command exits nonzero.

### `--if-installed` (apply)

A compare-and-swap on the installed configuration: `--if-installed
sha256:<hex>` proceeds only if that is the installed hash; `--if-installed
none` proceeds only if nothing is installed. A mismatch prints `apply:
precondition failed: installed configuration is <hash|nothing>, not
<expected>`, exits 1, and records nothing — no decision was made. Optional
locally (without it the apply runs as before); **required** with
`--server`, where two writers cannot see each other's filesystem. The hash
to name is the one the previous apply printed as `installed: sha256:…`
(`--server`) or the value of `installed/current` beside the control log.

### `--server`, `--bundle` (apply)

`--server <url>` (or `AGENTHOF_SERVER`) with `--token` (or
`AGENTHOF_TOKEN`) sends the configuration to a running `agenthof serve`
instead of installing it here; `--as`/`--groups` are ignored (the server
authenticates the token) and `--control-log` is the server's. The
configuration is read from `--config` exactly as a local apply would
snapshot it, or taken from `--bundle <file>` (`-` for stdin): a JSON
object `{"files": {"roles/ops.yaml": "<yaml text>", …}}` keyed by
config-relative path — the request body itself, so a bundle can be
produced by any tool. A file that is not valid UTF-8, a key outside
`agents/`, `workflows/`, `roles/` or `gateway.yaml`, more than 1000 files
or more than 1 MiB is refused before anything is sent. Output is the local
output plus `installed: sha256:<hex>` on success; see
[`serve.md`](serve.md) for every answer. `--bundle` needs `--server`.

### `config pull`

Reads the installed configuration: with `--server <url>` (or
`AGENTHOF_SERVER`) and `--token` (or `AGENTHOF_TOKEN`) from a running
`agenthof serve`, authorized against the installed roles (`pull`, or
`apply`, which includes it); without `--server`, from the store beside
`--control-log` (default `.agenthof/control.jsonl`) with no identity — the
caller owns the filesystem, as with `audit control`. Either way the files
must hash to the hash before anything is printed or written; a mismatch
prints `config pull: snapshot does not hash as its pointer: got <h>, want
<hash>` and exits 1. The summary is `installed: sha256:<hex>`, then
`version: <seq>  installed_at: <RFC3339>` — the control-ledger sequence
number and time of the install — then `files: <n>` and one line per file in
the bundle's order. `--out <dir>` writes the configuration as a directory,
which must not exist (an existing path, even an empty directory, exits 2:
`--out <dir> exists; name a new directory`), re-hashes it and removes it on
a mismatch; the directory then applies with `apply --config <dir>` (locally
or `--server`) to the same hash. `--json` prints the document instead of the
summary; `apply --bundle` accepts it as is. `--control-log` is ignored with
`--server`. The CLI does not retry a `503`; it prints the server's answer.

### `--expect-head`

`agenthof audit verify control` and `agenthof audit verify <run-id>`. The control-ledger head hash (hex) to
check the freshly verified chain against — a hash Agenthof printed to
stdout after some earlier append, saved somewhere off this machine (see
[`docs/concepts.md`](../concepts.md#control-plane-audit)). Only the hash is
compared; the accompanying event count is informational.

Two forms. `<hex>`: the current head must be this hash. `<seq>:<hex>`: the
chain must still reproduce `<hex>` at position `<seq>` — the two values the
`anchored: seq=K sha256=H` line `audit anchor` prints, handed back as `K:H`, so
a head saved off this machine checks a copy of the chain from anywhere, with or
without the log. Either form failing is exit 4 (`expect-head mismatch: want <hex> at seq
<seq>, got <hex>` / `… but the chain has <N> records`); a value that is not
64 lowercase hex, optionally prefixed `<seq>:`, is a usage error.

On `audit verify <run-id>` the same two forms check the run's own chain. A run
ledger has no sequence numbers, so `<count>` is the number of events: the
chain must still reproduce `<hex>` at event `<count>` — the `events=N
sha256=H` line `audit anchor --run` prints, handed back as `N:H`. The bare
`<hex>` form (the run's current head) keeps working after the run is
anchored, because a run's head is final at its last event and anchoring never
changes it. A mismatch is exit 4, ranked below an anchor mismatch (`6`), a
completeness gap (`11`) and an unterminated run (`12`).

### `--since`, `--until`

`agenthof investigate` only. Each takes either a bare duration — a Go
duration string, or one suffixed `d` for days (`1h`, `720h`, `180d`), the
same grammar `runs prune --older-than` uses — meaning "this long ago,
relative to now", or an absolute RFC3339 timestamp; either form is
normalized to UTC. A value that parses as neither exits 2. `--since` is
**inclusive** (an event at exactly that time is included); `--until` is
**exclusive** (an event at exactly that time is not). Omit either to leave
that end of the window open.

### `--invoker`, `--agent`, `--outcome`, `--run`, `--config-hash`

`agenthof investigate` only. Each is an **exact-match** filter — no
normalization, no substring matching:

- `--invoker <subject-or-email>` matches the invoker's subject or its
  verified email exactly as recorded.
- `--agent <name>` matches the agent name exactly.
- `--run <run-id>` narrows the timeline to that run **and every run spawned
  under it** (a delegation tree: each child ledger names its parent, so the
  tree is walked down from the id you give; a child whose parent's log was
  pruned still appears under the parent's id). Control events are left out.
  In the text timeline, a spawned child's lines are indented two spaces per
  level of depth and carry a `parent=<run-id>` tag.
- `--config-hash <sha256:…>` matches the full `config_hash` string exactly.
- `--outcome <value>` matches an event's outcome exactly — and **the literal
  you need depends on which kind of event you're after**, because run
  events and control events were never recorded with the same outcome
  vocabulary: a **run** event's outcome is one of
  `succeeded | failed | refused | cancelled` (`cancelled` is a run whose
  context ended between steps — a spawned child torn down with its parent,
  for instance); a **control** event's (`apply`,
  `enable`/`disable`, `repair`) outcome is one of
  `success | refused | rejected | error`. `--outcome succeeded` selects only
  successfully finished runs, `--outcome failed` selects only failed runs,
  and `--outcome refused` selects refused **runs and refused control
  events together** — `refused` is the one literal both vocabularies share.
  `--outcome success` selects successful control actions only — note
  "succeeded" (run) vs "success" (control). Run `investigate` twice (once
  per vocabulary) to see both kinds of outcome.

### `--json`

`agenthof investigate` only. Renders the `investigate/1` JSON contract
(below) on stdout instead of the plain-text timeline. It changes only the
rendering — never the exit code.

### `--log-dir`

`agenthof investigate`, `agenthof audit <run-id>`, `agenthof audit verify
<run-id>` and `agenthof audit anchor --run|--pending`, in this section
(`agenthof run` also takes it, documented alongside the engine). Default
`.agenthof/runs`. `investigate` reads every `<log-dir>/r-*.jsonl` run log it
finds there, in addition to `--control-log`; the two run readers read
`<run-id>.jsonl` and its `<run-id>.anchor` there; `audit anchor` scans and
reads run ledgers there and writes each proof beside its run. Not to be confused with `--log-level` / `--log-format`, which
configure the operational log on stderr — see [`logging.md`](logging.md).

### `--anchor-key`

`audit verify control`, `audit verify <run-id>`, `audit <run-id>` and
`investigate`. The transparency log's
checkpoint key to verify anchors under (PEM, ECDSA P-256), instead of
`anchor.pub` beside the control ledger; given, it is the pin whether or not
the file exists. For `audit verify control` an absent or unreadable key makes
every anchor unverifiable (exit 7). For `investigate` it is the same
per-anchor verdict and never a usage error — the exit stays what the chains
say — and the flag is local-only: with `--server` (or `AGENTHOF_SERVER`)
`investigate` exits 2, because the server pins `anchor.pub` beside its own ledger
and a pin you named would otherwise be silently ignored; `audit <run-id>
--server` with `--anchor-key` exits 2 for the same reason. On the run commands
an absent or unreadable key makes an anchored run `unverifiable` (exit 7),
never a mismatch. For a receipt verified off the box, `--anchor-key` is the
pin: the run's `.anchor` file travels with its `.jsonl`, and the control
ledger need not.

### `--if-larger-than`

`audit seal` only. Seal only if the active segment's file is strictly larger than
`<size>`: a non-negative integer with an optional single `k`, `m` or `g` suffix
(1024-based; `50m` is 52 428 800 bytes). Otherwise the command prints
`audit seal: active segment is N bytes, not larger than <size>; nothing sealed`
and exits 0 with nothing recorded. `0` seals any non-empty active; an empty active
is never sealed. The threshold is judged after authorization, so a refusal is
recorded regardless of it, and a no-op by an authorized cron tick leaves no record.
It does not apply to completing an interrupted seal. A cron can pair it with
anchoring, `audit seal --if-larger-than 50m && audit anchor`, which anchors a
rotation's final head whenever one happens.

### `--sink-timeout`

`audit seal`, `audit verify control` and `audit restore control`. The bound on
each call to the sink a `sink: worm` posture names — listing the key, the
write of a sealed segment's protected copy, the read-back of its lock. The
default is `2m` for `audit seal` and `audit restore control` and `60s` for
`audit verify control`; a value outside Go's duration grammar is a usage error
(exit 2). It has no effect on a root whose posture names no sink.

### `point enroll` / `point revoke`

`agenthof point enroll` records an execution point — a client identity that
may later be asked to run — in the control ledger; `agenthof point revoke`
records that it no longer is one. The invoker needs the `point-enroll` or
`point-revoke` control grant in the installed roles.

| Flag | Meaning |
|---|---|
| `--name` | The point's name: 1 to 64 bytes of letters, digits, `.`, `_` or `-`, starting with a letter or digit. Both verbs. |
| `--issuer`, `--subject` | The OIDC issuer and subject of the point's client identity. Required by `enroll`; each at most 256 bytes. |
| `--class` | `org-operated` or `user-operated`. Required by `enroll`. The class is a declaration: nothing verifies it. |
| `--invoker-issuer`, `--invoker-subject` | The one invoker of a `user-operated` point; both required for that class and refused for `org-operated`. |
| `--control-log`, `--as`, `--groups`, `--token` | As for the other control commands. |

A name or identity field is recorded exactly as given. A value containing
control characters, or longer than 200 characters, is refused rather than
altered. A name or client identity that is already enrolled is refused until
the point is revoked. `point revoke` names the point by `--name` alone.

Exit codes: `0` recorded; `1` refused or errored (a `refused` or `error`
event is recorded where the ledger is writable); `2` usage error.

A refusal records one of these reason codes: `not_authorized` (no role grants
the operation to the invoker), `validation_failed` (a bad name, class or
identity field, a missing or surplus invoker, or a duplicate), or
`point_not_found` (`revoke` of a point that is not currently enrolled). The
reasons are fixed text and never echo the offending value.

`audit control` shows each success with its class marked declared and the
client identity it names. An enrollment records standing state in the control
ledger; no run is admitted against it yet.

### Exit codes

`agenthof audit <run-id>` and `agenthof audit verify <run-id>` compute every verdict, print every line, then exit by precedence **1, 6, 11, 12, 4, 7, 0** — from the run's ledgers, their `.anchor` files and the pinned log key alone (the control log's health never changes these codes; neither command reads `integrity.yaml`):

| Exit | Meaning |
|---|---|
| `1` | The run's ledger is torn or broken, cannot be opened or read — or a child run's ledger (one a `spawn` event names) is |
| `6` | **Anchor mismatch** — a definitive content disagreement for the run's `.anchor` proof, anywhere in the run's delegation tree: the sidecar names another run; its count is not the ledger's final event; the ledger no longer reproduces the anchored head at that position (a truncated or re-forged receipt under a real proof); or, under the trusted log key, the stored entry names another hash, the inclusion proof fails, or the checkpoint's signature is invalid. A definitive anchor verdict outranks a completeness gap — the anchor is a verdict on the whole chain, a gap one inside it — and every other line still prints |
| `11` | **Completeness gap** — the chain is intact but the ledger does not account for itself: a step whose recorded door events differ from the `door_calls` its gateway admitted (the line names the step and both numbers); a step with no final event; a door event outside a step; a `spawn` naming a child whose ledger is not under `--log-dir`, or whose first event does not link back; a child ledger naming this finished run as its parent that no `spawn` event names; `door_calls` missing where the run's `door_accounting` marker promised it. Anywhere in the run's delegation tree |
| `12` | **Unterminated** — a run with no final event, in this run or a child: still running, or its tail was lost; the file cannot tell which, so re-check once the run should be over. Outranks `4`: a live run's head legitimately differs from any recorded one |
| `4` | (`audit verify` only) `--expect-head` did not match |
| `7` | **Anchor unverifiable** — no verdict could be reached for a run's `.anchor` proof anywhere in the tree and none mismatched: no key to verify under (`audit <run-id>` is offline and reads the pin only, so an anchored run with no pinned key reads this way — pin the log's key or run `audit verify <run-id>`), a log key other than the pinned one (a rotated key), a log that does not answer the presence check, a sidecar that cannot be read or holds no records, a proof format or backend this build does not read. Never tamper detected: the line names the fix. Ranked last because it is the one transient verdict |
| `0` | Integrity verified and completeness `complete` — or `no claim`, a ledger recorded before door accounting, verified on integrity alone — and the run is `not anchored`, or its anchor is verified (independently under a pinned key, or as served and said not to be independent) |
| `2` | Usage |

`agenthof apply` / `agenthof registry enable|disable`:

| Exit | Meaning |
|---|---|
| `0` | Success — config validated, or the agent's enabled bit flipped; a `success` event was recorded |
| `1` | The attempt was rejected, refused, or errored — including a caller no role grants the operation (`refused`, reason `not_authorized`), an installed pointer the control ledger does not record as its last install (`refused`, reason `not_on_record`; the text names the last recorded install, or that there is none, and `config vouch` as the remedy), or an installed snapshot whose bytes do not hash as its pointer (`error`, reason `io_error`; the hatch names `installed/current`) — (a `rejected`/`refused`/`error` event was recorded); or the control ledger itself is torn or broken, in which case nothing is recorded and the command names the `agenthof audit repair control` invocation to run; or (`registry enable\|disable` only) the flip itself landed — the re-installed snapshot's pointer moved — but the append that would record it then failed — printed as `state changed; event NOT recorded` (once something is installed, `audit control` / `audit verify control` then report the pointer as not matching the last recorded install, and `run`/`serve` refuse every run and every control action is refused — recorded, `configuration not on record` — until `config vouch` puts the flipped snapshot on record, agent still disabled; a bootstrap-era flip has edited the directory instead, moved no pointer, and nothing flags it; if hashing the directory fails after that edit, the same `state changed; event NOT recorded` line is printed); or (`apply` only) the snapshot was installed and the pointer switched but the append that would record it then failed — printed as `installed; event NOT recorded` (`audit control` / `audit verify control` then report the pointer as not matching the last recorded install, and `run`/`serve` refuse every run and every control action — a re-apply included — is refused, recorded, `configuration not on record`, until `config vouch`); or (`--if-installed`) the precondition did not hold, printed and **not** recorded (checked after the vouch, so on an unvouched pointer the `not_on_record` refusal comes first); or another process holds the installed-configuration writer lock (`another agenthof process holds the installed-configuration lock; retry`), not recorded; or a control ledger whose seal is not yet rotated (`rotation_incomplete`: nothing recorded; the host's operator runs `agenthof audit seal`; `serve` answers `500`); or (`--server`) any answer other than installed, and every transport error |
| `2` | Usage error — bad flags, or `--token` given without `AGENTHOF_OIDC_ISSUER` set; `--if-installed` not `sha256:<hex>` or `none`; `--server` without a token or without `--if-installed`; `--bundle` without `--server` |

`agenthof enroll` installs a third-party agent from a signed A2A agent card, in two steps. `enroll <source> --name <n> --role <r>` verifies the card against the gateway's `trusted_signers`, then **discloses** the proposed agent, what the card requested, and the exact files it would create, and writes and records nothing. `enroll <source> ... --accept sha256:<digest>` re-fetches and re-verifies the card and, only if it is the same signed content, creates three new files under `--config` (an agent, a workflow and a dedicated role; an existing file is never overwritten) and records the enrollment on the control ledger. The digest is the SHA-256 of the card's canonical body with its `signatures` removed, so `sha256sum card.json` will not match it and a re-signed or re-formatted card keeps the same digest. The caller needs the `enroll` control grant. The agent is spawn-only: enroll does not edit any existing file, so it prints the `may_spawn` and spawn-supervisor `images:` lines for you to add by hand, then `agenthof apply`. What a card requests is a proposal, never a grant: only tools, a model and an embedding model (the `embedding` card key) the installed gateway already defines are accepted, and a card that requests a wildcard tool grant, a spawn, or an unknown tool is refused. Both routes of the model door are default-deny: a card with no `model` gets no chat grant, so the chat route stays closed to that agent, and a card with no `embedding` gets no embedding grant, so the embeddings route stays closed to that agent. A card naming an unknown model or embedding model is refused. The accepted embedding model is written to the agent file as `embedding_model`. `--role` names an installed role; the new role copies that role's `allowed_groups` as a snapshot, which later edits to the source role do not follow. The card's artifact is a digest-pinned image reference, a host program (a program id plus per-platform content hashes), or both. It is enforced at launch: the spawn confiner refuses a compartment whose artifact is not the consented one (podman binds the image digest, Seatbelt the program's content hash), and the gateway independently refuses to admit a child whose measured artifact is not consented. The measured artifact is runtime-reported evidence, not proof, and is shown on the `audit` spawn line.

`agenthof enroll mcp <name>` is the same two-step enrollment for a local stdio MCP the operator has vetted, which carries no signed card. Without `--accept` it **discloses** the proposed tool resource (the launch command, the environment-variable names passed through, the declared egress, the read-only tools you name, and the agent `--grant` would bind) and an accept digest, and writes and records nothing. With `--accept sha256:<digest>` of that disclosed resource it validates the result in memory, then edits `gateway.yaml` — and, with `--grant <agent>`, that agent's file — in place, and records the enrollment on the control ledger (an `enroll_mcp` event naming the resource, command, environment-variable names, egress, tools, grantee, consented digest and the files written). The edit keeps existing comments and key order but re-serializes the file, so indentation and blank lines can change and the exact bytes are not preserved; an existing file keeps its permissions. The command must start with an absolute path to a pinned install; fetch-at-spawn launchers (`npx`, `uvx` and similar) are refused. `--from-paste` reads a pasted `{command, args, env}` (or one-server `mcpServers`) object on stdin and keeps only the environment-variable names, never their values. Honest limit: the command's arguments are written verbatim to the configuration and the append-only ledger, and Agenthof does not scan them, so they must not contain secrets; put secrets in environment variables, which are recorded by name only. Without `--grant` the resource is written but inert. Enrolling proposes and installs nothing: it is configuration like any other until you run `agenthof apply`, and the caller needs the `enroll` control grant. Exit codes match `enroll` above, except that validation, name-collision and busy-lock refusals print a message and are not recorded.

| Exit | Meaning |
|---|---|
| `0` | Inspected (nothing written), or enrolled and recorded |
| `1` | Refused or errored: a caller no role grants `enroll` (`not_authorized`), a card that fails verification (`signature_failure`), a card or request that fails the checks above, an `--accept` digest that does not match the card (`consent_declined`, recorded, nothing written), the installed configuration changing while enrolling, or an enrollment that could not be recorded (the new files are removed) |
| `2` | Usage error: bad flags, or a missing source, `--name` or `--role` |

`agenthof registry grant <agent>` widens and `agenthof registry revoke <agent>` narrows one agent's rights in the **working** configuration: a tool grant (`--tool <resource>`, with `--tools` and `--mode`), the chat model (`--model`), the embedding model (`--embedding`), one entry of a fronted agent's exec allowlist (`--exec <exe>` with a repeatable `--exec-arg <token>`, each token taken verbatim), or one `may_spawn` target (`--may-spawn <role>/<workflow>`, the child run the agent may start). Exactly one of the five is named per call, so each recorded event is singly attributable. The verb is the direction and is authorized as its own control operation, `grant` or `revoke`, against the **installed** roles, so a role may be allowed to narrow without being allowed to widen; a request in the wrong direction is refused. `grant` without `--accept` **discloses** the effective before and after, and the digest of the edited agent file, and writes and records nothing; with `--accept sha256:<digest>` of that file it edits the agent's file in place (comments and key order are kept, the exact bytes are not) and records a `grant` event carrying the change and the digest consented to. `revoke` never prompts: it edits and records a `revoke` event. An exec edit touches the allowlist only: a grant on an agent with no declared exec runtime, and a revoke of the last remaining entry, are refused (edit by hand), as is exec on an agent enrolled for spawn only. A `may_spawn` edit adds or removes one `{role, workflow}` target; a grant names a target that must resolve (the role and workflow must exist and the role must own the workflow) in a configuration whose gateway sets the spawn caps and supervisor, or it is refused by validation. Unlike exec, the last `may_spawn` target MAY be revoked — an empty `may_spawn` is the valid "spawns nothing" state — and the emptied key is removed. The target is written `role/workflow`, so a role or workflow name that itself contains `/` must be edited by hand. A revoke with `--mode read-only` lowers a read-write grant and leaves the agent holding it. Both validate the written configuration and revert the edit if it does not hold. They install nothing: the change is configuration like any other until you run `agenthof apply`. A request that changes nothing is reported, and neither written nor recorded. An edit that a YAML anchor, alias or merge key (`<<`) would spread to a second field, or that would strand an alias by removing the anchor it points to, is refused, to be made by hand.

**`--server`, `--if-installed`, `--accept` (registry grant, registry revoke).**

`--server <url>` (or `AGENTHOF_SERVER`) with `--token` (or `AGENTHOF_TOKEN`) makes the edit on a running `agenthof serve` instead of in a local working copy: the server edits **its installed configuration**, `--config`, `--control-log`, `--as` and `--groups` are ignored (a note on stderr says so), and the token is the caller's identity. Over the API the verbs are **two-phase**, for `revoke` as well as `grant`:

- A **bare** invocation against a server **discloses only**. It prints the effective before and after, `accept-digest: sha256:<hex>` (the digest of the edited agent file) and `installed: sha256:<hex>` (the installed configuration it was computed against), and states that nothing was changed. It installs nothing and records nothing of its own (a governance refusal is still recorded). It exits `0`. A request that changes nothing says so and exits `0`.
- `--accept sha256:<digest> --if-installed sha256:<hash>`, both copied from the disclosure, **commits**: the server re-derives the edit from its installed configuration, refuses a digest that is not the one it just computed (recorded as `consent_declined`), and installs the edited configuration, so the next run executes it. `--accept` against a server requires `--if-installed`, and `--if-installed` without `--accept` is a usage error (exit `2`). Without a server target (neither `--server` nor `AGENTHOF_SERVER`), `--if-installed` is a usage error, and `--accept` is accepted only for `registry grant` (a local revoke never prompts).
- `--if-installed` is the compare-and-swap: if the installed configuration is no longer `<hash>`, the commit is refused (`412`, exit `1`) naming the current hash, and nothing is installed or recorded. Run again without `--accept` to see the change against it.

A commit needs the caller's role to grant both the editing operation (`grant` or `revoke`) and `apply`, checked against the installed roles in both phases; a caller without either is refused (`403`, exit `1`) and the refusal recorded. Exit `13` means the change **is** installed but its `grant`/`revoke` record is not on the control ledger; check the server's ledger rather than retrying. An install that could not be signed exits `1` and says an operator must run `config sign` on the server. `registry grant` and `registry revoke` read `AGENTHOF_SERVER` like `apply`/`run`/`ask`: with the variable set and no `--server`, a bare invocation targets that server. Because a bare invocation against a server only **discloses** and exits `0` without changing anything, a scripted `registry revoke … && apply …` with the variable exported no longer revokes — the `revoke` discloses, the `&&` proceeds, and `apply` installs the unedited configuration; use the two-phase `--accept`/`--if-installed` commit against the server, or unset the variable for the native local flow. With neither `--server` nor `AGENTHOF_SERVER` they edit the local working copy. A grant or revoke made against a server changes only the server's installed configuration, so a local `--config` copy is then stale: pull it before editing locally. See [`docs/lifecycle-enroll.md`](../lifecycle-enroll.md#over-serve) for the flow and its limits, including the native exec-revoke advisory (another entry still covers the command) that the API answer does not yet carry.

| Exit | Meaning |
|---|---|
| `0` | Disclosed (`grant` without `--accept`, or, with `--server`, a bare `revoke` too; nothing written), or changed and recorded, or nothing to change |
| `1` | Refused or errored: a caller no role grants the operation (`not_authorized`), a failed `--token` check (`token_verification_failed`), nothing installed to authorize against, an `--accept` digest that does not match the proposed file (`consent_declined`), or a request that fails the checks above (an unknown agent or model, a configuration that does not validate, a `grant` whose effect would narrow a grant the agent already holds, an edit that a YAML anchor or merge key (`<<`) would spread to another field or that would strand an alias, a busy lock), which prints a message and is not recorded; with `--server` also a `403` (the role lacks the editing operation or `apply`, or the installed configuration is not on record), a `412` (the installed configuration moved since the disclosure), a `409` (another writer holds the lock), and an install that could not be signed |
| `2` | Usage error: bad flags — including a flag that names the wrong direction, such as `revoke --mode read-write` — a missing agent, a `--may-spawn` value that is not `role/workflow`, or not exactly one of `--tool`, `--model`, `--embedding`, `--exec`, `--may-spawn` |
| `13` | With `--server` only: the change **is** installed but its `grant`/`revoke` record is not on the server's control ledger; check that ledger rather than retrying |

`agenthof config vouch` (local only; it appends to the control ledger beside which the snapshot is installed):

| Exit | Meaning |
|---|---|
| `0` | Vouched — the installed snapshot's bytes hash as the pointer, its roles grant `apply` to a named group, the ledger did not record it as its last install, and a `vouch` `success` event carrying the pointer's hash was recorded (then signed, when a signing key is configured; `signed: key_id …`); or **already on record** — the ledger's last install is already the pointer: printed, exit 0, nothing recorded and no signature written (idempotent) |
| `1` | A recorded `refused` (a `--token` that failed verification, or the install is in an adopted lineage: reason `config_adopted`, remedy `config adopt`), `error` (the pointer is malformed, the snapshot is gone, or its bytes do not hash as the pointer — never vouched for; the hatch names `installed/current`), or `rejected` (`no-apply-floor`: no installed role grants `apply` to a named group); or — nothing recorded — nothing is installed under the store (`nothing to vouch for`), the control ledger is torn or broken (the repair hint; repair first), or another process holds the installed-configuration lock or the ledger lock (`retry`); or the vouch event could not be appended (`vouch NOT recorded` — nothing changed, re-run); or the vouch was recorded but its signature could not be written (`signature NOT written`, the vouch stands; `config sign` is the remedy) |
| `2` | Usage error — bad flags, or `--token` given without `AGENTHOF_OIDC_ISSUER` set |

`agenthof config adopt`:

| Exit | Meaning |
|---|---|
| `0` | Adopted — the files, the control plane's signature, the pointer and an `adopted` `success` event with its three facts were written and the floor advanced; or **already adopted** (the record, the pointer and the signature all agree): printed, nothing recorded |
| `1` | A recorded `refused` or `error` (no pinned key, an unusable key, a signing key on the host, files that do not hash as the snapshot, an unsigned snapshot, a key other than the pinned one, a signature that does not verify, a foreign ledger or a stale version, a failed `--token` check, a store fault); or, nothing recorded, the server refused or could not be reached, the snapshot file is unreadable, the control ledger is not writable, the installed-configuration lock is held (`retry`), or the adoption landed but its record or the floor did not (`adopted; event NOT recorded`, `floor NOT advanced`: run it again, which advances the floor) |
| `2` | Usage error — not exactly one of `--server` and `--snapshot`, `--server` without `--server-token` or `AGENTHOF_SERVER_TOKEN`, `--token` without `AGENTHOF_OIDC_ISSUER`, or an integrity posture the root cannot honor |

`agenthof config pull`:

| Exit | Meaning |
|---|---|
| `0` | Pulled and verified — and, with `--out`, written and re-hashed |
| `1` | Any other answer (`401`, `403`, `404`, `500`, `503` — printed as `server answered <code>: <body>`, or `server rejected the token`), any transport error, a snapshot whose files do not hash as its hash, a write failure (nothing is left behind), or — locally — nothing installed (`no configuration installed under <store>; run: agenthof apply …`), a pointer the ledger does not vouch for, or a store or ledger fault (printed with its cause) |
| `2` | Usage error — no or unknown subcommand, `--server` without a token, or an existing `--out` path |

`agenthof run` (the installed-configuration refusals; the engine documents the rest):

| Exit | Meaning |
|---|---|
| `1` | A recorded refusal: `no configuration installed` (nothing is installed under `--control-log`'s root; the hint names the `apply` to run), or `configuration invalid: …` (the installed configuration fails validation — or the store itself is damaged: a malformed pointer, a missing snapshot, or a snapshot whose bytes no longer hash to the pointer — the label is generic, the text names the cause), or `configuration not on record: …` (the pointer is not the install the control ledger records last — re-aimed by hand, a dropped-in snapshot, or an install whose record never landed; the text names the last recorded install, or that there is none, and the remedy: `config vouch`, or `config adopt` on a host running an adopted configuration — this holds with or without a pinned key), or `configuration not verifiable: control ledger …` (the ledger is torn or broken — the text names the `audit repair control` to run — or cannot be read; also without a pin) or `configuration not verifiable: adopted configuration and no pinned key` (the install was adopted and `verify.pub` is absent) or, with a key pinned, `configuration not verifiable: …` (the pinned key or floor cannot be read) and the `configuration not verified: …` verdicts (`unsigned`, `unknown key`, `bad signature`, `stale`, `foreign ledger`), or the registry gate's own reasons; or — **not** recorded, no run id — another process holds the configuration lock past the timeout (`run: another agenthof process holds the installed-configuration lock; retry`) |

`agenthof audit control`:

| Exit | Meaning |
|---|---|
| `0` | Rendered the chain — including a chain that verifies clean but is tainted (a `repair` event was ever appended): the taint shows in the trailing integrity line, but only `audit verify control` turns it into a distinct exit code — and, when something is installed, a trailing `installed config:` line saying whether the pointer matches the last recorded install — the last successful `apply`, kill-switch flip, `config vouch`, or `config adopt` (informational here; see `verify control`; only the pointer is compared, the snapshot's bytes are not hashed). On a root that has sealed, one `segment k:` line per sealed segment precedes the events, and the integrity line reads `verified (N events, k sealed segments)`. A seal whose rotation did not finish prints its state line and still exits 0; `audit verify control` exits 8 for it. An event recorded over the API shows its way in beside the method — `dana@example.com (oidc, via api)` |
| `1` | No control log at that path yet, another open/IO failure, or a torn/broken chain — a torn or broken chain still renders whatever valid prefix was recovered, with the failure named in the trailing integrity line; or a segment-set fault (named in the integrity line; a missing active beside a manifest prints the fault, never `nothing recorded yet`) |
| `2` | Usage error |

`agenthof audit verify control` computes every verdict, prints every line,
then exits by precedence **1, 6, 9, 3, 4, 5, 7, 10, 8**:

| Exit | Meaning |
|---|---|
| `1` | No control log at that path yet, another open/IO failure, a torn/broken chain, or a segment-set fault (a torn or broken sealed segment, a boundary that does not chain, a missing or unexpected segment file, a manifest that disagrees with the files, a seal record that is not its segment's last), each named with its seq and remedy — checked first and alone; no anchor and no protected copy is examined |
| `6` | **Anchor mismatch** — a definitive content disagreement for at least one anchor the chain records: the chain no longer reproduces the recorded head at the recorded position (a rewritten root); or, under the trusted log key, the stored entry names another hash, its leaf hash is not the recorded entry, the inclusion proof fails, the checkpoint names another tree or its signature is invalid; or the log serves a different body for the recorded entry. Every anchor is still listed |
| `9` | **Protected copy mismatch** — a definitive disagreement between the local set and the sink for at least one sealed segment: the key the seal record names holds no version (`MISSING`); the oldest version at that key does not hold the local segment's bytes (`LOCAL MISMATCH` — the seal wrote the oldest, so a later matching version is not the copy; the local file was altered); the version holds the bytes but is locked less strongly or less long than the seal recorded (`UNDER-LOCKED`: `GOVERNANCE`, unlocked, or a compliance lock ending before the recorded date, while that date has not passed); or the sink holds an object under this ledger's prefix that no local segment accounts for — an ordinal past the last local segment, a local segment with no sink block at that ordinal, or one whose oldest version does not match — which is the local set having lost or replaced what the sink still holds. Every copy is still listed, with `agenthof audit restore control --segment N` as the remedy where one applies |
| `3` | Tainted — a `repair` event has ever been appended |
| `4` | `--expect-head` did not hold (either form) |
| `5` | The installed pointer (`installed/current` beside the log) does not name the last recorded install (the last successful `apply`, kill-switch flip, `config vouch`, or `config adopt`) — an install whose event was never appended or whose record was lost (`config vouch` is the remedy, or `config adopt` on a host running an adopted configuration) — or the pointer itself is damaged (unreadable or malformed). Only the pointer is read, never the snapshot directory, so a matching pointer whose snapshot bytes were deleted is still exit 0 |
| `7` | **Anchor unverifiable** — no verdict could be reached for at least one anchor and none mismatched: the log unreachable, slow, redirecting, or answering anything but the entry; a log key the verifier does not hold (the proof's signer is not the pinned key, or the served key is not the one recorded at anchor time); no key at all (`--offline` without a pin); `anchor.pub`/`--anchor-key` missing, malformed or not ECDSA P-256; a proof format or backend kind this build does not read. Never tamper detected: retry, or pin a key, as the line says |
| `10` | **Protected copy unverifiable** — no verdict could be reached for at least one protected copy, or for the listing of this ledger's prefix, and none was definitive: the sink unreachable, slow, redirecting, refusing (`status 403 … from <host> (<operation>)`) or answering anything but the object, its versions or its retention, or answering an incomplete one (a listing and an object that disagree on size, a retention document with a date but no mode); an object sealed while the verification ran (the ledger is re-read under its lock before any object past the verified set can count — `sealed during this verification; re-run`); no sink credential configured (a `sink: local` posture while seal records carry sink blocks); the posture (`integrity.yaml` beside the ledger, or the `--integrity` file) missing, unreadable, not parsing or not validating; a sink kind this build does not read; or a seal record naming a sink other than the one the posture names (pass the posture that names it). Never tamper detected, and never exit 2: a reader never exits 2 on root state |
| `8` | **Rotation not completed** — a seal was recorded but its rotation did not finish (the manifest update or the swap into the fresh active is still owed). Every control writer refuses until `agenthof audit seal` completes it. Not an integrity verdict: the chain is intact, and it is last in precedence (**1, 6, 9, 3, 4, 5, 7, 10, 8**), so every other verdict outranks it. A protected copy the sink already holds for the segment whose rotation did not complete is reported as pending, not as unaccounted for |
| `0` | None of the above. On a root that has sealed, one `segment k:` line per sealed segment and an `active:` line print, then the protected-copy block, before the pointer and anchor lines |
| `2` | Usage, including an `--expect-head` outside its grammar |

The anchor lines print together after every anchor is checked, so against an
unreachable log the command is silent for up to `--anchor-timeout` per anchor
before printing — the whole run is bounded by anchors × calls × timeout. `--anchor-timeout` bounds each anchor's log call (default 30s); a non-positive value (`0` or negative) uses that default — to skip the log entirely, pass `--offline`.

On a root that has sealed, the protected-copy block follows the segment
lines. For each sealed segment whose seal record carries a sink block it
prints `  protected copy: s3-object-lock <url> key=<key>` and, beneath it,
the verdict: `verified — oldest version <id> compliance until <date> (bytes
match)` (with `; N later versions differ: written over, the protected copy
stands` when something was written over it — the oldest version is the copy,
by construction), `MISSING`, `LOCAL MISMATCH`, `UNDER-LOCKED` (exit 9) or
`unverifiable — <cause>` (exit 10); `expiring — verified; retention ends in N
days` (within 30 days) and `unlocked — verified; the retention period ended
<date>` are information, as is `key has a delete marker; the locked versions
stand`. A segment sealed before the root declared `sink: worm` prints
`protected copy: none (sealed before sink: worm)`. The sink's side is then
listed: every object under this ledger's prefix must be the copy of a local
segment that carries a sink block; `sink: key <key> is not accounted for by
this ledger's local segments — segment N missing or replaced locally` is
exit 9. The summary reads `protected copies: N (a verified, b missing, c
mismatch, d under-locked, e unverifiable); sink holds H objects for this
ledger, A accounted for` — or `sink not listed — <cause>` when the listing
could not be done (exit 10); on a sealed root with no `sink: worm` posture and
no sink block on record it reads `protected copies: none (if this root is
meant to keep protected copies — integrity.yaml sink: worm — run audit seal)`.
A never-sealed root prints no block and reads no posture.

The sink pass is the one place a reader consults the integrity posture,
because the sink needs what the chain cannot carry: a read credential, and
an address that does not come from the root being verified (a re-forged root
can drop every sink block). It reads `sink_backend` from `integrity.yaml`
beside the ledger by default, and the summary then ends
`(sink address taken from the root being verified — not independent; pass --integrity)`;
`--integrity <path>` names a copy of the posture held off the box instead,
and the suffix disappears — the same independence `--anchor-key` gives the
anchor pass. Each segment's address still comes from its own seal
record; the posture's address must name the same sink, or the copy is
unverifiable. The credential is used for reads only. `--sink-timeout` bounds
each call to the sink (default 60s). `--offline` skips the pass entirely —
it is network by nature — and prints `protected copies: not checked (--offline)`;
the exit code is unaffected.

`agenthof audit anchor` (the control-ledger form; with `--run` or `--pending`
see [Anchoring a run's receipt](#anchoring-a-runs-receipt)):

| Exit | Meaning |
|---|---|
| `0` | Anchored and recorded: an `anchor` `success` event carrying the covered head (`seq`, `hash`), the log (`backend`), the entry (`ref`), the log's inclusion proof and signed checkpoint (`proof`) and the log key's id (`backend_key_id`). Prints `anchored: seq=K sha256=H` (ship this line and the `entry:` reference off the box — they are the inputs to `audit verify control --expect-head K:H` and to anyone checking the log), the log, entry, key mode (`pinned` / `as served`), and the log's own index and integration time *as reported by the log* — Agenthof does not verify time |
| `1` | A recorded `refused` (no role grants `anchor`; a failed token; nothing installed; a pointer the ledger does not vouch for — none of these contacts the log) or `error` (reason `anchor_failed`: the log answered anything but created — `status N from <host>` — could not be reached, returned a proof that does not verify or over the size cap, presented a key other than the pinned one, or the credential could not be resolved — the event records what it tried to cover; the ledger is otherwise untouched); or, unrecorded: the root's posture is `anchor: none` or absent (`no anchor configured …`), the ledger is busy or damaged, the ledger is empty, or the entry was created but the record could not be appended (`anchored at <ref> but NOT recorded` — harmless; the next run records a new one) |
| `2` | Usage; `--token` without `AGENTHOF_OIDC_ISSUER`; an `integrity.yaml` that cannot be read or does not validate; an `anchor.pub` that is not an ECDSA P-256 public key |

`--as`/`--groups` are self-asserted (DEV ONLY), as everywhere; a production
cron presents `--token` or `AGENTHOF_TOKEN`. `--timeout` (default `30s`)
bounds the whole exchange with the log.

The record's `ref`, `backend`, `backend_kind` and `backend_key_id` are
bounded at 256, 2048, 64 and 128 bytes (and `proof` at 8192); a larger value
is refused before the ledger is opened. Nothing an honest log produces comes
near these.

`agenthof audit seal`:

| Exit | Meaning |
|---|---|
| `0` | Sealed and recorded: a `seal` `success` event is the last record of the closed segment, the segment is linked under its name, the manifest is updated, and a fresh active is in place. Prints `sealed: segment N seq=A..B sha256=<file> (<name>)` and `control head: seq=B sha256=<head>`. On a `sink: worm` root the seal also wrote the sealed segment's exact bytes to the sink and read its lock back before the rotation completed: a `protected: <kind> <url> key=<key> version=<id> <mode> until <date>` line precedes `sealed:`, naming the version the sink confirmed and the lock as the sink reports it (never shorter than the seal record's date, often longer). Or completed an interrupted seal, printing `completed rotation of segment N` first — a completion that found the protected copy already confirmed at the key writes nothing again and marks its `protected:` line `(already confirmed)`. Or, with `--if-larger-than`, the active is not larger than the threshold: printed, nothing recorded, nothing changed |
| `1` | A recorded `refused` (no role grants `seal`; a token that failed verification; nothing installed; a pointer the ledger does not vouch for) or `error` (the installed pointer cannot be honored — malformed, snapshot gone, or bytes that do not hash as the pointer, with the hatch naming `installed/current` — or the installed-configuration lock cannot be taken for an IO reason); or, not recorded: the ledger is busy, torn or broken (the repair hint for a torn active; a sealed-segment, boundary, missing-segment or manifest fault names its own remedy), the active segment is empty (`nothing to seal`), the filesystem has no hard links (`nothing sealed`, judged before anything is recorded), the control ledger's genesis carries no `log_id` — a root written before ledgers carried one — which cannot be sealed and remains a single file (refused before anything is linked or recorded; the root stays writable), or — on a `sink: worm` root — the sink's preflight refused (after authorization, before anything is linked or recorded: the credential does not resolve, the bucket does not answer or `does not have Object Lock enabled`, or the seal's own key already holds a version — `key <key> is occupied by a version, and a fresh seal's key must be empty` — which is either a segment this ledger sealed before that the local set no longer lists, the remedy being `audit verify control` and then `audit restore control --rebuild --log-id <id>` to put the sealed set back, or a foreign object at the key; a compliance-locked version cannot be removed either way); a seal that was recorded but whose protected copy was not confirmed — the cause, then `sealed; protected copy NOT confirmed — rotation NOT completed; re-run: agenthof audit seal` — the sink call failed; the copy was `written but NOT confirmed` because the credential cannot read it back (`grant s3:GetObjectRetention, s3:GetObject and s3:ListBucketVersions, then re-run`), or because another writer landed a version at the key first (`the key was written concurrently`); on a re-run, `already at the key but NOT confirmed` for the same read-back causes; or the sink answered `without a version id` (versioning is off, so nothing was locked) — nothing is lost, the rotation is owed (`audit verify control` exit 8, every control writer refuses meanwhile), and the next `audit seal` completes it, confirming the copy already at the key without writing again — except a key `occupied by a version that is not this segment`, which the seal never writes on top of: an unlocked foreign version a credential with delete may remove before the re-run; a compliance-locked one blocks the key until its retention ends; a seal that was recorded but whose manifest update or swap did not finish (`sealed; rotation NOT completed — re-run: agenthof audit seal`; nothing is lost, and the next run completes it), or a refused completion of an interrupted seal (printed, not recorded) |
| `2` | Usage: bad flags; `--if-larger-than` or `--sink-timeout` outside its grammar; `--token` without `AGENTHOF_OIDC_ISSUER`; an `integrity.yaml` that cannot be read or does not validate; a sink this build cannot construct (judged before any network and before authorization; nothing recorded) |

`agenthof audit repair control`:

| Exit | Meaning |
|---|---|
| `0` | A torn tail was repaired: the damaged bytes were moved to a `<log>.torn-<timestamp>` fragment, the live log truncated to its last valid record, and a `repair` event appended — the ledger is now tainted; or records were appended after a successful seal in the active (a writer older than this root's seals): they were moved to the fragment, the rotation completed, and the `repair` event appended as the new active's first record (`rotation of segment K completed`) — tainted all the same |
| `1` | No control log at that path; the ledger is not torn (already clean, or broken at a well-formed record mid-file — only a torn tail is repairable this way); `--token` failed verification; no role grants `repair` to the invoker, the installed pointer cannot be read or its snapshot's bytes do not hash as the pointer (repair verifies the bytes but, by design, does not ask the ledger it is repairing to vouch for the pointer), or — nothing installed — `--config` cannot be read (all printed, never recorded); or another IO error. A fault in a sealed segment is never repaired in place (its own text names the remedy, such as restoring it from a copy); an active that does not chain from the last sealed head names its cause; a sealed, not-yet-rotated active is completed by `agenthof audit seal`, not repaired, and a repair interrupted after its truncate leaves that same state; records after a seal in a ledger whose genesis carries no `log_id` are not moved aside, since the rotation that would follow cannot complete (`cannot be sealed and remains a single file`; nothing is truncated). None of these write a control event, since the ledger being repaired may itself be the file in question |
| `2` | Usage error |

`agenthof audit restore control`:

| Exit | Meaning |
|---|---|
| `0` | A sealed segment the manifest lists — missing, torn, broken, not chaining from the segment before it, or disagreeing with its manifest entry — was put back from the protected copy at the key its seal record names. The versions at the key are read oldest first and the one selected is the one the chain proves: its records chain from the previous segment's head (the genesis for segment 1), its last line is a successful seal that recomputes, and the next segment's first record chains from it — never the manifest's figure. The bytes found under the segment's name are kept beside the ledger as `<log>.replaced-NNNNNN-<timestamp>` (never deleted: the evidence of what was there), the set is read again and verifies clean, and a `restore` `success` event is appended per segment restored. Prints `restored: segment N from <kind> <url> version=<id> sha256=<file> (<replaced name>)` — `(nothing was there)` when the file was missing — then the head line; beneath it, when it applies: the selected version is not the oldest at the key (`audit verify control` will report `LOCAL MISMATCH` until the sink is examined), or it was restored from an `UNLOCKED` version (the sink's lock is not what the posture claims). A restore taints nothing: nothing is truncated, and every byte written is one the chain already commits to. With `--rebuild --log-id <id>`: every sealed segment the sink holds for the ledger was fetched (the oldest version at each key) and the whole chain verified before anything was written; segments absent or differing locally were written (a differing file kept as `<log>.replaced-NNNNNN-<timestamp>`), the manifest recomputed and rewritten when it differed (the old one kept as `<log>.replaced-segments-<timestamp>`), an empty active created when none existed, the set read clean, and one `restore` `success` event appended saying what was verified, written and replaced — appended even when nothing needed writing, since a set verified against the sink is a visible act. Prints `segment N: UNDER-LOCKED in the sink` for any copy whose lock is not `COMPLIANCE` to at least the date its seal record names (reported, never refused: the bytes are still the chain's); a line for a key above the last rebuilt segment that holds only a delete marker (every version at it was removed; nothing is rebuilt from it) and for each local segment beyond the rebuilt set — kept as a trailing entry when it verifies from the rebuilt head, else dropped from the manifest with the file left in place; then `rebuilt: segments 1–N from <kind> <url> (W written, R replaced)` with the names of the files kept, then the head line |
| `1` | Refused or nothing done, never recorded: no role grants `repair` to the invoker (restore runs under the `repair` grant, authorized against the installed snapshot's byte-verified roles — or `--config`'s while nothing is installed — without consulting the ledger it is about to restore, exactly as repair is; the caller learns nothing of the root); `--token` failed verification; the installed pointer cannot be read or its bytes do not hash as the pointer; no sink configured (`sink: local`, or no `integrity.yaml` — a protected copy exists only under `sink: worm`); the set is clean (`nothing to restore`; a sink holding more than the root is `--rebuild`'s question); `--segment` names an ordinal that is not at fault (the text names the one that is); a fault restore does not answer — a fault in the active (repair's remedy, or its own), a sealed segment a record was appended to, a sealed, not-yet-rotated active (`audit seal` completes it; refused before anything is written, whichever segment is at fault), a missing or unusable manifest or a missing active beside history (`--rebuild --log-id <id>`); no version at the key chains (`the protected copy is missing`; nothing written); a copy chains but what follows it locally does not continue it (either the copy is not the seal's own or the local file after it was replaced — `--rebuild` decides from the sink's whole chain; nothing written); a sink call failed, the selected version's lock included (its cause; nothing written); another process holds the installed-configuration lock or the ledger lock; or the set does not read clean after a write — the segments written are printed, the bytes left in place (they are the chain's), and the fault printed with `NOT recorded`: in particular a manifest entry whose `sha256` disagrees with the restored bytes (the entry is the wrong one; rewrite it from `audit verify control`'s segment lines, then re-run to record the restore). With `--rebuild`: `--log-id` names a ledger that is not the one a local genesis or manifest names (a rebuild reconstructs one ledger); a sealed, not-yet-rotated active (`audit seal` completes it; a rebuild never completes a rotation); a key under the ledger's prefix that is not a sealed segment's; a key with no version in the sink (`segment N is missing from the bucket — a chain with a hole cannot be reconstructed`; nothing written); the oldest version at a key that is not the next link of the chain — not a sealed segment of this ledger, not chaining from the segment before it, a seal that does not recompute or names another key (`cannot rebuild: segment N: …`; the whole rebuild refused, nothing written); a sink call failed, a copy's lock included (its cause; nothing written); or the set rebuilt but not read clean, so nothing recorded — above all a present active that no longer chains from the last sealed segment's head (`rebuilt N sealed segments; NOT recorded — the active does not chain from segment N's head`, with the remedy: move the active aside, create an empty one, re-run `--rebuild` to record) |
| `2` | Usage: bad flags; `--segment` not a positive integer; `--rebuild` without `--log-id`, with one that is not 32 lowercase hex characters, or combined with `--segment`; `--token` without `AGENTHOF_OIDC_ISSUER`; an `integrity.yaml` — or the `--integrity` copy, absent or unreadable — that cannot be read or does not validate; a sink this build cannot construct |

`agenthof gateway provision`:

| Exit | Meaning |
|---|---|
| `0` | Every installed role that owns workflows has a valid provider key (minted now, or already valid), and a `success` event carrying the installed hash was recorded |
| `1` | A recorded `refused` (no role grants `provision` to the invoker; the installed pointer is not the install the ledger records last — `not_on_record`, carrying the installed hash; nothing installed; a token that failed verification) or `error` (the installed pointer cannot be honored — malformed, snapshot gone, or bytes that do not hash as the pointer; the first role whose key could not be minted — earlier keys persist); or the control ledger is torn or broken (the repair hint, nothing recorded); or another process holds the installed-configuration lock or the ledger lock (`another agenthof process holds the installed-configuration lock; retry`, nothing recorded); or keys were minted but the event could not be appended — `provision ran; event NOT recorded` |
| `2` | Usage error — bad flags (including the retired `--config`), `LITELLM_MASTER_KEY` unset, or `--token` without `AGENTHOF_OIDC_ISSUER` |

`agenthof runs prune`:

| Exit | Meaning |
|---|---|
| `0` | The sweep ran and a `success` event was recorded whose `detail` is the printed `pruned N run(s) and M artifact(s) older than …` line |
| `1` | A recorded `refused` (no role grants `prune`; the installed pointer is not the install the ledger records last — `not_on_record`; nothing installed; a token that failed verification) — nothing deleted; or a recorded `error` (the installed pointer cannot be honored — malformed, snapshot gone, or bytes that do not hash as the pointer — or the run directory or the control log could not be read — nothing deleted; or the artifact store failed after the runs were removed — the `detail` says how many); or a torn or broken control ledger (the repair hint, nothing recorded); or another process holds the installed-configuration lock or the ledger lock (nothing recorded); or the sweep ran but the event could not be appended — `runs pruned; event NOT recorded` |
| `2` | Usage error — bad flags, `--older-than` missing, not a duration, non-positive, or a day count out of range, or `--token` without `AGENTHOF_OIDC_ISSUER`; checked before identity and before the ledger is touched |

`agenthof investigate`:

| Exit | Meaning |
|---|---|
| `0` | Every source (each run log under `--log-dir`, plus `--control-log`) verified clean, or nothing was recorded at all (no logs found) |
| `1` | Any source is torn or broken, or an open/IO error was hit reading a source that does exist |
| `3` | Tainted only — the control log carries a `repair` record and every source is otherwise clean (no source torn or broken) |
| `2` | Usage error — a bad flag, or a `--since`/`--until` value that isn't a duration or an RFC3339 timestamp |

`--json` never changes this exit code — it only changes the rendering — and
the JSON envelope's `integrity.ok` always equals `(exit == 0)`.

An anchor's verdict is shown on its event and never changes the exit code or `integrity.ok`;
`audit verify control` is the gate (exits 6 and 7).
`integrity.ok` is about the chains this reader verified from their bytes; it
stays `true` on a root whose anchors prove a rewrite. Read the `anchors:`
trailer, or select `.events[].anchor.verdict`, for that.

### Anchoring a run's receipt

`audit anchor` with no run flag pins the control ledger's head (above). With
`--run` or `--pending` it pins a **finished run's** receipt the same way,
into the same transparency log, and puts the proof beside the run. It is off
unless the control root's `integrity.yaml` says `anchor_runs: on-demand`
(which requires `anchor: tlog` and the same `anchor_backend`); under `none`,
absent, or no `integrity.yaml` at all, both forms print `audit anchor: run
anchoring is not configured in <path> (anchor_runs: none); set anchor_runs:
on-demand to anchor runs`, contact nothing and exit 1, recording nothing. A
build older than this one refuses an `integrity.yaml` that names
`anchor_runs`, like any key it does not know. `agenthof run` neither reads the
key nor waits on any of this, and `serve` never anchors.

```
agenthof audit anchor --run <run-id> [--log-dir .agenthof/runs] [--control-log <path>] [--token <jwt>] [--timeout 30s]
agenthof audit anchor --pending      [--log-dir .agenthof/runs] [--control-log <path>] [--token <jwt>] [--timeout 30s] [--limit 50]
```

**The command is the trigger; cron is the cadence.** Nothing anchors a run
until someone runs one of these. `--run` anchors the one run you name;
`--pending` anchors every run under `--log-dir` that has no `<run-id>.anchor`
yet. A production cron presents `--token` (or `AGENTHOF_TOKEN`); `--as` and
`--groups` are self-asserted and for development only, as everywhere. The
caller needs the same `anchor` grant the control form needs — there is no new
operation — and is the invoker on the record.

What `--run <run-id>` does, in order: the run id must be `r-` followed by 16
lowercase hex (anything else exits 1 before a file is touched); the caller is
authenticated and authorized; the run's ledger is read — never written — and
must be a whole chain that ends at its final event (`workflow_finished`, or
`run_refused` for a refused run); its final head (the event count and the
SHA-256 of the last record) is submitted to the log; the log's answer is
verified before anything is recorded; the proof is written beside the run as
`<run-id>.anchor` (written atomically — a crash leaves the old file or none,
never half of one); and one `anchor` record naming the run is appended to the
control ledger, with no proof on it (the proof is in the `.anchor` file). Only
the SHA-256 and a one-time public key leave the machine — never an event, a
prompt, an artifact or an identity. It prints what to ship off the box:

```
anchored run r-<16 hex>: events=<N> sha256=<64 hex>
  log: <url>  entry: <80 hex>  log key: <64 hex> (pinned|as served)
  index: <n>  integrated: <time>  (as reported by the log)
control head: seq=<K> sha256=<64 hex>
```

`--run` on a run that is already anchored **re-pins** it: a second entry in
the log, a second line in the `.anchor` file, a second control record — a
deliberate act. `--pending` never does: a run that already has a `.anchor`
file is skipped without being opened, so each run is filed once and log
traffic follows the rate at which runs finish, not the rate at which the cron
fires; an empty pass reads the directory and makes no request and no record.
Every run ledger under `--log-dir` is a candidate in name order, child runs
and refused-only runs included; the control log and non-ledger files are
skipped. A candidate that cannot be anchored (no final event, torn or broken,
gone since the scan) is reported, counted as skipped, and does not use up
`--limit`; `--limit` (default 50, must be positive) bounds the **submissions**
in one pass, and `--timeout` (default 30s) bounds each submission. `--pending`
prints a line per run it files, then a summary and the control head:

```
anchored run r-<16 hex>: events=<N> sha256=<64 hex>
  log: …
pending: <A> anchored, <S> skipped (not anchorable), <R> remaining
control head: seq=<K> sha256=<64 hex>
```

Both forms take a host-level lock, `<log-dir>/.anchor.lock`, for the whole
pass, so two passes (or a pass and a `--run`) never file the same run twice: the
second prints `audit anchor: another agenthof process is anchoring runs under
<log-dir>; retry`, exits 1 and records nothing. Choose a cron interval longer
than a typical pass, so ticks do not spend themselves exiting busy.

`agenthof audit anchor --run` and `--pending`:

| Exit | Meaning |
|---|---|
| `0` | `--run`: anchored — the proof is beside the run and a run-scoped `anchor` `success` record is on the control ledger. `--pending`: every submission attempted landed — including a pass that found nothing to do (`pending: 0 anchored, 0 skipped (not anchorable), 0 remaining`) and a pass that stopped at `--limit` with runs `remaining` (the next pass continues; a backlog never turns a cron red) |
| `1` | Not recorded: run anchoring not configured (above); the lock is held by another pass; `--run` names something that is not a run id, a run that is not there (`no run <id> under <log-dir>`), a ledger that is torn or broken (a run ledger has no repair — not anchorable), or one with no final event (still running, or its tail was lost — not anchorable); the control ledger is busy, damaged or mid-rotation. Recorded: a `refused` (no role grants `anchor`; a failed token) — which names no run, because a refusal tried nothing, and for `--pending` is one record for the whole pass and scans nothing — or an `error` (reason `anchor_failed`: the log did not answer, answered anything but created, returned a proof that does not verify, or presented a key other than the pinned one) naming the run it tried to cover, with no `.anchor` file written. `--pending` exits 1 when any submission failed. A log that does not answer stops the pass after that one attempt — one error record, not one per run — and leaves the rest for the next pass; a log that refuses one head (a rate limit, a rejection) costs that run an error and the pass goes on. Also: the log took the entry but the proof could not be written beside the run (`anchored at <ref> but the run's proof could NOT be written beside it`, recorded as an `error` with reason `io_error`, naming the log entry that now exists; a `--pending` pass stops there too, as the log directory would fail the same way for every run); or the proof was written but the control record could not be appended (`anchored run <id> and its proof is beside the receipt, but the control ledger did NOT record it`) |
| `2` | Usage: `--run` with `--pending`, a non-positive `--limit`, `--token` without `AGENTHOF_OIDC_ISSUER`, an `integrity.yaml` that cannot be read or does not validate, an `anchor.pub` that is not an ECDSA P-256 public key, or an `AGENTHOF_LOG_LEVEL` / `AGENTHOF_LOG_FORMAT` that is not a recognised value (`debug`, `info`, `warn`, `error` / `text`, `json`) — the run forms read these two variables for their stderr warnings, which the plain control `audit anchor` does not |

When the posture names a well-known public log, or no `anchor.pub` sits beside
the control ledger, the command logs one warning each to stderr (never to
stdout, which stays the lines above): that every anchored run becomes one
public, permanent entry, and that anchored receipts read `unverifiable` from
`audit <run-id>` until the log's key is pinned.

**The receipt is two files.** A run's receipt is `<run-id>.jsonl` **and**
`<run-id>.anchor`, beside each other under `--log-dir`. Ship them together.
A `.jsonl` without its `.anchor` reads `not anchored` — which is also what a
run that was never anchored reads, and what a run whose `.anchor` was removed
reads. The `.anchor` file is JSON Lines, one line per filing, each carrying the
run id, the anchored head (`seq` is the final event's position), the log, the
entry, the stored proof and the log key's id, and `anchored_by` — the
invoker's subject, issuer and method, and nothing more. `runs prune` removes a
run's `.anchor` with its ledger and cleans up one whose ledger is gone.

**Reading it back.** `audit verify <run-id>` and `audit <run-id>` print one
`ledger anchor:` line per `.anchor` record (and a summary when there are
several) — one of five states, never worded stronger than the evidence:

```
ledger anchor: not anchored
ledger anchor: anchored — verified under the log key as served (not independent; pin the log key in anchor.pub or --anchor-key to verify independently)
ledger anchor: independently verified (log key pinned; events <N> <hash> → <log> entry <ref>)
ledger anchor: MISMATCH — <cause>
ledger anchor: unverifiable — <cause>
```

Neither command reads `integrity.yaml`: they judge the `.anchor` file beside
the ledger, under the pin — `anchor.pub` beside `--control-log`, or
`--anchor-key`. `audit verify <run-id>` verifies the stored proof offline
and also asks the log whether the entry is still there (`--offline` skips
that, prints `offline: presence not checked` and needs a pinned key;
`--anchor-timeout`, default 30s, bounds each such call); with no pin it fetches the key the log serves
and says plainly that the result is not independent. `audit <run-id>` is
**offline under the pin, always**: it never asks the log, so on an anchored
run with no pin it reads `unverifiable — no key to verify under (unpinned,
offline)` and exits 7, naming the two fixes. A child run's `.anchor` is judged
the same way and reported on its `subtree:` line; exit 6 or 7 is the worst in
the tree. Exits are in the table above (`1, 6, 11, 12, 4, 7, 0`).

**What this does and does not establish.**

- **Independence has a condition.** A verifier that takes the log's key from
  the log, and the log's address from the receipt it is checking, is checking
  the writer's story against a witness the writer named. A run's anchor is
  tamper-evident and independently verifiable only when the verifier pins the
  log's key itself — from the log's own trust root or out of band — with
  `anchor.pub` or `--anchor-key`, ideally on a machine the operator does not
  control, with the `events=N sha256=H` line kept off the box as
  `--expect-head N:H`. The output names its mode every time.
- **A self-run log is only as independent as its trust domain.** A log the
  same party runs beside the ledger can be rewritten by whoever can rewrite
  both.
- **The window is the operator's.** A run reads `not anchored` from its end
  until someone files it; a reader cannot tell that from a run that was never
  meant to be anchored. A cron shortens the window to its interval and never
  closes it, and no cadence makes a rewrite *before* the filing detectable. A
  run that never reached its final event is never anchored.
- **What the anchor covers.** One anchor covers the run's whole recorded
  chain. It prevents nothing — the file can still be rewritten; what changes
  is that the rewrite is provable to whoever holds the reference — and the
  log's time is as the log reports it.
- **The proof's presence is not protected.** A truncated or re-forged ledger
  under a real proof is a `MISMATCH`; a deleted `.anchor` reads `not
  anchored`.
- **Only a fingerprint leaves the machine, but each anchored run is one
  public entry.** On a public log, anchoring every run publishes the
  existence, timing and rate of every run as permanent public metadata —
  refused runs included, since a sweep files them too. The operator chooses
  which runs and when, and may point `anchor_backend.url` at a log of their
  own, which buys confidentiality and independence only across a trust domain.
- **Unreachable, rotated or absent keys are `unverifiable`, never
  tampering.** Exit 7 with the fix on the line. A `--pending` pass is bounded
  by `--limit`; if the log persistently rejects every head — a pinned key that
  does not match the log's, an authorization failure — each attempted run
  records its own `anchor` `error` and the pass exits 1, so the fault announces
  itself on every tick.

### Anchors in the timeline

Every control `anchor` record in the text timeline carries its facts as tags
after `outcome=` and `reason=`: `anchor=<seq>:<hash>` (the covered head,
printed whole — the value on the `anchored: seq=K sha256=H` line you shipped
off the box), `backend=`, `ref=`, and — on a success record — `verdict=`
and, unless verified, `cause=` last. A failed attempt shows `anchor=` and
`backend=` only: it claimed nothing. A success record the ledger carries
without a payload shows `verdict=mismatch cause=anchor record without
coverage` and nothing else.

The verdict is one of `verified`, `mismatch` or `unverifiable`, reached
**offline** from the proof stored on the record under the key you pin
(`anchor.pub` beside the control ledger, or `--anchor-key`), by the same
code `audit verify control` runs. `verified`: the chain still reproduces the
recorded head and the proof verifies under the pinned key. `mismatch`: a
definitive disagreement — the chain no longer reproduces the recorded head
(a rewritten root), or the stored proof does not stand behind it.
`unverifiable`: no verdict could be reached — no key pinned, a key other than
the one that signed, a proof format this build does not read, or a torn, broken
or unreadable control ledger — never tampering; the `cause` names the fix.
Whether the entry is still in the log today is `audit verify control`'s
question (without `--offline`), not this view's: `investigate` makes no
request and never reads `integrity.yaml`. Without a pin every
transparency-log anchor the chain still reproduces is `unverifiable`: a reader
that took the key from the log it is verifying would not be independent.

Whenever the view carries at least one verdict, one more line follows the
integrity line — the gate's own summary phrase:

```
integrity: OK
anchors: N (a verified, b mismatch, c unverifiable)
```

counted over the events shown. A view whose filter drops the control events
(`--run`, `--outcome succeeded`, a `--since` after the last anchor) shows no
anchor lines and no trailer: it states nothing about anchors because it shows
none. A torn or broken control source prints the trailer too — its anchors
are counted `unverifiable` under an integrity line that already names the
damage.

The `integrity` verdict's `broken` covers a set fault too: a boundary that does not chain, a missing or unexpected segment, a manifest disagreement, or a damaged sealed segment. A torn active is `torn`. A root with no control ledger at all lists no control source.

### The `investigate/1` JSON contract

`--json` renders this envelope instead of the text timeline:

```jsonc
{
  "v": "investigate/1",
  "query": {
    // only the filters that were actually set, e.g.:
    "since": "2026-09-20T00:00:00Z",
    "outcome": "refused"
  },
  "sources": [
    { "path": ".agenthof/runs/r-a1b2c3.jsonl", "kind": "run", "integrity": "verified", "count": 6 },
    { "path": ".agenthof/control.jsonl", "kind": "control", "integrity": "verified", "count": 3 }
  ],
  "events": [
    {
      "time": "2026-09-20T18:04:11Z",
      "source": "run",
      "run_id": "r-a1b2c3",
      "kind": "run_refused",
      "invoker": { "subject": "dana@example.com", "issuer": "asserted", "method": "asserted" },
      "role": "software-engineer",
      "workflow": "fix-bug",
      "outcome": "refused",
      "reason": "configuration invalid: ..."
    },
    {
      "time": "2026-09-20T18:10:00Z",
      "source": "control",
      "kind": "anchor",
      "invoker": { "subject": "CgZhbmNob3I", "email": "anchor-cron@example.com", "issuer": "https://issuer.example", "method": "oidc" },
      "outcome": "success",
      "seq": 3,
      "anchor": {
        "seq": 2,
        "hash": "9f1c…64 hex…",
        "kind": "tlog",
        "backend_kind": "transparency-log",
        "backend": "https://rekor.sigstore.dev",
        "ref": "24296fb2…80 hex…",
        "backend_key_id": "c0d23d6a…64 hex…",
        "verdict": "verified"
      }
    }
  ],
  "integrity": { "ok": true, "issues": [] }
}
```

Field notes:

- `v` is the contract's version string, `"investigate/1"`. The contract is
  **additive**: future fields may appear, existing ones will not change
  meaning or be repurposed.
- `query` echoes back only the filters you actually passed (`since`, `until`,
  `invoker`, `agent`, `outcome`, `run`, `config_hash`); an unset filter is
  omitted, not rendered as an empty string.
- `sources[]` lists every source `investigate` read: `path`, `kind`
  (`"run"` or `"control"`), `integrity` (`"verified"`, `"torn"`, `"broken"`,
  `"tainted"`, or `"error"` for an open/IO failure), and `count` — the
  number of valid-prefix records parsed from it, before any filter is
  applied.
- `events[]` is the merged, filtered timeline, time-ordered (ties broken by
  source, then run id, then in-source position — the line index within a run
  log, or `seq` within the control log — so 8 steps recorded in the same
  second still come out in a stable order). Each event carries whichever of
  `run_id`, `role`, `workflow`, `agent`, `outcome`, `reason`, `config_hash`,
  `artifact_sha`, `seq`, `parent_run_id`, or `depth` applies to it (all
  `omitempty`; `parent_run_id` and `depth` place a spawned child run in its
  delegation tree, and a root run has neither); `invoker` is
  always present, with `subject`, `issuer`, `method`, `email` (the verified
  email of an OIDC invoker, omitted otherwise), and — for a control
  event recorded with `--as` — `asserted_as`. All timestamps are RFC3339
  UTC. There is **no `witness` field** — it is deliberately left out of this
  contract.
- `anchor` is present on every control `anchor` attempt that recorded what it
  tried, and on every success `anchor` record. Its fields, all `omitempty`:
  `seq` and `hash` (the covered head), `kind` (`tlog`; `signed` is reserved),
  `backend_kind` (the proof format, promised on a success record),
  `backend`, `ref` (absent on a failed attempt), `backend_key_id`, and — on
  a success record only — `verdict`, one of `verified`, `mismatch` or
  `unverifiable`, with `cause` when not verified. A success record without a
  payload carries `verdict` and `cause` only. `proof` is never in the document.
  The verdict is reached offline from the stored proof under the
  key you pin; whether the entry is still in the log is `audit verify
  control`'s question. `cause` is operator-facing prose with the same caveat
  as `integrity.issues[]`: key off `verdict`, never parse `cause`. There is
  no anchor summary at the envelope or source level.
- `integrity.ok` mirrors the exit code exactly: `true` iff the exit code is
  `0`. `integrity.issues[]` is **operator-facing prose** (e.g. `"control
  ledger TORN at .agenthof/control.jsonl"`) meant for a human reading the
  output — a program should key off `integrity.ok` and whether `issues` is
  empty, not parse the issue strings themselves; their wording is not part
  of the stable contract the way the field names are.

### Config-join on `audit <run-id>`

`agenthof audit <run-id>` prints a config-join line right after the run's own
timeline, for a run whose `workflow_started` event carries a `config_hash`:
it names the install — the `apply`, kill-switch flip, `config vouch`, or `config adopt` —
that put that exact config on record, drawn from `--control-log` (default
`.agenthof/control.jsonl`). Seven forms, verbatim:

- A matching install at or before the run started — a successful `apply`:
  `config sha256:<hash> — applied by <identity> (<method>) at <RFC3339 time>`
- …or a successful kill-switch flip against an installed snapshot:
  `config sha256:<hash> — installed by <identity> (<method>) at <RFC3339 time> (kill switch: <enabled|disabled> agent <name>)`
- …or a successful `config vouch` (an install whose own record never landed,
  put on record afterwards — a healed kill-switch gap reads this way, not as a
  flip):
  `config sha256:<hash> — vouched for by <identity> (<method>) at <RFC3339 time>`
- …or a successful `config adopt` (the configuration a control plane signed,
  installed unaltered on this host):
  `config sha256:<hash> — adopted from control ledger <32-hex id> version <n> by <identity> (<method>) at <RFC3339 time>`
- The hash matches only a later install — the install→record gap put on
  record later, or clock skew — none at or before the run's start:
  `config sha256:<hash> — no install on record at the run's start (matches a later apply, kill-switch flip, vouch or adoption)`
- No install on record matches the hash at all:
  `config sha256:<hash> — no install on record`
- The control log is missing, torn, broken, or otherwise unreadable:
  `config sha256:<hash> — control ledger unavailable`

A run recorded before `config_hash` existed omits the join line entirely.

**Guarantee:** `audit <run-id>`'s own exit code (`0` clean, `1`
torn/broken/IO error, `6` anchor mismatch, `11` completeness gap, `12`
unterminated, `7` anchor unverifiable — the same codes `audit verify
<run-id>` uses) is computed from the run ledgers and their `.anchor` files
alone: this run's, and its children's where `spawn` events name them. The
control log's health — missing, torn, broken, or fine — never changes
`audit <run-id>`'s exit code; at worst it changes the join line's wording
to "control ledger unavailable".
