# The life of a spawn

One governed child run, from the moment an agent asks for it to the ledger
lines it leaves behind. This is the spawn door. For the run it happens
inside, see [`lifecycle.md`](lifecycle.md). For the YAML, see
[`may_spawn`](reference/config.md#may_spawn),
[`spawn`](reference/config.md#spawn) and
[`spawn_supervisor`](reference/config.md#spawn_supervisor). For the
executable proofs, see [`scripts/e2e-refspawn-local.sh`](../scripts/e2e-refspawn-local.sh)
(the door, the ledger and the supervisor protocol, with no container
runtime) and [`scripts/e2e-refspawn.sh`](../scripts/e2e-refspawn.sh) (real
compartments and real confinement, with rootless podman). For the supervisor
itself, [`deploy/refspawn/README.md`](../deploy/refspawn/README.md).

```
  agent (parent run, depth d)   Agenthof                       refspawn (host)              ledgers
    |  POST /spawn                 |                                |                           |
    |  {role, workflow, input}     |-- on may_spawn? caps? -- no -------------------------------> parent: spawn refused
    |                              |      | yes                     |                           |
    |                              |-- pre-run gate ------- no ---------------------------------> child: run_refused
    |                              |      | yes                     |                           |
    |                              |-- provision {child id,         |                           |
    |                              |     the workflow's agents} --->| workspace + 1 compartment |
    |                              |                                |   per agent, all on it,   |
    |                              | <-- {child dir, agent sockets, |   + 1 refexec on it       |
    |                              |      exec socket}  (held open) |                           |
    |                              |   none? ----------------------------------------------------> parent: spawn refused
    |                              |-- run the child workflow against those sockets:            |
    |                              |     registry gate ---- no ---------------------------------> child: run_refused
    |                              |     steps, doors, ... (its exec door -> the child's refexec)| child: workflow_started ... workflow_finished
    |                              |-- close the held request ----->| SIGTERM refexec, rm the   |
    |                              |                                |   compartments, workspace |
    | <-- {status, child_run_id,   |-- after the child is over --------------------------------> parent: spawn {child_run_id, status, output_sha}
    |      output_sha, preview}    |                                |                           |
```

## When the door exists

Every fronted step has a per-run listener, and `/spawn` is one of its
routes. Whether the door does anything is decided by config: an agent may
spawn only the `{role, workflow}` pairs listed under its
[`may_spawn`](reference/config.md#may_spawn), and an agent with no list
spawns nothing. Declaring `may_spawn` anywhere makes two more things
required at `apply`: the gateway's [`spawn`](reference/config.md#spawn) caps,
and a [`spawn_supervisor`](reference/config.md#spawn_supervisor) — the
operator-side runtime that gives each child compartments of its own. A
config that grants spawning without bounding it, or without somewhere to
run a child, is rejected.

## The request

The agent POSTs `{"role", "workflow", "input"}` to `<proxy-url>/spawn` with
the run token as a bearer, exactly as it reaches the other doors. The call
is synchronous: it returns when the child run is over, so it holds the
parent step's connection for the child's whole duration. Nothing else is
needed — no credential, no run id, no identity claim. The parent's binding
comes from the gateway itself, never from the request body, so an agent
cannot spawn as anyone but the human who invoked it.

## What Agenthof checks before anything starts

Three gates, each recorded when it refuses:

1. **Is the target on this agent's `may_spawn` list?** Exact match on both
   role and workflow. No: a `spawn` event with status `refused` on the
   parent's ledger and a `403`.
2. **Is there room under the caps?** The run's depth rides its binding (a
   root is 0). A child that would sit deeper than `max_depth`, a run that
   already has `max_parallel` children in flight, or a run that has already
   used up `max_total_spawns` over its life is refused the same way. The
   check and the reservation are one atomic step, so N simultaneous
   requests cannot each see room for one more.
3. **Does the child need a verified human?** A workflow whose agents reach
   an on-behalf-of resource is refused before anything is provisioned when
   the invoker has no verified token, exactly as at the command line. This
   child gets a ledger of its own with one `run_refused` event carrying its
   parent linkage.

For enrolled agents there are two artifact refusals, each recorded on the
parent's `spawn` event as `refused`:

- **The supervisor's (the usual one).** A conformant supervisor is told the
  artifact the agent consented to and refuses to start a compartment that is
  not it (a tampered image, or a card whose only artifact form the backend
  cannot enforce, such as an image-only card on Seatbelt). The reason is the
  fixed `spawn artifact refused`. No set was handed to Agenthof, so no
  `max_total_spawns` slot is used.
- **The gateway's own admission check (the backstop).** After provisioning,
  Agenthof compares the artifact the supervisor reported measuring for each
  such agent in the child's workflow with the consented artifact, which it
  takes from its own configuration, not from anything the supervisor
  returns. A missing or non-matching measurement refuses the whole set. This
  guards a lenient or older supervisor that provisioned without enforcing.
  The child is never driven; the reason is the fixed `spawn artifact not
  consented`, the mismatching measured artifact is recorded as evidence, and
  because compartments were provisioned the refusal counts against
  `max_total_spawns`.

There is one refusal that is not recorded: a request that arrives after the
parent step is already over is answered `503` — the run's ledger may
already be closed.

## Where the child runs

A child does not run beside its parent. Before the child's workflow starts,
Agenthof asks the supervisor named by `spawn_supervisor` — the reference
one is `refspawn`, a host process like Agenthof that drives the operator's
confinement backend — for a separate set, naming the child's run id and the
distinct agents its workflow's steps use. The supervisor creates:

- **one workspace** for the child (under podman, a volume mounted at
  `/work`; under Seatbelt, a directory under the supervisor's `store_root`);
- **one compartment per agent** in the child's workflow, each running the
  program the supervisor's config maps that agent to (under podman, an
  image) — direct network access denied, writes scoped to the workspace and
  the child's socket directory — all sharing that one workspace, and
  reaching Agenthof only through the child's own socket directory, which is
  made visible to those compartments and no others. Under podman that is a
  rootless refbox container with a read-only root, every capability dropped
  and resource caps; under Seatbelt it is a sandboxed host process, with no
  resource caps and host-readable (see the limits below);
- **one `refexec` process** for the child, bound to the same workspace, so
  the child's first-hand exec runs against the child's files and under the
  same backend.

For an **enrolled agent** (one carrying a `provenance` block, see
[`lifecycle-enroll.md`](lifecycle-enroll.md#what-is-enforced-today-and-what-is-reserved)),
the supervisor is also told the artifact the operator consented to and
**refuses to start** a compartment that is not it (a podman image digest, or
a Seatbelt program hash), and reports back the artifact it measured.

The supervisor answers only once every socket in the set accepts a
connection; Agenthof then runs the child's workflow against those sockets.
Each step is dialed at its agent's compartment, and the child's exec door
goes to the child's refexec, whatever `endpoint:` or `exec.url:` the agents'
YAML names — under spawn, the supervisor's sockets win. The child's own
per-step gateway listens in the child's socket directory, so a grandchild
can be asked for only from inside the child.

**Within one child, its agents share the child's workspace on purpose.** A
workflow's steps run one at a time and pass their work along it — the
writer writes, the reader reads — the same rule a root run follows.
**Between runs, nothing is shared.** Two children spawned in parallel get
two workspaces; a child and its parent never see each other's files through
the workspace; a child's exec socket sits in a directory that no compartment
is given, so a child agent reaches exec only through the governed door. The
agent and its commands address the workspace as their working directory —
the same convention the exec door uses. `/work` is the podman mount point,
not a contract, and under Seatbelt the workspace is `<store_root>/<store>`.

If any of this cannot be had, the spawn is refused with the fixed reason
`spawn compartment unavailable`, recorded on the parent's ledger, and the
child is never run anywhere else:

- no supervisor is configured, it is unreachable, or its socket sits behind
  a directory that is not private to the user Agenthof runs as;
- the supervisor has no image or executable for an agent in the child's
  workflow, or its own compartment cap would be exceeded;
- a compartment fails to start, or never answers within the supervisor's
  readiness window;
- the answer would place the child's exec socket inside the child's own
  mounted directory, or either of the child's directories inside the socket
  directory mounted into the compartments of the run that asked. That last
  check is made by the spawning run at every depth, against the directory
  actually mounted into *its* own compartments.

One reason covers all of them on purpose: an agent learns nothing about the
operator's runtime from a refusal. Which one it was is in the operator's
log.

## The child run

A child is a full governed run. It gets its own run id (the supervisor's
compartments and volume are named for it), its own hash-chained ledger in
the same run-log directory as the parent, and its own per-run gateway. Its
binding is `{invoker: the parent's, unchanged; role; workflow; run_id;
parent_run_id: the parent's; depth: the parent's + 1}`, and it rides every
event the child records. Its identity half reaches the agent as the usual
`X-Agenthof-*` headers on each step — invoker, issuer, method, role,
workflow, and `X-Agenthof-Run-Id` for the child's own run; the parent
linkage lives on the ledger, not in a header. The binding is forwarded, not
signed. It passes the same registry gate a root run passes — the role
must exist, own the workflow, and admit the invoker's groups. A child
refused at that gate still gets a ledger with one `run_refused` event; its
compartments were already provisioned and are torn down like any other. The
parent's `spawn` event and the `403` carry only a fixed, classifying reason —
`child refused by its access policy` — never the role's required groups; that
full reason lives in the child's own `run_refused`, reached by `child_run_id`.
A spawning agent is untrusted and cannot act on the detail, so it is not told
which groups it lacks — one more thing it cannot enumerate.

A child may spawn in turn, within the caps: `max_depth` bounds how deep,
`max_parallel` how wide at each node, `max_total_spawns` how many over each
node's life. The whole tree under one root is bounded by the sum over
k = 1..`max_depth` of `max_total_spawns`^k. Parallelism is the agent's
choice: it issues several `/spawn` calls at once.

## What counts

`max_total_spawns` counts children whose compartments were provisioned. A
refusal at the door, a pre-run refusal, and a failed provision start
nothing and give the reservation back; a provisioned child counts whatever
happens next — even a registry refusal. The supervisor's own
`max_compartments` is a separate bound on how many agent compartments
may be alive across every child at once.

## Teardown

The held provision request is the child's lifeline: Agenthof closes it when
the child is over, and the supervisor then removes the set in order — the
child's refexec first (it removes any exec compartment it still holds),
then the agent compartments, then the workspace, then the directories. The
workspace is removed without forcing, so the removal succeeding is itself
the evidence that nothing still holds the child's workspace. If anything in
the set dies first, the supervisor ends the request from its side, and
Agenthof cancels the child rather than let it wait for a socket that will
never answer.

The child runs under the parent step's context. When the parent step ends —
it finished, it timed out, or the agent hung up — every in-flight child is
cancelled with it, its set torn down, and its children with them. A
cancelled child stops between steps with `workflow_finished`
`status: cancelled`, which the parent's `spawn` event records as `failed`;
a child cut in the middle of a step records that step failed. Teardown is
bounded, not instant.

The whole subtree under one step shares that step's deadline. It is one
knob, [`step_timeout`](reference/config.md#step_timeout): it bounds the
engine's step, the request Agenthof makes to the agent, and the time
provisioning may take. Size it for the subtree a spawning step will build,
and set the supervisor's compartment `timeout` at or above it — the
supervisor has its own config and cannot see Agenthof's value.

## The record

Two nodes, one event each, no double counting:

- On the **parent**, one `spawn` event after the child is over:
  `{type: "spawn", agent, status: succeeded | failed | refused, child_run_id,
  child_role, child_workflow, depth, output_sha, reason, child_confiner,
  child_confiner_opts}`. `child_run_id`
  is present whenever a child ledger exists — including a child refused at
  its registry gate or before its engine started — and absent when the
  door or the supervisor refused before one existed. `output_sha` is the
  hash of the child's final artifact; the artifact body never crosses back
  onto the parent's ledger (the agent receives a capped preview).
  `child_confiner` is the confinement tier the child's supervisor reported
  applying (`podman` or `seatbelt` today), and `child_confiner_opts` any
  per-deployment loosening it recorded; both are the supervisor's own
  statement, recorded verbatim, and absent when no set was provisioned.
  `audit` renders them as a `[child-confiner: …]` suffix on the spawn line,
  with the same grade text it gives an exec line (see
  [`lifecycle-exec.md`](lifecycle-exec.md#the-record)): Seatbelt is a
  shared-kernel OS-sandbox tier, host-readable, with no resource caps and
  best-effort teardown, below the container tier.
  For an enrolled agent, the spawn event also records the **measured
  ran-artifact** per child agent (`child_artifact`: its kind and values),
  and `audit` renders it as a `[child-artifact (runtime-reported, not proof):
  …]` suffix. That is what the supervisor reported each compartment was
  launched with, recorded verbatim; it is evidence of what ran, not proof.
  For an OCI-image agent the measured value is the image's whole digest set, so
  which digest it carries depends on how the image was obtained: a locally-built
  image carries at least the build digest, an image pulled from the registry the
  registry digest. A card that carries both consents to either, so both are
  expected values, not a mismatch.
- On the **child**, its own full trail, every event carrying
  `parent_run_id` and `depth` on its binding; its `exec` events carry the
  child's refexec's first-hand account.

`agenthof audit <parent-id>` renders the spawn line; `agenthof audit
<child-id>` renders the child like any run. `agenthof investigate --run
<id>` shows the run **and every run spawned under it**, each child's lines
indented under its parent with a `parent=<run-id>` tag; `--json` carries
`parent_run_id` and `depth` on each record.

## Cycles

A "cycle" can only exist at the type level — an agent whose `may_spawn`
reaches, through some workflow's steps, an agent that can reach it back.
Every run is a fresh node, so no run is ever its own ancestor, and
`max_depth` bounds any such reuse. With `spawn.reject_cycles: true`,
`apply` rejects a config whose spawn graph has a cycle, self-loops included;
because `may_spawn` fully determines what can be reached, that static check
is complete, and there is no runtime check.

## Limits, stated plainly

- **Separation is per child, through the operator's supervisor.** Agenthof
  itself still runs nothing and confines nothing: the compartments and the
  workspace are the supervisor's, and how strong the separation is depends
  on the tier the spawn line names (a shared-kernel container or OS sandbox,
  never a VM). The root run's own containment remains the operator's
  deployment choice (`deploy/refbox`) — the root's workspace is whatever the
  operator mounted. What Agenthof guarantees is that a child runs only where
  the supervisor put it, or not at all.
- **Under Seatbelt, a child's compartments are host-readable.** The sandbox
  denies reads under the supervisor's own store and spawn roots (outside the
  child's own workspace and socket directory), its pid directory, the
  operator's home credential stores and any `deny_read` paths the operator
  adds, and nothing else: any other file the operator's user can read, a
  child's agent can read. Writes are scoped to the child's workspace and
  socket directory, direct network access is denied, and there are no
  resource caps.
- **A child's own agents are not separated from each other.** They share one
  workspace and one socket directory by design, so nothing in the workspace —
  nor in the child's socket directory — is protected between them: one
  agent can read, overwrite, or follow a symlink another left behind, or reach a sibling
  agent's socket. The boundary spawn draws is between runs, not within one.
- **The artifact binding is bounded by the supervisor's honesty.** The
  gateway's admission check compares the supervisor's reported measurement
  with the consented artifact. It catches a lenient, older or misconfigured
  supervisor; a supervisor that misreports the measurement defeats it. Under
  Seatbelt the binding covers the launched executable's bytes only, with a
  hash-then-exec window that is narrowed but not closed.
- A child always starts on a fresh, empty workspace and hands back only a
  hash and a preview. Handing a child a shared or persistent workspace is
  not supported.
- If `agenthof` is killed outright, its held requests close and the
  supervisor tears the children down. If the supervisor is killed outright,
  what happens to the child *compartments* depends on the backend. Under
  podman they live until the container's `--timeout` trips; under Seatbelt
  teardown is best-effort — the compartments are sandboxed host processes,
  and the next supervisor start kills the ones it can still match to their
  recorded process, but a descendant that detached into a session of its own
  can outlive both teardown and that sweep. On either backend the child
  *workspaces* and compartments are reaped by name the next time the
  supervisor starts. A child's *refexec* process is a host process, not a
  compartment: on an ungraceful kill of the supervisor it may be left
  running (idle, with its socket directory removed on the next start) until
  the host or session ends — it governs nothing once its socket is gone.
- A `/spawn` is synchronous and holds the parent step's connection for the
  child's duration, bounded by the step timeout.
- The invoker propagates unchanged; there is no separate acting-agent
  identity on the child's binding.
- The binding is forwarded, not signed.
- The cycle guard is static and optional; depth bounds everything else.

## See also

- [`lifecycle.md`](lifecycle.md) — the life of a run, which every child is.
- [`lifecycle-ask.md`](lifecycle-ask.md) — the life of an ask: the orchestrator that spawns a classifier and a chosen agent from the command line.
- [`lifecycle-enroll.md`](lifecycle-enroll.md) — the life of an enrolled agent, which runs only as a spawn target.
- [`lifecycle-exec.md`](lifecycle-exec.md) — the first-hand exec door a child's refexec serves.
- [`agent-protocol.md`](agent-protocol.md#spawn-door--a-governed-child-run) — the wire shape.
- [`reference/config.md`](reference/config.md#may_spawn) — `may_spawn`, `spawn`, `spawn_supervisor`, `step_timeout`.
- [`deploy/refspawn/README.md`](../deploy/refspawn/README.md) — the reference supervisor.
