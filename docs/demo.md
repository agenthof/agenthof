# The Demos

This document walks through four scripted demonstrations of Agenthof's core
governance capabilities: CONFIG (agent registry management), AUDIT (run
traceability and integrity), GOVERNANCE (role-based access control), and
INVESTIGATE (incident investigation across the control plane and every run).

The runs below call the example agents at `http://127.0.0.1:8080/`. Start
the reference agent first and leave it running:

```bash
go run ./examples/echo-agent
```

It echoes each step's input back as the artifact and holds no credentials.
If that port is taken, pass `-addr` and point every agent's `endpoint` at
the same loopback URL.

> **Exec door note.** The `coder` agent declares a first-hand `exec:` block
> in [`examples/config/agents/coder.yaml`](../examples/config/agents/coder.yaml):
> an allowlist and the operator-side runtime (`refexec`, `deploy/refexec/`)
> that runs each allowlisted command and attests what ran; Agenthof records
> that account and never runs the command itself. The runtime's socket is
> dialed only when a step calls `/exec/run`, and the echo-agent walkthrough
> below never does, so no refexec needs to be running and no exec event
> appears in its audit. For an executable proof of the door itself, see the
> testscript [`cmd/agenthof/testdata/script/door_exec_runtime.txtar`](../cmd/agenthof/testdata/script/door_exec_runtime.txtar)
> and the life-of doc [`lifecycle-exec.md`](lifecycle-exec.md).

> **Model door note.** Every example agent already declares a logical model
> (`model: fast` in [`examples/config/agents/planner.yaml`](../examples/config/agents/planner.yaml))
> that resolves through the `fast` route in
> [`examples/config/gateway.yaml`](../examples/config/gateway.yaml) — the agent
> reaches the model **only through Agenthof**, which injects the provider key
> (the provisioned per-role key when one exists, otherwise the route's
> `api_key_env`) and records the call (enforcement by credential-starvation:
> the agent holds no provider key of its own). The echo-agent walkthrough
> below never POSTs `/v1/chat/completions`, so no `model_call` event appears
> in its audit. For an executable proof of the door itself, see the
> testscript [`cmd/agenthof/testdata/script/door_model.txtar`](../cmd/agenthof/testdata/script/door_model.txtar)
> and the life-of doc [`lifecycle-model.md`](lifecycle-model.md).

> **Tool door note.** [`examples/config/gateway.yaml`](../examples/config/gateway.yaml)
> declares the `code-search` MCP resource; the walkthrough agents do not grant
> it, because a grant makes the step connect to that URL before the agent runs.
> The agent reaches a tool only through Agenthof, which injects the resource
> credential named by `token_env` on every outbound call; the agent holds only
> its run token and never the resource credential. The echo-agent walkthrough
> never sends a `tools/call`, so no `tool_call` event appears in its audit. For
> an executable proof of the door itself, see the testscript
> [`cmd/agenthof/testdata/script/door_tool.txtar`](../cmd/agenthof/testdata/script/door_tool.txtar)
> and the life-of doc [`lifecycle-tool.md`](lifecycle-tool.md).

> **Every door, one real agent.** For a model deciding on its own which of
> the doors to open (these three and the spawn door), see
> [`showcase.md`](showcase.md). It also shows the audit that records the
> agent being governed the whole time.

## Part 1: CONFIG Moment — Registry Management & Kill Switches

Demonstrates how roles, workflows, and agents are defined in YAML and validated on apply; and how the kill switch pauses only the workflows that reference a disabled agent, without touching the files on disk.

### 1.1 Apply and verify the registry

```bash
cd <path-to-your-clone>
./agenthof apply --as dana@example.com --groups platform-eng --config examples/config
```

Expected output:
```
registry ok: 5 agents, 2 workflows, 3 roles
control head: seq=1 sha256=<hex>
```

The `control head` line is the control ledger recording this apply, attributed
to `--as` (read it with `audit control`, shown at the end of Part 1); `seq`
increments with each control action and the hash varies. The registry now
includes:
- 5 agents: planner, coder, reviewer, categorizer, reconciler
- 2 workflows: fix-bug, reconcile-lite
- 3 roles: software-engineer, accountant, platform-admin — `software-engineer`
  declares `allowed_groups: ["*"]` (open to any authenticated invoker),
  `accountant` declares `allowed_groups: [finance]` (gated to that group), and
  `platform-admin` owns no workflows but grants the control-plane operations
  (`control: [apply, enable, disable, repair, provision, prune]`) to the `platform-eng` group
  (and, because `apply` includes `pull`, that group may read the installed
  configuration back) — which is why every `apply` and kill-switch command in this demo passes
  `--groups platform-eng`. A caller no role grants is refused, and the refusal
  is recorded. (This very first `apply` is a bootstrap — nothing is installed
  yet, so it is permitted and recorded as such; every control command after it
  is authorized against what that apply installed.)

### 1.2 Edit an agent instruction and re-apply

Edit `examples/config/agents/reviewer.yaml` and change the instruction:

```bash
# Before:
# instruction: |
#   You are a review agent. Judge the patch against the plan.

# After:
# instruction: |
#   You are a review agent. Check the patch carefully, naming any issues.
```

Then re-apply:

```bash
./agenthof apply --as dana@example.com --groups platform-eng --config examples/config
```

Expected output (the `seq` has advanced — this is the second control action):
```
registry ok: 5 agents, 2 workflows, 3 roles
control head: seq=2 sha256=<hex>
```

Configuration changes are validated immediately; no stale configs can propagate.

### 1.3 Test the kill switch: disable an agent and watch runs refuse

Disable the coder agent:

```bash
./agenthof registry disable coder --as dana@example.com --groups platform-eng --config examples/config
```

Expected output (the kill-switch flip is recorded in the control ledger,
attributed to `--as`; the note names the workflows that now pause):
```
agent coder disabled
control head: seq=3 sha256=<hex>
registry NOTE: workflow(s) fix-bug are now paused (they reference coder) — `registry enable coder` to resume
```

Now try to run:

```bash
./agenthof run software-engineer fix-bug --input "fix the login bug" --as dana@example.com --config examples/config
```

Expected output:
```
run <run-id> refused: workflow "fix-bug" depends on agent "coder", which is disabled in the registry
```

The run executes the **installed** configuration — the snapshot the kill
switch just re-installed with `coder` disabled — so it is refused before
anything starts, naming the paused workflow and the disabled agent; the
refusal is itself a recorded run. Disabling an agent pauses only the
workflows that reference it: `reconcile-lite` does not use `coder`, so
`./agenthof run accountant reconcile-lite --groups finance ...` still runs.
The workflow resumes when the agent is re-enabled or the directory re-applied.

See who flipped it, and what is installed now:

```bash
./agenthof audit control
```

Expected output (abbreviated):
```
  seq 3  <ts>  disabled agent coder — dana@example.com (asserted)
control ledger integrity: verified (3 events)
installed config: sha256:<hex> — matches the last recorded install (disable agent coder)
```

Re-enable the agent:

```bash
./agenthof registry enable coder --as dana@example.com --groups platform-eng --config examples/config
```

Expected output:
```
agent coder enabled
control head: seq=4 sha256=<hex>
```

Then re-apply (the agent is already enabled; this records the directory's
declared state as an apply):

```bash
./agenthof apply --as dana@example.com --groups platform-eng --config examples/config
```

Expected output:
```
registry ok: 5 agents, 2 workflows, 3 roles
control head: seq=5 sha256=<hex>
```

> **Note — this walkthrough modifies `examples/config`.** The `reviewer.yaml`
> edit in 1.2 is a deliberate change, so `git status` will show it under
> `examples/config` afterward. That's expected and harmless; reset the tree
> with `git checkout examples/config` when you're done.

### 1.4 Read the control ledger: who changed what, and when

Every `apply` and kill-switch flip above was recorded, attributed, and
chained. Read the control-plane audit trail:

```bash
./agenthof audit control
```

Expected output (abbreviated):
```
control ledger — 5 events

  seq 1  <ts>  config applied — dana@example.com (asserted)
  seq 2  <ts>  config applied — dana@example.com (asserted)
  seq 3  <ts>  disabled agent coder — dana@example.com (asserted)
  seq 4  <ts>  enabled agent coder — dana@example.com (asserted)
  seq 5  <ts>  config applied — dana@example.com (asserted)
control ledger integrity: verified (5 events)
```

Verify the control chain, and pin it against a head you recorded off the
machine (the head is printed after each control action but never stored —
paste it into CI logs, a git note, or a message):

```bash
./agenthof audit verify control --expect-head <hex>
```

Exit codes: `0` clean · `1` torn/broken/missing · `3` tainted (a repair
happened) · `4` head mismatch. The chain is append-only and tamper-evident,
not tamper-proof — it detects alteration of committed records, and, against a
recorded head, truncation or re-forge; see
[`docs/concepts.md`](concepts.md#the-ledger) for the honest limits.

---

## Part 2: AUDIT Moment — Run Traceability & Integrity

Demonstrates how every run is attributed to an invoker, and the audit trail captures identity, execution steps, and artifact integrity (SHA256).

### 2.1 Run a workflow as an identity and audit it

Run the fix-bug workflow as dana@example.com:

```bash
./agenthof run software-engineer fix-bug \
  --input "fix the login bug" \
  --as dana@example.com \
  --config examples/config
```

Expected output:
```
run r-<run-id> finished: succeeded
```

Copy the run ID (e.g., `r-9e31cf9b`). Then audit the run:

```bash
./agenthof audit r-9e31cf9b
```

Expected audit output:
```
run r-9e31cf9b — fix-bug (role software-engineer)
invoked by dana@example.com (asserted, issuer local)
status: succeeded
ledger integrity: verified (8 events)
ledger completeness: complete (0 door call(s) accounted)

  08:57:52  workflow started
  08:57:52  step plan (agent planner) started
  08:57:52  step plan succeeded — artifact f7459994: fix the login bug
  08:57:52  step code (agent coder) started
  08:57:52  step code succeeded — artifact f7459994: fix the login bug
  08:57:52  step review (agent reviewer) started
  08:57:52  step review succeeded — artifact f7459994: fix the login bug
  08:57:52  workflow finished: succeeded
config sha256:<hex> — applied by dana@example.com (asserted) at <ts>
```

The three artifacts match because the example agent echoes the step input.
A different agent would return a different body, and a different hash.

The audit trail shows:
- **Run ID and Workflow**: Which workflow was executed and in which role
- **Invoker**: Identity asserted via --as (method: asserted, issuer: local)
- **Status**: Final outcome (succeeded/refused/error)
- **Ledger Integrity**: Cryptographic verification of event chain integrity
- **Artifact SHA**: First 8 hex chars of SHA256 hash; a fingerprint of what was computed
- **Step attribution**: Every agent step tied to the invoker and run ID

`audit` verifies the chain against itself, and its completeness line
checks the ledger's shape: a tail that loses the run's final event reads
`UNTERMINATED` (exit `12`), and a door event dropped from a step reads `GAP`
(exit `11`). What the file alone cannot catch is a ledger re-forged to a
consistent shape — rewritten wholesale, final event included — since that
is internally consistent too. If you recorded the head hash somewhere off
the machine beforehand, `audit verify --expect-head` catches exactly that:

```bash
./agenthof audit verify r-9e31cf9b --expect-head <hex>
```

A mismatch here means the file was re-forged or replaced after the head was
recorded; a match confirms the ledger you're looking at is the one whose
head you saved.

### 2.2 OIDC variant: use a password-grant token from Dex

This variant demonstrates identity assertion via OIDC, suitable for production (e.g., Okta, Auth0, or a local Dex instance).

First, ensure Dex is running. `docker compose` needs `LITELLM_MASTER_KEY` set even when only starting dex (the compose file interpolates it for the litellm service too); a placeholder is fine here:

```bash
export LITELLM_MASTER_KEY=anything
cd deploy
docker compose up -d dex
cd ..
```

Obtain an OIDC ID token via password grant (email: dana@example.com, password: demo1234):

```bash
TOKEN=$(curl -s -X POST http://localhost:5556/dex/token \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=password" \
  -d "username=dana@example.com" \
  -d "password=demo1234" \
  -d "client_id=agenthof" \
  -d "scope=openid email profile" | jq -r '.id_token')

echo "Token (first 50 chars): ${TOKEN:0:50}..."
```

The `email` scope is required: without it, dex's ID token carries only the
opaque `sub` claim (no `email`), and authentication fails, because every
OIDC token must carry a verified email. With it, the audit trail below shows
`dana@example.com`.

Set OIDC environment variables:

```bash
export AGENTHOF_OIDC_ISSUER=http://localhost:5556/dex
export AGENTHOF_OIDC_CLIENT_ID=agenthof
```

Run the workflow with the OIDC token:

```bash
./agenthof run software-engineer fix-bug \
  --input "fix the login bug" \
  --token "$TOKEN" \
  --config examples/config
```

Expected output:
```
run r-<run-id> finished: succeeded
```

Audit the same run:

```bash
./agenthof audit r-<run-id>
```

Expected audit output (OIDC variant):
```
run r-<run-id> — fix-bug (role software-engineer)
invoked by dana@example.com (oidc, issuer http://localhost:5556/dex)
status: succeeded
ledger integrity: verified (8 events)
ledger completeness: complete (0 door call(s) accounted)
...
```

Note the identity method: when using an OIDC token, the invoker's identity is cryptographically verified against the issuer's signature; the token is bound to the run.

---

## Part 3: GOVERNANCE Moment — Role-Based Access Control

Demonstrates how roles enforce group membership (RBAC).

### 3.1 Run with role-based access control

The accountant role restricts access to the finance group:

```yaml
# examples/config/roles/accountant.yaml
name: accountant
workflows: [reconcile-lite]
allowed_groups: [finance]
budget_usd_month: 20
```

Allow the run (invoker is in the finance group):

```bash
./agenthof run accountant reconcile-lite \
  --input "reconcile Q3 expenses" \
  --as finance-lead@example.com \
  --groups finance \
  --config examples/config
```

Expected output:
```
run r-<run-id> finished: succeeded
```

### 3.2 Refuse the run (group mismatch) and ledger it

Attempt to run the same workflow as an invoker not in the finance group:

```bash
./agenthof run accountant reconcile-lite \
  --input "reconcile Q3 expenses" \
  --as engineer@example.com \
  --groups engineering \
  --config examples/config
```

Expected output:
```
run r-ac91cc6a refused: role "accountant" requires membership in one of its allowed groups (finance); the invoker's groups don't qualify
```

Audit the refused run:

```bash
./agenthof audit r-ac91cc6a
```

Expected audit output:
```
run r-ac91cc6a — reconcile-lite (role accountant)
invoked by engineer@example.com (asserted, issuer local)
status: refused
ledger integrity: verified (1 events)
ledger completeness: complete (0 door call(s) accounted)

  08:58:04  run refused — role "accountant" requires membership in one of its allowed groups (finance); the invoker's groups don't qualify
```

Even though the run was refused, it is **ledgered** (recorded) in the audit trail for compliance. The refusal is chained into the run's ledger like every other event.

### 3.3 Model budgets are the upstream gateway's

`budget_usd_month` does not gate `apply` or the group check above. After
`gateway provision` — which mints keys for the **installed** roles and is
itself authorized and recorded — the model door injects that role's key, and the
upstream gateway enforces the budget. A 429 is a refused `model_call`, not
a `run_refused`. With no provisioned key, calls use `api_key_env` and no
budget applies. This demo's echo agent does not make a model call. See
[`lifecycle-model.md`](lifecycle-model.md).

---

## Part 4: INVESTIGATE Moment — Incident Investigation

Ties the other three together: when something goes wrong, `agenthof investigate`
merges the control log and every run log into one time-ordered timeline — so you
can see who changed what and which run it affected, without cross-referencing
files by hand.

### 4.1 Reproduce a small incident

One identity pulls an agent's kill switch; another tries to run:

```bash
# run in a fresh working directory (or after `rm -rf .agenthof`) for the output shown
./agenthof apply --as dana@example.com --groups platform-eng --config examples/config
./agenthof run software-engineer fix-bug --input "fix the login bug" --as dana@example.com --config examples/config
./agenthof registry disable coder --as ops@example.com --groups platform-eng --config examples/config
./agenthof run software-engineer fix-bug --input "urgent prod bug" --as dana@example.com --config examples/config
```

The last run is refused:
```
run r-<id> refused: workflow "fix-bug" depends on agent "coder", which is disabled in the registry
```

### 4.2 Investigate the timeline

```bash
./agenthof investigate
```

Expected output (timestamps and run ids vary; the sequence is the point):
```
investigation timeline: 11 event(s) across 3 source(s)
source: run .agenthof/runs/r-<healthy>.jsonl integrity=verified completeness=complete count=8
source: run .agenthof/runs/r-<refused>.jsonl integrity=verified completeness=complete count=1
source: control .agenthof/control.jsonl integrity=verified count=2
<ts> control apply — dana@example.com (asserted) [outcome=success]
<ts> run workflow_started — dana@example.com (asserted)
<ts> run step_started — dana@example.com (asserted) [agent=planner]
<ts> run step_succeeded — dana@example.com (asserted) [agent=planner]
<ts> run step_started — dana@example.com (asserted) [agent=coder]
<ts> run step_succeeded — dana@example.com (asserted) [agent=coder]
<ts> run step_started — dana@example.com (asserted) [agent=reviewer]
<ts> run step_succeeded — dana@example.com (asserted) [agent=reviewer]
<ts> run workflow_finished — dana@example.com (asserted) [outcome=succeeded]
<ts> control disable — ops@example.com (asserted) [agent=coder outcome=success]
<ts> run run_refused — dana@example.com (asserted) [outcome=refused reason=workflow "fix-bug" depends on agent "coder", which is disabled in the registry]
integrity: OK
```

The story reads top to bottom: dana applied the config and ran a workflow
cleanly; ops disabled `coder`; dana's next run refused because the workflow
depends on the disabled agent. Two identities, control plane and runs, one
timeline — and every source's integrity is stated.

### 4.3 Filter the timeline

Narrow by outcome, agent, invoker, run, config hash, or time window:

```bash
./agenthof investigate --outcome refused
./agenthof investigate --agent coder
./agenthof investigate --since 1h
```

`--outcome refused` returns just the refusal:
```
<ts> run run_refused — dana@example.com (asserted) [outcome=refused reason=... "coder", which is disabled in the registry]
integrity: OK
```

Outcome literals are source-specific: **run** events use `succeeded|failed|refused`;
**control** events use `success|refused|rejected|error`. A duration passed to
`--since`/`--until` (e.g. `1h`, `720h`) is relative to now; an RFC3339 timestamp
is absolute (`--since` inclusive, `--until` exclusive).

### 4.4 The stable JSON contract

```bash
./agenthof investigate --json
```

Emits the versioned `investigate/1` object — the set `query`, per-source
`sources`, the `events`, and an `integrity` block:
```jsonc
{
  "v": "investigate/1",
  "query": {},
  "sources": [
    { "path": ".agenthof/runs/r-<healthy>.jsonl", "kind": "run", "integrity": "verified", "count": 8 },
    { "path": ".agenthof/control.jsonl", "kind": "control", "integrity": "verified", "count": 2 }
  ],
  "events": [
    { "time": "…", "source": "control", "kind": "apply",
      "invoker": { "subject": "dana@example.com", "issuer": "local", "method": "asserted" },
      "outcome": "success", "seq": 1 }
  ],
  "integrity": { "ok": true, "issues": [] }
}
```

`integrity.ok` equals `(exit code == 0)`, and `--json` never changes the exit
code. Exit codes: `0` all clean · `1` any source torn/broken (or an I/O error on
a source that exists) · `3` tainted only (a repair is on record) · `2` usage.

### 4.5 The config-join: which apply authorized a run

`audit <run-id>` closes the loop back to the control plane:

```bash
./agenthof audit r-<healthy>
```

The last line names the install the run executed under — the `apply`, or the
kill-switch flip, that put it in place:
```
config sha256:<hex> — applied by dana@example.com (asserted) at <ts>
config sha256:<hex> — installed by dana@example.com (asserted) at <ts> (kill switch: disabled agent coder)
```

If the control log is missing or damaged, this degrades to `control ledger
unavailable` — and it never changes the run audit's own exit code. Integrity is
always shown, never assumed; as everywhere in Agenthof, the ledger is
tamper-evident, not tamper-proof — see
[`docs/control-plane-lifecycle.md`](control-plane-lifecycle.md) for the full life
of a control action.

---

## Summary

- **CONFIG**: Registry applies instantly; dependencies are validated; kill switches (disable/enable) are atomic.
- **AUDIT**: Every run is attributed to an invoker (asserted or OIDC-verified); artifacts are SHA256-hashed for integrity; refused runs are still ledgered.
- **GOVERNANCE**: Role-based access (`allowed_groups`) controls who can run what. Model budgets are enforced by the upstream gateway on the provisioned role key, not by this demo's echo agent.
- **INVESTIGATE**: One time-ordered timeline across the control plane and every run — filterable, with a stable `investigate/1` JSON contract, per-source integrity, and a config-join from each run back to the apply that authorized it.
