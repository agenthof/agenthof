# `agenthof serve` — the control-plane API

`agenthof serve` is a long-lived process that hosts governed runs and
serves both ledgers back over HTTP. It is a control surface over the
same engine, gateway and doors `agenthof run` uses — nothing about how a
run is contained or recorded changes because it was triggered over the
network.

```
agenthof serve [--addr 127.0.0.1:8080] [--allow-non-loopback] [--allow-api-bootstrap] [--addr-file <path>]
               [--config <dir>] [--log-dir <dir>] [--artifact-dir <dir>] [--control-log <path>]
               [--max-concurrent-runs <n>] [--shutdown-timeout <dur>]
               [--log-level debug|info|warn|error] [--log-format text|json]
```

`--config` is accepted for compatibility and read by nothing: runs execute the
installed configuration beside `--control-log`.

`AGENTHOF_OIDC_ISSUER` is required (and `AGENTHOF_OIDC_CLIENT_ID`,
default `agenthof`; optionally `AGENTHOF_OIDC_AUDIENCE`). There is no
`--as` over the network: every call is authenticated with a real token.

## Authentication — every call, one token

Every request except `GET /healthz` carries `Authorization: Bearer
<token>`. The token is verified against the configured issuer on every
call, and the verified identity — subject, email, issuer, groups — is the
invoker the run is attributed to, exactly as with `run --token`. The
provider's discovery document and keys are fetched once for the
configured issuer and reused (a discovery that failed is not cached, so
the next call tries again); a token that names a different issuer is
simply rejected — the server never fetches anything a token tells it to.

Every OIDC invoker token must carry a verified email (`email` with
`email_verified: true`). A token without one — including a machine or service
token, or one from an identity provider that omits the claim — is rejected
with `401`. This is a deliberate floor, since the invoker is a human;
configure the provider's email scope accordingly. The specific reason is
written to the server's operational log only, never to the client.

A missing or invalid token gets `401` with the fixed body `unauthorized`
and nothing else: no run is created, nothing is written to any ledger,
no config is loaded. (The command-line `run --token` records a failed
token as a refused run; over the network that would let anyone fill the
log directory, so the API does not.) If the identity provider cannot be
reached, the answer is `503`.

## Endpoints

All bodies are JSON except `/audit`, which is plain text.

| Method and path | What it does |
|---|---|
| `POST /v1/runs` `{"role","workflow","input"}` | Starts a run. Answers `202` `{run_id, status:"running"}` with a `Location` header, or a **recorded refusal**: `403` `{run_id, status:"refused", reason}` when the role, workflow, ownership or groups say no (the same reasons `run` prints), `422` when the workflow is paused because a step's agent is disabled (`reason` names the workflow and the agent; checked only after the caller is authorized, so an unauthorized caller gets the `403` and learns nothing about the workflow's state), when nothing is installed under the control root (`reason: no configuration installed`), the installed configuration does not validate, the installed pointer is not the install the control ledger records last (`configuration not on record`), the ledger is damaged or unreadable (`configuration not verifiable`), or — with a key pinned beside the control ledger — the signature does not verify (`configuration not verified: …`). A refusal is a run: it has an id and a ledger. A body missing a field is `400` and a body over 1 MiB is `413`, neither of them a run. `429` with `Retry-After` when `--max-concurrent-runs` are in flight; `503` with `Retry-After: 1` when another process holds the configuration lock past the timeout (`installed configuration is busy; retry` — no run id, nothing recorded); `503` while shutting down. |
| `GET /v1/runs/{id}` | `{run_id, status, reason, started, finished, output_sha, output_preview}`. `status` is `running`, `succeeded`, `failed`, `refused`, `cancelled`, or `incomplete` (a ledger with no final event — the process ended before the run did). `reason` is the recorded reason for a refused, failed or cancelled run. Runs this process did not start are read from their ledger on disk. |
| `GET /v1/runs/{id}/events` | The run's ledger: `{events, head, integrity, broken_line}`. `integrity` is `verified`, `torn`, `broken` (with the 1-based `broken_line`), or `in_flight` — a record caught mid-write on a run that is still running here, which the next read will see whole. The verified prefix is always returned. `completeness` is the run's own completeness verdict — `complete`, `gap` (with `completeness_detail`), `unterminated`, `no-claim`, or `in_flight`: no final event yet because this server is still running the run; absent when integrity failed. `anchor` is the run's own anchor state — one of `not-anchored`, `verified`, `mismatch` or `unverifiable` — read from the `<run-id>.anchor` file beside the ledger, with `anchor_detail` naming the first cause when it is not `verified` or `not-anchored`; absent when integrity failed. It is reached **offline** under the server's own pin, `anchor.pub` beside its control ledger, read on each call: the API takes no key parameter, the log is never asked (a read route makes no outbound call), and with no `anchor.pub` an anchored run reads `unverifiable` — never tampering. The closed enum has no `as served` word: that state needs the log and belongs to `agenthof audit verify <run-id>`. With `?follow=1` the same records stream live as Server-Sent Events instead (resumable with `Last-Event-ID` or `?from`); see the streaming note under the limits below. |
| `GET /v1/runs/{id}/receipt` | The ask receipt — the grounding-aware receipt the local `ask` prints after an answered run (its enforced-by-construction and agent-asserted blocks), rebuilt from the run's own ledger. The response is JSON `{receipt, text}`: `text` is the server-rendered human form a CLI client prints byte-for-byte, `receipt` the structured form (`receipt/1`) a TUI consumes. Open to any authenticated caller, like `/audit` — it is run evidence (grounding, door counts, verdicts), never the answer body. Distinct from `/audit`, which is where the consent pair rides. Only an ask-orchestrator run has one: a non-ask run id is `400`, an unknown run `404`, a run still in flight renders its outcome (no `409`), and a finished torn or broken ledger is `422`. |
| `GET /v1/runs/{id}/audit` | Exactly what `agenthof audit <id>` prints, rendered by the server — including the line that names the install that put the run's config in place, which needs the control ledger the server has. The verdict also travels in the `Agenthof-Integrity` header so `audit --server` can exit as the local command does. The completeness verdict travels in the `Agenthof-Completeness` header — the verdict the local command exits on, the worst in the run's delegation tree (`gap`, else `unterminated`, else the run's own; `in_flight` while this server runs it) — so `audit --server` exits `11`/`12` as the local command does; a child's torn or broken ledger makes the `Agenthof-Integrity` header read `torn`/`broken` for the same reason, and a child ledger that cannot be read at all (the `subtree:` line says `integrity error`) reads `broken` in the header — the header's values stay `verified`, `in_flight`, `torn`, `broken`. The anchor state travels in the `Agenthof-Anchor` header — the worst in the run's delegation tree (`mismatch`, else `unverifiable`, else the run's own), the same four-word enum, offline under the server's pin as above — so `audit --server` exits `6`/`7` as the local command does; the text carries the `ledger anchor:` line the local command prints. A server that predates the header sends none, which a client reads as `not-anchored`. The text carries one `subtree:` line per child. |
| `GET /v1/runs` | `{runs: [{run_id, status}]}` — hosted runs and every run log on disk. |
| `GET /v1/investigate?since&until&invoker&agent&outcome&run&config_hash` | The `investigate/1` document over both ledgers; `since`/`until` are RFC3339. Each control `anchor` event carries the facts it recorded (the covered head, the log, the entry; a refused attempt recorded none) and, on a success record, a verdict — `verified`, `mismatch` or `unverifiable` — reached **offline** from the proof stored on the record under the server's own pin, `anchor.pub` beside its control ledger, read on each call; the API takes no key parameter, the log is never asked, and with no `anchor.pub` there nothing reads `verified` — every anchor the chain still reproduces is `unverifiable`, never tampering. The verdict is informational — `integrity.ok` is unchanged by it; `audit verify control` on the host is the gate. **A read — nothing is recorded.** |
| `POST /v1/runs/{id}/cancel` | Cancels a run this process is hosting; `202`. Any authenticated invoker may cancel a run this process is hosting, not only the one who started it — with one exception: a run awaiting a consent decision (`approval_required`) may be cancelled only by its own invoker (`403` otherwise, nothing recorded or changed), and that cancel is recorded as a denial attributed to the invoker. The engine records `cancelled` at or after the current step. A run this process does not host is `404` (there is nothing to cancel), one that is already over is `409`. |
| `POST /v1/config/apply` `{"files": {"roles/ops.yaml": "<yaml>", …}}` with `If-Match: sha256:<hex>` or `If-None-Match: *` | Applies a configuration — the same `apply` the command line runs, over the server's control root. The body is the configuration's files by config-relative path (`agents/`, `workflows/`, `roles/`, `gateway.yaml`), as text, at most 1 MiB and 1000 files. Exactly one precondition header is required: `If-Match` names the installed configuration's hash the caller believes is current; `If-None-Match: *` means "only if nothing is installed" (a bootstrap, permitted only with `--allow-api-bootstrap`). Answers `200` `{status:"installed", config_hash, bootstrap, head, agents, workflows, roles, key_id?}` with an `ETag` — a **recorded** `success`; `key_id` is present when a signing key was configured and the install was signed; `403` `{status:"refused", reason, config_hash, head}` — a **recorded** refusal when the installed configuration's roles grant the caller no `apply` (or nothing is installed and bootstrap is off), or when the installed pointer is not the install the control ledger records last (`reason: installed configuration is not on record; an operator must vouch for or re-apply it on the host` — a fixed body; the recorded reason names the hashes; this check comes before the precondition, so a stale `If-Match` on an unvouched pointer is this `403`, not `412`); `422` `{status:"rejected", reason, errors, config_hash, head}` — a **recorded** rejection with every load and validation line, or — when the installed configuration was adopted from a control plane, which is not authored here — `reason: this host runs an adopted configuration; author it on the control plane` with `reason_code: config_adopted` and no `errors`; `412` `{status:"precondition_failed", current_hash}` (and an `ETag`) when the pointer is not what `If-Match` said — nothing recorded, retry with `current_hash`; `409` `{status:"busy"}` with `Retry-After` while another apply holds the writer lock — nothing recorded. A malformed body or key is `400`, over the cap `413`, neither recorded. `500` carries `{status:"error", reason:"store unusable"}` (a **recorded** `error`), `{status:"ledger_damaged"}` (nothing can be recorded), `{status:"rotation_incomplete"}` (the control ledger's active segment is sealed and its rotation did not finish — nothing recorded; an operator runs `agenthof audit seal` on the host to complete it, and the server's log names the command; reads and runs are unaffected), `{status:"installed_not_recorded"}` (the install landed, its record did not) or `{status:"installed_not_signed"}` (a signing key is configured, the install recorded, its signature did not — `config sign` repairs it); the server never returns its own paths, a recorded reason it composes omits them, and the server's log carries the cause (bounded in length). `503` while shutting down. |
| `POST /v1/config/grant` and `POST /v1/config/revoke` `{"kind": "tool\|model\|embedding\|exec\|spawn", "agent", …, "accept"?}` with `If-Match: sha256:<hex>` on a commit | Edits one agent's rights in the **installed** configuration, in two stateless phases; the verb is the route. The body names the change by kind (`resource`, `tools`, `mode` for a tool; `model` for a model or embedding; `exec_exe`, `exec_args`; `spawn_role`, `spawn_workflow`); a field that does not belong to the kind, an unknown or mis-cased or duplicate key, or trailing data is `400`. **Disclose** (neither `accept` nor `If-Match`): `200` `{outcome:"disclosure", change, before, after, digest, installed_hash}` — nothing is installed or recorded. **Commit** (`accept` = the disclosed `digest`, `If-Match` = the disclosed `installed_hash`; exactly one of the two is `400`): the server re-derives the edit from the installed configuration, requires the digest to match, and installs the one edited agent file through the same path `apply` uses, then records the `config applied` event and the `grant`/`revoke` event; `200` `{outcome:"installed", change, config_hash, head}` with an `ETag`. A request that changes nothing is `200` `{outcome:"noop", installed_hash}`, nothing recorded. Authorized against the installed roles in **both** phases: the role must grant the verb (`grant` or `revoke`) **and** `apply`, and the pointer must be the install the ledger records last. `403` `{outcome:"refused", reason, message}` — `not_authorized` or `not_on_record`, a **recorded** refusal; `422` — `consent_declined` (recorded) or any other refusal of the edit itself before install (an unknown agent, an edit that would not validate, a YAML anchor that would spread the edit); a refusal at this stage, before anything is installed, is not recorded, except that a host running an adopted configuration refuses with `config_adopted` (`422`) and records it. A workflow paused by a disabled agent does not block the edit (that state is valid); every validation finding does. `412` with an `ETag` of the current hash when `If-Match` is not the installed hash — nothing recorded; `409` with `Retry-After` while the writer lock is held — nothing recorded; over the body cap `413`; `503` while shutting down. `500` carries `{outcome:"error", message}` with a fixed reason (`store unusable`, `ledger damaged`, `rotation incomplete`, or `not recorded`), or `{outcome:"installed_not_recorded", config_hash, head}` when the install landed and its record did not — the install stands. An install whose signature failed answers `200` `installed` with a `message` saying so. The server never returns its own paths. |
| `GET /v1/config` | The installed configuration, for the execution points that enforce it: `200` `{hash, version, installed_at, files, signature?}` with an `ETag` (the hash, quoted) — `files` is the exact `{path: text}` body `POST /v1/config/apply` accepts, `hash` is the installed pointer, `version` is the control-ledger sequence number of the event that put it on record (an apply, a kill-switch flip, or a `config vouch`) and `installed_at` that event's time. `signature` is present only when a signing key is configured: `{format, log_id, key_id, sig}`, the operator's signature over the install, which the server has verified against the served bytes. Authorized against the installed roles: a role granting `pull`, or `apply`, which includes it; otherwise `403` `not authorized: no role grants pull or apply to the invoker`. `404` `no configuration installed`. `422` `this host runs an adopted configuration and does not serve it` when the installed configuration was adopted from a control plane (an adopted install is not re-served; no `Retry-After`). `503` with `Retry-After: 1` when the ledger does not yet vouch for the pointer (`installed configuration is not yet on record; retry`), a signing key is configured and the matching signature is not yet written (`installed configuration is not yet signed; retry` — `config sign` writes it), or another process holds the ledger lock (`control ledger busy; retry`). `500` `store unusable` (the pointer or roles cannot be read, the snapshot is gone, its bytes do not hash as the pointer — tampered bytes are never served — or a signing key is configured but its public half is missing or unreadable: signing fails closed, never a silent drop to unsigned), `control ledger damaged`, or `snapshot cannot be distributed as a bundle` (a file name or encoding a bundle cannot carry). Non-`200` bodies are plain text. **A read — nothing is recorded.** |
| `GET /v1/config/hash` | The same answer without `files` (the `signature`, when present, still travels) — the poll. It runs the same authorization, the same verification and the same ledger check, so it never names a hash the full pull would then refuse, nor a signature the full pull would not carry. **A read — nothing is recorded.** |
| `GET /healthz` | Liveness, unauthenticated, `ok`. Nothing else. |

Run ids are validated before anything touches the filesystem.

A consumer that is not this CLI checks a pulled configuration the way the
CLI does: every key of `files` is a config-relative path under `agents/`,
`workflows/` or `roles/` with a `.yaml`/`.yml` name, or `gateway.yaml`; the
hash is `sha256:` + hex of the `files/v1` canon — for each file in order
(`agents/`, then `workflows/`, then `roles/`, keys sorted bytewise within
each group, then `gateway.yaml`), `sha256(path) || sha256(bytes)` fed to one
outer sha256. The two-file vector `{"agents/a.yaml": "name: a\nmodel: m\n",
"roles/r.yaml": "name: r\nworkflows: [w]\n"}` hashes to
`sha256:3a2f6d0c0df4546527ad1ba5c5ae63cc803851f99614247fcbf38b16b4a5d885`,
the constant `internal/config`'s tests pin; a consumer that reproduces it
conforms. Do not trust a byte of a pull whose files do not hash to its
`hash`.

## The CLI as a client

`run`, `audit <id>`, `receipt <id>`, `investigate`, `apply` and `config pull`
take `--server <url>` (or `AGENTHOF_SERVER`) with `--token` (or
`AGENTHOF_TOKEN`) and print
what they print locally: `run` waits for the run to finish, `audit` prints
the server's rendering, `investigate` prints the text or `--json` document,
`apply --server --if-installed <sha256:hex|none>` sends the configuration
(`--config`, read exactly as a local apply would snapshot it, or `--bundle
<file|->`, the request body itself) and prints the local lines plus
`installed: sha256:<hex>` — the hash the next `--if-installed` names — and
`config pull --server [--out <dir>] [--json]` fetches the installed
configuration, checks that it hashes as the server said, and prints the same
`installed:` line, writes it as a directory `apply --config` accepts, or
prints the document `apply --bundle` accepts. `registry enable|disable`,
`audit repair control` and `audit seal` stay local.

## Where a change came from: `origin`

A run started over the API records an `origin` on its `workflow_started`
(or `run_refused`) event, and a configuration applied over the API records
the same `origin` on its control event: `via: "api"`, the remote address,
the `User-Agent`, the server's address, and `forwarded_for` copied
verbatim from `X-Forwarded-For`. This is **provenance, not identity**:
the verified token says *who*; `origin` says *which way in*.
`forwarded_for` is whatever the request carried and is **not verified** —
a proxy can set it, so can anyone else. Each field is capped at 200
characters and stripped of non-printable characters before it is written.
Runs and applies from the command line carry no `origin`; their records
are unchanged. A run spawned by a served run inherits its parent's
`origin`. On an API-recorded control event the `witness` — the OS user
and hostname that wrote the record — is the **server's**, and
corroborates nothing about the caller; `audit control` renders such a
line as `dana@example.com (oidc, via api)`.

## Applying configuration over the API

`POST /v1/config/apply` is the one write to the control plane the API
offers, and it is the same `apply`: the verified token is the invoker; it
is authorized against the `control:` grants of the configuration already
**installed** (never the one being proposed) — read with its bytes verified
against the pointer, and only once the control ledger vouches for that
pointer as its last install (otherwise `403`, recorded, `not on record`; the
heal is `config vouch` on the host); the proposal is staged,
loaded, validated and installed as a content-addressed snapshot; the
outcome is recorded in the hash-chained control ledger with its `origin`;
and the next `POST /v1/runs` executes it — no restart.

**The precondition is required.** Two operators who cannot see each
other's filesystem need a compare-and-swap, not a convention. `If-Match:
sha256:<hex>` says "replace the installed configuration, which I believe
is this one"; `If-None-Match: *` says "install only if nothing is
installed". A mismatch is `412` with the current hash and is **not**
recorded — no decision was made, and the hash is the snapshot's public
name (any authenticated invoker can read it from `/v1/investigate`
already). Re-applying the bytes that are already installed with the
correct `If-Match` records a `success` and changes nothing; a retry of a
`200` that was lost in transit reads back as `412`, and `apply --server`
says so.

**One writer at a time.** Every writer of the installed pointer — an API
apply, a command-line apply on the same host, and the kill switch — and
every writer of the ledger's account of it (`config vouch`) takes
one lock beside the store (`installed.lock`) from the moment it reads the
installed roles until its record is appended, so the roles that
authorized a change are the roles of the configuration it replaces. A
second API apply is answered `409` at once; a command-line writer makes
an API apply wait up to five seconds, then `409`. Nothing queues.

**Bootstrap is opt-in.** With nothing installed, a command-line apply is
permitted for any caller — that caller already owns the filesystem. Over
the network that reasoning fails: a fresh server would make the first
token-holder the configuration's owner. So an API apply while nothing is
installed is a recorded refusal unless the server runs with
`--allow-api-bootstrap`; enable it on a loopback server for a first
install, or apply locally first.

## Who may read

Any authenticated invoker may read any run: the audit trail is a floor,
not a privilege. Be aware of what that exposes to another authenticated
user: a run's `output_preview` and step previews, the reasons adapters
and doors recorded (which may quote an upstream's answer), and in
`investigate` the server-side paths of the ledgers read and, per anchor, the
log's URL, the entry id, the offline verdict and its cause (informational —
the cause names the server's `anchor.pub` path when that key fails to load;
never the proof). A run's `anchor_detail` and its `ledger anchor:` line can name the log's URL, the entry id and, when the key fails to load, the server's `anchor.pub` path. A finer read/audit permission is a planned addition, not a current
one.

The configuration is read whole or not at all, by any invoker a role grants
`pull` (or `apply`). A pull hands that invoker the governance policy itself:
every role's groups, grants and budget, every agent's instruction, tools and
exec grants, every workflow, the gateway's endpoints and tool resource URLs
(which may name internal hosts), and the **names** of the environment
variables that hold credentials — never a credential value, which the
configuration does not contain. Grant `pull` to the execution points' group
and to nothing broader. A finer per-object read permission is reserved.

## Binding and TLS

The default bind is `127.0.0.1:8080`. Serving any other address
requires `--allow-non-loopback`, and the server speaks plain HTTP: put
TLS in front of it (a reverse proxy, a service mesh, a tunnel). Client
certificates as a second corroborator of origin are reserved.
`--addr-file` writes the bound `host:port` after listening, for a `:0`
port; the file is not removed when the process exits, so treat a stale
one as what it is — a leftover, not a running server.

## Concurrency and shutdown

`--max-concurrent-runs` (default 8) bounds runs in flight; the slot is
taken before the request body is read or the config loaded, so a caller
cannot make the server load config outside the cap. On `SIGINT`/`SIGTERM`
the server stops accepting runs and applies (`POST /v1/runs` and `POST
/v1/config/apply` answer `503`), keeps answering reads, keeps the
configuration pullable (a pull is a read), cancels every
in-flight run, waits for an apply in flight, and waits up to
`--shutdown-timeout` (default: the config's step timeout) before
closing. A deadline shorter than the step timeout can cut a run off
mid-step; its ledger then has no final event and reads back as
`incomplete`.

## Honest limits

- The installed configuration is read per run: an `apply` or kill-switch
  flip takes effect on the next run, with no restart; with nothing installed,
  or with a pointer the control ledger does not record as its last install,
  every run is refused (422) until an `apply` lands — or, for the unrecorded
  pointer, until `config vouch` on the host puts it on record, since an apply
  against it is refused too — `serve` starts regardless and says so once at
  startup. The shutdown deadline's default is
  read once at startup, so a server started with nothing installed keeps the
  default step timeout as its drain deadline after a later apply;
  `--shutdown-timeout` sets it explicitly.
- The control ledger's integrity posture is read once at startup, from an
  `integrity.yaml` beside the ledger. The default (no file) is the local
  hash-chained file (sink `local`, anchor `none`). An `anchor: tlog` posture is
  honoured — `serve` reads it and keeps serving; it does not anchor, since
  anchoring is `agenthof audit anchor`, run from a cron. Under
  `anchor_runs: on-demand` the same holds for runs: `serve` reports a run's
  anchor state on its read routes (`/events`, `/audit`), and anchors nothing —
  it writes no `<run-id>.anchor` file and submits nothing to the log. A `sink: worm` posture
  is honoured the same way — `serve` reads it and keeps serving; it writes no
  protected copy itself, since sealing is `agenthof audit seal`. A posture
  naming a still-reserved sink or anchor (`external`, `signed`) is one this
  build cannot honour, so `serve` refuses to start rather than run under a guarantee
  it does not provide: it exits non-zero and nothing is listening. A change to
  the file takes effect on restart.
- The invoker's token is also the subject token for on-behalf-of tool
  calls; a run longer than the token's lifetime can fail such a call
  mid-run. There is no refresh.
- Cancellation is recorded at or after the current step; work inside the
  step may finish or hit its timeout first.
- Runs are read cross-invoker (above).
- On `/audit` the header and the text can disagree while a run is still
  being written: the `Agenthof-Integrity` header reports `in_flight`,
  the rendered text still says `TORN — last record incomplete`, because
  it is the same rendering the local command produces and the local
  command has no notion of a run in flight. Neither reading is damage;
  read the chain again once the run is over.
- Completeness, like integrity, is read from the ledgers: the count a
  step's gateway admitted against the door events recorded for it. It
  detects an honest source's accidental loss, not a source that both
  mis-counts and mis-records, and nothing an action took outside the
  doors — that is containment's concern. On a run this server is still
  running the header says `in_flight` while the text says `UNTERMINATED`,
  for the same reason the integrity header and text can disagree.
- The table of hosted runs is kept for the life of the process.
- **Live event streaming (`GET /v1/runs/{id}/events?follow=1`).** The same
  ledger, as a Server-Sent Events stream (`Content-Type: text/event-stream`)
  instead of one snapshot. It is plain HTTP, so any client that reads a
  response body line by line can consume it. It is a read of the ledger under
  the same authentication as the snapshot `/events`, and carries the same
  records the snapshot returns: no new authority and no new event kind.
  - Each record is one frame: `id: <n>` (the record's 1-based position in the
    ledger), `data: <the record as JSON>`, then a blank line. The `data` line
    is one line: a bare CR or LF inside a record becomes a space, so a
    frame is not guaranteed byte-identical to the stored line; do not rehash
    frames client-side.
  - Resume with the `Last-Event-ID: <n>` header (which SSE clients send
    on reconnect) or `?from=<n>`: the stream continues strictly after record
    `n`, with no gap and no duplicate. A cursor that is not a number is `400`.
  - The stream ends with one closing frame whose `data` is
    `{reason, head, integrity, completeness, broken_line}`, read from the whole
    ledger at close. `event: done` means the run reached a terminal record.
    `event: end` means the stream ended without one (`reason` is
    `unterminated` or `aborted`: the run left this process still unfinished,
    the stream sat idle too long on a run this server does not host, or the
    client or server went away). If the chain fails verification, an
    `event: integrity` frame (`{"broken_line": n}`) comes first and the
    closing frame is an `end` with `reason: broken` and `broken_line` set.
    These verdicts are the ledger's own limited evidence, not proof against
    tampering. An empty `integrity` means no verdict was reached (the closing
    read failed), not a clean ledger: treat anything other than `verified` as
    not known clean.
  - While a run is quiet (a paused `ask`, for example) the server sends an SSE
    comment line (`:`) about every 20 seconds, so the connection and any proxy
    in between stay open.
  - A follow sent right after `POST /v1/runs` waits up to about 2 seconds for
    the run's ledger file to appear, rather than answering a spurious `404`.
  - Answers before the stream starts: `404` for an unknown run; `400` for a
    bad cursor; `429` with `Retry-After` when the follow-connection cap
    (128 streams) is full, a pool separate from `--max-concurrent-runs`;
    `503` with `Retry-After` for a run that exists here but whose ledger is not
    ready yet, or while the server is shutting down. A client that stops
    reading is dropped after a 10-second write timeout.
- A run cancelled in the brief window between steps while its gateway is
  starting is recorded as `failed` (the gateway start failing), not
  `cancelled` — a narrow residual; the common case (cancel during a step)
  records `cancelled`.
- `GET /v1/runs` and `/v1/investigate` read and verify every ledger under
  the log directory on each call, and are not paginated; both are fine at a
  single host's scale and are where aggregation/pagination will land later
  — and every `GET /v1/config` and `GET /v1/config/hash` verifies the whole
  control ledger under a shared lock to find the installing event, and reads
  and hashes the whole snapshot: the poll is cheap relative to the full pull,
  not free. An in-process memo of that scan is the reserved optimization.
- While the identity provider is unreachable, token verification waits on
  the discovery timeout and requests serialize behind it; a negative
  cache / backoff is reserved.
- The witness on an API-recorded control event is the server's OS user and
  hostname; `origin` is unverified provenance; the token is the who.
- There is no way to remove the installed pointer over the API — by design.
  A configuration that grants `apply` to a group no token carries locks
  every network caller out; the only way back is the host's filesystem.
- Bootstrap over the API is off unless `--allow-api-bootstrap`; on, the
  first authenticated caller installs the first configuration, recorded
  `bootstrap:true` with `via:"api"`.
- The drain deadline can still end the process after an apply installed
  its snapshot and before its record was appended — an apply parked behind
  a command-line writer can outlast a short `--shutdown-timeout`. `audit
  verify control` then exits 5 (pointer without a record), the same
  surface as a run cut off mid-step.
- `409` is not a queue: nothing waits on the server's behalf beyond the
  five-second lock retry; the client retries.
- `412` discloses the installed hash to any authorized caller; `422`
  returns every load and validation line (config-relative names only) to
  the caller who proposed the bytes.
- Writers are serialized per host. A store on a network filesystem shared
  by several hosts is outside what the lock promises — the ledger's own
  lock carries the same caveat.
- A bundle whose file names are not plain ASCII can be refused on a store
  that normalizes names (HFS+ stores NFD): the staged copy no longer
  hashes as the proposal, and the apply is recorded as an error with
  nothing installed. APFS and ext4 preserve names and are unaffected.
- `apply` and `config pull` are the control commands over the API;
  `registry enable|disable`, `audit repair control`, `audit seal`, `audit
  control` and `config vouch` stay local — a crash gap behind `serve` is a host
  fault, and its recovery is a host act (the `403` body says so; the server's
  log names the command when a pull meets the unrecorded pointer).
- The control ledger the server reads may be a set of sealed segments plus the
  active (`audit seal` on the host closes the active into a `<log>.seg-NNNNNN`
  file and opens the next). Every read — the config-join on `/audit`,
  `/v1/investigate`, the vouch on `POST /v1/runs`, `GET /v1/config` — walks the
  whole set as one chain with one sequence; a segment or manifest name never
  ends in `.jsonl`, which is how the run listings tell them from a run log. A
  seal whose rotation did not finish stops writes, not reads: `POST
  /v1/config/apply` answers `500` `{status:"rotation_incomplete"}` with nothing
  recorded until an operator runs `audit seal` on the host, while runs, pulls
  and the investigate document are served as usual. A damaged sealed segment
  reads as damage wherever the single file did (`422` `configuration not
  verifiable` on a run, `500` `control ledger damaged` on a pull), with the
  remedy in the host's own `audit verify control`, never in a body.
- No record says who pulled. Reads do not write the control ledger; a
  refused pull is a `403` in the server log, a successful one an Info line.
  Centrally, an execution point's use of the configuration shows only as the
  config hash its runs stamp. Recording pulls is reserved.
- `503` is the honest answer for a pointer the ledger does not vouch for:
  the install→record window inside every apply (milliseconds), an install
  whose record was never appended (`installed; event NOT recorded` — `config
  vouch` on the host clears it; a re-apply is refused `403` until then), and a
  pointer re-aimed by hand. `run` and `serve` on the host refuse such a pointer
  too — definitively and recorded (`422`, `configuration not on record`), as
  does every control action authorized against it (`403` on an API apply),
  since they read pointer and ledger under the configuration lock and so never
  meet the in-flight window; an execution point is not handed it. Two of those
  three clear only when an operator acts, so a poller should back off rather
  than honor `Retry-After: 1` forever.
- A repaired ledger still vouches: after `audit repair control` the chain
  verifies, the pull answers `200` and runs execute when the pointer matches
  the last recorded install; the taint stays visible to `audit verify control`
  (exit 3) and `investigate`, not to the puller or the run.
- Who may pull is decided from the installed `roles/` after the whole
  snapshot's bytes are verified against the pointer, and the bytes served are
  verified again as they are read, so a tampered snapshot authorizes nobody
  and is refused for everyone (`500 store unusable`), with the host's log
  naming the cause. The ledger's vouch is checked after authorization, over
  the same hash: nothing is served unless the ledger vouches for it, but a
  refused pull never reads the ledger.
- Two answers precede authorization and disclose store state to any
  authenticated invoker: `404` (nothing is installed) and `500 store unusable`
  (the pointer or the roles file cannot be read, or the snapshot's bytes do
  not hash as the pointer) — there are no roles to decide with. `POST /v1/runs` already answers `422` for both states.
- Two snapshot classes cannot be distributed: a config file whose name is
  non-printable or over 200 characters, or whose bytes are not valid UTF-8 —
  `500 snapshot cannot be distributed as a bundle`. They run locally; rename
  or re-encode the file and apply. A snapshot over 8 MiB cannot be pulled by
  `config pull`.
- Signing is opt-in. With an Ed25519 signing key on the host (`config keygen`),
  both routes carry the operator's `signature` over a payload binding the hash
  to the ledger's identity, the install's version, and its time; `serve`
  verifies that signature against the bytes as it serves them and answers `200`
  only when the control ledger vouches for the pointer **and** a matching
  signature verifies — otherwise `503` *not yet signed* with `Retry-After`.
  That is usually the moment between an install and its signature, but it is any
  time the installed snapshot has no current signature: after `config keygen` on
  a configuration installed earlier, or a removed or stale `.sig`. It is not
  transient on its own — `config sign` writes the signature and clears it.
  A public key pinned at the execution point is what lets it prove the
  configuration is the one the operator installed, not just one a server
  stated. The root that installed and signed the configuration verifies it that
  way already: `run` and `serve` check the installed signature against a pinned
  key before executing, refusing a tampered or rolled-back install (see
  [`reference/config.md`](config.md) — `run --verify-key` and `verify.pub`).
  The pull answer carries the signature, so an edge can **adopt** the
  snapshot unaltered under the operator's pinned key (`config adopt`, see
  [the life of an adopted configuration](../control-plane-lifecycle.md#the-life-of-an-adopted-configuration));
  an edge that instead applies the pulled files signs them afresh with its own
  key. With no key
  configured nothing is signed, the puller's check is a content address against
  a hash the server stated, and the authenticated channel is the trust — so put
  TLS in front of `serve` (above). A broken key state fails closed with `500`
  on the pull, never a silent drop to unsigned: a **missing** public file is
  re-derived by `config keygen` (the private key still signs it); an
  **unreadable** one must be removed first, then `config keygen` re-derives it.
- `version` is a ledger sequence number, not an apply count: it advances on a
  kill-switch flip and on a re-apply of identical bytes. Key on `hash` for
  "did the bytes change", on `version` for "which install".
