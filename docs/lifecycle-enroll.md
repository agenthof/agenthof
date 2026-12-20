# The life of an enrollment

`agenthof enroll` brings something under governance without hand-editing YAML.
It has two journeys, covered in turn below: an **agent** from a signed card
(the first half of this page), and a **local MCP tool resource** an operator
has vetted, with no card (see [Enrolling a local MCP](#enrolling-a-local-mcp)).

## The life of an enrolled agent

One third-party agent, from a signed card an operator was handed to the
governed configuration it becomes and the contained run it is allowed. This
is `agenthof enroll`. It is the *install* side; for the *run* an enrolled
agent has, see [`lifecycle-spawn.md`](lifecycle-spawn.md) (an enrolled agent
runs only as a spawned child) and [`lifecycle.md`](lifecycle.md) (the run it
is). For the YAML, see [`trusted_signers`](reference/config.md#trusted_signers),
[`provenance`](reference/config.md) and the
[`enroll`](reference/config.md#control-plane-cli) command. For the executable
proofs, see the `enroll_*` journeys under
[`cmd/agenthof/testdata/script/`](../cmd/agenthof/testdata/script/) (fetch,
verify, consent, write, and the refusals, hermetically) and
[`scripts/e2e-refspawn-local.sh`](../scripts/e2e-refspawn-local.sh) (enroll →
apply → the enrolled agent spawns, and a root run of it is refused).

```
  operator                    agenthof enroll                         config dir      control ledger
    |  enroll <card-source>        |                                      |                 |
    |  --name N --role R           |-- authorized to enroll? --- no --------------------> refused (not_authorized)
    |                              |      | yes                            |                 |
    |                              |-- fetch the card (file | https) ------|                 |
    |                              |-- parse (strict) + VERIFY its JWS     |                 |
    |                              |     against trusted_signers --- no --------------------> refused (signature_failure)
    |                              |      | yes (one trusted kid)          |                 |
    |                              |-- content checks + Map;               |                 |
    |                              |     disclose what it REQUESTS +       |                 |
    |                              |     the card digest; write nothing    |                 |
    |  inspect (no --accept) ------|  <-- discloses, stops here (nothing recorded)           |
    |  --accept sha256:<digest> ---|-- re-fetch; digest still matches? -no------------------> refused (consent_declined)
    |                              |      | yes                            |                 |
    |                              |-- write NEW files only (agent,        |                 |
    |                              |     workflow, role) under the lock -->| agent/wf/role   |
    |                              |-- record the enrollment ----------------------------> success {signer, digest, requested, files}
    |                              |-- print the may_spawn + images: lines |                 |
    |                              |     for you to add by hand            |                 |
    |  apply  -> run as a spawn target (lifecycle-spawn.md); contained; refused as a root run
```

## What a card is

An agent card is JSON in the **A2A** shape (the interoperable agent-card
format), carrying an **Agenthof extension** that declares what the agent is
and what it needs: the artifact to run — an OCI image reference pinned by
digest (`ref@sha256:…`), a **host program** (a program id plus the content
hashes of its per-platform builds), or both — the interface it speaks (`a2a`), and the
capabilities it **requests** — tools, a model, an embedding model, and exec commands. A card may
also carry a separate, signed **distribution extension** naming where its image can be *pulled*
from, by digest (`registry`, for example `ghcr.io/…@sha256:…`), recorded alongside the build
artifact in [`provenance`](reference/config.md) so an operator can pull the image instead of
building it; the run admits an image carrying either digest. The card is
**signed** (a detached JWS over its canonical bytes). You get it from a
**card source** you curate: a local file, or an `https` URL. A card is a
**request, never a grant** — nothing in it grants the agent anything; a human
consents, you `apply`, and the four doors enforce at run time regardless.

## Signing a card

If you curate cards, `agenthof card` makes a curator key pair and signs a card
you have written; it does not author cards for you. It reads and writes only
the files you name: it edits no configuration and contacts nothing.

1. **Make a curator key pair.** `agenthof card keygen --dir curator` writes
   `curator/curator.key` (the private key, mode 0600; keep it with you) and
   `curator/curator.pub`, and prints the public key and a suggested `kid`. It
   never overwrites an existing pair. The printed `public_key` is the raw 32
   bytes in standard base64, exactly what a `trusted_signers` entry takes.
2. **Write the card.** A minimal one:

   ```json
   {
     "name": "Triage Bot",
     "version": "1.2.0",
     "capabilities": {"extensions": [{
       "uri": "https://agenthof.dev/ext/agent/v1",
       "params": {
         "artifact": "ghcr.io/acme/triage@sha256:<64 hex digits>",
         "interface": "a2a",
         "model": "fast",
         "tools": [{"resource": "code-search", "tools": ["search"], "mode": "read-only"}]
       }
     }]}
   }
   ```

3. **Sign it.** `agenthof card sign --key curator/curator.key --kid <kid>
   card.json` writes the signed card to stdout (or to `--out <path>`, which
   never overwrites). It refuses, writing nothing, a card that does not parse,
   one without exactly one Agenthof extension, an unreadable key, or a `kid`
   that could not be a `trusted_signers` entry (1 to 128 printable ASCII
   characters, no spaces). Signing **replaces** any signature the card already
   carries; co-signing is not supported.
4. **Hand over the public key and the card.** Give the operator the signed
   card, the printed `public_key` value, and the `kid`. `curator.key` is
   the private key and never leaves the curator. The operator, after
   confirming the public key with you out of band, adds it to the gateway's
   `trusted_signers`:

   ```yaml
   trusted_signers:
     - {kid: <kid>, key: <public_key>}
   ```

   and then runs `agenthof enroll signed.json ...` as described above.

Signing shows which key vouched for the card, not that the agent is safe: the
card stays a request, and the operator's consent and the doors decide what it
gets.

## What Agenthof checks, in order

Enrollment is a **control-plane action**, authorized the same way `apply` or
`enable` is: against the `enroll` operation a role declares, read from the
installed configuration. An unauthorized caller is refused **before anything
is fetched**, so `enroll` can never be turned into a fetcher. Then, on a
verified-authorized call:

1. **Fetch** the card — a local file or an `https` URL only. No shelling out
   to `git`, no cross-host redirects, a size cap and a timeout. ("A git repo
   of cards" means: clone it yourself, point `enroll` at the card file.)
2. **Parse**, strictly: duplicate, case-variant, and non-ASCII JSON keys
   rejected, size bounded, no trailing data. (Strict parsing is not cosmetic —
   a lax parser and the verifier disagreeing about which key wins is how a
   signed card gets read two ways.)
3. **Verify the signature first, before reading the card's contents.** The
   JWS must verify as **EdDSA** over the canonical card body against a key in
   the operator's [`trusted_signers`](reference/config.md#trusted_signers) —
   matched by key id, never a key taken from the card itself. With **no
   signers configured, every card is refused**: there is no trust by default
   and no way to skip the check. An unsigned card, an untrusted key, or a
   tampered body is a hard refusal. Only on a verified card does Agenthof read
   the extension and the requests.
4. **Fail fast on the content**: exactly one Agenthof extension, at least one
   pinned artifact form (an image digest or a host program's build hashes), and
   a supported interface, or a refusal that names the
   problem — still before anything is disclosed or written.

## The two-step consent

`enroll <source>` with no `--accept` **discloses and stops**: it prints
exactly what the card requests — the tools, model and embedding model it would be granted, the
exec commands (disclosed, never granted — see below), the artifact — with any
string that holds non-printable text refused rather than shown, and it prints
the card's **digest**. It writes nothing and records nothing.

`enroll <source> --accept sha256:<digest>` proceeds only if the re-fetched
card still hashes to the digest you consented to. The digest is the SHA-256
of the card's **canonical body with its signatures removed** — the bytes the
signature covers — so it is bound to what the signer signed, not to incidental
whitespace, and a re-signed card that changed nothing keeps the same digest.
A mismatch is a recorded decline.

## What gets written — and what does not

On accept, Agenthof writes **only new files**, created exclusively (an
existing agent, workflow, or role of the same name is never overwritten),
under the same writer lock `apply` takes, with the agent file written last.
If the enrollment cannot be recorded, the new files are removed — best-effort:
a crash between the write and the record can still leave files the ledger does
not know of, and those files, like any un-applied config, do nothing until a
recorded `apply`.

- an **agent** carrying a [`provenance`](reference/config.md) block (the
  artifact — whichever of the image reference and the host-program form the
  card carried — the card digest, the card version). The presence of that
  block makes the agent **spawn-only** (below).
- a **workflow** with one step naming it, and a **role** that owns that
  workflow. The role is dedicated to this agent and copies the
  `allowed_groups` of the `--role` you name as a snapshot — later edits to that
  source role do not follow — so you decide, at enroll time, who may invoke it.

The agent is written with the **requested** tool and model grants — but only
those that resolve to resources and models your own gateway already declares;
an unresolved id, a wildcard tool request, or an **exec** request is refused
or disclosed-but-not-granted rather than written, and a card that **requests a
sub-agent (`spawn`) is refused outright**. If the card names **no model**, the
agent is written with none and cannot call chat: both routes of the model door
(chat and embeddings) are default-deny, so a model is granted only when named. **`may_spawn` is
never written from a card.** Granting a trusted agent the right to launch this
untrusted one is a deliberate edit you make by hand: `enroll` **prints** the
exact `may_spawn` line and the supervisor `images:` entry for you to add, and
names them; it does not add them for you.

Nothing takes effect until you `apply`. Config is law; the card cannot bypass it.

## How an enrolled agent runs

Because its `provenance` block makes it **spawn-only**, an enrolled agent
**cannot run as a root run**. `apply` rejects an `endpoint:` or an `exec` on
it — there is nothing to dial — and the engine refuses to start it as a root
run, whether from the command line or the serve API. It runs **only as a
spawned child** of a trusted orchestrator you grant `may_spawn`: the spawn
door provisions it a compartment through the supervisor, governs every
model/tool/exec/spawn call it makes, and records them. That run is [the life
of a spawn](lifecycle-spawn.md).

So you do not run an enrolled agent by trusting its code — you run it only
through the one path that puts a box around it, and you lean on the
supervisor's confinement **tier** (how strong that box is, below), not on the
card's honesty. A lying or unknown agent is as governed and as recorded as any
other; what the box is worth is the operator's deployment choice.

## The record

Only the decisions Agenthof *commits to* are recorded, each one event naming
the agent:

- **`success`** — the agent enrolled; the event carries the verifying signer's
  key id, the card digest, the capabilities requested, and the SHA-256 of each
  file written.
- **`refused` / `not_authorized`** — the caller held no `enroll` grant (this
  one is recorded *before* a fetch).
- **`refused` / `signature_failure`** — the card did not verify; nothing
  written, and no card payload on the event.
- **`refused` / `consent_declined`** — a wrong `--accept` digest; nothing
  written (the event carries the signer, digest, and requested set of the
  verified card).

A **verified** card that then fails a content check, a `Map` refusal (a
wildcard, a spawn request, an unknown tool or model), or config validation —
and a correct `--accept` that then hits a busy lock, a changed installed
config, or a write failure — is refused on **stderr and not recorded**: an
attacker should not be able to fill the ledger by throwing malformed verified
cards at it. (Control-plane faults that any command meets — a broken installed
snapshot, a torn control ledger — record or report as they do for `apply`;
see [`reference/config.md`](reference/config.md#control-plane-cli).) An
**inspect-only** run (no `--accept`) writes nothing and records nothing.

`agenthof audit control` renders the enrollment line (`agent <name> enrolled
(card …)`); `agenthof investigate` surfaces the record in the timeline. The
exit code is `0` on an inspect or a successful enrollment, `1` on a refusal or
error, `2` on a usage mistake.

## What is enforced today, and what is reserved

Only what ships is a guarantee.

- **Today:** containment (spawn-only, enforced by `apply` and the engine);
  the verified-signature trust gate; disclosure and byte-bound consent;
  request-is-not-a-grant; the audit record; and the **artifact binding**
  (below).
- **The artifact binding.** The artifact the card pinned and you consented to
  is the only one an enrolled agent is allowed to run as. Two independent
  checks enforce it at spawn time:
  - **The confiner refuses to launch** a compartment whose artifact is not
    the consented one. Under **podman** it inspects the local image, requires
    a consented digest to be among that image's digests, and then runs the
    exact image it inspected (by its immutable image ID, with no pull), so a
    retag between the check and the run cannot swap it. Under **Seatbelt** it
    hashes the resolved executable and refuses to run it unless the hash is a
    consented one.
  - **The gateway refuses to admit** a spawned child whose *measured*
    artifact (what the supervisor reports its compartment was launched with)
    is not in the consented set. It takes the consented artifact from its own configuration, not from
    anything the supervisor returns, and does not rely on the supervisor
    having enforced anything, so the binding
    holds even against a supervisor that is lenient or predates it. A refused
    child is never driven. This is the backstop: the usual refusal comes from
    the confiner (above), recorded with the reason `spawn artifact refused`
    and no set was handed to Agenthof, so no `max_total_spawns` slot is used. The
    gateway's own refusal is recorded as `spawn artifact not consented`, and
    because a compartment set was provisioned it does count against
    `max_total_spawns`.
  - The receipt records the measured artifact (runtime-reported): `audit` and `investigate` print the measured
    artifact on the spawn line (see [`lifecycle-spawn.md`](lifecycle-spawn.md)).
- **Both artifact forms are accepted.** `enroll` takes the OCI
  `ref@sha256:…` form and the host-program form (a program id plus
  per-platform content hashes) and records whichever the card carries; a card
  may carry only the host-program form. Podman binds the image digest;
  Seatbelt binds a program hash. An agent can run only on a backend that
  enforces a form it consented to: an enrolled agent that carries only the
  OCI form is refused on a Seatbelt supervisor, and one that carries only a
  host-program form is refused on podman.
- **Bound only when the gateway is upgraded.** The binding is enforced
  because the gateway sends the consented artifact and then checks the
  measurement. Against an older supervisor that reports no measurement, an
  enrolled agent is refused (fail closed). A gateway that does not send the
  consented artifact leaves the supervisor nothing to enforce, so the agent
  runs unbound. Upgrade the gateway to get the binding.
- **Reserved:** per-publisher (author) signing of cards, and anything not
  described above, is a later direction, not a guarantee.

The honest limits of the binding:

- **The measured value is runtime-reported evidence, not proof.** The
  gateway's check compares what the supervisor reports against what you
  consented to. A malicious or compromised supervisor that misreports the
  measurement defeats the gateway check; the gateway guards a lenient,
  older or misconfigured supervisor (for example a wrongly mapped image),
  not a lying one. The confiner's own refusal is the stronger of the two for
  the artifact it launches. Trusting the supervisor remains the operator's
  deployment choice.
- **Seatbelt binds the launched executable only.** The program hash covers
  that file's bytes. It does not cover libraries it loads, the interpreter a
  `#!` line names, or host files the program reads. The window between
  hashing the file and executing it is narrowed (the resolved file is the one
  executed, with no copy) but not closed: a writer to that file can still
  swap it in the gap. The program id binds nothing at run time (the path comes
  from the operator's mapping; only the hash binds), and arguments or scripts
  the executable loads are not covered. And a Seatbelt compartment is host-readable and has no
  resource caps (below). The podman image-digest binding is the stronger of
  the two.
- **A digest is not a verdict on the artifact.** The binding is about *which*
  artifact was launched, not whether that artifact is safe, and the measured
  value is runtime-reported, not proof. The doors still govern everything it
  does.

## Limits, stated plainly

- **The card is a request, never a grant.** On accept, Agenthof writes the
  requested grants, but every grant resolves against your own gateway, no
  wildcard and no `may_spawn` is taken from a card, and the doors enforce
  default-deny at run time regardless of anything the card claimed.
- **The ledger records *verified* provenance; it does not make unverified
  agents impossible.** Anyone who can write the configuration directory can
  hand-author the same agent file, with the same `provenance` block, and no
  `enroll` event. What `enroll` guarantees is that *its* path verifies a
  signature and records what it verified — not that nothing else can put an
  agent in config. The config directory is still the operator's to protect.
- **Trust is the curator's signature.** In this release a card is signed by
  the curator of the repo you pull it from, already mapped to your namespace;
  you trust that key. Per-publisher (author) signing is a later direction.
- **Containment is the supervisor's, graded on the record.** As with any
  spawn, Agenthof runs nothing and confines nothing itself; how strong the box
  is depends on the tier the run's spawn line names — a shared-kernel container
  or OS sandbox, never a VM — and is the operator's deployment choice. Under
  the Seatbelt tier in particular a child is **host-readable** (it can read any
  file the operator's user can, outside the supervisor's own roots) and runs
  with no resource caps; the podman tier is a shared-kernel container. See
  [`lifecycle-spawn.md`](lifecycle-spawn.md#limits-stated-plainly). What
  Agenthof guarantees is that the agent runs *only* where the supervisor put
  it, governed and recorded, or not at all.

## Enrolling a local MCP

An operator has installed a local MCP server (a program that speaks the Model
Context Protocol over stdio) and wants it governed: reachable only through
the tool door, only by an agent that is granted it, and only for the tools
the operator named. There is no signed card here. The operator **is** the
vetting: they chose the install, the command and the tools, and
`enroll mcp` records that decision. The ceremony has the same shape as the
card journey: authorize, disclose, consent by digest, write, record.

```
  operator                 agenthof enroll mcp                   working config    control ledger
    |  enroll mcp <name>        |                                      |                 |
    |  --command ... --socket   |-- authorized to enroll? --- no --------------------> refused (not_authorized)
    |  --token-env --tools      |      | yes                           |                 |
    |                           |-- name free? validate the proposal    |                 |
    |                           |     in memory (nothing written)       |                 |
    |  inspect (no --accept) ---|  <-- discloses argv, env NAMES, egress, tools,         |
    |                           |      accept-digest; stops (nothing recorded)           |
    |  --accept sha256:<d> -----|-- digest of the proposal matches? -no----------------> refused (consent_declined)
    |                           |      | yes                           |                 |
    |                           |-- edit in place, under the lock ----->| tool resource   |
    |                           |     (+ with --grant: one read-only    | (+ one grant)   |
    |                           |      grant on the named agent)        |                 |
    |                           |-- re-validate the written files       |                 |
    |                           |-- record the enrollment -----------------------------> success {resource, command,
    |                           |                                       |                  env names, tools, egress,
    |                           |                                       |                  granted_to, digest, file hashes}
    |  apply  -> installs; refbridge launches the MCP from the governed slice;
    |            the tool door verifies the command and enforces the grant
```

### What the operator supplies

```
agenthof enroll mcp <name> --command "<abs argv>" --socket <abs path> \
    --token-env <NAME> --tools a,b [--env N,..] [--egress host,..] \
    [--grant <agent>] [--from-paste] [--accept sha256:<digest>]
```

- **The command** is the launch argv; its first element must be an absolute
  path to an install you already made. A fetch-at-spawn launcher (`npx`,
  `npm`, `uvx`, `pipx`, `bunx`) is refused: it would pull whatever the
  registry serves at launch time, so there is nothing pinned to vet.
  `--from-paste` reads a pasted `{command, args, env}` MCP configuration on
  stdin instead; every pasted env **value** is discarded on the spot, and only
  the names survive.
- **The socket and token variable.** `--socket` is the absolute path the
  bridge fronts the MCP on; `--token-env` is the **name** of the environment
  variable the gateway reads the bearer token from. A value in that slot is
  refused, never echoed.
- **The tools.** `--tools` names the read-only tools explicitly. `*` is never
  written. **Nothing is run at enroll time** to discover them: the operator
  states them, and the door later holds the agent to exactly that list.
- **Env names and egress.** `--env` lists environment variable **names** to
  pass through to the MCP, never values. `--egress` lists the hosts it may
  reach; empty means no network.

### Authorization, disclosure, consent

Like the card journey, enrollment is authorized against the `enroll` control
operation a role declares in the installed configuration; an unauthorized
caller is refused first and the refusal is recorded.

With no `--accept`, `enroll mcp` **discloses and stops**: the exact argv, the
environment variable names, the declared egress, the read-only tools, whom (if
anyone) they would be granted to, the resource exactly as it would be written,
and an **accept-digest**, the SHA-256 of that proposed resource. It writes
nothing and records nothing. The digest binds the resource body shown; check
the name and the `--grant` target yourself, they are not inside it.

`--accept sha256:<digest>` proceeds only if the proposal still hashes to the
digest you consented to. A mismatch is a recorded `consent_declined`.

### What gets written

On accept, under the same writer lock `apply` takes, Agenthof edits the
**working** configuration in place (comments and layout are preserved):

- a **tool resource** in `gateway.yaml` carrying the governed launch spec:
  the command, the env names, the egress and the read-only tools; and
- if `--grant <agent>` was given, one **named read-only grant** of exactly
  those tools on that agent's file.

It then reloads and re-validates the written files, and only then appends the
`enroll_mcp` event. Any failure before that reverts the edits.

**Propose, not install.** `enroll` writes the working configuration and
ledgers the decision; it installs nothing. `apply` is its own act. And with no
`--grant`, the resource is written **inert**: unreachable by any agent until
one is granted it (default-deny).

### The record

One event, `enroll_mcp`, authorized by the `enroll` operation, carrying: the
resource name, the command, the env names, the read-only tools, the declared
egress, the agent it was granted to, the accept-digest consented to, and the
SHA-256 of each file written. There is **no card digest and no signer**,
because there was no card. A wrong `--accept` records `refused` /
`consent_declined`, and a caller without the grant records `refused` /
`not_authorized`. Other refusals (a name already in use, a configuration that
does not load or validate, a busy lock, a changed installed configuration)
print on stderr and are not recorded. `agenthof audit control` renders the
line `resource <name> enrolled`; the command and the rest stay in the record
for anyone reading it raw.

### How an enrolled MCP runs

After `apply`, the resource is part of the installed configuration. refbridge
launches the MCP from that governed slice, inside the supervisor's
compartment (see [`lifecycle-spawn.md`](lifecycle-spawn.md)). Each tool call
then passes the tool door, which verifies the launched **command** against the
applied configuration and enforces the grant's allowlist: an agent can call
only the tools it was granted, and an ungranted agent cannot reach the
resource at all. The call is ledgered like any other tool call
([`lifecycle.md`](lifecycle.md)).

### What is enforced today, and what is reserved

Only what ships is a guarantee.

- **Today:** the `enroll` authorization; disclosure and digest-bound consent;
  the in-place, validated, reverted-on-failure edit; the inert default;
  the explicit read-only allowlist; the command check at the door; the
  audit record.
- **Reserved, not shipped:** remote MCP enrollment by URL; a secret store
  beyond environment variables (such as a keychain); `connect`/OAuth
  flows; a chat front for enrollment; cryptographic attestation of the
  launched program; and listing an MCP's tools by asking it.

### Limits, stated plainly

- **The pin is the operator's vetted install path, not a measurement.**
  Agenthof does not hash or fingerprint the MCP's code. It checks that the
  command it launches is the command you consented to. Whether that program
  is trustworthy is your judgment, made when you installed it.
- **The door verifies the command only.** `env_passthrough` and `egress` are
  declared configuration, recorded and disclosed, but not checked by the door
  at call time. What a compartment can actually reach is the supervisor's
  tier, as for any spawn.
- **The command is permanent.** The argv is written verbatim to the
  configuration and to the append-only ledger, and cannot be taken back out.
  Put secrets in environment variables (names only), never in arguments.
- **Two crash windows, inherent to writing first and recording second.**
  If the process dies after the configuration is edited but before the event
  is appended, the files are changed with no record, and re-running then
  refuses with "already a tool resource". And if an append reaches disk but
  returns an error, the edits are reverted while a recorded success remains
  whose file hashes describe files that no longer exist as written. Either
  way the edit does nothing until a recorded `apply`, and the ledger is the
  limited, not-tamper-proof evidence described in
  [`concepts.md`](concepts.md), not a guarantee that no one else wrote the
  configuration.

## Editing an enrolled agent's grants

Enrollment creates an agent with its initial grants. `registry enable` and
`registry disable` are the coarse kill switch. Between the two sits the
fine-grained edit: changing what an already-enrolled agent may reach, one
grant at a time, without re-enrolling it. `registry grant` and `registry
revoke` do that. The ceremony again has the same shape: authorize, disclose,
consent by digest (for `grant`), write, record.

```
  operator               agenthof registry grant|revoke             agent file     control ledger
    |  grant <agent> ...       |                                        |                |
    |                          |-- role lists this verb? -- no ---------------------> refused (not_authorized)
    |                          |      | yes                             |                |
    |                          |-- edit in memory; widens (grant) or     |                |
    |                          |   narrows (revoke)? wrong way -> refused, nothing written |
    |  grant, no --accept -----|  <-- discloses before/after + accept-digest; stops (nothing recorded)
    |  grant --accept <d> -----|-- digest of the edited file matches? -no------------> refused (consent_declined)
    |                          |      | yes                             |                |
    |  revoke (no prompt) -----|-- edit in place, under the lock ------->| edited         |
    |                          |-- re-validate the written files         |                |
    |                          |-- record the change ---------------------------------> success {change, (digest)}
    |  apply  -> installs the edited configuration; the four doors enforce it
```

### The verb is the direction

The two verbs are not interchangeable, and neither can be talked into doing
the other's job.

- **`grant` only widens.** A new tool grant, more tools on an existing grant,
  a read-only grant raised to read-write, a chat or embedding model route
  set or changed, a new exec allowlist entry, or a new `may_spawn` target.
- **`revoke` only narrows.** Dropping a grant, removing named tools from one,
  lowering read-write to read-only, clearing a model or embedding route,
  removing an exec allowlist entry, or removing a `may_spawn` target.

A request that would go the wrong way is refused with a pointer to the right
verb, and nothing is written. Authorization follows the verb: a role lists
`grant` and `revoke` in its `control:` operations separately, and neither
implies the other, so a role can be allowed to narrow without being allowed
to widen. As with every control action, the check is against the
**installed** configuration, default-deny, and an unauthorized caller is
refused first and the refusal recorded.

### What the operator supplies

```
agenthof registry grant  <agent> (--tool <resource> [--tools a,b] [--mode read-only|read-write]
                                  | --model <m> | --embedding <m>
                                  | --exec <exe> [--exec-arg <token>]...
                                  | --may-spawn role/workflow) [--accept sha256:<digest>]
agenthof registry revoke <agent> (--tool <resource> [--tools a,b | --mode read-only]
                                  | --model | --embedding
                                  | --exec <exe> [--exec-arg <token>]...
                                  | --may-spawn role/workflow)
```

Exactly one of a tool grant, the chat model, the embedding model, an exec
allowlist entry, or a `may_spawn` target is changed per invocation, so each recorded event is about one thing. A tool
grant with no `--tools` covers every tool on the resource, and a new grant
defaults to read-only. A model named in a `grant` must already be defined in
the installed configuration: an agent is never pointed at a route the
installed gateway does not have. Naming individual tools to remove from a
grant that covers all tools is refused, because the remainder cannot be
written down; revoke the whole grant and grant what should remain.

**Exec allowlist entries (fronted agents).** `--exec <exe>` with optional,
repeatable `--exec-arg <token>` adds (`grant`) or removes (`revoke`) one entry
of a fronted agent's `exec.allow` list. Each `--exec-arg` is one argument,
taken byte for byte (a comma is not a separator). An entry with no arguments
allows that executable with any arguments; one with arguments allows commands
that begin with them. `revoke` removes one exact match only. A `grant` that an
existing, broader entry already covers (the same executable, with an argument
prefix that is a prefix of the request) is reported as a no-op and writes
nothing. A `revoke` that leaves a broader entry still covering the command, or
that matches no entry while a broader one covers it, says so, because the agent
can still run that command through the broader entry. Exec is not valid
on an agent enrolled for spawn only, and the command refuses it. Only the
allowlist is edited: a `grant` on an agent that declares no exec runtime is
refused (configure `exec.runtime`, `url` and `timeout` by hand first), and
revoking the last remaining entry is refused, since dropping the whole exec
block is a configuration change to make by hand.

**`may_spawn` targets.** `--may-spawn role/workflow` adds (`grant`) or removes
(`revoke`) one `{role, workflow}` target — a child run the agent may start
through the spawn door. A `grant` names a target that must resolve: the role
and workflow must exist and the role must own the workflow, in a configuration
whose gateway sets the spawn caps and supervisor, or validation refuses it.
Unlike exec, the last `may_spawn` target **may** be revoked — an empty
`may_spawn` is the valid "spawns nothing" default-deny state — and the emptied
key is removed. A target already present is a no-op `grant`; a target the agent
does not hold is a no-op `revoke`.

### Consent: `grant` always, `revoke` never

With no `--accept`, `grant` **discloses and stops**. It prints the effective
widening (for a tool grant, what the agent holds on that resource before and
after the edit, not merely what was asked), notes when the agent was enrolled
from a card and the widening goes beyond what that card requested, and prints
an **accept-digest**: the SHA-256 of the edited agent file. It writes nothing
and records nothing, and exits successfully.

`--accept sha256:<digest>` proceeds only if the file still hashes to the
digest you consented to, checked again under the lock so a change between
disclosure and write is refused. A mismatch is a recorded `consent_declined`.
The digest binds the one agent file, not the rest of the configuration
directory; if other edits are pending there, the output says so, because
`apply` installs the whole directory.

`revoke` never prompts. Narrowing is the safe direction, so it is authorized
and recorded but not gated on a digest.

An edit that changes nothing (a grant the agent already holds, a revoke of
something it does not) is reported, written nowhere and recorded nowhere.

### What gets written

Under the same writer lock `apply` takes, Agenthof edits the agent's file in
the **working** configuration in place (comments and key order are kept, the exact
bytes are not; a removed grant takes the comment written above it with it). It then reloads and
re-validates the written configuration, and only then records the event. Any
failure before that reverts the edit.

**Propose, not install (natively).** Like `enroll`, these verbs write the working
configuration and ledger the decision; they install nothing. What they write
is a **request**: configuration that is law only once `apply` installs it, and
that the four doors then enforce. Neither verb gives an agent a capability by
itself, and a widened grant changes nothing at run time until a recorded
`apply`.
Over `serve` there is no working copy, so a committed edit installs: see
"Over `serve`" below.

### The record

One event per change: `grant` (authorized by the `grant` operation) or
`revoke` (the `revoke` operation), naming the agent and carrying the
**effective** change: the kind (tool, model or embedding), the resource,
tools and mode as the agent holds them afterwards for a widening, or as
removed for a narrowing, or the previous and new value of a model route. A
successful `grant` also carries the **accept-digest** consented to. A caller
without the operation, or with no installed configuration to authorize
against, records `refused` / `not_authorized`; a failed token check records
`refused` / `token_verification_failed`; a wrong `--accept` records
`refused` / `consent_declined`.
Other refusals (an unknown agent, a configuration that does not load or
validate, a `grant` whose effect would narrow a grant the agent already holds,
an edit that a YAML anchor or merge key (`<<`) would spread to another field or
that would strand an alias, a busy lock) print and are not recorded. A flag
that itself names the wrong direction, such as `revoke --mode read-write`, is a
usage error (exit 2).
`agenthof audit control` renders each record as a plain line naming the
direction, the change and the agent.

### How an edited grant takes effect

After `apply`, the edited agent is part of the installed configuration. The
tool door admits only the tools the agent's grants cover (a read-only grant
reaches only the tools the resource classifies read-only), and the model
door only the routes it names; a revoked grant is simply no longer there to
be used, and `apply` is also what makes that true for the next run. The
calls are ledgered like any other ([`lifecycle.md`](lifecycle.md)).

### Over `serve`

The same two verbs reach a running `agenthof serve` with `--server <url>` (or
`AGENTHOF_SERVER`) and a token (`--token` or `AGENTHOF_TOKEN`) — the same way
`apply`, `run` and `ask` select a server. When a server is targeted the token
is the caller's identity, and `--config`, `--control-log`, `--as` and
`--groups` are ignored; the edit is made to the server's **installed**
configuration, not to any working copy. With no server targeted — neither the
flag nor the variable — both verbs edit the local working copy instead, and
installing is a separate `apply` (the native flow above).

```
  client                  serve                                   installed config     control ledger
    | grant|revoke --server ... (no --accept)                          |                    |
    |                       |-- caller holds the verb AND apply? -- no -----------------> refused (not_authorized)
    |                       |-- edit a copy of the installed config   |                    |
    |  <-- before/after, accept-digest, installed hash (nothing installed, nothing recorded)
    | ... --accept <digest> --if-installed <hash>                      |                    |
    |                       |-- installed hash still <hash>? -- no --> 412 (not recorded)
    |                       |-- recomputed digest == <digest>? -- no --------------------> refused (consent_declined)
    |                       |-- install the one edited agent file ---->| replaced           |
    |                       |-- record the install, then the change ------------------------> config applied; grant|revoke
```

- **Two phases, and the server keeps nothing between them.** A bare
  invocation only **discloses**: it shows the effective before and after, the
  `accept-digest` of the edited agent file and the installed configuration's
  hash, and says nothing was changed. It installs nothing and records
  nothing of its own. The commit re-runs with `--accept sha256:<digest>
  --if-installed sha256:<hash>`, both copied from the disclosure; the server
  re-derives the edit from the installed configuration and refuses a digest
  that is not the one it just computed. This holds for `revoke` too: over
  `serve`, a revoke is also disclosed first and committed second, so a bare
  `revoke --server <url>` changes nothing. (Natively, `revoke` never
  prompts.) Because these verbs honour `AGENTHOF_SERVER` (as `apply`/`run`
  do), a bare `revoke` with the variable exported discloses and exits `0`
  without narrowing anything — so a scripted `registry revoke … && apply …`
  no longer revokes. Commit the narrowing with `--accept`/`--if-installed`
  against the server, or unset the variable for the native local flow; there
  is no way to force a local edit while the variable is set (as with the
  sibling commands).
- **A commit installs.** The native verbs edit a working copy and leave
  `apply` to you. Over `serve` there is no working copy: the commit installs
  the edited configuration through the same path `apply` uses, so the
  ledger gets the usual `config applied` record followed by the `grant` or
  `revoke` record, each with the way in (`origin`, via the API). If the
  server signs installs, the new install is signed; if signing fails the
  change stands and the client exits 1, naming the remedy.
- **Authorized twice over.** Because a commit installs, the caller's role must
  grant both the editing operation (`grant` or `revoke`) and `apply`, judged
  against the installed roles, and in the disclosure phase as well as the
  commit, so a caller who may not install is never shown the before and
  after. A caller lacking either gets `403`, recorded as a refusal.
- **A moved configuration is `412`.** If the installed configuration changed
  after the disclosure, the commit is refused with the current hash, nothing is
  installed and nothing is recorded; run again without `--accept` to see the
  change against the new configuration. A busy writer lock is `409`. A wrong
  digest is recorded as `consent_declined`; other refusals (an unknown agent,
  an edit that would not validate, one a YAML anchor would spread) print and
  are not recorded, as natively.
- **A disabled agent does not block an edit.** While the kill switch holds an
  agent disabled, the installed configuration carries a finding that a
  workflow still references it. An edit over `serve` is judged on what it
  introduces: that one inherited finding is tolerated, the agent stays
  disabled, and every other validation finding (each compliance floor
  included) still refuses the edit.
- **Exit codes.** `0` for a disclosure, a no-op, or an installed change; `1`
  for a refusal, a failed precondition, or a rejected token; `2` for a usage
  error (a commit needs both `--accept` and `--if-installed`); `13` when the
  change is installed but its `grant` or `revoke` record is **not** on the
  ledger — the install stands, so check the server's control ledger rather
  than retrying blindly.

Two things follow from editing the server's configuration:

- **Your local copy goes stale.** A grant or revoke made over `serve` changes
  the installed configuration only. A `--config` directory you keep locally is
  not updated, and a later `apply` from it would install the older
  rights, undoing the change. Pull the installed configuration
  (`config pull --server`) before editing locally again.
- **The witness is the server's.** As for `apply` over the API, the record's
  witness is the serving host's OS user and hostname; it corroborates nothing
  about the caller, and the token is the evidence of who asked.

### What is enforced today, and what is reserved

Only what ships is a guarantee.

- **Today:** the native `registry grant` and `registry revoke` commands,
  covering tool grants, the chat and embedding models, exec allowlist entries
  and `may_spawn` targets; the per-verb authorization; disclosure and
  digest-bound consent for `grant`; the in-place, validated,
  reverted-on-failure edit; the record.
- **Today, over `serve`:** the same edits through `--server <url>` (or
  `AGENTHOF_SERVER`), so a client reaches them without file access, as a
  two-phase disclose-then-commit against the server's installed
  configuration (see "Over `serve`" above). Unlike the native commands, a
  committed edit over `serve` **installs**.
- **Reserved, not shipped:** the native-only advisory listed under "Limits"
  below, as an additive field on the `serve` answer.

### Limits, stated plainly

- **Disclosure is not a measurement.** The digest proves you consented to the
  bytes shown, not that the widened reach is wise. Whether the agent should
  hold it is your judgment.
- **The edit does nothing until applied.** Between the edit and `apply`, the
  working configuration and the installed one differ; the ledger records the
  request, not that it is in force.
- **Over `serve`, one native advisory is not shown.** The native disclosure
  notes when revoking an exec entry leaves another entry that still covers the
  same command. The `serve` answer carries the structured change and the
  before and after lists, but not that note, and an unsigned install is
  recognized by its message text rather than a field. Read the before and after
  lists; adding these as structured fields is reserved.
- **A crash can leave an install without its grant record.** Over `serve`, if
  the process dies after the install is recorded but before the `grant` or
  `revoke` record is appended, the install stands with only its `config
  applied` record; re-running the same request then finds nothing to change.
  In the ledger it shows as a `config applied` event via the API with no
  `grant` or `revoke` after it — the same shape a plain `apply --server`
  leaves, so compare the before and after snapshots to tell them apart.
  The ledger is the limited, not-tamper-proof evidence described in
  [`concepts.md`](concepts.md).
- **A crash can split the write from the record.** If the process dies after
  the file is edited but before the event is appended, the file is changed
  with no record. And if the append reaches disk but returns an error, the
  edit is reverted while a recorded success remains that describes a change
  no longer in the file. The ledger is the limited, not-tamper-proof
  evidence described in [`concepts.md`](concepts.md), not a guarantee that no
  one else wrote the configuration.

## See also

- [`lifecycle-spawn.md`](lifecycle-spawn.md) — the contained run an enrolled agent has.
- [`lifecycle.md`](lifecycle.md) — the life of a run.
- [`control-plane-lifecycle.md`](control-plane-lifecycle.md) — the control operations a role may hold, including `grant` and `revoke`.
- [`reference/config.md`](reference/config.md#control-plane-cli) — the `enroll` command, `trusted_signers`, `provenance`.
- [`concepts.md`](concepts.md) — the what and why behind the doors and the ledger.
