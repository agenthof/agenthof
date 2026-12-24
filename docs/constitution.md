# The Agenthof Constitution

This document states the invariants every change to Agenthof must honor.
Where it and any other document disagree, this constitution wins.

## Article I — Containment by governance

Capability reaches an agent only through governed, logged doors: the tool/MCP
gateway, the exec gateway, and the model gateway. Where a door injects a
credential, the agent never holds it. The tool/MCP gateway injects a resource
credential per call. The model gateway injects the per-role provider key, so
a fronted agent reaches models through Agenthof and never holds that key.
Allowlisted commands run in a trusted operator-side runtime — the reference
one is `refexec`, which confines each command on the operator's host — that
runs each command on the agent's behalf and attests it first-hand, and each
is recorded. There is no agent-asserted exec: an agent's own report of a
command it ran is not a record, and a call to report one is refused at the
door and that refusal recorded. First-hand exec is a core capability.
Agenthof runs no commands itself — exec containment is the operator's
runtime's job, not Agenthof's — so Agenthof-run exec stays rejected, and the
first-hand record trusts that runtime the way the tool door trusts a declared
bridge; no document may describe either record as tamper-proof. The
agent runs in an operator-provided sandbox. That sandbox's network and exec
confinement is required, and Agenthof does not verify it. A run admitted for execution at an enrolled
execution point (Article VI) runs behind that point's doors, runtime and
sandbox, and the party that operates the point is the operator of everything
this article requires there: its doors enforce what that party's host lets
them enforce, its sandbox is that party's to provide, and its runtime's
first-hand record is first-hand to that host, not to the control plane that
admitted the run. Where a point is enrolled as operated by its invoker, those
doors are that person's guardrail on the agent, and Agenthof describes them
as nothing more: they do not bind the person who runs them. Agenthof takes a
point's operator from its enrollment, a declaration it does not verify. A
door the control plane's operator runs is not weakened by this; a door
another party runs is never described as one the control plane enforces. No change may add
an unmediated network call, or a credential stored where an agent's config or
runtime can read its value.

## Article II — Identity

Every action carries three identities:

1. **Invoker** (human) — subject, issuer, and groups, established by a
   pluggable authenticator (`static` for dev, `oidc` for production).
2. **Agent** (workload) — its entry in the registry. The registry is the
   agent's identity provider; no agent gets an external identity object.
3. **Delegation binding** (per run) — `invoker → role → workflow → agent →
   run-id`, stamped on every ledger event and every gateway call.

For a run admitted for execution at an enrolled execution point (Article
VI), the control plane records on the admission, and the point on the run's
first event, which point and the operator class its enrollment declared.
This is where the run was admitted to execute — provenance beside the
delegation binding — not a fourth identity: no action is attributed to a
point and a point is never accepted as an invoker; a point asks and reports,
as Article VI bounds it, and authorizes nothing.

The external credentials Agenthof injects live only in its gateways, never in
agent config or agent runtime state; config may reference an env-var name,
never a secret value. Agenthof never sends an enrolled execution point
(Article VI) an external credential that serves more than one invoker — a
role's provider key, or a resource credential a gateway injects for a role —
and offers no operation that places one on a point from the control plane.
Where a point's operator places a credential in that point's gateways, it is
that operator's to hold and to answer for: the door there injects it as
Article I describes, and the control plane neither holds nor sees it. At a
point enrolled as operated by its invoker, injection keeps a credential from
the agent, never from that person, and no Agenthof document describes it
otherwise. The client credential a point authenticates with is the point's
own: the host holds it outside any agent's config and runtime, and it is
never injected at a door. Credentials Agenthof does not govern — e.g. a key a
non-conforming agent obtains outside Agenthof's gateways — are the
operator's, outside Agenthof. Only mature, universally supported standards are
load-bearing: OIDC login and M2M client-credentials. Emerging agent-identity
standards (token exchange, SPIFFE/WIMSE, IdP agent-SSO products) are optional
federation upgrades, never prerequisites for a release.

An enrolled execution point authenticates to the control plane as a host, by
M2M client-credentials, under the client identity its enrollment recorded.
That establishes which enrolled client is asking and reporting — that the
caller holds its credential — and no person, and not which machine holds
that credential. It does not by itself admit a run: a run at a point is
admitted only for an invoker the control plane has itself authenticated. A
run started beneath an admitted run is requested by the point alone; the
control plane admits it only for the invoker it authenticated for the first
run, whom it does not authenticate again.

A run may pause for a human to consent to a consequential action before it
proceeds. The consent decision — grant or denial, its reason, and the identity
that gave it — is recorded on the run ledger as its own event, so what a human
approved, or refused, is part of the record rather than a prompt that left no
trace. This is a consent gate: the run's own invoker consents, and the
approver is one of the three identities above, not a fourth. A separate,
role-based approver (four-eyes approval) is a reserved extension and is not
claimed here.

## Article III — The ledger

Every action an agent takes, and every refusal (invalid identity, exceeded
budget, disabled agent), is an event in the ledger. Every event carries the
full delegation binding. The ledger is hash-chained: each event carries the
SHA-256 of the exact bytes of its predecessor's line (genesis: empty
string), and `audit` verifies the chain. The chain makes accidental
corruption — and any edit, deletion, or reordering of committed events that
does not recompute every later link — detectable. It does not by itself detect truncation of the tail or wholesale regeneration of the file; those are detectable only against a chain head recorded off the machine. Agenthof prints the control-log head after each append and does not store it itself. Where a control root declares `anchor: tlog`, the operator may pin the control-log head to an external append-only transparency log (`audit anchor`); the ledger then records which head was anchored, which log entry holds it, the log's proof of inclusion, and which log key signed for it — never a credential, never a secret. A head so anchored is tamper-evident and independently verifiable: whoever holds the anchor's reference and the log's public key can check, against the log's own proof, that exactly that head was entered, with the integration time the log records; `audit verify control` fails on any anchor the chain records whose head it no longer reproduces, and a reference held off the machine is checked with `--expect-head seq:hash`. The guarantee is bounded, and Agenthof states the bounds: records appended after the last anchor are evidenced only by the chain until the next anchor; a verifier that takes the log's key from the log, or the log's address from the root being verified, trusts what it was handed and is not independent; a log the verifier cannot reach, or a log key other than the one the verifier trusts, is reported as unverifiable, never as tampering; and the ephemeral key that signs a log entry proves nothing beyond the log's requirement for one. Where a control root additionally declares `anchor_runs`, a run's own ledger may be pinned the same way once the run has finished: an operator enters its final head into the same transparency log (`audit anchor --run` for one run, `audit anchor --pending` for every run not yet anchored), and the proof is recorded beside the run's ledger, never inside it — a run's ledger has one writer and nothing follows its final event — so the receipt and its proof travel together and verify alone. A run so anchored is tamper-evident and independently verifiable under the same conditions and bounds as the control ledger, with these stated: a run is anchored when the operator files it, and until then its receipt reads as not anchored, which a reader cannot tell apart from a run that was never meant to be anchored or from a run whose proof was removed; only the fingerprint leaves the machine, never a run's events, prompts or artifacts; a run that never reached its final event is not anchored; and a run whose receipt was anchored has its whole recorded chain covered by that one anchor. `audit verify` fails on a run anchor whose head the run's chain no longer reproduces, and reports a log it cannot reach, or a log key other than the one the verifier trusts, as unverifiable, never as tampering. Where a control root declares `sink: worm`, sealing a segment also writes the sealed segment's exact bytes to write-once storage the operator brings, under a compliance-mode retention lock the storage provider enforces, and the seal does not complete until that copy is confirmed; the seal record names where the copy is and the date its lock lasts to. Within that period the protected copy of a sealed segment cannot be deleted, altered or shortened by any storage operation, whoever issues it, the account's owner included; the provider's one escape is closing the account, which is outside Agenthof's view and is not silent — this is the one claim for which the words write-once and immutable are used, and they describe that copy alone, for that period alone, on the strength of the provider's compliance mode, which Agenthof does not run and verifies only by reading what the provider reports. `audit verify control` fails on a sealed segment whose protected copy is missing, locked less strongly or less long than the seal recorded, or holds other bytes, and on an object the sink holds for the ledger that no verified local segment accounts for; a sink the verifier cannot reach is reported as unverifiable, never as tampering. The bounds are stated: the active segment, every local file, and any segment sealed before the root declared the sink are ordinary files with no protected copy; a consistent rewrite of the whole local set is caught by the sink only where the rewritten set no longer accounts for what the sink holds, and by an anchored head checked against a reference held off the machine; and when the retention period ends the copy is a file like any other. Where a run is admitted for execution at an enrolled execution point (Article VI), its record has two classes, and every Agenthof surface that shows it names the class of what it shows. What the control plane recorded itself is witnessed: that it admitted the run, for whom, at which point and under which configuration; for each report it accepted, up to which line of the run's ledger, with which head, and when it arrived; and that it refused a report, and why. Refused reports are a stated exception to this article's rule that every refusal is an event: past a bound Agenthof documents, for each run and for each point, the control plane records that further reports were refused and not each of them, so a single refusal past that bound cannot be told from the rest. It keeps that record in a hash-chained ledger of its own, whose events carry the run's delegation binding and which `audit` verifies. A report from an enrolled point for a run the control plane never admitted is refused and recorded, to the same bound, in a ledger the control plane keeps for that point — hash-chained, and verified by `audit`, as its record of a run is — which names the point and carries no delegation binding: there is no run, and so no binding, to carry, and this is the stated exception to this article's rule that every event carries one. The run's own ledger, written at the point and sent to the control plane, is reported: the control plane checks each line's form and link on receipt and keeps the bytes it received, and from the moment it records a receipt, a change to a received line, a shortened ledger, or a second ledger for the same run is detectable against what the control plane holds. The bounds are stated, on both sides. A report is evidence of what the point said, not of what the point did: an action the point never reported, a ledger the point composed without acting, anything changed before it was sent, and anything done outside the doors are not detected, and the times inside reported lines are the point's — only arrival is the control plane's. What a reported line contains is the point's too: the control plane writes no secret and no artifact body into its own record, and does not vouch that a point wrote none into a report. The control plane's own record and its copy of a report are ordinary files: a consistent rewrite of them on the control plane's host is not detected by the chain alone; where the root declares `anchor_runs`, a finished report may be anchored as any finished run is, and the anchor then covers the bytes the control plane received — it makes a later change to them evident and adds nothing to whether they were true — but the control plane's record of a run is never closed and so is not anchored as a run is. The control plane's acknowledgement to a point is not signed, so a point cannot later prove what was received. Detection lasts while the control plane retains the bytes. A run admitted and never reported, or reported in part, reads as incomplete, which a reader cannot tell apart from a point that stopped or lost its connection; a point the control plane does not hear from is reported as silent, never as tampering. A run's ledger still has one writer: the control plane writes its own record of the run beside the reported ledger, never into it. No Agenthof document may describe the ledger as tamper-proof. Artifact bodies never enter the ledger — only a SHA-256 hash
and a preview of at most 200 characters; bodies live in a separate,
prunable store. Secrets and full artifact bodies are never written to an
event, under any circumstance.

## Article IV — Compliance floors (US / AU / EU)

Retention controls ship in the open-source core (`runs prune
--older-than <d>`) — never gated behind a commercial tier. Audit logging and
basic RBAC are permanently free in the open-source core; they are not, and
will not become, paid features. The FIPS build path (Go's native FIPS 140-3 mode, `GOFIPS140`)
must never be broken by a dependency; a dependency bump that breaks it is a
regression, not a tradeoff. The self-hosting customer is the data
controller for any personal data in the ledger — Agenthof does not act as a
data processor by default and does not assume that role silently.

## Article V — License

The core is Apache-2.0, forever. No relicensing to a BUSL-style or
source-available license, and no clause that restricts who may run, fork, or
compete with the software. Commercial offerings may exist alongside the
core (multi-tenancy, SSO enforcement, SIEM export, managed cloud) but never
by removing rights the core already grants.

## Article VI — Config is law

Roles, workflows, and agents are declarative data, validated by `apply`
before anything runs. The engine executes only what validated config
permits — no hidden capability, no implicit behavior not traceable to a
config file.

Authorization is default-deny, at both the run boundary and the control
plane: a role grants access only to invokers whose groups appear in its
declared `allowed_groups`; the value `["*"]` is the explicit marker for a role
open to any authenticated invoker; a role that declares no access floor at all
is rejected at `apply`, never treated as open.
A grant that names a set of reachable capabilities — invokers, tools,
executables — declares which ones; the widest such set is an explicit marker
(a role's `["*"]`, a tool grant's `tools: ["*"]`), and a grant that names none is
rejected at `apply`, never widened to the maximum. One grant is shaped
differently because its set is internal and fixed: `control:` is an optional
grant over a fixed, enumerable set of control operations; it carries no widest
marker, an absent key means no control permission (not "names none"), and a
present-but-empty `control: []` is rejected at `apply` like any other grant
that names none. The model gateway is default-deny at the door: an agent
reaches a class of model — chat completions, embeddings — only by naming a
model of that class (`model:`, `embedding_model:`); naming none is not a
configuration error — a model is optional — the agent simply does not reach
that door, and any call it makes there is refused and recorded, never served
from a gateway-wide default. Where a
shipped shape conflicts with this rule it is retired by amendment — rejected
at `apply` with its replacement named — never by silently changing what it
means.

Schema changes must be backward compatible: additive only,
never a breaking change to an existing field's meaning. Engine capability
may grow (e.g. linear+fail-back today, DAG execution later) behind schemas
that do not change shape for existing users. Control-plane actions (apply, the enable/disable kill switch, control-ledger repair, provisioning a role's provider key, pruning run ledgers and artifacts under retention, anchoring the control-log head to an external log, and sealing the control ledger's active segment, restoring a sealed segment from its protected copy, enrolling a governed agent from a signed card, or an operator-vetted MCP tool resource, into the configuration, granting or revoking an enrolled agent's fine-grained rights, and enrolling an execution point or revoking its enrollment) are themselves authorized — default-deny, against the `control` operations a role declares — and recorded in a hash-chained control ledger. Anchoring is such an action and not a vouch: it appends to the ledger and publishes to a log outside it, attributed on the ledger to the invoker, so it is granted by a role's `anchor` operation and recorded as its own event, whether it succeeded or failed. Anchoring a finished run — one on demand, or every run not yet anchored in a sweep — is the same action, granted by the same operation and recorded the same way, one record per run with the run named; `anchor_runs: on-demand` is the posture that enables it, and a posture that does not declare it anchors no run. Sealing is such an action too: it closes the segment of the control ledger that is being written and opens the next, and the chain continues unbroken across that boundary — the first record of the new segment carries the hash of the sealed segment's last record, and sequence numbers continue — so the ledger stays one chain however many segments hold it; it is granted by a role's `seal` operation and recorded as its own event under the invoker, whether it succeeded or failed, a successful seal as the last record of the segment it closes. Agenthof never writes new content into a sealed segment. A sealed segment is a file like any other, and no document may describe it as immutable, write-once or tamper-proof; where the root declares `sink: worm`, the seal's protected copy of it is the one exception, exactly as Article III bounds it, and writing that copy is part of the seal — granted by the same `seal` operation and attributed on the same record. Restoring a sealed segment from its protected copy writes back exactly the bytes the chain commits to and taints nothing; it is granted by a role's `repair` operation and recorded as its own event under the invoker. Enrolling a governed agent from a signed card is such an action too: it verifies a curator-signed agent card against the operator's trusted signers, discloses the capabilities the card requests, and on the operator's consent writes the agent into the configuration and records the enrollment; it is granted by a role's `enroll` operation and recorded as its own event under the invoker, whether it succeeded, was declined, or failed verification. The configuration it writes is law like any other, applied and enforced through the four doors; the card is a request, never a grant. The same `enroll` operation also enrolls an operator-vetted MCP tool resource, which carries no signed card: the operator vets the install, the action discloses the resource's launch spec — the command it runs, the environment-variable names it is passed, its declared egress — and the read-only tools the operator names for it, and on the operator's consent writes the resource — and, where the operator names an agent, a named read-only grant of exactly those tools — into the configuration and records the enrollment; it is granted by the same `enroll` operation and recorded as its own event under the invoker, whether it succeeded, was declined, or was refused authorization. What it writes is a proposal — configuration that is law like any other only once applied and enforced through the four doors — not authorization in itself. Granting and revoking an enrolled agent's fine-grained rights are such actions too. Granting adds or widens them — a new named tool grant, more tools on a grant, a mode widened to `read-write`, or a model or embedding route set or changed — discloses the widened reach before it is written, and on the operator's consent writes the change and records it; it is granted by a role's `grant` operation. Revoking removes or narrows them — dropping a grant, fewer tools, a mode narrowed to `read-only`, or a route cleared — and needs no disclosure; it is granted by a role's `revoke` operation, and neither operation implies the other. Each is recorded as its own event under the invoker, whether it succeeded, was declined, or was refused authorization. What either writes is configuration that is law only once applied and enforced through the four doors — a request, never a grant in itself. Enrolling an execution point, and revoking that enrollment, are such actions too. An enrolled execution point is a host the control ledger records as one the control plane may admit runs for: the enrollment records the point's name, the client identity it authenticates under, the operator class the enroller declares for it — operated by the control plane's operator, or operated by one invoker; a declaration, which Agenthof does not verify and on which everything this constitution says of a point's operator rests — and, for a point declared as operated by one invoker, that invoker, named by subject and issuer. A run is admitted at such a point only for that invoker; a point declared as operated by the control plane's operator carries no such limit. Revoking a point's enrollment ends admissions for it, of new runs and of runs beneath one already admitted; it does not stop a run already executing there, and reports for runs admitted before the revocation are still accepted, and recorded as arriving after it. Enrolling a point is granted by a role's `point-enroll` operation and revoking one by its `point-revoke` operation; neither implies the other, and neither is implied by `enroll` or `revoke`. Each is recorded as its own event under the invoker who enrolled or revoked it, whether it succeeded, failed, or was refused authorization. The set of enrolled points is standing authorization state that is not a config file: the control ledger's record is its authority, as it is for which install is vouched, and this is a stated exception to this article's opening rule. It is bounded: an enrollment grants no invoker, role, workflow or agent anything the configuration does not — what may run at a point is what the configuration already permits the invoker — and adds only a place a permitted run may be admitted to execute, a client that may ask for that and report on it, and, for a point declared as operated by one invoker, a limit. Reading the installed configuration out of the control plane,
to distribute it to the execution points that enforce it, is authorized the
same way — the `pull` operation, which a grant of `apply` includes — and, as a
read, is not recorded. The operator's signature over an installed
configuration — made by the host at install time, or again by `config sign`
— is a derivation of the install the control ledger already records, gated by
possession of the signing key on that host, as the key itself is; it attests
that record, mints no policy and binds to no role, and so is neither
authorized against a role nor separately recorded. The engine executes an
installed configuration only when the control ledger vouches for it — the last
install the ledger records is that configuration; a verdict that the ledger does
not vouch for it is a recorded run refusal. Where a control-plane action is
authorized against an installed configuration, that configuration must be one
the control ledger vouches for — the same vouch — and a verdict that the
ledger does not vouch for it is a refusal, recorded wherever the action itself
is recorded; control-ledger repair and restore are the exceptions: they are authorized
against the installed configuration's byte-verified roles without consulting
the ledger it exists to repair, and its refusal is printed, not recorded.
Vouching for the installed configuration — recording, for the snapshot the
pointer already names and whose bytes verify, the install event the control
ledger lacks — is a host-local recovery act of the same class as the first
apply: permitted without a role grant, for any identity the host resolves,
and always recorded as its own event under the invoker, so that the ledger's
account of what is installed is restored only by a visible, attributable
act; it validates nothing beyond the bytes and that some role still grants
`apply` to a named group, and the default-deny control gate is what bounds a
configuration no apply validated. Where an execution point
pins an operator public key, it executes an installed configuration only if
that configuration's signature verifies under the pinned key and the install is
of the ledger, and not below the version, the point last accepted; a verdict
against the configuration is a recorded run refusal. The point's record of the
installs it has accepted is its own state — a derivation of verifications it
performed — not a control-plane action: it mints no policy, binds to no role,
and is neither authorized against a role nor recorded in the
control ledger. Adopting a configuration — installing at a host, without
altering or re-signing it, a configuration that was pulled from a control
plane and whose signature verifies under the key that host pins — is a
host-local act permitted without a role grant, for any identity the host
resolves. It is a stated exception to the default-deny control gate, and what
bounds it is the pinned key, not the identity: the signature establishes that
the holder of that key installed and signed exactly this configuration, this
host validates nothing beyond that, and the identity at the host chooses only
when a configuration so signed is installed, never what it says. It is
recorded as its own event under the invoker in that host's own control ledger,
naming the control plane's ledger, the version and the install time the
signature binds, and that record is the install the host's ledger vouches by.
Adopting validates nothing beyond the signature and authors nothing: the
adopted configuration is executed only as the pinned-key rule already allows,
and never one below the version the host last accepted.

A run may be admitted for execution at an enrolled execution point. Before
such a run starts, the control plane authenticates the invoker and the point, applies
the same default-deny gate and the same disable switch it applies to a run
of its own, against the configuration its ledger vouches for, names the run,
and records the admission or the refusal itself. A run the admitted run
starts beneath it is admitted before it starts too: on the point's request,
for the same invoker, by the same gate, only while the point is still
enrolled and within a time the first admission records, and named and
recorded the same way. That run's roles, workflows, the agents that may be
spawned and the rights they are granted are judged against the configuration
the first run was admitted under, even where the ledger has since recorded a
later install: this is a stated exception to the vouch above, and to the
rule, wherever this article states it, that a point which pins a key starts
no run under a configuration below the version it last accepted: the point
may start such a run under the first run's configuration, whose signature
must still verify under the pinned key and whose install must still be of
the ledger the point last accepted. The exception is limited to the runs
beneath one admitted run whose admission is asked within that recorded time;
it lowers nothing the point has recorded as accepted, and a first run is
never excepted. So where that later install revokes a right or narrows a
role, those runs are still judged as the first run's configuration has it.
The disable switch is not part of that exception. At every admission, of a
first run or of a run beneath one, the control plane applies it against the
configuration its ledger vouches for at that moment: a run that names or
needs an agent disabled in that configuration, or absent from it, is
refused. This only narrows. Where the ledger vouches for no configuration at
that moment, the admission is refused. While the configuration the ledger
vouches for has an agent disabled, any run whose admission is asked for and
which names or needs that agent is refused, beneath an admitted run or not;
a later enable, or a later install that enables the agent, admits nothing
the first run's configuration refuses. The switch does not reach a run
already admitted: a disable recalls no admission the control plane has made,
Agenthof does not claim the kill switch stops a run that is executing, and
revoking the point's enrollment is the act that ends every further admission
at that point. Admitting a run is authorization at the run boundary, not a
control-plane action: no `control` operation grants it and it is not
recorded in the control ledger. An Agenthof engine set to run for a control
plane starts only a run so admitted, under the configuration the admission
names, and, save as excepted above, executes that configuration only as this
article already requires of an installed one. A run a host starts for
itself, without asking a control plane to admit it, is unchanged by this
paragraph.

## Article VII — Scope discipline

The product is the registry, roles, and audit trail — the governance layer.
Sandboxes, gateways-as-proxies, and agent execution frameworks are consumed
as dependencies, not rebuilt as product surface. A change that reimplements
functionality already solved by an off-the-shelf facade is out of scope
unless that facade cannot satisfy Articles I through VI.

## Article VIII — Releases

Agenthof ships as tagged releases. A release is cut when a coherent, usable
capability is complete and proven — its tests green end to end, its behavior
documented, its limits stated honestly — not on a fixed clock, and never gated
on speculative or commercial features. A version is a point a user may depend
on: within a major version the public contract — the CLI, the configuration
schema, the ledger's recorded shapes (Article VI), the compliance floors
(Article IV), and the license (Article V) — changes only additively; a change
that would break it waits for the next major and is named in the release. No
release weakens the guarantees of these articles to ship sooner.

## Amendment

These articles change only by an explicit commit that edits this file, with
a commit message stating which article changed and why. No article is
amended implicitly by a code change, a config default, or an edit to any
other document. If another document and this constitution ever diverge,
this constitution is binding until amended.
