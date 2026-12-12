# Security Policy

Agenthof is a governance engine for AI agents. A security vulnerability is
anything that defeats a boundary Agenthof promises to hold, and reports of
that kind get priority over everything else.

## Reporting

Email security@agenthof.dev with subject `[agenthof security]`, or use GitHub's
private vulnerability reporting on this repository. Please do not open public
issues for exploitable problems. You'll get an acknowledgement within 72
hours.

## Scope of interest

Agenthof runs no commands itself, and it does not vouch for what sits outside
a boundary. Operator-written configuration is the operator's to get right. The
operating-system isolation an operator runs an agent in — whose network and
exec confinement Agenthof requires but, by design, does not itself verify — the
model endpoint, the tool servers, and the other components an operator wires in
are trusted: an attacker who already controls one is outside what Agenthof
promises. The reference `ref*` runtimes are a confinement you can run or
replace; their OS-level containment is the operator's runtime to make good,
and Agenthof promises the governance boundaries below rather than that
containment. Write access to the control root's files is likewise trusted —
the on-disk store is a logic gate, not a vault. A vulnerability is a defeat of
a boundary Agenthof itself holds:

- **Configuration validation that silently widens a grant.** What a
  configuration *says* is the operator's to get right; validation that admits
  more authority than the operator wrote — a grant that resolves wider than its
  text — is Agenthof's bug.
- **Admission and grant enforcement at the gateway and the run boundary.** The
  gateway admits an agent's calls only with the run's token, and governs the
  agent at four default-deny doors — tool, exec, model, and spawn. A door that
  answers a call carrying no valid token, an agent reaching a tool, command,
  model, or child it was not granted, an invoker starting a run outside the
  role's allowed groups, or an agent card accepted at enrollment against a
  failed signature, is a vulnerability.
- **Credential non-exposure.** Where a door injects a credential, the agent
  never holds it. A credential that reaches the agent instead of being injected
  at the door on its behalf, or one stored where the agent's configuration or
  runtime can read the value, is a vulnerability. Credentials Agenthof is not
  configured to broker are the operator's.
- **Control-plane authorization.** Every control operation — applying
  configuration, the kill switch, repair, provisioning, retention pruning,
  anchoring, sealing, enrollment, and reading configuration — is authorized
  default-deny against the invoker's role grant and recorded, with a
  configuration read the one exception: authorized, never recorded. `agenthof
  serve` exposes apply and read over HTTP as a security boundary, not a
  trusted-localhost admin socket, and authenticates every request before it
  does any work — the one exception answers nothing but liveness. Running any
  control operation, or applying or reading configuration over the API, without
  passing that authorization — outside the documented first-apply bootstrap —
  is a vulnerability. The orchestrated `ask` the API exposes (`POST /v1/ask`)
  is governed like a run: authenticated, then admitted by the orchestrator's
  role grant, with a refusal recorded. Resolving a run's consent request
  (`POST /v1/runs/{id}/resume`) is allowed only to that run's own verified
  invoker, matched on subject and issuer, and a refused attempt writes nothing
  to the ledger; and the answer body (`GET /v1/runs/{id}/answer`) is returned
  only to the invoker who asked. Letting another caller resolve a run's
  consent, or read its answer body, is a vulnerability. (An authenticated caller
  may read any run and the audit timeline, and cancel any run the server hosts,
  except that a run awaiting a consent decision can be cancelled only by its
  own invoker; that read API carries an answer's digest and a short preview,
  never the body, though an answer within the preview's length is wholly
  visible in it. Per-run isolation between invokers is otherwise not a
  boundary Agenthof currently promises.) A paused run is held in the server's
  memory, so a restart ends it; that is a documented limit, not a bypass.
- **Ledger forgery or suppression beyond the documented limits.** The hash
  chain catches accidental corruption and casual tampering; a forgery the
  documented guarantees say it should catch, or an action that should be
  recorded leaving no event, is a vulnerability. What the chain does *not* catch
  on its own — a truncated tail, or a wholesale regeneration of the file,
  re-forged into an internally consistent chain — is a documented limit (see
  `docs/concepts.md`), detectable only against a chain head recorded off the
  machine or pinned to an anchor, not a bug. The ledger is bounded evidence,
  never a promise that the record cannot be rewritten.

Also in scope under the same model: secret leakage into the ledger, logs, or
error text; identity spoofing of an invoker's method or subject; path traversal
in Agenthof's own file handling; and server-side request forgery or resource
exhaustion reached through a door, the gateway, or the serve API.

## Supported versions

Pre-1.0: only the latest release / main is supported.
