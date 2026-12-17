# A local ask round trip

Run the whole [`ask`](lifecycle-ask.md) loop on your own machine with no cloud
account: a real engine, the four doors, a classifier and an answering agent each
running as a governed child — under macOS Seatbelt, or under Linux rootless
podman — and a real model served by a local Ollama. One command stands it up,
asks your question, prints the answer and the receipt, and stops everything it
started. (On Linux the agent images it builds stay in your local podman store.)

It is a way to see the product work end to end, and to read the ledger it
leaves behind. It is not a production deployment.

## What you need

- **A supported containment tier for your host.** The runner detects your OS and
  picks the tier:
  - **macOS on Apple silicon (arm64)** runs the agents under the Seatbelt tier
    (`/usr/bin/sandbox-exec`), each agent a host-program binary built for
    `darwin/arm64` and bound to the hash its card pins.
  - **Linux** runs the agents under the rootless-podman tier, each agent a
    digest-pinned OCI image bound to the digest its card pins. It needs **podman
    4.9.3** — the hub's pinned image builder, the only version that reproduces
    the card's pinned digest — and **podman-compose**. The images are
    `linux/amd64`; on an `arm64` Linux host they run under `qemu-user` (install
    `qemu-user-static`), so an `amd64` or Ubuntu 24.04-class host is simplest.
- **Go 1.27.5 first on your `PATH`.** The hub's agent hashes are pinned and
  reproduce only on that toolchain; the runner refuses any other.
- **A container engine for the model gateway.** The model gateway (LiteLLM) runs
  in a container: **Docker** on macOS, **podman-compose** on Linux.
- **`curl`, `python3`**; the runner requires them. macOS also needs **`shasum`**
  (it ships with the Xcode command-line tools). On Linux the runner also pulls a
  small standard image (`docker.io/library/busybox`) to probe model reachability
  and as the exec compartment's image.
- **Ollama**, running, with the default model pulled. This is required even if
  you bring your own provider key, because the runner's preflight checks for it:

  ```
  ollama pull llama3.2:3b
  ```

- **A checkout of the agents hub at `v0.1.8`.** The round trip enrolls the hub's
  signed `router-chat` (the classifier) and `generic-chat` (the answerer), and
  under `--rag` the three signed rag agents:

  ```
  git clone --branch v0.1.8 https://github.com/agenthof/hub.git
  ```

  On the podman tier you can pass `--pull` to **fetch** each agent's published
  image from the registry (`ghcr.io/agenthof/<agent>@sha256:...`, the pull form
  the `v0.1.8` cards pin) instead of building it from source. The confiner
  admits the pulled image because its digest set contains the consented digest;
  the engine itself never pulls (the tier runs `--pull=never`). Without `--pull`
  the tier builds each image reproducibly, as before.

## Run it

From the root of this repository, point the runner at the hub checkout and ask
a question:

```
HUB_DIR=/path/to/hub scripts/local-round-trip.sh --ask "what is a mutex"
```

`HUB_DIR` is required. The runner checks everything it needs before it starts
anything — the hub checkout, the Go version, the tier's prerequisites (macOS and
`sandbox-exec`, or Linux with podman 4.9.3 and podman-compose), Ollama reachable
with `llama3.2:3b` present, and port 4000 free — and says what is missing if a
check fails.

If the classifier matches no agent (a small model sometimes does), `ask` can
exit 0 with an empty stdout and a "nothing fits that request" line on stderr.
No agent ran. Rephrase the question or use a stronger model.

The answer is written to stdout. The receipt and all status lines go to
stderr, as with any `agenthof ask`.

## Asking your own notes (`--rag`)

`--rag` runs the retrieval family instead of the plain answerer: it indexes a
folder of notes into a local Qdrant vector store, then answers questions grounded
in them.

```
HUB_DIR=/path/to/hub scripts/local-round-trip.sh --rag --ask "what did we decide about the ovens?"
```

It starts a Qdrant container alongside LiteLLM, enrolls the hub's `router-chat`
(the classifier) and the three rag agents (`rag-gnotes-ingest`, `rag-retrieve`,
`rag-research`), indexes the notes once, then answers. By default it indexes the
committed demo corpus under `examples/local-round-trip/notes`; point it at your
own folder of `.txt` notes with `--notes-dir DIR`. It needs an Ollama embedding
model (`ollama pull nomic-embed-text`) in addition to the chat model.

`--rag` runs on both tiers. The notes directory is never reachable by a
compartment directly — only through the governed `drive` tool door — but the two
tiers enforce that differently. On **Seatbelt** (macOS), whose baseline allows
host-wide reads, the runner **refuses to start** unless the notes directory is
denied to every compartment (in refspawn's `deny_read`) and is outside the store
and spawn roots; an operator who points `--notes-dir` somewhere unsafe gets an
error, not a silent hole. On **podman** (Linux), a compartment mounts only its own
work volume and socket dir, so the notes directory is contained by absence, with no
`deny_read` to set (the real-container e2e asserts the mount set from the running
compartment). The podman tier needs the rag OCI images (hub `v0.1.7`+).

On both tiers the containment is of the *agent*, not the tool tier: the refbridge
and the memory/notes MCP servers run as ordinary host processes, and the Qdrant
store (when used) listens unauthenticated on host loopback. The agent reaches them
only through the governed door; a process already on the host is not confined by
this round trip.

## What the runner does

In order:

1. **Starts LiteLLM** (with Docker Compose on macOS, podman-compose on Linux),
   in front of your local Ollama, and waits until it is ready on
   `127.0.0.1:4000` (the container publishes the port on loopback only). The
   gateway key is generated for the run and handed over through the environment;
   it is never written into the configuration.
2. **Builds** `agenthof`, the reference supervisor and runtime, and the hub's
   two agents — host-program binaries on macOS, OCI images on Linux. Each hub
   agent's build must reproduce the value pinned in its signed card (the
   `darwin/arm64` hash, or the `linux/amd64` image digest), or the run stops.
3. **Instantiates the configuration** from the templates in
   [`examples/local-round-trip/`](../examples/local-round-trip/) into a
   throwaway work directory, and starts the supervisor with the chosen tier and
   its artifact binding (hash-bound binaries under Seatbelt with the installed
   configuration and control root denied to every compartment; digest-bound
   images under podman, where a compartment mounts only its own work volume and
   socket dir).
4. **Applies** the base configuration, **enrolls** both hub agents from their
   signed cards exactly as published, allows the orchestrator to spawn them,
   and applies again.
5. **Runs `agenthof ask --approve generic-chat/generic-chat`** with your prompt. The classifier picks an
   agent from the menu, the answerer runs as a governed child, and you get the
   answer and the receipt.
6. **Stops** the processes and the LiteLLM container and removes the work
   directory. On Linux the agent images stay in your local podman store — built
   as `localhost/<agent>` or, under `--pull`, fetched as
   `ghcr.io/agenthof/<agent>`. Remove them with `podman image rm`, e.g.
   `podman image rm localhost/generic-chat localhost/router-chat` (and under
   `--rag` the three `localhost/rag-*`), or the `ghcr.io/agenthof/*` images if
   you pulled them.

Two options change the shape of a run:

- `--keep` leaves the work directory in place (the path is printed on exit) so
  you can read the ledgers with `agenthof audit`. Processes and the container
  are stopped either way.
- `--setup-only` does steps 1 to 4, prints `KEY=VALUE` handoff lines on stdout
  (`AGENTHOF`, `ASK_ARGS`, `ASK_RUN_DIRS`, `CTL_DIR`, `WORK`,
  `AGENTHOF_GATEWAY_KEY`, `TIER`, then `READY=1`), and holds everything up until
  you signal it. Use it to run `agenthof ask` yourself against the live setup.
  Unset any stray `AGENTHOF_TOKEN` in that shell first: it silently switches
  `ask` to the OIDC verified-token path. And `export
  AGENTHOF_GATEWAY_KEY=<value from the handoff>` so the model door can
  authenticate.

The runner passes `--approve generic-chat/generic-chat` to `ask`, which
pre-consents to that one pick and skips its confirmation prompt. That
is reasonable here because the only agents installed are the two hub chat
agents; see [the confirmation gate](lifecycle-ask.md#the-confirmation-gate) for
what the prompt guards in a real installation.

## Choosing the model

The default is `llama3.2:3b` served by Ollama on your machine. Both logical
models the loop uses, `router` (the classifier) and `chat` (the answerer), are
catalog entries in `deploy/litellm-config.yaml`:

- **Ollama (default).** LiteLLM reaches Ollama at the address in
  `OLLAMA_API_BASE` — the address the LiteLLM *container* uses to reach Ollama,
  which defaults to `http://host.docker.internal:11434` on macOS and
  `http://host.containers.internal:11434` on Linux. The runner also probes
  Ollama from the host before starting anything, at `OLLAMA_HOST_BASE` (default
  `http://127.0.0.1:11434`). Set either knob if your Ollama listens elsewhere —
  for example, when the loop runs in a Linux VM whose host runs Ollama, point
  both at the host's address.
- **Bring your own key.** In `deploy/litellm-config.yaml`, replace the two
  Ollama entries (`router`, `chat`) with the commented Anthropic entries beside
  them, and export `ANTHROPIC_API_KEY` before running the script. Compose passes
  it to LiteLLM; Agenthof's gateway holds only the LiteLLM key, never the
  provider key. Any provider LiteLLM supports can be wired the same way by
  editing those two entries. The runner's preflight still expects Ollama to be
  running with `llama3.2:3b` present, so keep it available or adjust the checks
  in the script for your setup.

## What this proves, and what it does not

- **The loop is real.** It is the real engine, the real `ask` orchestrator,
  the four doors, signed hub cards, and a real model. The classifier and the
  answerer each run as a spawned child in a compartment with its own ledger,
  and the receipt reads from those ledgers.
- **Compose is a development convenience, not a containment or production
  artifact.** `deploy/docker-compose.yml` exists to run LiteLLM locally. It is
  not part of Agenthof's containment and is not a deployment recipe. The
  containment in this loop is the tier around the agents, not the container that
  runs the model gateway.
- **The containment is a real OS sandbox, not a VM.** Under Seatbelt (macOS) a
  compartment can read most of the host unless the supervisor denies a subtree;
  the templates deny the installed configuration and the control root. Under
  rootless podman (Linux) a compartment has no host filesystem or network access
  by construction, but it is a shared-kernel container tier, below any VM or
  microVM tier. Either way it is the operator's supervisor that confines the
  agents, and Agenthof does not verify the sandbox itself. See
  [Containment of the installed configuration](lifecycle-ask.md#containment-of-the-installed-configuration).
- **The receipt is limited evidence.** The ledger is hash-chained and its
  completeness is checked against the gateway's own counts; it is not
  tamper-proof and does not prove an answer is correct. A 3B local model gives
  plain answers, and the receipt records what ran, not whether the answer is
  right. See [Article III](constitution.md).
- **The invoker is asserted, not authenticated.** The receipt shows the `--as`
  identity the runner passes; without OIDC the engine does not verify it.
- **Two topologies, and this loop is the first.** The loop here runs the
  command-line `ask` directly, self-contained: no HTTP server, no OIDC, and the
  invoker is the asserted `--as`. The other topology drives the same loop from a
  client through `agenthof serve` (`ask --server`): the invoker is then a
  verified OIDC identity, so an identity provider (the repo's dex setup, for a
  local one) is required, and the consent pause is resolved over the API. The
  serve-backed pause is held in the server's memory, so a restart drops it. See
  [two planes, and `serve`](lifecycle-ask.md#two-planes-and-serve) and
  [over `serve`](lifecycle-ask.md#over-serve).

## See also

- [`lifecycle-ask.md`](lifecycle-ask.md) — the life of an ask, step by step.
- [`lifecycle-enroll.md`](lifecycle-enroll.md) — how the hub agents are installed from a signed card.
- [`examples/local-round-trip/`](../examples/local-round-trip/) — the configuration templates.
- `make acceptance-ask-model` (macOS Seatbelt) and `make acceptance-ask-model-podman`
  (Linux podman) — the by-judgment acceptance runs of this loop that assert the
  ledger facts, not the model's text.
