# A local ask round trip

Run the whole [`ask`](lifecycle-ask.md) loop on your own machine with no cloud
account: a real engine, the four doors, a classifier and an answering agent
each running as a governed child under macOS Seatbelt, and a real model served
by a local Ollama. One command stands it up, asks your question, prints the
answer and the receipt, and tears everything down.

It is a way to see the product work end to end, and to read the ledger it
leaves behind. It is not a production deployment.

## What you need

- **macOS on Apple silicon (arm64).** The loop runs the agents under the macOS
  Seatbelt tier (`/usr/bin/sandbox-exec`) and builds the hub's agents for
  `darwin/arm64`. Linux support is coming; it is not available today.
- **Go 1.27.4 first on your `PATH`.** The hub's agent hashes are pinned and
  reproduce only on that toolchain; the runner refuses any other.
- **Docker**, running. The model gateway (LiteLLM) runs in a container through
  Compose.
- **`curl`, `python3`** (both ship with the Xcode command-line tools) and
  **`shasum`**; the runner requires them.
- **Ollama**, running, with the default model pulled. This is required even if
  you bring your own provider key, because the runner's preflight checks for it:

  ```
  ollama pull llama3.2:3b
  ```

- **A checkout of the agents hub at `v0.1.2`.** The round trip enrolls the hub's
  signed `router-chat` (the classifier) and `generic-chat` (the answerer):

  ```
  git clone --branch v0.1.2 https://github.com/agenthof/hub.git
  ```

## Run it

From the root of this repository, point the runner at the hub checkout and ask
a question:

```
HUB_DIR=/path/to/hub scripts/local-round-trip.sh --ask "what is a mutex"
```

`HUB_DIR` is required. The runner checks everything it needs before it starts
anything (the hub checkout, the Go version, macOS and `sandbox-exec`, `docker`,
Ollama reachable with `llama3.2:3b` present, and port 4000 free) and says what
is missing if a check fails.

If the classifier matches no agent (a small model sometimes does), `ask` can
exit 0 with an empty stdout and a "nothing fits that request" line on stderr.
No agent ran. Rephrase the question or use a stronger model.

The answer is written to stdout. The receipt and all status lines go to
stderr, as with any `agenthof ask`.

## What the runner does

In order:

1. **Starts LiteLLM** with Compose, in front of your local Ollama, and waits
   until it is ready on `127.0.0.1:4000` (the container publishes the port on
   loopback only). The gateway key is generated for the
   run and handed over through the environment; it is never written into the
   configuration.
2. **Builds** `agenthof`, the reference supervisor and runtime, and the hub's
   two agents. Each hub agent's build must hash to the value pinned in its
   signed card, or the run stops.
3. **Instantiates the configuration** from the templates in
   [`examples/local-round-trip/`](../examples/local-round-trip/) into a
   throwaway work directory, and starts the supervisor with the Seatbelt tier,
   hash-bound images, and the installed configuration and control root denied
   to every compartment.
4. **Applies** the base configuration, **enrolls** both hub agents from their
   signed cards exactly as published, allows the orchestrator to spawn them,
   and applies again.
5. **Runs `agenthof ask --yes`** with your prompt. The classifier picks an
   agent from the menu, the answerer runs as a governed child, and you get the
   answer and the receipt.
6. **Stops** the processes and the LiteLLM container and removes the work
   directory.

Two options change the shape of a run:

- `--keep` leaves the work directory in place (the path is printed on exit) so
  you can read the ledgers with `agenthof audit`. Processes and the container
  are stopped either way.
- `--setup-only` does steps 1 to 4, prints `KEY=VALUE` handoff lines on stdout
  (`AGENTHOF`, `ASK_ARGS`, `ASK_RUN_DIRS`, `CTL_DIR`, `WORK`,
  `AGENTHOF_GATEWAY_KEY`, then `READY=1`), and holds everything up until you
  signal it. Use it to run `agenthof ask` yourself against the live setup.
  Unset any stray `AGENTHOF_TOKEN` in that shell first: it silently switches
  `ask` to the OIDC verified-token path. And `export
  AGENTHOF_GATEWAY_KEY=<value from the handoff>` so the model door can
  authenticate.

The runner passes `--yes` to `ask`, which skips the confirmation prompt. That
is reasonable here because the only agents installed are the two hub chat
agents; see [the confirmation gate](lifecycle-ask.md#the-confirmation-gate) for
what the prompt guards in a real installation.

## Choosing the model

The default is `llama3.2:3b` served by Ollama on your machine. Both logical
models the loop uses, `router` (the classifier) and `chat` (the answerer), are
catalog entries in `deploy/litellm-config.yaml`:

- **Ollama (default).** LiteLLM reaches Ollama at the address in
  `OLLAMA_API_BASE`, which `deploy/docker-compose.yml` defaults to
  `http://host.docker.internal:11434`. Set the variable if your Ollama listens
  elsewhere. The runner's own preflight still checks `127.0.0.1:11434`
  regardless, so Ollama must also be reachable there for the runner.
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
  containment in this loop is the Seatbelt tier around the agents, not the
  container.
- **Seatbelt is containment by configuration, not by construction.** On macOS a
  compartment can read most of the host unless the supervisor denies a subtree.
  The templates deny the installed configuration and the control root, but it
  is the operator's supervisor that confines the agents, and Agenthof does not
  verify it. See
  [Containment of the installed configuration](lifecycle-ask.md#containment-of-the-installed-configuration).
- **The receipt is limited evidence.** The ledger is hash-chained and its
  completeness is checked against the gateway's own counts; it is not
  tamper-proof and does not prove an answer is correct. A 3B local model gives
  plain answers, and the receipt records what ran, not whether the answer is
  right. See [Article III](constitution.md).
- **The invoker is asserted, not authenticated.** The receipt shows the `--as`
  identity the runner passes; without OIDC the engine does not verify it.
- **macOS/arm64 only for now.** The runner refuses to start elsewhere.
- **No `serve`.** The loop runs the command-line orchestrator directly; it needs
  no HTTP server. See
  [two planes, and `serve`](lifecycle-ask.md#two-planes-and-serve).

## See also

- [`lifecycle-ask.md`](lifecycle-ask.md) — the life of an ask, step by step.
- [`lifecycle-enroll.md`](lifecycle-enroll.md) — how the hub agents are installed from a signed card.
- [`examples/local-round-trip/`](../examples/local-round-trip/) — the configuration templates.
