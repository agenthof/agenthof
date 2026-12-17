# Local test harness (macOS)

Agenthof's compartment tests run an agent, or a tool, inside a locked-down
rootless-podman container and reach it only through a bind-mounted Unix socket.
That needs a real Linux host: Docker Desktop on macOS cannot bind-mount the
socket across its VM boundary. This harness gives you one — a small, headless
[Lima](https://lima-vm.org) VM running **Ubuntu 24.04, the same distribution the
CI e2es run on**, so a green run here matches CI.

Everything for the harness lives in this directory. Nothing here is required to
build or run Agenthof itself; it is a convenience for exercising the
compartmented tests locally.

## Prerequisites

- macOS with [Lima](https://lima-vm.org) installed (`brew install lima`).
- The `vz` VM type (the default here) needs macOS 13 or newer. On older macOS,
  change `vmType` in `agenthof.yaml` to `qemu` and install QEMU.

## Quick start

```sh
deploy/lima/lima.sh up            # create + provision the VM (first run takes a few minutes)
deploy/lima/lima.sh e2e           # run the refbox, refbridge, refexec, refspawn and acceptance e2es, then self-clean
```

`up` provisions rootless podman (with `podman-compose` and `qemu-user-static`,
which the `rekor` e2e needs), Go, python3, and node + npm (for the `drive`
e2e's pre-vetted Drive MCP), and mounts the repository
read-only at `/agenthof` inside the VM. The repository path is detected
automatically, so the VM definition carries no machine-specific path.
Provisioning runs only when the VM is created, so a VM made before those were
added needs `lima.sh destroy && lima.sh up` (or an `apt-get install` in
`lima.sh shell`) before `lima.sh e2e rekor` or `lima.sh e2e drive`.

The `drive` e2e (`make acceptance-drive`) talks to real Google. Its credential
(`GOOGLE_DRIVE_MCP_REFRESH_TOKEN`, `GOOGLE_DRIVE_MCP_CLIENT_ID`,
`GOOGLE_DRIVE_MCP_CLIENT_SECRET`), its fixture variables (`DRIVE_E2E_NOTE_ID`,
`DRIVE_E2E_NOTE_NAME`, `DRIVE_E2E_EXPECTED_TEXT`) and `DRIVE_MCP_DIR` (a
pre-vetted, pinned install of the Drive MCP inside the VM) must be set INSIDE
the VM, for example in a mode-0600 env file sourced by the VM's login shell.
Never export the credential in the macOS host shell: it would not reach the
VM, and a credential left on the host (a shell rc or env file) is readable by
the Seatbelt compartment's host-wide file reads unless it sits under the
confiner's deny_read.

The `ask-model` e2e (`make acceptance-ask-model-podman`, or `lima.sh e2e
ask-model`) runs the governed `agenthof ask` round trip CONTAINED under rootless
podman with a real model behind it: the agents hub's router-chat and generic-chat
run as digest-pinned OCI images, and the answer comes from a local Ollama
(`llama3.2:3b`) through LiteLLM. Ollama runs on the **macOS host** and is reached
from the VM over `host.lima.internal`; LiteLLM runs inside the VM via
`podman-compose`. The hub is cloned at its published tag inside the run, so no hub
checkout need be mounted. It needs podman 4.9.3 (the hub's pinned image builder)
and builds linux/amd64 images, which run under `qemu-user` on the aarch64 VM. By
judgment, never CI; skips cleanly when Ollama or the toolchain is absent.

The `rag` e2e (`make acceptance-rag-podman HUB_DIR=<hub>`, or `lima.sh e2e rag`)
runs the grounded RAG round trip (ingest, retrieve, research) CONTAINED under
rootless podman: the three rag agents run as digest-pinned OCI images (hub
v0.1.7+), the memory/notes MCP servers and the store run as host processes behind
refbridge, and a deterministic fake provider keeps the grounding falsifiers exact.
A live `podman inspect` of the retrieve leaf asserts it mounts only its own volume
and socket dir and runs `--network none`. By judgment, never CI; needs podman 4.9.3
and the rag OCI images, and skips cleanly without them.

## Commands

| Command | What it does |
| --- | --- |
| `lima.sh up` | Create the VM on first run, or start it if it already exists. |
| `lima.sh e2e [refbox\|refbridge\|refexec\|refspawn\|acceptance\|rekor\|embeddings\|memory\|drive\|ask-model\|rag\|all] [--keep]` | Run the compartment e2e(s) (default `all`; `rekor`, `embeddings`, `memory`, `drive`, `ask-model` and `rag` each stand up a real backend and are by-judgment, so they are NOT in `all`), then self-clean unless `--keep` — which is also passed to the script, so the real-backend runs leave their state for inspection. |
| `lima.sh build` | Compile `agenthof` (to `~/agenthof`) and build the compartment images (`refbridge:test`, `refbox-echo:test`, `refbox-langchain:test`), ready for manual runs. |
| `lima.sh shell` | Open a shell in the VM at `/agenthof`, with Go, podman, podman-compose, and python3 on `PATH`. |
| `lima.sh clean [--all]` | Remove stopped containers and dangling images; `--all` also drops cached base images. |
| `lima.sh down` | Stop the VM, keeping it for next time. |
| `lima.sh destroy` | Delete the VM entirely. |

## Manual mode

To drive Agenthof by hand inside the compartment environment:

```sh
deploy/lima/lima.sh build         # compile agenthof + build the images once
deploy/lima/lima.sh shell         # you are now in the VM, in /agenthof
```

Inside the shell, `~/agenthof` is the built binary and the compartment images
(`refbridge:test`, `refbox-echo:test`, `refbox-langchain:test`) are ready.

The e2e scripts are the canonical worked examples of a full governed run: they
set up the socket directories, rewrite the demo config to point at them, export
the tool credential into Agenthof's environment (never the compartment's), start
the agent process, then `apply` and `run`. Run one end to end:

```sh
bash scripts/e2e-refbridge.sh   # a stdio tool, run in refbridge, over unix://
bash scripts/e2e-refbox.sh      # the agent itself, run inside refbox
bash scripts/e2e-refexec.sh     # a command run first-hand by refexec, on a workspace shared with refbox
bash scripts/e2e-refspawn.sh    # a spawned child run, in the compartments refspawn provisions for it
bash scripts/e2e-acceptance.sh  # every door in one run, every compartment real: the combined containment proof (--keep to inspect)
```

To drive Agenthof by hand, follow the same steps that script does. The detail a
from-scratch attempt trips on: the bridge's `socket:` and `refbridge-run.sh`'s
socket directory must be the *same* writable path (the compartment mounts it at
that path inside and out), and the shipped
`deploy/refbridge/config/gateway.yaml` (and the legacy
`deploy/refbridge/bridge-config/refbridge.yaml`) carry a placeholder path — so
point both at a directory you own (e.g. `$XDG_RUNTIME_DIR/agenthof-bridge`)
before starting the bridge. To launch the bridge from the governed resource
instead of a side-file, set `REFBRIDGE_GATEWAY_CONFIG` (the installed
`gateway.yaml` under the control log's `installed/` directory),
`REFBRIDGE_RESOURCE`, `REFBRIDGE_CREDENTIAL_ENV` and `REFBRIDGE_MATERIALIZATION`, and leave
`REFBRIDGE_CONFIG_DIR` unset. Write run state (`--control-log`, `--log-dir`,
`--artifact-dir`) to a writable path such as `/tmp`, since the repository is
mounted read-only.

## Keeping disk usage in check

Repeated image builds leave dangling layers behind. `lima.sh e2e` prunes them
after each run and prints `podman system df` before and after, so growth is
always visible. Run `lima.sh clean` any time to prune on demand, or
`lima.sh clean --all` to also drop the cached base images (the next run
re-pulls them).

## From the repository root

`make acceptance-podman` runs the combined containment proof: on macOS it starts
this VM if needed and runs `lima.sh e2e acceptance` inside it; on Linux with
rootless podman it runs `scripts/e2e-acceptance.sh` directly. `KEEP=1` passes
`--keep`.
