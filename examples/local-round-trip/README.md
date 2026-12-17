# Local round trip templates

Configuration templates for a local `agenthof ask` round trip: the orchestrator,
the `generic-chat` and `router-chat` hub agents, and a model reached through a
local LiteLLM in front of Ollama. The supervisor runs on the macOS Seatbelt tier
or the Linux rootless-podman tier, each with its own `refspawn` template below.

These are templates, not a ready-to-run config. `scripts/local-round-trip.sh`
instantiates them: it fills the `@@PLACEHOLDER@@` tokens with per-run paths,
starts the supervisor, applies the configuration and enrolls the two hub agents
from their signed cards. Run it rather than copying the files by hand.

| File | Role |
| --- | --- |
| `gateway.yaml.tmpl` | model catalog (`router`, `chat` via LiteLLM), trusted curator key, spawn limits |
| `agents/orchestrator.yaml.tmpl` | the trusted agent `ask` runs; `enroll` adds what it may spawn |
| `workflows/ask.yaml`, `roles/*.yaml` | the `ask` workflow and its default-deny roles (group `spawn-users`) |
| `refspawn.yaml.tmpl` | supervisor (macOS): Seatbelt tier, hash-bound host-program agents, config and control root denied to every compartment |
| `refspawn.podman.yaml.tmpl` | supervisor (Linux): rootless-podman tier, digest-bound OCI-image agents; each compartment mounts only its own work volume and socket dir |
| `refspawn.rag.yaml.tmpl` | supervisor (macOS, `--rag`): the rag cast on Seatbelt, with the notes directory also denied to every compartment |
| `refspawn.rag.podman.yaml.tmpl` | supervisor (Linux, `--rag`): the rag cast on rootless podman, digest-bound; the notes directory is contained by absence (no mount) |

The LiteLLM side lives in `deploy/litellm-config.yaml` and
`deploy/docker-compose.yml`, a development convenience and not a containment
or production artifact.
