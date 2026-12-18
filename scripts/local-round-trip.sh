#!/usr/bin/env bash
# local-round-trip: stand up a local `agenthof ask` round trip, contained under a
# real OS sandbox and answered by a real model: the agents hub's router-chat
# classifies and generic-chat answers, both reaching a local Ollama through
# LiteLLM. No `serve` is involved. The configuration comes from the committed
# templates in examples/local-round-trip/.
#
# Containment tier by host:
#   macOS (Apple silicon): the Seatbelt backend; each agent is a host-program
#     binary, hash-bound to the bytes its signed card consented to.
#   Linux (amd64, or arm64 with qemu-user binfmt): the rootless-podman backend;
#     each agent is an OCI image, digest-bound to the image its signed card
#     consented to. Requires podman 4.9.3 (the hub's pinned reproducible builder,
#     the only one that reproduces the card's pinned digest) + podman-compose.
#
# Usage:
#   scripts/local-round-trip.sh --ask "<prompt>"   run the loop, print the answer
#   scripts/local-round-trip.sh --setup-only       stand everything up, print
#                                                  KEY=VALUE handoff lines on
#                                                  stdout, then hold the
#                                                  processes up until signalled
#   --rag                                          add the grounded-RAG agents
#   --pull                                         podman tier: pull agent images
#                                                  from the registry by digest
#                                                  instead of building them
#   --keep                                         leave the work directory
# Processes and the LiteLLM container are always stopped on exit; --keep only
# preserves the work directory.
#
# Environment:
#   HUB_DIR (required) = a checkout of the agents hub.
#   macOS: go1.27.5 first on PATH, docker, and Ollama running with llama3.2:3b.
#   Linux: go1.27.5 first on PATH, rootless podman 4.9.3, podman-compose, and an
#     Ollama reachable with llama3.2:3b. Two optional knobs select how Ollama is
#     reached (defaults suit a native Linux host running Ollama locally):
#       OLLAMA_API_BASE   the base URL the LiteLLM CONTAINER uses to reach Ollama
#                         (default http://host.containers.internal:11434)
#       OLLAMA_HOST_BASE  the base URL this script (the HOST) uses to preflight
#                         Ollama (default http://127.0.0.1:11434)
#     On a Mac-hosted VM, point both at the Mac's address (e.g. the IP that
#     host.lima.internal resolves to), which is reachable from host and container.
# Run from anywhere.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
HUB_GO=go1.27.5   # the hub's pinned build toolchain; keep in sync with its scripts/build.sh
PODMAN_PIN=4.9.3  # the hub's pinned image builder; only it reproduces the card's pinned digest
MODEL=llama3.2:3b
TPL="$ROOT/examples/local-round-trip"
EXEC_IMAGE=docker.io/library/busybox:1.36.1   # the podman refexec compartment image; never invoked by the ask loop

die() { echo "local-round-trip: $*" >&2; exit 1; }

# amd64_emulation_enabled: true if some binfmt_misc handler that runs linux/amd64
# binaries is registered and enabled — qemu-user (qemu-x86_64) or Rosetta.
amd64_emulation_enabled() {
	local e
	for e in qemu-x86_64 rosetta; do
		[ -e "/proc/sys/fs/binfmt_misc/$e" ] && grep -q enabled "/proc/sys/fs/binfmt_misc/$e" 2>/dev/null && return 0
	done
	return 1
}

MODE=""
PROMPT=""
KEEP=0
RAG=0
PULL=0
NOTES_DIR_ARG=""
while [ $# -gt 0 ]; do
	case "$1" in
	--setup-only) MODE=setup ;;
	--ask)
		[ $# -ge 2 ] || die "--ask needs a prompt"
		MODE=ask
		PROMPT="$2"
		shift
		;;
	--rag) RAG=1 ;;
	--pull) PULL=1 ;;
	--notes-dir)
		[ $# -ge 2 ] || die "--notes-dir needs a directory"
		NOTES_DIR_ARG="$2"
		shift
		;;
	--keep) KEEP=1 ;;
	*) die "unknown argument: $1 (usage: --ask \"<prompt>\" | --setup-only [--rag [--notes-dir DIR]] [--pull] [--keep])" ;;
	esac
	shift
done
[ -n "$MODE" ] || die "usage: --ask \"<prompt>\" | --setup-only [--rag [--notes-dir DIR]] [--pull] [--keep]"
[ "$RAG" = 1 ] || [ -z "$NOTES_DIR_ARG" ] || die "--notes-dir is only used with --rag"

unset AGENTHOF_TOKEN || true

# The cast: the generic round trip, or the rag family (router-chat the
# classifier, plus the three rag agents) under --rag.
if [ "$RAG" = 1 ]; then
	AGENTS="router-chat rag-gnotes-ingest rag-retrieve rag-research"
else
	AGENTS="generic-chat router-chat"
fi

# --- shared preflight (OS-agnostic), cheapest and most actionable first: nothing
# below starts a process, a container or a work directory.
if [ -z "${HUB_DIR:-}" ] || [ ! -f "$HUB_DIR/scripts/build.sh" ]; then
	die "set HUB_DIR to an agents hub checkout (a directory with scripts/build.sh and agents/*/card.json)"
fi
HUB_DIR="$(cd "$HUB_DIR" && pwd)"
for a in $AGENTS; do
	[ -f "$HUB_DIR/agents/$a/card.json" ] || die "HUB_DIR has no agents/$a/card.json (needed for this run)"
done
command -v go >/dev/null 2>&1 || die "go is required; put $HUB_GO first on PATH"
if [ "$(go env GOVERSION)" != "$HUB_GO" ]; then
	die "the hub's pinned hashes reproduce only on $HUB_GO (found $(go env GOVERSION)); put $HUB_GO first on PATH"
fi
for tool in curl python3; do
	command -v "$tool" >/dev/null 2>&1 || die "$tool is required"
done

# --- tier selection + per-OS preflight. TIER, the refspawn template, the compose
# runtime and the Ollama reachability knobs are all set here.
OS="$(uname)"
case "$OS" in
Darwin)
	TIER=seatbelt
	[ -x /usr/bin/sandbox-exec ] || die "macOS with /usr/bin/sandbox-exec is required (the Seatbelt tier)"
	[ "$(uname -m)" = arm64 ] || die "macOS on Apple silicon (arm64) is required"
	command -v shasum >/dev/null 2>&1 || die "shasum is required"
	command -v docker >/dev/null 2>&1 || die "docker is required"
	docker info >/dev/null 2>&1 || die "the docker daemon is not reachable; start Docker Desktop"
	REFSPAWN_TMPL="$TPL/refspawn.yaml.tmpl"
	OLLAMA_HOST_BASE="${OLLAMA_HOST_BASE:-http://127.0.0.1:11434}"
	COMPOSE_BIN=(docker compose)
	;;
Linux)
	TIER=podman
	command -v podman >/dev/null 2>&1 || die "rootless podman is required on Linux (the podman tier)"
	PV="$(podman version --format '{{.Client.Version}}' 2>/dev/null || true)"
	# The exact-builder pin and build-image.sh matter only when BUILDING the
	# agent images; --pull fetches prebuilt ones, so any podman that can pull
	# and run them is fine.
	[ "$PULL" = 1 ] || [ "$PV" = "$PODMAN_PIN" ] || die "the hub's pinned image digest reproduces only on podman $PODMAN_PIN (found ${PV:-none}); an Ubuntu 24.04-class host has it, or use --pull to fetch prebuilt images"
	command -v podman-compose >/dev/null 2>&1 || die "podman-compose is required on Linux (runs LiteLLM)"
	[ "$PULL" = 1 ] || [ -f "$HUB_DIR/scripts/build-image.sh" ] || die "this hub checkout has no scripts/build-image.sh; the Linux podman tier needs a hub at a tag whose cards carry an image artifact (v0.1.3 or later for the chat agents; v0.1.7 or later for the rag agents under --rag), or use --pull"
	if [ "$(uname -m)" != x86_64 ] && ! amd64_emulation_enabled; then
		die "the agents are linux/amd64 images; this host is $(uname -m) with no enabled amd64 binfmt handler (install qemu-user-static, or enable Rosetta, to run them under emulation)"
	fi
	REFSPAWN_TMPL="$TPL/refspawn.podman.yaml.tmpl"
	OLLAMA_API_BASE="${OLLAMA_API_BASE:-http://host.containers.internal:11434}"
	OLLAMA_HOST_BASE="${OLLAMA_HOST_BASE:-http://127.0.0.1:11434}"
	export OLLAMA_API_BASE   # the LiteLLM container reads this from its environment
	COMPOSE_BIN=(podman-compose)
	;;
*)
	die "unsupported host $OS (macOS Seatbelt or Linux podman)"
	;;
esac

# --pull fetches each agent's published image from the registry instead of
# building it; it is a podman-tier choice (the Seatbelt tier runs host binaries,
# not images). It needs the cards to carry a registry (pull) form (hub v0.1.8+).
[ "$PULL" = 0 ] || [ "$TIER" = podman ] || die "--pull is only for the Linux podman tier (the macOS Seatbelt tier builds host binaries, it does not pull images)"

# --rag runs on both tiers. On Seatbelt the notes-dir containment is a load-bearing
# deny_read rule (verified fail-closed below); on podman the compartment mounts only
# its own work volume and socket dir, so the notes dir is contained by absence and
# refspawn carries no deny_read. A podman run needs the rag OCI images (hub v0.1.7+);
# the image loop below fails closed with a remedy if a rag card carries no artifact.

# --- model reachability (host side) + the LiteLLM port, now that the tier is known.
if ! curl -sf "$OLLAMA_HOST_BASE/api/version" >/dev/null; then
	die "Ollama is not reachable at $OLLAMA_HOST_BASE; start it (ollama serve) or set OLLAMA_HOST_BASE"
fi
# Capture the tag list once and match without a pipe (a large payload can SIGPIPE
# a `| grep -q` under pipefail). --rag also needs the embedding model.
OLLAMA_TAGS="$(curl -sf "$OLLAMA_HOST_BASE/api/tags" || true)"
case "$OLLAMA_TAGS" in *"\"$MODEL\""*) ;; *) die "the model $MODEL is not present at $OLLAMA_HOST_BASE; run: ollama pull $MODEL" ;; esac
if [ "$RAG" = 1 ]; then
	case "$OLLAMA_TAGS" in *'"nomic-embed-text'*) ;; *) die "--rag needs the embedding model nomic-embed-text at $OLLAMA_HOST_BASE; run: ollama pull nomic-embed-text" ;; esac
fi
if curl -s -o /dev/null http://127.0.0.1:4000/; then
	die "something already answers on 127.0.0.1:4000 (the LiteLLM port); stop it first"
fi
# On Linux the model gateway reaches Ollama from INSIDE a container, which does not
# reach the host's loopback. The host-side probe above does not prove that, so test
# it directly with a throwaway container before the long build, and fail with a
# remedy rather than at the first model call.
if [ "$TIER" = podman ]; then
	podman image exists "$EXEC_IMAGE" >/dev/null 2>&1 || podman pull "$EXEC_IMAGE" >/dev/null 2>&1 || die "could not obtain $EXEC_IMAGE (needed to probe model reachability and as the exec compartment image)"
	if ! podman run --rm "$EXEC_IMAGE" wget -q -T 5 -O- "$OLLAMA_API_BASE/api/version" >/dev/null 2>&1; then
		die "a container cannot reach Ollama at OLLAMA_API_BASE=$OLLAMA_API_BASE; rootless podman containers do not reach the host's loopback — run Ollama on a non-loopback address (OLLAMA_HOST=0.0.0.0) or set OLLAMA_API_BASE to a container-reachable address"
	fi
fi

# --- work area. Short /tmp paths: long ones break sandbox-exec and unix:// sockets.
WORK="$(mktemp -d /tmp/lrt.XXXXXX)"
SOCK_DIR="$WORK/sock"
SUP_DIR="$WORK/sup"
SPAWN_ROOT="$WORK/spawn"
STORE_ROOT="$WORK/stores"
PID_DIR="$WORK/pids"
CFG="$WORK/config"
CTL_DIR="$WORK/control"
PROJECT="lrt-$(basename "$WORK" | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9')"
PIDS=()
COMPOSE_UP=0
GC_IMAGE_REF=""   # set by the Linux podman tier (built or pulled); empty tokens are harmless to the Seatbelt template
RC_IMAGE_REF=""
RGI_IMAGE_REF=""  # set by the Linux --rag podman tier (built or pulled); empty tokens are harmless to templates that omit them
RRT_IMAGE_REF=""
RRS_IMAGE_REF=""
DRIVE_SOCK=""     # set by --rag; empty tokens are harmless to the generic template
MEM_SOCK=""
NOTES_REAL=""
LITELLM_MASTER_KEY="lrt-$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
export LITELLM_MASTER_KEY
AGENTHOF_GATEWAY_KEY="$LITELLM_MASTER_KEY"   # the gateway presents LiteLLM's master key
export AGENTHOF_GATEWAY_KEY
if [ "$RAG" = 1 ]; then
	# The rag family reaches a local folder notes provider and a Qdrant store,
	# both fronted by refbridge on the host (separate 0700 socket dirs).
	DRIVE_DIR="$WORK/drive"
	MEM_DIR="$WORK/mem"
	DRIVE_SOCK="$DRIVE_DIR/drive.sock"
	MEM_SOCK="$MEM_DIR/memory.sock"
	NOTES_DIR="${NOTES_DIR_ARG:-$TPL/notes}"
	[ -d "$NOTES_DIR" ] || die "--notes-dir '$NOTES_DIR' is not a directory"
	NOTES_REAL="$(cd -P "$NOTES_DIR" && pwd -P)"
	QDRANT_URL="http://127.0.0.1:6333"
	MEMORY_TOKEN="lrt-mem-$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
	DRIVE_BRIDGE_BEARER="lrt-drive-$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
	export MEMORY_TOKEN DRIVE_BRIDGE_BEARER
	(umask 077 && mkdir -p "$DRIVE_DIR" "$MEM_DIR")
fi

compose() { "${COMPOSE_BIN[@]}" -f "$ROOT/deploy/docker-compose.yml" -p "$PROJECT" "$@"; }
cleanup() {
	for p in ${PIDS[@]+"${PIDS[@]}"}; do
		kill "$p" >/dev/null 2>&1 || true
		wait "$p" >/dev/null 2>&1 || true
	done
	if [ "$COMPOSE_UP" = 1 ]; then compose down >/dev/null 2>&1 || true; fi
	if [ "$KEEP" = 1 ]; then
		echo "local-round-trip: kept $WORK" >&2
	else
		rm -rf "$WORK"
	fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM
fail() {
	echo "local-round-trip: FAIL — $*" >&2
	[ -f "$WORK/refspawn.err" ] && { echo "--- refspawn.err (tail)" >&2; tail -n 40 "$WORK/refspawn.err" >&2; }
	exit 1
}
sha_of() { printf 'sha256:%s' "$(shasum -a 256 "$1" | awk '{print $1}')"; }
card_artifact() { # card_artifact AGENT: the OCI image ref the agent's card pins
	python3 -c 'import json,sys
c=json.load(open(sys.argv[1]))
e=[x for x in c["capabilities"]["extensions"] if x.get("uri")=="https://agenthof.dev/ext/agent/v1"][0]
print(e["params"].get("artifact",""))' "$HUB_DIR/agents/$1/card.json"
}
card_registry() { # card_registry AGENT: the ghcr registry (pull) ref the card pins, or ""
	python3 -c 'import json,sys
c=json.load(open(sys.argv[1]))
for x in c["capabilities"]["extensions"]:
    if x.get("uri")=="https://agenthof.dev/ext/distribution/v1":
        print(x.get("params",{}).get("registry","")); break' "$HUB_DIR/agents/$1/card.json"
}
fill() { # fill SRC DST: substitute the runner's per-run values for the @@TOKENS@@
	sed -e "s|@@REFBOX_SOCKET_DIR@@|$SOCK_DIR|g" \
		-e "s|@@SPAWN_SUPERVISOR@@|unix://$SUP_DIR/refspawn.sock|g" \
		-e "s|@@SUP_DIR@@|$SUP_DIR|g" \
		-e "s|@@SPAWN_ROOT@@|$SPAWN_ROOT|g" \
		-e "s|@@STORE_ROOT@@|$STORE_ROOT|g" \
		-e "s|@@PID_DIR@@|$PID_DIR|g" \
		-e "s|@@CFG_REAL@@|$CFG_REAL|g" \
		-e "s|@@CTL_REAL@@|$CTL_REAL|g" \
		-e "s|@@DRIVE_SOCK@@|$DRIVE_SOCK|g" \
		-e "s|@@MEM_SOCK@@|$MEM_SOCK|g" \
		-e "s|@@NOTES_REAL@@|$NOTES_REAL|g" \
		-e "s|@@GC_IMAGE_REF@@|$GC_IMAGE_REF|g" \
		-e "s|@@RC_IMAGE_REF@@|$RC_IMAGE_REF|g" \
		-e "s|@@RGI_IMAGE_REF@@|$RGI_IMAGE_REF|g" \
		-e "s|@@RRT_IMAGE_REF@@|$RRT_IMAGE_REF|g" \
		-e "s|@@RRS_IMAGE_REF@@|$RRS_IMAGE_REF|g" \
		-e "s|@@EXEC_IMAGE@@|$EXEC_IMAGE|g" \
		-e "s|@@WORK@@|$WORK|g" "$1" >"$2"
	if grep -q '@@' "$2"; then fail "an unfilled placeholder remains in $2"; fi
}

(umask 077 && mkdir -p "$SOCK_DIR" "$SUP_DIR" "$SPAWN_ROOT" "$STORE_ROOT" "$PID_DIR")
mkdir -p "$CFG/agents" "$CFG/workflows" "$CFG/roles" "$CTL_DIR"
# Seatbelt resolves a deny to a real path, so both denied directories must exist
# before refspawn starts (the control root is empty now; apply fills it).
CFG_REAL="$(cd "$CFG" && pwd -P)"
CTL_REAL="$(cd "$CTL_DIR" && pwd -P)"

# shellcheck source=scripts/enroll-lib.sh
. "$ROOT/scripts/enroll-lib.sh"

# --- the model path: LiteLLM in front of the host's Ollama (docker on macOS,
# podman-compose on Linux).
echo "local-round-trip: starting backing services" >&2
COMPOSE_UP=1
COMPOSE_SERVICES=(litellm)
[ "$RAG" = 1 ] && COMPOSE_SERVICES+=(qdrant)
compose up -d "${COMPOSE_SERVICES[@]}" >"$WORK/compose.out" 2>&1 || { cat "$WORK/compose.out" >&2; fail "compose could not start ${COMPOSE_SERVICES[*]}"; }
for i in $(seq 1 120); do
	curl -sf http://127.0.0.1:4000/health/readiness >/dev/null 2>&1 && break
	[ "$i" = 120 ] && { compose logs litellm 2>&1 | tail -40 >&2 || true; fail "LiteLLM never became ready on :4000"; }
	sleep 1
done
if [ "$RAG" = 1 ]; then
	for i in $(seq 1 120); do
		curl -sf http://127.0.0.1:6333/readyz >/dev/null 2>&1 && break
		[ "$i" = 120 ] && { compose logs qdrant 2>&1 | tail -40 >&2 || true; fail "Qdrant never became ready on :6333"; }
		sleep 1
	done
fi

# --- build everything BEFORE anything starts.
echo "local-round-trip: building" >&2
go -C "$ROOT" build -o "$WORK/agenthof" ./cmd/agenthof
go -C "$ROOT" build -o "$WORK/refexec" ./deploy/refexec
go -C "$ROOT" build -o "$WORK/refspawn" ./deploy/refspawn
go -C "$ROOT" build -o "$WORK/echo-agent" ./examples/echo-agent
if [ "$RAG" = 1 ]; then
	# The host-side MCP payloads the rag refbridges front.
	go -C "$ROOT" build -o "$WORK/refbridge" ./deploy/refbridge
	go -C "$ROOT" build -o "$WORK/memory-store" ./examples/memory-store
	go -C "$ROOT" build -o "$WORK/fake-drive-mcp" ./examples/fake-drive-mcp
fi
case "$TIER" in
seatbelt)
	# Each agent is a host-program binary; its bytes must reproduce the card's hash.
	for a in $AGENTS; do
		BUILT="$("$HUB_DIR/scripts/build.sh" "$a" darwin arm64 "$WORK/$a")" || fail "the hub build of $a failed"
		HASH="$(sha_of "$WORK/$a")"
		[ "$BUILT" = "$HASH" ] || fail "the hub build of $a reported $BUILT but the bytes hash to $HASH"
		grep -q "$HASH" "$HUB_DIR/agents/$a/card.json" || fail "this $HUB_GO build does not reproduce $a's pinned darwin/arm64 hash ($HASH); build on darwin/arm64 with $HUB_GO"
	done
	;;
podman)
	# Each agent is an OCI image: with --pull it is fetched from the registry by
	# the card's pinned digest; otherwise it is built and its digest must
	# reproduce the card's artifact.
	# refspawn runs --pull=never, so the refexec image must be present locally too.
	podman image exists "$EXEC_IMAGE" >/dev/null 2>&1 || podman pull "$EXEC_IMAGE" >/dev/null 2>&1 || fail "could not obtain the refexec image $EXEC_IMAGE"
	for a in $AGENTS; do
		if [ "$PULL" = 1 ]; then
			# Pull the published image by digest (the operator-side fetch). The
			# confiner verifies at launch that the pulled image's digest set
			# contains the card's consented digest, so a wrong image is refused.
			REF="$(card_registry "$a")" || fail "could not read $a's card"
			[ -n "$REF" ] || fail "$a's card has no registry (pull) form; --pull needs a hub at v0.1.8 or later"
			# Shape-check before the ref reaches `podman` and `sed` (fill): it must
			# be this agent's own digest-pinned ghcr reference, nothing else.
			case "$REF" in
			ghcr.io/agenthof/"$a"@sha256:*) ;;
			*) fail "$a's card names an unexpected registry ref: $REF" ;;
			esac
			if ! podman pull "$REF" >"$WORK/pull-$a.err" 2>&1; then
				tail -n 3 "$WORK/pull-$a.err" >&2 2>/dev/null || true
				fail "could not pull $a image $REF (if it is 'unauthorized', the ghcr package is private: make it public at github.com/orgs/agenthof/packages)"
			fi
		else
			REF="$("$HUB_DIR/scripts/build-image.sh" "$a")" || fail "the hub image build of $a failed (needs podman $PODMAN_PIN on linux/amd64)"
			WANT="$(card_artifact "$a")"
			[ -n "$WANT" ] || fail "$a's card has no artifact (image) form; the podman tier needs the agent's OCI image; rebuild the hub at a tag whose cards carry one (the rag agents need hub v0.1.7 or later)"
			[ "$REF" = "$WANT" ] || fail "this podman $PODMAN_PIN build of $a produced $REF, not the card's pinned $WANT; the image does not reproduce"
		fi
		case "$a" in
		generic-chat) GC_IMAGE_REF="$REF" ;;
		router-chat) RC_IMAGE_REF="$REF" ;;
		rag-gnotes-ingest) RGI_IMAGE_REF="$REF" ;;
		rag-retrieve) RRT_IMAGE_REF="$REF" ;;
		rag-research) RRS_IMAGE_REF="$REF" ;;
		esac
	done
	;;
esac

# --- instantiate the committed templates and start the supervisor.
GATEWAY_TMPL="$TPL/gateway.yaml.tmpl"
if [ "$RAG" = 1 ]; then
	if [ "$TIER" = podman ]; then
		REFSPAWN_TMPL="$TPL/refspawn.rag.podman.yaml.tmpl"
	else
		REFSPAWN_TMPL="$TPL/refspawn.rag.yaml.tmpl"
	fi
	GATEWAY_TMPL="$TPL/gateway.rag.yaml.tmpl"
	# Start the two host MCP servers behind refbridge: the folder notes provider
	# (serving the notes dir) and the Qdrant-backed store.
	cat >"$WORK/drive-bridge.yaml" <<EOF
socket: $DRIVE_SOCK
command: ["$WORK/fake-drive-mcp", "-notes-dir", "$NOTES_REAL"]
credential:
  env: DRIVE_BRIDGE_BEARER
  materialization: env-at-spawn
env_passthrough: []
egress:
  allow: []
sessions: {max: 4, idle_timeout: 10m, max_lifetime: 30m}
EOF
	cat >"$WORK/memory-bridge.yaml" <<EOF
socket: $MEM_SOCK
command: ["$WORK/memory-store", "-backend", "qdrant", "-qdrant-url", "$QDRANT_URL", "-collections", "notes", "-credential-env", "MEMORY_TOKEN"]
credential:
  env: MEMORY_TOKEN
  materialization: env-at-spawn
env_passthrough: []
egress:
  allow: ["127.0.0.1:6333"]
sessions: {max: 4, idle_timeout: 10m, max_lifetime: 30m}
EOF
	"$WORK/refbridge" -config "$WORK/drive-bridge.yaml" 2>>"$WORK/drive-bridge.err" &
	PIDS+=($!)
	"$WORK/refbridge" -config "$WORK/memory-bridge.yaml" 2>>"$WORK/mem-bridge.err" &
	PIDS+=($!)
	for i in $(seq 1 60); do
		[ -S "$DRIVE_SOCK" ] && [ -S "$MEM_SOCK" ] && break
		[ "$i" = 60 ] && { tail -n 20 "$WORK/drive-bridge.err" "$WORK/mem-bridge.err" >&2 2>/dev/null || true; fail "the rag refbridge sockets never appeared"; }
		sleep 0.5
	done
fi
fill "$REFSPAWN_TMPL" "$WORK/refspawn.yaml"
fill "$GATEWAY_TMPL" "$CFG/gateway.yaml"
fill "$TPL/agents/orchestrator.yaml.tmpl" "$CFG/agents/orchestrator.yaml"
cp "$TPL/workflows/ask.yaml" "$CFG/workflows/ask.yaml"
cp "$TPL/roles/orchestrator.yaml" "$TPL/roles/lead.yaml" "$CFG/roles/"

# Fail-closed containment (--rag, Seatbelt only): the notes dir must be in refspawn's
# deny_read AND path-disjoint from the re-opened roots, or a compartment could
# read it off the disk with no grant and no tool_call. The rendered refspawn.yaml
# is the source of truth for the check. On the podman tier there is nothing to
# check — the compartment mounts only its own work volume and socket dir, so the
# notes dir is contained by absence (refspawn carries no deny_read under podman);
# the e2e asserts that containment from the running container instead.
if [ "$RAG" = 1 ] && [ "$TIER" = seatbelt ]; then
	# shellcheck source=scripts/rag-containment-lib.sh
	. "$ROOT/scripts/rag-containment-lib.sh"
	rag_containment_check "$NOTES_REAL" "$WORK/refspawn.yaml" || fail "the notes dir is not contained by refspawn's deny_read; refusing to start"
fi

"$WORK/refspawn" -config "$WORK/refspawn.yaml" 2>>"$WORK/refspawn.err" &
PIDS+=($!)
for i in $(seq 1 60); do
	[ -S "$SUP_DIR/refspawn.sock" ] && break
	[ "$i" = 60 ] && fail "refspawn socket never appeared"
	sleep 0.5
done
# The orchestrator's endpoint: a host process that never runs a step.
mkdir -p "$WORK/lead-ws"
"$WORK/echo-agent" -socket "$SOCK_DIR/agent.sock" -workspace "$WORK/lead-ws" 2>"$WORK/agent.err" &
PIDS+=($!)
for i in $(seq 1 60); do
	[ -S "$SOCK_DIR/agent.sock" ] && break
	[ "$i" = 60 ] && { cat "$WORK/agent.err" >&2; fail "agent socket never appeared"; }
	sleep 0.5
done

# --- apply the base config, enroll both hub cards exactly as published, allow
# the orchestrator to spawn them, apply again.
ARGS=(--config "$CFG" --control-log "$CTL_DIR/control.jsonl" --as dana@example.com --groups spawn-users)
"$WORK/agenthof" apply "${ARGS[@]}" >"$WORK/apply.out" 2>&1 || { cat "$WORK/apply.out" >&2; fail "apply of the base config failed"; }
# shellcheck disable=SC2034  # read by enroll_agent in enroll-lib.sh
ENROLL_ARGS=("${ARGS[@]}")
# shellcheck disable=SC2034  # read by enroll_agent in enroll-lib.sh
AGENTHOF="$WORK/agenthof"
for a in $AGENTS; do
	enroll_agent "$HUB_DIR/agents/$a/card.json" "$a" "$CFG"
	case "$TIER" in
	seatbelt) printf '%s\n' "$ENROLL_OUT" | grep -q "seatbelt (program \"$a\"" || { echo "$ENROLL_OUT" >&2; fail "enroll of $a did not offer the program mapping for the seatbelt tier"; } ;;
	podman) printf '%s\n' "$ENROLL_OUT" | grep -q "\"$a\": \"localhost/$a@sha256:" || { echo "$ENROLL_OUT" >&2; fail "enroll of $a did not offer the digest-pinned image mapping for the podman tier"; } ;;
	esac
	enroll_allow_spawn "$CFG/agents/orchestrator.yaml" "$a"
done
if [ "$RAG" = 1 ]; then
	# Operator grounding stamps: retrieve answers only from the notes (grounded),
	# research mixes notes and the model (mixed); the ingester is left unstamped
	# (it makes no chat call). rag-gnotes-ingest keeps a read-write grant, so its
	# index run is still confirmed (we pass --approve below).
	printf 'grounding: grounded\n' >>"$CFG/agents/rag-retrieve.yaml"
	printf 'grounding: mixed\n' >>"$CFG/agents/rag-research.yaml"
fi
"$WORK/agenthof" apply "${ARGS[@]}" >"$WORK/apply.out" 2>&1 || { cat "$WORK/apply.out" >&2; fail "apply of the enrolled agents failed"; }
RUN_DIRS=(--log-dir "$CTL_DIR/runs" --artifact-dir "$CTL_DIR/artifacts")

# --rag: index the notes once (a read-write run, so it is pre-consented with
# --approve) before answering or handing off.
if [ "$RAG" = 1 ]; then
	echo "local-round-trip: indexing notes" >&2
	"$WORK/agenthof" ask --approve rag-gnotes-ingest/rag-gnotes-ingest "${ARGS[@]}" "${RUN_DIRS[@]}" "index my meeting notes" || fail "the index run failed"
fi
echo "local-round-trip: ready" >&2

case "$MODE" in
ask)
	# Flags go BEFORE the prompt. The rag retrieve/research agents are grounded/
	# mixed, so a plain ask needs no --approve; the generic answerer does.
	if [ "$RAG" = 1 ]; then
		"$WORK/agenthof" ask "${ARGS[@]}" "${RUN_DIRS[@]}" "$PROMPT" || fail "ask failed"
	else
		"$WORK/agenthof" ask --approve generic-chat/generic-chat "${ARGS[@]}" "${RUN_DIRS[@]}" "$PROMPT" || fail "ask failed"
	fi
	;;
setup)
	echo "AGENTHOF=$WORK/agenthof"
	echo "ASK_ARGS=${ARGS[*]}"
	echo "ASK_RUN_DIRS=${RUN_DIRS[*]}"
	echo "CTL_DIR=$CTL_DIR"
	echo "WORK=$WORK"
	echo "AGENTHOF_GATEWAY_KEY=$AGENTHOF_GATEWAY_KEY"
	# Under --rag the tool doors (drive, memory) resolve these bearers in the
	# caller's process, so a client ask against this handoff must export them too.
	if [ "$RAG" = 1 ]; then
		echo "MEMORY_TOKEN=$MEMORY_TOKEN"
		echo "DRIVE_BRIDGE_BEARER=$DRIVE_BRIDGE_BEARER"
	fi
	echo "TIER=$TIER"
	echo "READY=1"
	# Hold the supervisor and LiteLLM up until the caller signals us.
	while true; do sleep 1; done
	;;
esac
