#!/usr/bin/env bash
# local-round-trip: stand up a local `agenthof ask` round trip, contained under
# the macOS Seatbelt tier and answered by a real model: the agents hub's
# router-chat classifies and generic-chat answers, both reaching a local Ollama
# through LiteLLM. No `serve` is involved. The configuration comes from the
# committed templates in examples/local-round-trip/.
#
# Usage:
#   scripts/local-round-trip.sh --ask "<prompt>"   run the loop, print the answer
#   scripts/local-round-trip.sh --setup-only       stand everything up, print
#                                                  KEY=VALUE handoff lines on
#                                                  stdout, then hold the
#                                                  processes up until signalled
#   --keep                                         leave the work directory
# Processes and the LiteLLM container are always stopped on exit; --keep only
# preserves the work directory.
#
# Environment: HUB_DIR (required) = a checkout of the agents hub. Needs macOS
# with /usr/bin/sandbox-exec, go1.27.4 first on PATH, docker, and Ollama running
# with llama3.2:3b pulled. Run from anywhere.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
HUB_GO=go1.27.4   # the hub's pinned build toolchain; keep in sync with its scripts/build.sh
MODEL=llama3.2:3b
TPL="$ROOT/examples/local-round-trip"

die() { echo "local-round-trip: $*" >&2; exit 1; }

MODE=""
PROMPT=""
KEEP=0
while [ $# -gt 0 ]; do
	case "$1" in
	--setup-only) MODE=setup ;;
	--ask)
		[ $# -ge 2 ] || die "--ask needs a prompt"
		MODE=ask
		PROMPT="$2"
		shift
		;;
	--keep) KEEP=1 ;;
	*) die "unknown argument: $1 (usage: --ask \"<prompt>\" | --setup-only [--keep])" ;;
	esac
	shift
done
[ -n "$MODE" ] || die "usage: --ask \"<prompt>\" | --setup-only [--keep]"

unset AGENTHOF_TOKEN || true

# --- preflight, cheapest and most actionable first: nothing below starts a
# process, a container or a work directory.
if [ -z "${HUB_DIR:-}" ] || [ ! -f "$HUB_DIR/scripts/build.sh" ] || [ ! -f "$HUB_DIR/agents/generic-chat/card.json" ] || [ ! -f "$HUB_DIR/agents/router-chat/card.json" ]; then
	die "set HUB_DIR to an agents hub checkout (a directory with scripts/build.sh and agents/{generic-chat,router-chat}/card.json)"
fi
HUB_DIR="$(cd "$HUB_DIR" && pwd)"
command -v go >/dev/null 2>&1 || die "go is required; put $HUB_GO first on PATH"
if [ "$(go env GOVERSION)" != "$HUB_GO" ]; then
	die "the hub's pinned hashes reproduce only on $HUB_GO (found $(go env GOVERSION)); put $HUB_GO first on PATH"
fi
if [ "$(uname)" != Darwin ] || [ ! -x /usr/bin/sandbox-exec ]; then
	die "macOS with /usr/bin/sandbox-exec is required (the Seatbelt tier)"
fi
[ "$(uname -m)" = arm64 ] || die "macOS on Apple silicon (arm64) is required"
for tool in curl python3 shasum docker; do
	command -v "$tool" >/dev/null 2>&1 || die "$tool is required"
done
docker info >/dev/null 2>&1 || die "the docker daemon is not reachable; start Docker Desktop"
if ! curl -sf http://127.0.0.1:11434/api/version >/dev/null; then
	die "Ollama is not reachable on 127.0.0.1:11434; start it (ollama serve)"
fi
curl -sf http://127.0.0.1:11434/api/tags | grep -q "\"$MODEL\"" || die "the model $MODEL is not present; run: ollama pull $MODEL"
if curl -s -o /dev/null http://127.0.0.1:4000/; then
	die "something already answers on 127.0.0.1:4000 (the LiteLLM port); stop it first"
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
LITELLM_MASTER_KEY="lrt-$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
export LITELLM_MASTER_KEY
AGENTHOF_GATEWAY_KEY="$LITELLM_MASTER_KEY"   # the gateway presents LiteLLM's master key
export AGENTHOF_GATEWAY_KEY

compose() { docker compose -f "$ROOT/deploy/docker-compose.yml" -p "$PROJECT" "$@"; }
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
fill() { # fill SRC DST: substitute the runner's per-run values for the @@TOKENS@@
	sed -e "s|@@REFBOX_SOCKET_DIR@@|$SOCK_DIR|g" \
		-e "s|@@SPAWN_SUPERVISOR@@|unix://$SUP_DIR/refspawn.sock|g" \
		-e "s|@@SUP_DIR@@|$SUP_DIR|g" \
		-e "s|@@SPAWN_ROOT@@|$SPAWN_ROOT|g" \
		-e "s|@@STORE_ROOT@@|$STORE_ROOT|g" \
		-e "s|@@PID_DIR@@|$PID_DIR|g" \
		-e "s|@@CFG_REAL@@|$CFG_REAL|g" \
		-e "s|@@CTL_REAL@@|$CTL_REAL|g" \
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

# --- the model path: LiteLLM in Docker in front of the host's Ollama.
echo "local-round-trip: starting LiteLLM" >&2
COMPOSE_UP=1
compose up -d litellm >"$WORK/compose.out" 2>&1 || { cat "$WORK/compose.out" >&2; fail "docker compose could not start litellm"; }
for i in $(seq 1 120); do
	curl -sf http://127.0.0.1:4000/health/readiness >/dev/null 2>&1 && break
	[ "$i" = 120 ] && { compose logs --tail 40 litellm >&2 || true; fail "LiteLLM never became ready on :4000"; }
	sleep 1
done

# --- build everything BEFORE anything starts.
echo "local-round-trip: building" >&2
go -C "$ROOT" build -o "$WORK/agenthof" ./cmd/agenthof
go -C "$ROOT" build -o "$WORK/refexec" ./deploy/refexec
go -C "$ROOT" build -o "$WORK/refspawn" ./deploy/refspawn
go -C "$ROOT" build -o "$WORK/echo-agent" ./examples/echo-agent
for a in generic-chat router-chat; do
	BUILT="$("$HUB_DIR/scripts/build.sh" "$a" darwin arm64 "$WORK/$a")" || fail "the hub build of $a failed"
	HASH="$(sha_of "$WORK/$a")"
	[ "$BUILT" = "$HASH" ] || fail "the hub build of $a reported $BUILT but the bytes hash to $HASH"
	grep -q "$HASH" "$HUB_DIR/agents/$a/card.json" || fail "this $HUB_GO build does not reproduce $a's pinned darwin/arm64 hash ($HASH); build on darwin/arm64 with $HUB_GO"
done

# --- instantiate the committed templates and start the supervisor.
fill "$TPL/refspawn.yaml.tmpl" "$WORK/refspawn.yaml"
fill "$TPL/gateway.yaml.tmpl" "$CFG/gateway.yaml"
fill "$TPL/agents/orchestrator.yaml.tmpl" "$CFG/agents/orchestrator.yaml"
cp "$TPL/workflows/ask.yaml" "$CFG/workflows/ask.yaml"
cp "$TPL/roles/orchestrator.yaml" "$TPL/roles/lead.yaml" "$CFG/roles/"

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
for a in generic-chat router-chat; do
	enroll_agent "$HUB_DIR/agents/$a/card.json" "$a" "$CFG"
	printf '%s\n' "$ENROLL_OUT" | grep -q "seatbelt (program \"$a\"" || { echo "$ENROLL_OUT" >&2; fail "enroll of $a did not offer the program mapping for the seatbelt tier"; }
	enroll_allow_spawn "$CFG/agents/orchestrator.yaml" "$a"
done
"$WORK/agenthof" apply "${ARGS[@]}" >"$WORK/apply.out" 2>&1 || { cat "$WORK/apply.out" >&2; fail "apply of the enrolled agents failed"; }
RUN_DIRS=(--log-dir "$CTL_DIR/runs" --artifact-dir "$CTL_DIR/artifacts")
echo "local-round-trip: ready" >&2

case "$MODE" in
ask)
	# Flags go BEFORE the prompt.
	"$WORK/agenthof" ask --yes "${ARGS[@]}" "${RUN_DIRS[@]}" "$PROMPT" || fail "ask failed"
	;;
setup)
	echo "AGENTHOF=$WORK/agenthof"
	echo "ASK_ARGS=${ARGS[*]}"
	echo "ASK_RUN_DIRS=${RUN_DIRS[*]}"
	echo "CTL_DIR=$CTL_DIR"
	echo "WORK=$WORK"
	echo "AGENTHOF_GATEWAY_KEY=$AGENTHOF_GATEWAY_KEY"
	echo "READY=1"
	# Hold the supervisor and LiteLLM up until the caller signals us.
	while true; do sleep 1; done
	;;
esac
