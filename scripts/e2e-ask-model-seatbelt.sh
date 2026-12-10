#!/usr/bin/env bash
# e2e-ask-model-seatbelt: prove `agenthof ask` end to end CONTAINED under the real
# macOS Seatbelt backend with a REAL model behind it (Ollama through LiteLLM), by
# judgment (not CI). All setup comes from scripts/local-round-trip.sh --setup-only
# — this script never stands anything up itself — which holds the supervisor and
# LiteLLM up and prints a KEY=VALUE handoff.
#
# A real model's text is not pinned, so every assertion is a LEDGER FACT:
#   (a) the answer is non-empty and is the only thing on stdout; ask picked
#       generic-chat/generic-chat;
#   (b) the ask run's ledger: two succeeded spawns, workflow_finished succeeded,
#       each spawn's child_artifact is the host-program hash the runner built, and
#       every spawn recorded the seatbelt tier;
#   (c) the receipt names the seatbelt tier on the leaf's line and completeness
#       complete; `audit <ask-run>` verifies the ledger and reports it complete;
#   (d) governance non-regression: the gateway key's VALUE is in no file
#       under the control root;
#   (e) falsifier: with LiteLLM stopped, ask fails closed — nonzero exit and
#       nothing on stdout.
#
# Run by judgment, not in CI. Environment: HUB_DIR = an agents hub checkout
# (required; skips cleanly when unset, off macOS, without sandbox-exec, on the
# wrong toolchain, or without docker / Ollama). Run from anywhere.
set -euo pipefail

ME=e2e-ask-model-seatbelt
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
HUB_GO=go1.27.4   # the hub's pinned build toolchain; keep in sync with its scripts/build.sh
MODEL=llama3.2:3b

if [ -z "${HUB_DIR:-}" ]; then
	echo "$ME: SKIP — set HUB_DIR to an agents hub checkout"
	exit 0
fi
if [ "$(uname)" != Darwin ] || [ ! -x /usr/bin/sandbox-exec ]; then
	echo "$ME: SKIP — macOS with /usr/bin/sandbox-exec is required"
	exit 0
fi
if [ "$(uname -m)" != arm64 ]; then
	echo "$ME: SKIP — macOS on Apple silicon (arm64) is required"
	exit 0
fi
for tool in go curl python3 docker; do
	command -v "$tool" >/dev/null 2>&1 || { echo "$ME: SKIP — $tool is required"; exit 0; }
done
if [ "$(go env GOVERSION)" != "$HUB_GO" ]; then
	echo "$ME: SKIP — the hub's pinned hashes reproduce only on $HUB_GO (found $(go env GOVERSION)); put $HUB_GO first on PATH"
	exit 0
fi
docker info >/dev/null 2>&1 || { echo "$ME: SKIP — the docker daemon is not reachable"; exit 0; }
if ! curl -sf http://127.0.0.1:11434/api/tags | grep -q "\"$MODEL\""; then
	echo "$ME: SKIP — Ollama with $MODEL is not reachable on 127.0.0.1:11434"
	exit 0
fi

SCRATCH="$(mktemp -d /tmp/eam.XXXXXX)"
RUNNER_PID=""
cleanup() {
	if [ -n "$RUNNER_PID" ]; then
		kill "$RUNNER_PID" >/dev/null 2>&1 || true
		wait "$RUNNER_PID" >/dev/null 2>&1 || true
	fi
	rm -rf "$SCRATCH"
}
trap cleanup EXIT
fail() {
	echo "$ME: FAIL — $*"
	[ -s "$SCRATCH/runner.err" ] && { echo "--- runner stderr (tail)" >&2; tail -n 30 "$SCRATCH/runner.err" >&2; }
	exit 1
}
unset AGENTHOF_TOKEN || true
# shellcheck source=scripts/acceptance-lib.sh
. "$ROOT/scripts/acceptance-lib.sh"   # field, count
# shellcheck source=scripts/enroll-lib.sh
. "$ROOT/scripts/enroll-lib.sh"       # ran_of

# --- stand everything up through the runner and read its handoff.
HUB_DIR="$HUB_DIR" "$ROOT/scripts/local-round-trip.sh" --setup-only >"$SCRATCH/runner.out" 2>"$SCRATCH/runner.err" &
RUNNER_PID=$!
for i in $(seq 1 600); do
	grep -q '^READY=1$' "$SCRATCH/runner.out" 2>/dev/null && break
	kill -0 "$RUNNER_PID" 2>/dev/null || fail "the runner exited before it was ready"
	[ "$i" = 600 ] && fail "the runner never became ready"
	sleep 1
done
handoff() { sed -n "s/^$1=//p" "$SCRATCH/runner.out" | head -1; }
AGENTHOF="$(handoff AGENTHOF)"
ASK_ARGS="$(handoff ASK_ARGS)"
ASK_RUN_DIRS="$(handoff ASK_RUN_DIRS)"
CTL_DIR="$(handoff CTL_DIR)"
WORK="$(handoff WORK)"
GATEWAY_KEY="$(handoff AGENTHOF_GATEWAY_KEY)"   # sensitive: matched, never printed
for v in AGENTHOF ASK_ARGS ASK_RUN_DIRS CTL_DIR WORK GATEWAY_KEY; do
	[ -n "${!v}" ] || fail "the runner's handoff has no $v"
done
# The gateway reads its key from the environment of the process that runs ask.
export AGENTHOF_GATEWAY_KEY="$GATEWAY_KEY"
[ -x "$AGENTHOF" ] || fail "the handoff's AGENTHOF is not executable"
# The runner names its compose project from its work directory (same derivation).
PROJECT="lrt-$(basename "$WORK" | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9')"
sha_of() { printf 'sha256:%s' "$(shasum -a 256 "$1" | awk '{print $1}')"; }
GC_HASH="$(sha_of "$WORK/generic-chat")"
RC_HASH="$(sha_of "$WORK/router-chat")"
ledger() { echo "$CTL_DIR/runs/$1.jsonl"; }

# --- (a)-(c): ask, end to end, against the real model. Flags go BEFORE the prompt.
# ASK_ARGS / ASK_RUN_DIRS are deliberately word-split (short /tmp paths, no spaces).
# The 3B classifier is non-deterministic and sometimes answers "nothing fits"
# (ask then exits cleanly with nothing on stdout, having started no leaf). That
# one outcome — and only that — is retried, up to 4 attempts; every other failure
# is fatal, and every assertion below is on the attempt that did pick a leaf.
for attempt in 1 2 3 4; do
	# shellcheck disable=SC2086
	ASK_OUT="$("$AGENTHOF" ask --approve generic-chat/generic-chat $ASK_ARGS $ASK_RUN_DIRS "what is a mutex" 2>"$SCRATCH/ask.err")" || { cat "$SCRATCH/ask.err" >&2; fail "ask failed"; }
	grep -q "nothing fits that request" "$SCRATCH/ask.err" || break
	[ -z "$ASK_OUT" ] || fail "ask said nothing fits yet printed an answer"
	echo "attempt $attempt: the classifier chose no agent (real-model variance); retrying"
done
cat "$SCRATCH/ask.err"
[ -n "$ASK_OUT" ] || fail "stdout is empty: the real model produced no answer"
echo "answer (not pinned): $(printf '%s' "$ASK_OUT" | head -c 200)"
ASK_RUN="$(sed -n 's/^ask \(r-[a-f0-9]*\): picked generic-chat\/generic-chat$/\1/p' "$SCRATCH/ask.err")"
[ -n "$ASK_RUN" ] || fail "ask did not report picking generic-chat/generic-chat"
AL="$(ledger "$ASK_RUN")"
[ "$(count "$AL" spawn succeeded)" = 2 ] || fail "expected two succeeded spawns (the classifier, the leaf) on the ask ledger"
[ "$(field "$AL" workflow_finished status)" = succeeded ] || fail "the ask run did not finish succeeded"
for a in router-chat generic-chat; do
	case "$a" in router-chat) want="$RC_HASH" ;; *) want="$GC_HASH" ;; esac
	[ "$(ran_of "$AL" "$a")" = "host-program $want" ] || fail "the spawn's child_artifact for $a is not the host-program hash the runner built ($want)"
done
[ "$(field "$AL" spawn child_confiner succeeded | sort -u)" = seatbelt ] || fail "a spawn does not record the seatbelt tier"
grep -Eq "generic-chat/generic-chat +run r-[a-f0-9]+: containment tier seatbelt" "$SCRATCH/ask.err" || fail "the receipt does not name the seatbelt tier on the leaf's line"
grep -Eq "ledger $ASK_RUN: chain verified, completeness complete" "$SCRATCH/ask.err" || fail "the receipt does not report the ask ledger complete"
AAUDIT="$("$AGENTHOF" audit "$ASK_RUN" --log-dir "$CTL_DIR/runs" --control-log "$CTL_DIR/control.jsonl")"
echo "$AAUDIT" | grep -q "ledger integrity: verified" || { echo "$AAUDIT"; fail "audit does not verify the ask run's ledger"; }
echo "$AAUDIT" | grep -q "ledger completeness: complete" || { echo "$AAUDIT"; fail "audit <ask-run> does not report completeness complete"; }
echo "$AAUDIT" | grep -q "complete (2 door call(s) accounted)" || { echo "$AAUDIT"; fail "audit <ask-run> does not account the two spawn door calls"; }
# Both child runs' own ledgers verify (the tier is on the parent's spawn event).
for c in $(field "$AL" spawn child_run_id succeeded); do
	CC="$("$AGENTHOF" audit "$c" --log-dir "$CTL_DIR/runs" --control-log "$CTL_DIR/control.jsonl")"
	echo "$CC" | grep -q "ledger integrity: verified" || { echo "$CC"; fail "child $c ledger not verified"; }
done
echo "ask: real model answered, both agents contained and hash-bound, audit verified and complete, receipt names the tier — ok"

# --- (d) the gateway key's VALUE is nowhere under the control root (value matched, never shown).
[ -d "$CTL_DIR/artifacts" ] || fail "no artifacts directory under the control root; the key scan would be vacuous"
rc=0; grep -rqF -- "$GATEWAY_KEY" "$CTL_DIR" || rc=$?
[ "$rc" = 1 ] || fail "gateway key value leaked into the control root (or scan errored: grep rc=$rc)"
echo "key containment: the gateway key appears nowhere under the control root — ok"

# --- (e) falsifier: stop LiteLLM (the runner's compose project); ask must fail closed.
# Stopped by container id (compose labels), which needs no master key in this shell.
LITELLM_CID="$(docker ps -q --filter "label=com.docker.compose.project=$PROJECT" --filter "label=com.docker.compose.service=litellm")"
[ -n "$LITELLM_CID" ] || fail "no running litellm container found for compose project $PROJECT"
docker stop "$LITELLM_CID" >/dev/null 2>&1 || fail "could not stop the litellm container"
if curl -s -o /dev/null --max-time 3 http://127.0.0.1:4000/; then fail "LiteLLM still answers after stop, so the falsifier proves nothing"; fi
set +e
# shellcheck disable=SC2086
DOWN_OUT="$("$AGENTHOF" ask --approve generic-chat/generic-chat $ASK_ARGS $ASK_RUN_DIRS "what is a mutex" 2>"$SCRATCH/ask-down.err")"
DOWN_RC=$?
set -e
echo "falsifier: ask with LiteLLM down exited $DOWN_RC; stderr tail:"
tail -n 5 "$SCRATCH/ask-down.err"
[ "$DOWN_RC" -ne 0 ] || fail "ask exited 0 with the model backend down"
[ -z "$DOWN_OUT" ] || fail "ask printed something on stdout with the model backend down"
rc=0; grep -rqF -- "$GATEWAY_KEY" "$CTL_DIR" "$SCRATCH/ask-down.err" || rc=$?
[ "$rc" = 1 ] || fail "gateway key value leaked into the control root or ask stderr (or scan errored: grep rc=$rc)"
echo "falsifier: with the model backend down, ask fails closed — nonzero exit, empty stdout — ok"

echo "$ME: PASS"
