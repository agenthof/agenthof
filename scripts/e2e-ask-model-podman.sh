#!/usr/bin/env bash
# e2e-ask-model-podman: prove `agenthof ask` end to end CONTAINED under the real
# rootless-podman backend on Linux with a REAL model behind it (Ollama through
# LiteLLM), by judgment (not CI). All setup comes from scripts/local-round-trip.sh
# --setup-only — this script never stands anything up itself — which holds the
# supervisor and LiteLLM up and prints a KEY=VALUE handoff.
#
# The hub is used at a published tag: HUB_DIR, if set to a checkout, is used as
# is; otherwise the hub is cloned at HUB_TAG (default v0.1.8). On a Mac-hosted
# Lima VM the real model runs on the Mac and is reached over host.lima.internal;
# on a native Linux host Ollama is local and the runner's defaults apply.
#
# A real model's text is not pinned, so every assertion is a LEDGER FACT:
#   (a) the answer is non-empty and is the only thing on stdout; ask picked
#       generic-chat/generic-chat;
#   (b) the ask run's ledger: two succeeded spawns, workflow_finished succeeded,
#       each spawn recorded the PODMAN tier, and each spawn's child_artifact is an
#       oci-image whose recorded digest set carries the card's pinned digest;
#   (c) the receipt names the podman tier on the leaf's line and completeness
#       complete; `audit <ask-run>` verifies the ledger and reports it complete;
#   (d) governance non-regression: the gateway key's VALUE is in no file under
#       the control root;
#   (e) falsifier: with LiteLLM stopped, ask fails closed — nonzero exit and
#       nothing on stdout.
#
# Run by judgment, not in CI (the standing real-container rule). Skips cleanly
# off Linux, without rootless podman 4.9.3, without the tools, or when Ollama is
# unreachable. Run from anywhere; via macOS use deploy/lima/lima.sh e2e ask-model.
set -euo pipefail

ME=e2e-ask-model-podman
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
HUB_GO=go1.27.5   # the hub's pinned build toolchain
PODMAN_PIN=4.9.3  # the hub's pinned image builder
MODEL=llama3.2:3b
EMBED_MODEL=nomic-embed-text   # the embedding route exercised under --rag (RAG=1)
HUB_TAG="${HUB_TAG:-v0.1.8}"
RAG="${RAG:-0}"                # RAG=1 drives the runner's --rag podman path (rag agents)

if [ "$(uname)" != Linux ]; then
	echo "$ME: SKIP — the podman tier is Linux-only (on macOS use deploy/lima/lima.sh e2e ask-model)"
	exit 0
fi
for tool in go curl python3 git podman; do
	command -v "$tool" >/dev/null 2>&1 || { echo "$ME: SKIP — $tool is required"; exit 0; }
done
PV="$(podman version --format '{{.Client.Version}}' 2>/dev/null || true)"
if [ "$PV" != "$PODMAN_PIN" ]; then
	echo "$ME: SKIP — the hub's pinned image digest reproduces only on podman $PODMAN_PIN (found ${PV:-none})"
	exit 0
fi
command -v podman-compose >/dev/null 2>&1 || { echo "$ME: SKIP — podman-compose is required"; exit 0; }
if [ "$(go env GOVERSION)" != "$HUB_GO" ]; then
	echo "$ME: SKIP — the hub's pinned hashes reproduce only on $HUB_GO (found $(go env GOVERSION))"
	exit 0
fi
# The agents are linux/amd64 images; a non-amd64 host needs an enabled amd64 binfmt
# handler (qemu-user or Rosetta) to run them. Skip cleanly when it cannot.
amd64_ok=0
[ "$(uname -m)" = x86_64 ] && amd64_ok=1
for e in qemu-x86_64 rosetta; do
	[ -e "/proc/sys/fs/binfmt_misc/$e" ] && grep -q enabled "/proc/sys/fs/binfmt_misc/$e" 2>/dev/null && amd64_ok=1
done
if [ "$amd64_ok" = 0 ]; then
	echo "$ME: SKIP — the agents are linux/amd64 images; $(uname -m) has no enabled amd64 binfmt handler"
	exit 0
fi

SCRATCH="$(mktemp -d /tmp/eamp.XXXXXX)"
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

# --- the hub: an existing checkout if HUB_DIR is set, else a clone at the tag.
if [ -n "${HUB_DIR:-}" ]; then
	[ -f "$HUB_DIR/agents/generic-chat/card.json" ] || fail "HUB_DIR is set to $HUB_DIR but has no agents/generic-chat/card.json; unset it to clone $HUB_TAG, or point it at a hub checkout"
	HUB="$HUB_DIR"
	echo "$ME: using hub checkout $HUB"
else
	HUB="$SCRATCH/hub"
	echo "$ME: cloning hub at $HUB_TAG"
	git clone --depth 1 --branch "$HUB_TAG" https://github.com/agenthof/hub "$HUB" >/dev/null 2>&1 || { echo "$ME: SKIP — could not clone the hub at $HUB_TAG"; exit 0; }
fi

# --- how Ollama is reached. In a Lima VM, the Mac runs Ollama and is reachable at
# the address host.lima.internal resolves to (from host AND container). On a
# native Linux host, the runner's defaults (container host.containers.internal,
# host 127.0.0.1) apply, so we leave the knobs unset.
if MAC_IP="$(getent hosts host.lima.internal 2>/dev/null | awk '{print $1}')" && [ -n "$MAC_IP" ]; then
	export OLLAMA_API_BASE="http://$MAC_IP:11434"
	export OLLAMA_HOST_BASE="http://$MAC_IP:11434"
	echo "$ME: Lima VM detected; reaching Ollama on the host at $MAC_IP:11434"
fi
OLLAMA_PROBE="${OLLAMA_HOST_BASE:-http://127.0.0.1:11434}"
OLLAMA_TAGS="$(curl -sf "$OLLAMA_PROBE/api/tags" || true)"
# Match against the captured text (no pipe to grep -q, which can SIGPIPE a large
# payload under pipefail and misread the result).
case "$OLLAMA_TAGS" in
	*"\"$MODEL\""*) ;;
	*) echo "$ME: SKIP — Ollama with $MODEL is not reachable at $OLLAMA_PROBE"; exit 0 ;;
esac
if [ "$RAG" = 1 ]; then
	case "$OLLAMA_TAGS" in
		*"\"$EMBED_MODEL"*) ;;
		*) echo "$ME: SKIP — --rag needs the embedding model $EMBED_MODEL at $OLLAMA_PROBE (ollama pull $EMBED_MODEL)"; exit 0 ;;
	esac
fi

# --- stand everything up through the runner and read its handoff.
SETUP_FLAGS=(--setup-only)
[ "$RAG" = 1 ] && SETUP_FLAGS+=(--rag)   # exercise the runner's --rag podman path
HUB_DIR="$HUB" "$ROOT/scripts/local-round-trip.sh" "${SETUP_FLAGS[@]}" >"$SCRATCH/runner.out" 2>"$SCRATCH/runner.err" &
RUNNER_PID=$!
for i in $(seq 1 900); do
	grep -q '^READY=1$' "$SCRATCH/runner.out" 2>/dev/null && break
	kill -0 "$RUNNER_PID" 2>/dev/null || fail "the runner exited before it was ready"
	[ "$i" = 900 ] && fail "the runner never became ready"
	sleep 1
done
handoff() { sed -n "s/^$1=//p" "$SCRATCH/runner.out" | head -1; }
AGENTHOF="$(handoff AGENTHOF)"
ASK_ARGS="$(handoff ASK_ARGS)"
ASK_RUN_DIRS="$(handoff ASK_RUN_DIRS)"
CTL_DIR="$(handoff CTL_DIR)"
WORK="$(handoff WORK)"
GATEWAY_KEY="$(handoff AGENTHOF_GATEWAY_KEY)"   # sensitive: matched, never printed
TIER="$(handoff TIER)"
for v in AGENTHOF ASK_ARGS ASK_RUN_DIRS CTL_DIR WORK GATEWAY_KEY TIER; do
	[ -n "${!v}" ] || fail "the runner's handoff has no $v"
done
[ "$TIER" = podman ] || fail "the runner did not select the podman tier (got $TIER)"
export AGENTHOF_GATEWAY_KEY="$GATEWAY_KEY"
[ -x "$AGENTHOF" ] || fail "the handoff's AGENTHOF is not executable"
PROJECT="lrt-$(basename "$WORK" | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9')"
# The card's pinned image digests, to assert they were the measured ones.
card_digest() { python3 -c 'import json,sys
c=json.load(open(sys.argv[1]))
e=[x for x in c["capabilities"]["extensions"] if x.get("uri")=="https://agenthof.dev/ext/agent/v1"][0]
print(e["params"]["artifact"].split("@",1)[1])' "$HUB/agents/$1/card.json"; }
GC_DIGEST="$(card_digest generic-chat)"
RC_DIGEST="$(card_digest router-chat)"
ledger() { echo "$CTL_DIR/runs/$1.jsonl"; }

# --- RAG=1: drive the runner's --rag podman path with a real model. The runner's
# --setup-only --rag ran an ingest under podman to populate the store before READY;
# (a) asserts that ingest from the ledgers, then (b) does a retrieve of its own (the
# store is populated) so a retrieve-family leaf also runs through the runner under
# podman, and (c) a fail-closed falsifier. Text is not model-pinned, so the
# assertions are ledger facts. The self-contained scripts/e2e-rag-podman.sh proves
# grounding and the live containment inspect deterministically.
if [ "$RAG" = 1 ]; then
	# The tool doors (drive, memory) resolve these bearers in THIS process, so a
	# client ask against the runner's handoff must export them (sensitive: matched,
	# never printed). The runner prints them only under --rag.
	MEMORY_TOKEN="$(handoff MEMORY_TOKEN)"; DRIVE_BRIDGE_BEARER="$(handoff DRIVE_BRIDGE_BEARER)"
	export MEMORY_TOKEN DRIVE_BRIDGE_BEARER
	[ -n "$MEMORY_TOKEN" ] && [ -n "$DRIVE_BRIDGE_BEARER" ] || fail "the runner's --rag handoff did not carry the tool-door bearers"
	RGI_DIGEST="$(card_digest rag-gnotes-ingest)"
	# (a) the setup ingest: a rag-gnotes-ingest leaf ran under podman, digest-bound,
	# embedding through the real model and writing the store. From the run ledgers.
	INGEST_LEAF="$(python3 - "$CTL_DIR/runs" "$RGI_DIGEST" <<'PY'
import json, os, sys
runs, want = sys.argv[1], sys.argv[2]
for fn in os.listdir(runs):
    if not fn.endswith(".jsonl"):
        continue
    for line in open(os.path.join(runs, fn), encoding="utf-8"):
        if not line.strip():
            continue
        e = json.loads(line)
        if (e.get("type") == "spawn" and e.get("status") == "succeeded"
                and e.get("child_role") == "rag-gnotes-ingest"
                and e.get("child_confiner") == "podman"
                and want in json.dumps(e.get("child_artifact", ""))):
            print(e.get("child_run_id", ""))
            sys.exit(0)
sys.exit(1)
PY
)" || fail "no succeeded rag-gnotes-ingest spawn under the podman tier, digest-bound to $RGI_DIGEST, is on record (the runner's --rag setup ingest)"
	[ -n "$INGEST_LEAF" ] || fail "could not identify the setup ingest leaf run id"
	IL="$(ledger "$INGEST_LEAF")"
	[ -f "$IL" ] || fail "the setup ingest leaf ledger $IL is missing"
	python3 - "$IL" <<'PY' || fail "the setup ingest leaf ledger shows no succeeded memory_upsert and embeddings calls"
import json, re, sys
ups = embs = 0
for line in open(sys.argv[1], encoding="utf-8"):
    if not line.strip():
        continue
    e = json.loads(line)
    if e.get("status") != "succeeded":
        continue
    if e.get("type") == "tool_call" and re.search(r"memory_upsert", str(e.get("tool", ""))):
        ups += 1
    if e.get("type") == "model_call" and e.get("call_kind") == "embeddings":
        embs += 1
sys.exit(0 if ups >= 1 and embs >= 1 else 1)
PY
	# Capture, then match without a pipe: a large audit output (the ingest ledger has
	# many events) would SIGPIPE a `| grep -q` under pipefail and fail despite a match.
	IAUDIT="$("$AGENTHOF" audit "$INGEST_LEAF" --log-dir "$CTL_DIR/runs" --control-log "$CTL_DIR/control.jsonl")"
	case "$IAUDIT" in *"ledger integrity: verified"*) ;; *) echo "$IAUDIT"; fail "audit does not verify the setup ingest leaf ledger" ;; esac
	echo "rag ingest: rag-gnotes-ingest ($INGEST_LEAF) ran contained under podman, digest-bound, embedded through the real model and wrote the store — ok"
	# (b) a retrieve of our own against the populated store: a retrieve-family leaf
	# (rag-retrieve or rag-research, whichever the real classifier picks — both are
	# pre-approved) runs through the runner under podman and the real model answers.
	RAG_Q="search my notes and tell me what we decided"
	for attempt in 1 2 3 4; do
		# shellcheck disable=SC2086
		ASK_OUT="$("$AGENTHOF" ask --approve rag-retrieve/rag-retrieve,rag-research/rag-research $ASK_ARGS $ASK_RUN_DIRS "$RAG_Q" 2>"$SCRATCH/ask.err")" || { cat "$SCRATCH/ask.err" >&2; fail "rag retrieve ask failed"; }
		grep -q "nothing fits that request" "$SCRATCH/ask.err" || break
		echo "attempt $attempt: the classifier chose no agent (real-model variance); retrying"
	done
	cat "$SCRATCH/ask.err"
	PICKED="$(grep -oE 'picked (rag-retrieve|rag-research)/(rag-retrieve|rag-research)' "$SCRATCH/ask.err" | head -1 | sed 's#picked ##; s#/.*##')"
	[ -n "$PICKED" ] || fail "the real classifier did not route the query to rag-retrieve or rag-research"
	[ -n "$ASK_OUT" ] || fail "stdout is empty: the real model produced no grounded answer via $PICKED"
	echo "answer (not pinned), via $PICKED: $(printf '%s' "$ASK_OUT" | head -c 140)"
	ASK_RUN="$(sed -n "s/^ask \(r-[a-f0-9]*\): picked $PICKED\/$PICKED\$/\1/p" "$SCRATCH/ask.err")"
	[ -n "$ASK_RUN" ] || fail "could not read the ask run id for $PICKED"
	AL="$(ledger "$ASK_RUN")"
	[ "$(field "$AL" workflow_finished status)" = succeeded ] || fail "the retrieve run did not finish succeeded"
	[ "$(field "$AL" spawn child_confiner succeeded | sort -u)" = podman ] || fail "a retrieve spawn does not record the podman tier"
	RAN="$(ran_of "$AL" "$PICKED")"
	[ "$(printf '%s\n' "$RAN" | awk '{print $1}')" = oci-image ] || { echo "$RAN"; fail "$PICKED's child_artifact is not an oci-image"; }
	printf '%s\n' "$RAN" | cut -d' ' -f2- | tr ' ' '\n' | grep -qx "$(card_digest "$PICKED")" || { echo "$RAN"; fail "the recorded digest set does not carry $PICKED's pinned digest"; }
	grep -Eq "$PICKED/$PICKED +run r-[a-f0-9]+: containment tier podman" "$SCRATCH/ask.err" || fail "the receipt does not name the podman tier on the $PICKED leaf's line"
	rc=0; grep -rqF -- "$GATEWAY_KEY" "$CTL_DIR" || rc=$?
	[ "$rc" = 1 ] || fail "gateway key value leaked into the control root (or scan errored: grep rc=$rc)"
	echo "rag retrieve: $PICKED ran contained under podman, digest-bound, searched memory and the real model answered; receipt names the tier; no key leak — ok"
	# (c) falsifier: with LiteLLM stopped, the retrieve fails closed.
	LITELLM_CID="$(podman ps -q --filter "label=com.docker.compose.project=$PROJECT" --filter "label=com.docker.compose.service=litellm" | head -1)"
	[ -n "$LITELLM_CID" ] || LITELLM_CID="$(podman ps --format '{{.ID}} {{.Names}}' | awk -v p="$PROJECT" '$2 ~ p && $2 ~ /litellm/ {print $1; exit}')"
	[ -n "$LITELLM_CID" ] || fail "no running litellm container for compose project $PROJECT"
	podman stop "$LITELLM_CID" >/dev/null 2>&1 || fail "could not stop the litellm container"
	if curl -s -o /dev/null --max-time 3 http://127.0.0.1:4000/; then fail "LiteLLM still answers after stop, so the falsifier proves nothing"; fi
	set +e
	# shellcheck disable=SC2086
	DOWN_OUT="$("$AGENTHOF" ask --approve rag-retrieve/rag-retrieve,rag-research/rag-research $ASK_ARGS $ASK_RUN_DIRS "$RAG_Q" 2>"$SCRATCH/ask-down.err")"
	DOWN_RC=$?
	set -e
	echo "falsifier: retrieve with LiteLLM down exited $DOWN_RC"
	[ "$DOWN_RC" -ne 0 ] || fail "ask exited 0 with the model backend down"
	[ -z "$DOWN_OUT" ] || fail "ask printed something on stdout with the model backend down"
	echo "falsifier: with the model backend down, the retrieve fails closed — nonzero exit, empty stdout — ok"
	echo "$ME: PASS (--rag)"
	exit 0
fi

# --- (a)-(c): ask, end to end, against the real model. Flags go BEFORE the prompt.
# The 3B classifier is non-deterministic and sometimes answers "nothing fits"
# (ask then exits cleanly with nothing on stdout, having started no leaf). That
# one outcome — and only that — is retried, up to 4 attempts.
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
[ "$(field "$AL" spawn child_confiner succeeded | sort -u)" = podman ] || fail "a spawn does not record the podman tier"
for a in router-chat generic-chat; do
	case "$a" in router-chat) want="$RC_DIGEST" ;; *) want="$GC_DIGEST" ;; esac
	RAN="$(ran_of "$AL" "$a")"
	[ "$(printf '%s\n' "$RAN" | awk '{print $1}')" = oci-image ] || fail "the measured artifact for $a is not an oci-image: $RAN"
	printf '%s\n' "$RAN" | cut -d' ' -f2- | tr ' ' '\n' | grep -qx "$want" || fail "the recorded digest set for $a does not carry the card's pinned digest ($want): $RAN"
done
grep -Eq "generic-chat/generic-chat +run r-[a-f0-9]+: containment tier podman" "$SCRATCH/ask.err" || fail "the receipt does not name the podman tier on the leaf's line"
grep -Eq "ledger $ASK_RUN: chain verified, completeness complete" "$SCRATCH/ask.err" || fail "the receipt does not report the ask ledger complete"
AAUDIT="$("$AGENTHOF" audit "$ASK_RUN" --log-dir "$CTL_DIR/runs" --control-log "$CTL_DIR/control.jsonl")"
echo "$AAUDIT" | grep -q "ledger integrity: verified" || { echo "$AAUDIT"; fail "audit does not verify the ask run's ledger"; }
echo "$AAUDIT" | grep -q "ledger completeness: complete" || { echo "$AAUDIT"; fail "audit <ask-run> does not report completeness complete"; }
echo "$AAUDIT" | grep -q "complete (2 door call(s) accounted)" || { echo "$AAUDIT"; fail "audit <ask-run> does not account the two spawn door calls"; }
for c in $(field "$AL" spawn child_run_id succeeded); do
	CC="$("$AGENTHOF" audit "$c" --log-dir "$CTL_DIR/runs" --control-log "$CTL_DIR/control.jsonl")"
	echo "$CC" | grep -q "ledger integrity: verified" || { echo "$CC"; fail "child $c ledger not verified"; }
done
echo "ask: real model answered, both agents contained and digest-bound under podman, audit verified and complete, receipt names the tier — ok"

# --- (d) the gateway key's VALUE is nowhere under the control root.
[ -d "$CTL_DIR/artifacts" ] || fail "no artifacts directory under the control root; the key scan would be vacuous"
rc=0; grep -rqF -- "$GATEWAY_KEY" "$CTL_DIR" || rc=$?
[ "$rc" = 1 ] || fail "gateway key value leaked into the control root (or scan errored: grep rc=$rc)"
echo "key containment: the gateway key appears nowhere under the control root — ok"

# --- (e) falsifier: stop LiteLLM (the runner's podman-compose project); ask must fail closed.
# podman-compose sets Docker-compatible labels (com.docker.compose.*).
LITELLM_CID="$(podman ps -q --filter "label=com.docker.compose.project=$PROJECT" --filter "label=com.docker.compose.service=litellm" | head -1)"
if [ -z "$LITELLM_CID" ]; then
	# Fallback: podman-compose names containers <project>_litellm_1.
	LITELLM_CID="$(podman ps --format '{{.ID}} {{.Names}}' | awk -v p="$PROJECT" '$2 ~ p && $2 ~ /litellm/ {print $1; exit}')"
fi
[ -n "$LITELLM_CID" ] || fail "no running litellm container found for compose project $PROJECT"
podman stop "$LITELLM_CID" >/dev/null 2>&1 || fail "could not stop the litellm container"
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
