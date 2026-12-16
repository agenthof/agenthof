#!/usr/bin/env bash
# e2e-ask-serve-dex: prove the serve-backed governed ask loop with VERIFIED
# invokers, by judgment (not CI). A real dex issues the tokens; `agenthof serve`
# authenticates every call against it; the orchestrator, the classifier and the
# leaf are the signed hub agents, contained under the real macOS Seatbelt
# backend exactly as in scripts/e2e-ask-seatbelt.sh. A local fake provider plays
# the model, and its answer is deliberately LONGER than the 200-character
# preview the any-invoker read API may show.
# Asserts:
#   (a) the full loop over raw HTTP as dana: POST /v1/ask, the run pauses in
#       approval_required with a pending block naming the pick, POST
#       /resume {grant} finishes it succeeded, and GET /answer returns the
#       FULL answer to the asking invoker;
#   (b) the consent is on the run's own ledger: approval_requested, then
#       approval_resolved granted (resolved by resume), in that order, and
#       audit reports the ledger verified and complete;
#   (c) the trust line: the full answer is NOT on any any-invoker read
#       (GET /v1/runs/{id}, /audit, /events — read by the invoker and by
#       another authenticated user); only a preview of at most 200 characters is;
#   (d) a DIFFERENT authenticated invoker (sam) gets 403 from /resume (and the
#       run is still waiting, nothing consumed) and from /answer (no body), and
#       an unauthenticated /answer is 401;
#   (e) the client: `ask --server --approve role/workflow` prints the full
#       answer alone on stdout, the receipt on stderr;
#   (f) the client with nothing to consent on (no --approve, no terminal) sends
#       deny: exit non-zero, no answer on stdout, the denial is on the ledger
#       and the answering model was never called.
# Environment: HUB_DIR = a checkout of the agents hub (required; the script skips
# cleanly when unset, off macOS, without /usr/bin/sandbox-exec, without docker,
# or on a toolchain that does not reproduce the cards' pinned hashes). The hub
# pins go1.27.5 for its reproducible build; keep the version below in sync.
# Requires docker, go, curl, jq and python3. Run from the repo root.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

ME=e2e-ask-serve-dex
if [ -z "${HUB_DIR:-}" ]; then
	echo "$ME: SKIP — set HUB_DIR to an agents hub checkout"
	exit 0
fi
if [ "$(uname)" != Darwin ] || [ ! -x /usr/bin/sandbox-exec ]; then
	echo "$ME: SKIP — macOS with /usr/bin/sandbox-exec is required"
	exit 0
fi
for tool in docker go curl jq python3; do
	command -v "$tool" >/dev/null 2>&1 || { echo "$ME: SKIP — $tool is required"; exit 0; }
done
docker info >/dev/null 2>&1 || { echo "$ME: SKIP — the docker daemon is not reachable (dex runs in it)"; exit 0; }
[ -f "$HUB_DIR/scripts/build.sh" ] && [ -f "$HUB_DIR/agents/generic-chat/card.json" ] && [ -f "$HUB_DIR/agents/router-chat/card.json" ] || { echo "$ME: FAIL — HUB_DIR is not an agents hub checkout"; exit 1; }
HUB_DIR="$(cd "$HUB_DIR" && pwd)"
HUB_GO=go1.27.5   # the hub's pinned build toolchain; keep in sync with its scripts/build.sh
if [ "$(go env GOVERSION)" != "$HUB_GO" ]; then
	echo "$ME: SKIP — the hub's pinned hashes reproduce only on $HUB_GO (found $(go env GOVERSION)); put $HUB_GO first on PATH"
	exit 0
fi

SOCK_DIR="$(mktemp -d /tmp/ad.XXXXXX)"
SUP_DIR="$(mktemp -d /tmp/ad.XXXXXX)"
SPAWN_ROOT="$(mktemp -d /tmp/ad.XXXXXX)"
WORK="$(mktemp -d /tmp/ad.XXXXXX)"
STORE_ROOT="$WORK/stores"
PID_DIR="$WORK/pids"
PIDS=()
cleanup() {
	for p in ${PIDS[@]+"${PIDS[@]}"}; do
		kill "$p" >/dev/null 2>&1 || true
		wait "$p" >/dev/null 2>&1 || true
	done
	# Only dex is stopped; a running litellm stack is left untouched.
	LITELLM_MASTER_KEY="${LITELLM_MASTER_KEY:-unused-in-dex-e2e}" docker compose -f deploy/docker-compose.yml rm -sf dex >/dev/null 2>&1 || true
	rm -rf "$SOCK_DIR" "$SUP_DIR" "$SPAWN_ROOT" "$WORK"
}
trap cleanup EXIT
fail() {
	echo "$ME: FAIL — $*"
	for f in refspawn.err serve.err; do
		[ -f "$WORK/$f" ] && { echo "--- $f (tail)"; tail -n 40 "$WORK/$f"; } >&2
	done
	exit 1
}
unset AGENTHOF_TOKEN AGENTHOF_SERVER || true
# shellcheck source=scripts/acceptance-lib.sh
. "$ROOT/scripts/acceptance-lib.sh"   # field, count
# shellcheck source=scripts/enroll-lib.sh
. "$ROOT/scripts/enroll-lib.sh"       # enroll_agent, enroll_allow_spawn

CURATOR_KID=f07e492a38568409cbcb459b1feac8b70e08eec00149ac1981b4f9c053412404
CURATOR_KEY=k2troapQ5SHzGpMeckKzHBUNcI517qZmiX/bw9Bl05o=
sha_of() { printf 'sha256:%s' "$(shasum -a 256 "$1" | awk '{print $1}')"; }

# --- dex, and a verified-email token for each of two users. The compose file
# interpolates LITELLM_MASTER_KEY even when only dex is targeted.
export LITELLM_MASTER_KEY="${LITELLM_MASTER_KEY:-unused-in-dex-e2e}"
docker compose -f deploy/docker-compose.yml up -d dex >/dev/null 2>&1 || fail "dex did not start"
for i in $(seq 1 30); do
	curl -fsS http://localhost:5556/dex/.well-known/openid-configuration >/dev/null 2>&1 && break
	[ "$i" = 30 ] && fail "dex never became ready"
	sleep 1
done
token_for() { # $1 = email; prints the id_token
	local t
	t="$(curl -fsS -X POST http://localhost:5556/dex/token \
		-H "Content-Type: application/x-www-form-urlencoded" \
		-d "grant_type=password" -d "username=$1" -d "password=demo1234" \
		-d "client_id=agenthof" -d "scope=openid email profile" | jq -r '.id_token')" || return 1
	[ -n "$t" ] && [ "$t" != null ] || return 1
	printf '%s' "$t"
}
DANA="$(token_for dana@example.com)" || fail "no id_token for dana from dex"
SAM="$(token_for sam@example.com)" || fail "no id_token for sam from dex"
for t in "$DANA" "$SAM"; do
	CL="$(echo "$t" | jq -R -r 'split(".")[1] | gsub("-"; "+") | gsub("_"; "/") | . + ("=" * ((4 - (length % 4)) % 4)) | @base64d')"
	[ "$(echo "$CL" | jq -r '.email_verified')" = true ] || fail "a dex token does not carry a verified email"
done
[ "$(echo "$DANA" | jq -R -r 'split(".")[1] | gsub("-"; "+") | gsub("_"; "/") | . + ("=" * ((4 - (length % 4)) % 4)) | @base64d | fromjson | .sub')" != \
	"$(echo "$SAM" | jq -R -r 'split(".")[1] | gsub("-"; "+") | gsub("_"; "/") | . + ("=" * ((4 - (length % 4)) % 4)) | @base64d | fromjson | .sub')" ] || fail "the two users share a subject"
export AGENTHOF_OIDC_ISSUER=http://localhost:5556/dex
export AGENTHOF_OIDC_CLIENT_ID=agenthof

# Build everything BEFORE anything starts.
go build -o "$WORK/agenthof" ./cmd/agenthof
go build -o "$WORK/refexec" ./deploy/refexec
go build -o "$WORK/refspawn" ./deploy/refspawn
go build -o "$WORK/echo-agent" ./examples/echo-agent
for a in generic-chat router-chat; do
	BUILT="$("$HUB_DIR/scripts/build.sh" "$a" darwin arm64 "$WORK/$a")" || fail "the hub build of $a failed"
	HASH="$(sha_of "$WORK/$a")"
	[ "$BUILT" = "$HASH" ] || fail "the hub build of $a reported $BUILT but the bytes hash to $HASH"
	if ! grep -q "$HASH" "$HUB_DIR/agents/$a/card.json"; then
		echo "$ME: SKIP — this $HUB_GO build does not reproduce $a's pinned darwin/arm64 hash ($HASH)"
		exit 0
	fi
done

# --- the fake model provider. The router model answers the classifier's menu
# with "1"; the chat model answers with a nonce-bearing reply LONGER than 200
# characters, so the preview cut is observable.
PROVIDER_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')"
NONCE="$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
FULL="answered:$NONCE:$(python3 -c 'print("0123456789" * 30)')"
[ "${#FULL}" -gt 200 ] || fail "the test answer is not longer than the preview cut"
python3 scripts/fake-openai-provider.py --bind "127.0.0.1:$PROVIDER_PORT" --reply "$FULL" \
	--reply-for "router=1" --log "$WORK/provider.jsonl" >/dev/null 2>"$WORK/provider.err" &
PIDS+=($!)
for i in $(seq 1 60); do
	curl -s -o /dev/null "http://127.0.0.1:$PROVIDER_PORT/" && break
	[ "$i" = 60 ] && fail "the fake provider never came up"
	sleep 0.2
done
export AGENTHOF_GATEWAY_KEY="host-side-dummy-key-$NONCE"

CFG="$WORK/config"
mkdir -p "$CFG/agents" "$CFG/workflows" "$CFG/roles"
CFG_REAL="$(cd "$CFG" && pwd -P)"
CTL_DIR="$WORK/control"
mkdir -p "$CTL_DIR"
CTL_REAL="$(cd "$CTL_DIR" && pwd -P)"

# --- refspawn on the seatbelt tier, both hub agents mapped to their built binaries.
(umask 077 && mkdir -p "$STORE_ROOT" "$PID_DIR")
cat >"$WORK/refspawn.yaml" <<EOC
confiner: seatbelt
socket: $SUP_DIR/refspawn.sock
spawn_root: $SPAWN_ROOT
store_root: $STORE_ROOT
pid_dir: $PID_DIR
deny_config_read: $CFG_REAL
deny_read:
  - $CTL_REAL
images:
  generic-chat: $WORK/generic-chat
  router-chat: $WORK/router-chat
timeout: 5m
ready_timeout: 60s
limits:
  memory: 256m
  cpus: "1"
  pids: 64
max_compartments: 3
refexec:
  command: [$WORK/refexec]
  timeout: 2m
  limits:
    memory: 256m
    cpus: "1"
    pids: 64
  max_compartments: 2
  env_allow: []
EOC
"$WORK/refspawn" -config "$WORK/refspawn.yaml" 2>>"$WORK/refspawn.err" &
PIDS+=($!)
for i in $(seq 1 60); do
	[ -S "$SUP_DIR/refspawn.sock" ] && break
	[ "$i" = 60 ] && fail "refspawn socket never appeared"
	sleep 0.5
done

# The orchestrator's agent process (it never runs a step; its endpoint must exist).
mkdir -p "$WORK/lead-ws"
"$WORK/echo-agent" -socket "$SOCK_DIR/agent.sock" -workspace "$WORK/lead-ws" 2>"$WORK/agent.err" &
PIDS+=($!)
for i in $(seq 1 60); do
	[ -S "$SOCK_DIR/agent.sock" ] && break
	[ "$i" = 60 ] && { cat "$WORK/agent.err" >&2; fail "agent socket never appeared"; }
	sleep 0.5
done

# --- the installed configuration. Both catalog models point at the provider's ORIGIN.
cat >"$CFG/gateway.yaml" <<EOC
refbox_socket_dir: $SOCK_DIR
spawn_supervisor: unix://$SUP_DIR/refspawn.sock
spawn:
  max_depth: 3
  max_parallel: 2
  max_total_spawns: 8
step_timeout: 3m
models:
  router:
    endpoint: http://127.0.0.1:$PROVIDER_PORT
    model: router
    api_key_env: AGENTHOF_GATEWAY_KEY
  chat:
    endpoint: http://127.0.0.1:$PROVIDER_PORT
    model: chat
    api_key_env: AGENTHOF_GATEWAY_KEY
trusted_signers:
  - {kid: $CURATOR_KID, key: $CURATOR_KEY}
EOC
cat >"$CFG/agents/orchestrator.yaml" <<EOC
name: orchestrator
description: routes a request to the agent that answers it
model: chat
instruction: Route.
output: output
execution: fronted
endpoint: unix://$SOCK_DIR/agent.sock
may_spawn:
EOC
# Verified dex users carry no groups, so the roles ask uses are public; the
# lead role (the operator's apply/enroll identity) keeps a real group.
printf 'name: ask\ndescription: ask\nsteps:\n  - name: ask\n    agent: orchestrator\n' >"$CFG/workflows/ask.yaml"
printf 'name: orchestrator\ndescription: Runs ask\nworkflows: [ask]\nallowed_groups: ["*"]\n' >"$CFG/roles/orchestrator.yaml"
cat >"$CFG/agents/lead.yaml" <<EOC
name: lead
description: the operator's apply/enroll identity
model: chat
instruction: Run.
output: output
execution: fronted
endpoint: unix://$SOCK_DIR/agent.sock
EOC
printf 'name: lead-wf\ndescription: lead\nsteps:\n  - name: lead\n    agent: lead\n' >"$CFG/workflows/lead-wf.yaml"
cat >"$CFG/roles/lead.yaml" <<EOC
name: lead
description: Applies the configuration and enrolls agents
workflows: [lead-wf]
allowed_groups: ["spawn-users"]
control: [apply, enroll]
EOC
ARGS=(--config "$CFG" --control-log "$CTL_DIR/control.jsonl" --as ci --groups spawn-users)
"$WORK/agenthof" apply "${ARGS[@]}" >"$WORK/apply.out" 2>&1 || { cat "$WORK/apply.out"; fail "apply of the base config failed"; }
# shellcheck disable=SC2034  # read by enroll_agent in enroll-lib.sh
ENROLL_ARGS=("${ARGS[@]}")
# shellcheck disable=SC2034  # read by enroll_agent in enroll-lib.sh
AGENTHOF="$WORK/agenthof"
for a in generic-chat router-chat; do
	enroll_agent "$HUB_DIR/agents/$a/card.json" "$a" "$CFG"
	# The enrolled role inherits the lead's group; open it to the verified users.
	sed -i.bak 's/^\( *\)- spawn-users$/\1- "*"/; s/^allowed_groups: .*$/allowed_groups: ["*"]/' "$CFG/roles/$a.yaml" && rm -f "$CFG/roles/$a.yaml.bak"
	grep -q '\*' "$CFG/roles/$a.yaml" || fail "the enrolled role $a was not opened to the verified users"
	enroll_allow_spawn "$CFG/agents/orchestrator.yaml" "$a"
done
"$WORK/agenthof" apply "${ARGS[@]}" >"$WORK/apply.out" 2>&1 || { cat "$WORK/apply.out"; fail "apply of the enrolled agents failed"; }

# --- serve, authenticating every call against dex.
"$WORK/agenthof" serve --addr 127.0.0.1:0 --addr-file "$WORK/serve.addr" \
	--control-log "$CTL_DIR/control.jsonl" --log-dir "$CTL_DIR/runs" --artifact-dir "$CTL_DIR/artifacts" \
	>"$WORK/serve.out" 2>"$WORK/serve.err" &
PIDS+=($!)
for i in $(seq 1 60); do
	[ -s "$WORK/serve.addr" ] && break
	[ "$i" = 60 ] && fail "serve never reported its address"
	sleep 0.5
done
BASE="http://$(cat "$WORK/serve.addr")"
for i in $(seq 1 30); do
	curl -fsS "$BASE/healthz" >/dev/null 2>&1 && break
	[ "$i" = 30 ] && fail "serve never became healthy"
	sleep 0.5
done

ledger() { echo "$CTL_DIR/runs/$1.jsonl"; }
# call TOKEN METHOD PATH [BODY]: sets CODE and writes the response body to $WORK/resp.
call() {
	local auth=()
	[ -n "$1" ] && auth=(-H "Authorization: Bearer $1")
	if [ -n "${4:-}" ]; then
		CODE="$(curl -sS -o "$WORK/resp" -w '%{http_code}' -X "$2" "${auth[@]+"${auth[@]}"}" -H 'Content-Type: application/json' -d "$4" "$BASE$3")"
	else
		CODE="$(curl -sS -o "$WORK/resp" -w '%{http_code}' -X "$2" "${auth[@]+"${auth[@]}"}" "$BASE$3")"
	fi
}
# wait_status TOKEN RUN WANT: poll the run until its status is WANT.
wait_status() {
	local st=""
	for _ in $(seq 1 240); do
		call "$1" GET "/v1/runs/$2"
		[ "$CODE" = 200 ] || fail "GET /v1/runs/$2 answered $CODE"
		st="$(jq -r .status "$WORK/resp")"
		[ "$st" = "$3" ] && return 0
		case "$st" in succeeded | failed | cancelled | refused) [ "$st" = "$3" ] || fail "run $2 ended $st, wanted $3: $(cat "$WORK/resp")" ;; esac
		sleep 0.5
	done
	fail "run $2 never reached $3 (last: $st)"
}

# ---- (a) the full loop over raw HTTP, as dana.
call "$DANA" POST /v1/ask "{\"prompt\":\"what is a mutex $NONCE\"}"
[ "$CODE" = 202 ] || fail "POST /v1/ask answered $CODE: $(cat "$WORK/resp")"
RUN="$(jq -r .run_id "$WORK/resp")"
[ -n "$RUN" ] && [ "$RUN" != null ] || fail "POST /v1/ask returned no run id"
wait_status "$DANA" "$RUN" approval_required
[ "$(jq -r .pending.subject "$WORK/resp")" = "generic-chat/generic-chat" ] || fail "the pending block does not name the pick: $(cat "$WORK/resp")"
REQ="$(jq -r .pending.request_id "$WORK/resp")"
[ -n "$REQ" ] && [ "$REQ" != null ] || fail "the pending block carries no request id"
[ -n "$(jq -r '.pending.reason // empty' "$WORK/resp")" ] || fail "the pending block carries no reason"

# ---- (d) another authenticated invoker, while the run is paused.
call "$SAM" POST "/v1/runs/$RUN/resume" "{\"request_id\":\"$REQ\",\"decision\":\"grant\"}"
[ "$CODE" = 403 ] || fail "a different invoker's /resume answered $CODE, not 403"
call "$SAM" GET "/v1/runs/$RUN/answer"
[ "$CODE" = 403 ] || fail "a different invoker's /answer answered $CODE, not 403"
call "" GET "/v1/runs/$RUN/answer"
[ "$CODE" = 401 ] || fail "an unauthenticated /answer answered $CODE, not 401"
call "$DANA" GET "/v1/runs/$RUN"
[ "$(jq -r .status "$WORK/resp")" = approval_required ] && [ "$(jq -r .pending.request_id "$WORK/resp")" = "$REQ" ] || fail "the refused /resume consumed the pending request"
if grep -q "$NONCE" "$WORK/provider.jsonl" && grep -q '"model": *"chat"' "$WORK/provider.jsonl"; then fail "the answering model ran while the run was still paused"; fi

# ---- (a) resolve as the invoker.
call "$DANA" POST "/v1/runs/$RUN/resume" "{\"request_id\":\"$REQ\",\"decision\":\"grant\"}"
[ "$CODE" = 202 ] || fail "the invoker's /resume answered $CODE: $(cat "$WORK/resp")"
wait_status "$DANA" "$RUN" succeeded
call "$DANA" GET "/v1/runs/$RUN/answer"
[ "$CODE" = 200 ] || fail "the invoker's /answer answered $CODE"
[ "$(cat "$WORK/resp")" = "$FULL" ] || fail "the invoker's /answer is not the full answer"
echo "loop: ask, pause on the pick, resume grant, succeeded, the full ${#FULL}-character answer returned to its invoker — ok"

# ---- (d) the other user still gets nothing, and not a byte of the answer.
call "$SAM" GET "/v1/runs/$RUN/answer"
[ "$CODE" = 403 ] || fail "a different invoker's /answer after success answered $CODE, not 403"
grep -q "$NONCE" "$WORK/resp" && fail "the 403 body carries the answer"
call "$SAM" POST "/v1/runs/$RUN/resume" "{\"request_id\":\"$REQ\",\"decision\":\"deny\"}"
[ "$CODE" = 403 ] || fail "a different invoker's /resume after success answered $CODE, not 403"

# ---- (c) the any-invoker read API shows the preview, never the full body.
for who in "$DANA" "$SAM"; do
	call "$who" GET "/v1/runs/$RUN"
	[ "$CODE" = 200 ] || fail "GET /v1/runs/$RUN answered $CODE"
	grep -qF "$FULL" "$WORK/resp" && fail "GET /v1/runs/$RUN carries the full answer"
	[ -z "$(jq -r '.output_sha // empty' "$WORK/resp")" ] || fail "the ask run's status exposes an output digest"
	for path in audit events; do
		call "$who" GET "/v1/runs/$RUN/$path"
		[ "$CODE" = 200 ] || fail "GET /v1/runs/$RUN/$path answered $CODE"
		grep -qF "$FULL" "$WORK/resp" && fail "GET /v1/runs/$RUN/$path carries the full answer"
	done
done
grep -qF "$FULL" "$(ledger "$RUN")" && fail "the run's ledger carries the full answer"
# The answer's bounded preview lives on the picked leaf's own run, which any
# authenticated caller may read: at most 200 characters, a prefix, never the body.
PREVIEW=""
for c in $(field "$(ledger "$RUN")" spawn child_run_id succeeded); do
	call "$SAM" GET "/v1/runs/$c"
	[ "$CODE" = 200 ] || fail "GET /v1/runs/$c answered $CODE"
	grep -qF "$FULL" "$WORK/resp" && fail "the leaf run's status carries the full answer"
	P="$(jq -r '.output_preview // empty' "$WORK/resp")"
	[ -z "$P" ] || PREVIEW="$P"
done
[ -n "$PREVIEW" ] && [ "${#PREVIEW}" -le 200 ] || fail "no leaf run shows a preview of at most 200 characters (${#PREVIEW})"
case "$FULL" in "$PREVIEW"*) ;; *) fail "the preview is not a prefix of the answer" ;; esac
echo "trust line: the full answer is on /answer for the invoker only; the ask run's status, audit and events carry none of it and the leaf run shows a ${#PREVIEW}-character preview — ok"

# ---- (b) the consent on the run's ledger, request before resolution, and the
# ledger verifies and accounts for itself.
AL="$(ledger "$RUN")"
[ "$(count "$AL" approval_requested)" = 1 ] || fail "expected one approval_requested on the ask ledger"
[ "$(field "$AL" approval_requested consent_subject)" = "generic-chat/generic-chat" ] || fail "the consent request does not name the pick"
[ "$(field "$AL" approval_resolved decision)" = granted ] || fail "the consent is not recorded as granted"
[ "$(field "$AL" approval_resolved decision_mode)" = resume ] || fail "the grant is not recorded as resolved by resume"
[ "$(field "$AL" approval_resolved consent_subject)" = "generic-chat/generic-chat" ] || fail "the grant does not name the pick"
python3 - "$AL" <<'PY' || fail "approval_requested does not precede approval_resolved"
import json, sys
types = [json.loads(l)["type"] for l in open(sys.argv[1]) if l.strip()]
assert types.index("approval_requested") < types.index("approval_resolved"), types
PY
AUDIT="$("$WORK/agenthof" audit "$RUN" --log-dir "$CTL_DIR/runs" --control-log "$CTL_DIR/control.jsonl")"
echo "$AUDIT" | grep -q "ledger integrity: verified" || { echo "$AUDIT"; fail "audit does not verify the ask run's ledger"; }
echo "$AUDIT" | grep -q "ledger completeness: complete" || { echo "$AUDIT"; fail "audit does not report the ask ledger complete"; }
echo "$AUDIT" | grep -q "invoked by dana@example.com (oidc, issuer http://localhost:5556/dex)" || { echo "$AUDIT"; fail "the ask run is not attributed to the verified dex user"; }
echo "consent: approval_requested then approval_resolved granted (resume) on the run's own ledger; audit verified and complete — ok"

# ---- the grounding-aware receipt over serve: GET /v1/runs/{id}/receipt,
# fetched by the real client, is the same receipt the local command renders —
# the enforced-by-construction and agent-asserted blocks, attributed to the
# verified invoker. (Distinct from /audit; open to any authenticated caller.)
RCPT="$("$WORK/agenthof" receipt "$RUN" --server "$BASE" --token "$DANA" 2>"$WORK/rcpt.err")" || { cat "$WORK/rcpt.err" >&2; fail "receipt --server failed"; }
echo "$RCPT" | grep -q "receipt for ask $RUN" || { echo "$RCPT"; fail "served receipt missing its header"; }
echo "$RCPT" | grep -q "enforced by construction" || { echo "$RCPT"; fail "served receipt missing the enforced-by-construction block"; }
echo "$RCPT" | grep -q "agent-asserted (" || { echo "$RCPT"; fail "served receipt missing the agent-asserted block"; }
echo "$RCPT" | grep -q "invoker: dana@example.com (oidc, verified)" || { echo "$RCPT"; fail "served receipt not attributed to the verified invoker"; }
# A non-invoker may read it too (open like /audit); the answer body never appears.
RCPT2="$("$WORK/agenthof" receipt "$RUN" --server "$BASE" --token "$SAM" 2>"$WORK/rcpt2.err")" || { cat "$WORK/rcpt2.err" >&2; fail "receipt --server failed for a non-invoker"; }
grep -qF "$FULL" <<<"$RCPT2" && fail "the served receipt carries the full answer"
echo "receipt: GET /v1/runs/\$RUN/receipt renders the grounding-aware receipt over serve to any authenticated caller, the answer body never on it — ok"

# ---- (e) the client, pre-approved.
ASK_OUT="$("$WORK/agenthof" ask --server "$BASE" --token "$DANA" --approve generic-chat/generic-chat "what is a mutex $NONCE" 2>"$WORK/ask.err")" || { cat "$WORK/ask.err" >&2; fail "ask --server failed"; }
[ "$ASK_OUT" = "$FULL" ] || { echo "stdout: $ASK_OUT"; fail "the client's stdout is not exactly the full answer"; }
grep -q "generic-chat/generic-chat" "$WORK/ask.err" || fail "the client did not report the pick on stderr"
echo "client: ask --server --approve printed the full answer alone on stdout — ok"

# ---- (f) the client declines: no --approve, no terminal.
CHAT_BEFORE="$(grep -c '"model": *"chat"' "$WORK/provider.jsonl" || true)"
DENY_OUT="$("$WORK/agenthof" ask --server "$BASE" --token "$DANA" "what is a mutex $NONCE" 2>"$WORK/ask-deny.err" </dev/null)" && DENY_RC=0 || DENY_RC=$?
[ "$DENY_RC" -ne 0 ] || fail "ask --server without --approve and without a terminal exited 0"
[ -z "$DENY_OUT" ] || fail "a denied ask printed something on stdout"
grep -q -- "needs --approve" "$WORK/ask-deny.err" || { cat "$WORK/ask-deny.err"; fail "the refusal does not say it needs --approve"; }
[ "$(grep -c '"model": *"chat"' "$WORK/provider.jsonl" || true)" = "$CHAT_BEFORE" ] || fail "the answering model ran for a denied ask"
DENIED=""
for f in "$CTL_DIR"/runs/r-*.jsonl; do
	[ "$(field "$f" approval_resolved decision)" = denied ] && DENIED="$f"
done
[ -n "$DENIED" ] || fail "no ledger records the consent as denied"
[ "$(field "$DENIED" approval_resolved decision_mode)" = resume ] || fail "the denial is not recorded as resolved by resume"
echo "deny: the client sent deny, nothing answered, the denial is on the ledger — ok"

echo "$ME: PASS"
