#!/usr/bin/env bash
# e2e-admit-keycloak: exercise an execution point running under a remote control
# plane (`run --control-plane`) against a real Keycloak. This is a by-judgment
# real-backend tier (not run in CI); when run, it performs the real
# client_credentials acquisition. The realm recipe was validated against a live
# Keycloak. The point acquires its own machine token through the REAL client_credentials
# grant (dex cannot mint machine tokens, so e2e-admit-dex.sh keeps the
# human-flow side and this script covers the machine side); the invoker is a
# real user (password grant). ONE issuer (the imported "agenthof" realm) issues
# both tokens, kept distinct by audience: "agenthof-invoker-aud" for the person
# and "agenthof-point-aud" for the point. Keycloak also adds its default
# "account" audience to each token, so the point guard is checked against a
# token whose audience CONTAINS the point audience rather than equalling it.
# Flows exercised: client_credentials (the point, confidential service-account
# client, client_secret_basic), password (the invoker, public client),
# discovery + JWKS verification by the engine, adoption of a signed snapshot,
# POST /v1/admit, POST /v1/admit/child, and the real run at the point.
# Asserts, from claims, exit codes, HTTP statuses and the witness ledger:
#   (a) the point token's aud contains the point audience AND the extra
#       "account" audience, does not equal the client id, does not hold the
#       invoker audience, and carries no email; the invoker token is the
#       mirror image and carries dana@example.com and the "operators" group;
#   (b) `run --control-plane` is admitted (the witness holds run_admitted
#       naming the point and the adopted hash) and the engine then runs the
#       run locally under that admitted id;
#   (b2) the reported run read back is clean: `audit --server` exits 0 and the
#       witness holds report_received and run_closed;
#   (b3) a run whose control plane is killed once it has admitted it still
#       succeeds, reads as not clean until `point report` carries the rest to
#       the restarted control plane, then audits clean, with the control
#       plane's copy byte-identical to the local ledger;
#   (c) a child of a spawn-capable root is admitted carrying only the point
#       token, and its witness links to the parent at depth 1;
#   (d) the audience guard holds with the extra audience present: the invoker
#       token as the point token, and the point token as the invoker bearer,
#       are each refused 401;
#   (e) `ask --control-plane` reports its whole run tree: the orchestrator is
#       admitted and its classifier child is admitted, then refused for want
#       of a reachable compartment supervisor (a lone run_refused under its
#       admitted id); the witness of EACH of the two ids holds report_received
#       and run_closed, and the control plane's copy of each equals the local
#       ledger (there is no server-side tree read, so each id is asserted);
#   (f) an ask whose control plane is killed once the child is admitted still
#       finishes, and `point report <orchestrator id>` carries the WHOLE tree
#       (both ids) to the restarted control plane.
# Requires docker (or podman), go (the pinned toolchain), curl, jq, python3,
# and the keycloak service in deploy/docker-compose.yml (image pinned once
# there; the realm is deploy/keycloak-realm.json). Run from the repo root.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
ME=e2e-admit-keycloak

if [ "$(uname)" != Darwin ]; then
	echo "$ME: SKIP — macOS is required"
	exit 0
fi
RT=""
for cand in ${CONTAINER_RT:-docker podman}; do
	command -v "$cand" >/dev/null 2>&1 && { RT="$cand"; break; }
done
[ -n "$RT" ] || { echo "$ME: SKIP — docker or podman is required (Keycloak runs in it)"; exit 0; }
for tool in go curl jq python3; do
	command -v "$tool" >/dev/null 2>&1 || { echo "$ME: SKIP — $tool is required"; exit 0; }
done
"$RT" info >/dev/null 2>&1 || { echo "$ME: SKIP — the $RT runtime is not reachable"; exit 0; }
WANT_GO=go1.27.5   # the module's go directive; keep in sync with go.mod
if [ "$(go env GOVERSION)" != "$WANT_GO" ]; then
	echo "$ME: SKIP — the module needs $WANT_GO (found $(go env GOVERSION)); put $WANT_GO first on PATH"
	exit 0
fi

COMPOSE=(-f deploy/docker-compose.yml)
# The compose file interpolates LITELLM_MASTER_KEY even when only keycloak is
# targeted; the port is the one the service publishes.
export LITELLM_MASTER_KEY="${LITELLM_MASTER_KEY:-unused-in-keycloak-e2e}"
KC_PORT=18080
ISS="http://localhost:$KC_PORT/realms/agenthof"
TOKEN_URL="$ISS/protocol/openid-connect/token"
INVOKER_AUD=agenthof-invoker-aud
POINT_AUD=agenthof-point-aud
POINT_SECRET=point-test-secret

WORK="$(mktemp -d)"
PIDS=()
cleanup() {
	for p in ${PIDS[@]+"${PIDS[@]}"}; do
		kill "$p" >/dev/null 2>&1 || true
		wait "$p" >/dev/null 2>&1 || true
	done
	# Only keycloak is stopped; any other running service is left untouched.
	"$RT" compose "${COMPOSE[@]}" rm -sf keycloak >/dev/null 2>&1 || true
	rm -rf "$WORK"
}
trap cleanup EXIT
fail() {
	echo "$ME: FAIL — $*" >&2
	[ -f "$WORK/serve.err" ] && { echo "--- serve.err (tail)" >&2; tail -n 30 "$WORK/serve.err" >&2; }
	exit 1
}
unset AGENTHOF_TOKEN AGENTHOF_SERVER AGENTHOF_SERVER_TOKEN AGENTHOF_OIDC_AUDIENCE AGENTHOF_POINT_AUDIENCE AGENTHOF_CONTROL_PLANE || true
b64claims() { jq -R -r 'split(".")[1] | gsub("-"; "+") | gsub("_"; "/") | . + ("=" * ((4 - (length % 4)) % 4)) | @base64d'; }

AH="$WORK/agenthof"
CP="$WORK/cp"
EDGE="$WORK/edge"
mkdir -p "$CP" "$EDGE"

# --- Keycloak: the compose service (dev mode, the realm imported at start;
# KC_HOSTNAME carries the published port so the discovery issuer equals the
# URL the engine fetches).
"$RT" compose "${COMPOSE[@]}" up -d keycloak >/dev/null 2>"$WORK/rt.err" || { cat "$WORK/rt.err" >&2; fail "keycloak did not start"; }
for i in $(seq 1 120); do
	[ "$(curl -s -o /dev/null -w '%{http_code}' "$ISS/.well-known/openid-configuration" 2>/dev/null || true)" = 200 ] && break
	[ "$i" = 120 ] && { "$RT" compose "${COMPOSE[@]}" logs --tail 20 keycloak >&2 || true; fail "keycloak never became ready"; }
	sleep 1
done
[ "$(curl -fsS "$ISS/.well-known/openid-configuration" | jq -r '.issuer')" = "$ISS" ] || fail "the discovery issuer is not $ISS"

# --- the two real tokens.
POINT="$(curl -fsS -X POST "$TOKEN_URL" -u "agenthof-point:$POINT_SECRET" -d grant_type=client_credentials | jq -r '.access_token')" || fail "client_credentials grant failed"
INVOKER="$(curl -fsS -X POST "$TOKEN_URL" -d grant_type=password -d client_id=agenthof-invoker -d username=dana -d password=demo1234 -d scope=openid | jq -r '.access_token')" || fail "password grant failed"
[ -n "$POINT" ] && [ "$POINT" != null ] && [ -n "$INVOKER" ] && [ "$INVOKER" != null ] || fail "a token is missing"
PC="$(echo "$POINT" | b64claims)"
IC="$(echo "$INVOKER" | b64claims)"

# (a) the audience shapes.
echo "$PC" | jq -e --arg a "$POINT_AUD" '[.aud] | flatten | index($a)' >/dev/null || fail "the point token's aud lacks $POINT_AUD: $(echo "$PC" | jq -c .aud)"
echo "$PC" | jq -e '[.aud] | flatten | index("account")' >/dev/null || fail "the point token has no extra default \"account\" audience; the contained-not-equal case is not exercised: $(echo "$PC" | jq -c .aud)"
echo "$PC" | jq -e '[.aud] | flatten | length > 1' >/dev/null || fail "the point token's aud is a single value"
echo "$PC" | jq -e '[.aud] | flatten | (index("agenthof-point") | not) and (index("agenthof-invoker-aud") | not)' >/dev/null || fail "the point token's aud equals the client id or holds the invoker audience: $(echo "$PC" | jq -c .aud)"
[ "$(echo "$PC" | jq -r '.email // empty')" = "" ] || fail "the point token carries an email; it would verify as a person"
echo "$IC" | jq -e --arg a "$INVOKER_AUD" '[.aud] | flatten | index($a)' >/dev/null || fail "the invoker token's aud lacks $INVOKER_AUD: $(echo "$IC" | jq -c .aud)"
echo "$IC" | jq -e --arg a "$POINT_AUD" '[.aud] | flatten | index($a) | not' >/dev/null || fail "the invoker token holds the point audience"
[ "$(echo "$IC" | jq -r '.email')" = dana@example.com ] && [ "$(echo "$IC" | jq -r '.email_verified')" = true ] || fail "the invoker token lacks a verified dana@example.com"
echo "$IC" | jq -e '.groups | index("operators")' >/dev/null || fail "the invoker token carries no \"operators\" group"
POINT_ISS="$(echo "$PC" | jq -r '.iss')"
POINT_SUB="$(echo "$PC" | jq -r '.sub')"
[ "$POINT_ISS" = "$ISS" ] && [ -n "$POINT_SUB" ] && [ "$POINT_SUB" != null ] || fail "unexpected point issuer or subject"

export AGENTHOF_OIDC_ISSUER="$ISS"
export AGENTHOF_OIDC_CLIENT_ID="$INVOKER_AUD"

# --- build, and the example fronted agent the point's runs reach.
go build -o "$AH" ./cmd/agenthof
go build -o "$WORK/echo-agent" ./examples/echo-agent
"$WORK/echo-agent" -addr 127.0.0.1:8080 &
PIDS+=($!)
for i in $(seq 1 30); do
	curl -fsS -o /dev/null -X POST -H "Content-Type: application/json" -d '{}' http://127.0.0.1:8080/ >/dev/null 2>&1 && break
	[ "$i" = 30 ] && fail "echo-agent never became ready"
	sleep 1
done

# --- the control plane: the example configuration, a lead that may spawn a
# kid, a role granting pull to the operators group, and a role that may enroll
# points. Applied, signed, applied again (adoption needs a version above 1).
cp -R examples/config "$WORK/cpcfg"
printf 'spawn:\n  max_depth: 1\n  max_parallel: 2\n  max_total_spawns: 4\nspawn_supervisor: unix:///run/agenthof-spawn/spawn.sock\n' >>"$WORK/cpcfg/gateway.yaml"
printf 'name: lead\nendpoint: http://127.0.0.1:8080/\nmay_spawn:\n  - role: kid\n    workflow: kid-wf\n' >"$WORK/cpcfg/agents/lead.yaml"
printf 'name: kid\nendpoint: http://127.0.0.1:8080/\n' >"$WORK/cpcfg/agents/kid.yaml"
printf 'name: lead-wf\nsteps:\n  - {name: s, agent: lead}\n' >"$WORK/cpcfg/workflows/lead-wf.yaml"
printf 'name: kid-wf\nsteps:\n  - {name: s, agent: kid}\n' >"$WORK/cpcfg/workflows/kid-wf.yaml"
printf 'name: lead-role\nworkflows: [lead-wf]\nallowed_groups: [operators]\n' >"$WORK/cpcfg/roles/lead-role.yaml"
printf 'name: kid\nworkflows: [kid-wf]\nallowed_groups: [operators]\n' >"$WORK/cpcfg/roles/kid.yaml"
printf 'name: config-puller\nallowed_groups: [operators]\ncontrol: [pull]\n' >"$WORK/cpcfg/roles/config-puller.yaml"
printf 'name: point-admin\nallowed_groups: [platform-eng]\ncontrol: [point-enroll]\n' >"$WORK/cpcfg/roles/point-admin.yaml"
# The ask tree: an orchestrator (the ask workflow) that may spawn the classifier
# and one pick. The supervisor above names a socket nothing listens on, so the
# classifier child is admitted centrally and then fails provisioning: it writes
# a lone run_refused under its admitted id and no compartment is needed.
printf 'name: orchestrator\ndescription: routes a request\nmodel: fast\ninstruction: route\noutput: text\nexecution: fronted\nendpoint: http://127.0.0.1:8080/\nmay_spawn:\n  - {role: router-chat, workflow: router-chat}\n  - {role: dev, workflow: generic-chat}\n' >"$WORK/cpcfg/agents/orchestrator.yaml"
printf 'name: router\ndescription: classifies a request\nmodel: fast\ninstruction: classify\noutput: text\nexecution: fronted\nendpoint: http://127.0.0.1:8080/\n' >"$WORK/cpcfg/agents/router.yaml"
printf 'name: chat\ndescription: answers general questions\nmodel: fast\ninstruction: answer\noutput: text\ngrounding: generated\nexecution: fronted\nendpoint: http://127.0.0.1:8080/\n' >"$WORK/cpcfg/agents/chat.yaml"
printf 'name: ask\nsteps:\n  - {name: s, agent: orchestrator}\n' >"$WORK/cpcfg/workflows/ask.yaml"
printf 'name: router-chat\ndescription: classifies a request\nsteps:\n  - {name: s, agent: router}\n' >"$WORK/cpcfg/workflows/router-chat.yaml"
printf 'name: generic-chat\ndescription: answers general questions\nsteps:\n  - {name: s, agent: chat}\n' >"$WORK/cpcfg/workflows/generic-chat.yaml"
printf 'name: orchestrator\nworkflows: [ask]\nallowed_groups: [operators]\n' >"$WORK/cpcfg/roles/orchestrator.yaml"
printf 'name: router-chat\nworkflows: [router-chat]\nallowed_groups: [operators]\n' >"$WORK/cpcfg/roles/router-chat.yaml"
printf 'name: dev\nworkflows: [generic-chat]\nallowed_groups: [operators]\n' >"$WORK/cpcfg/roles/dev.yaml"
CPARGS=(--config "$WORK/cpcfg" --control-log "$CP/control.jsonl" --as ci --groups platform-eng)
"$AH" apply "${CPARGS[@]}" >"$WORK/apply1.out" 2>&1 || { cat "$WORK/apply1.out"; fail "the control plane's apply failed"; }
"$AH" config keygen --control-log "$CP/control.jsonl" >"$WORK/keygen.out" 2>&1 || { cat "$WORK/keygen.out"; fail "keygen failed"; }
"$AH" config sign --control-log "$CP/control.jsonl" >"$WORK/sign.out" 2>&1 || { cat "$WORK/sign.out"; fail "sign failed"; }
"$AH" apply "${CPARGS[@]}" >"$WORK/apply2.out" 2>&1 || { cat "$WORK/apply2.out"; fail "the control plane's second apply failed"; }
"$AH" point enroll --name p-org --issuer "$POINT_ISS" --subject "$POINT_SUB" --class org-operated \
	--control-log "$CP/control.jsonl" --as ci --groups platform-eng >"$WORK/enroll.out" 2>&1 || { cat "$WORK/enroll.out"; fail "point enroll failed"; }

# start_cp: serve the control plane on an ephemeral port; sets CPURL and CPPID.
start_cp() {
	rm -f "$WORK/serve.addr"
	AGENTHOF_POINT_AUDIENCE="$POINT_AUD" "$AH" serve --addr 127.0.0.1:0 --addr-file "$WORK/serve.addr" \
		--control-log "$CP/control.jsonl" --log-dir "$CP/runs" --artifact-dir "$CP/artifacts" \
		>>"$WORK/serve.out" 2>>"$WORK/serve.err" &
	CPPID=$!
	PIDS+=("$CPPID")
	for i in $(seq 1 60); do
		[ -s "$WORK/serve.addr" ] && break
		[ "$i" = 60 ] && fail "serve never reported its address"
		sleep 0.5
	done
	CPURL="http://$(cat "$WORK/serve.addr")"
	for i in $(seq 1 30); do
		curl -fsS "$CPURL/healthz" >/dev/null 2>&1 && break
		[ "$i" = 30 ] && fail "serve never became healthy"
		sleep 0.5
	done
}
start_cp
HASH="$(curl -fsS "$CPURL/v1/config/hash" -H "Authorization: Bearer $INVOKER" | jq -r '.hash')" || fail "the invoker cannot read the config hash"
[ -n "$HASH" ] && [ "$HASH" != null ] || fail "no config hash"

# --- the execution point: adopts the control plane's signed snapshot (so it
# pins the key and holds an adopted install), then runs under the control plane.
cp "$CP/signing.pub" "$EDGE/verify.pub" # pin the control plane's public key
"$AH" config adopt --server "$CPURL" --server-token "$INVOKER" --control-log "$EDGE/control.jsonl" --as dana@example.com >"$WORK/adopt.out" 2>&1 || { cat "$WORK/adopt.out"; fail "adopt failed"; }
export AGENTHOF_POINT_ISSUER="$ISS"
export AGENTHOF_POINT_TOKEN_URL="$TOKEN_URL"
export AGENTHOF_POINT_CLIENT_ID=agenthof-point
export AGENTHOF_POINT_CLIENT_SECRET="$POINT_SECRET"
export AGENTHOF_POINT_SCOPE=""

# (b) the run is admitted by the control plane, then executed here.
RUN="$("$AH" run software-engineer fix-bug --input "e2e keycloak" --token "$INVOKER" --control-plane "$CPURL" \
	--control-log "$EDGE/control.jsonl" --log-dir "$WORK/logs" --artifact-dir "$WORK/artifacts" 2>"$WORK/run.err")" || { echo "$RUN"; cat "$WORK/run.err"; fail "run --control-plane failed"; }
echo "$RUN"
grep -q 'finished: succeeded' <<<"$RUN" || fail "the run did not succeed"
RUNID="$(sed -n 's/^run \(r-[a-f0-9]*\) finished.*/\1/p' <<<"$RUN")"
[ -n "$RUNID" ] || fail "no run id"
W="$CP/points/p-org/witness/$RUNID.jsonl"
[ -f "$W" ] || fail "the control plane holds no witness for the admitted run at $W"
jq -e --arg h "$HASH" 'select(.kind=="run_admitted" and .config_hash==$h and .point=="p-org" and .class=="org-operated")' "$W" >/dev/null || fail "the witness holds no matching run_admitted: $(head -c 300 "$W")"
[ -f "$WORK/logs/$RUNID.jsonl" ] || fail "the engine did not run under the admitted id at the point"
jq -e 'select(.type=="workflow_started")' "$WORK/logs/$RUNID.jsonl" >/dev/null || fail "the point's run ledger has no workflow_started"
[ ! -e "$CP/runs/$RUNID.jsonl" ] || fail "the control plane holds the run's ledger; the engine must run at the point"

# (b2) the run was reported and closed: the control plane's own read-back of it
# is clean, so `audit --server` exits 0 (an open or incomplete run does not).
"$AH" audit "$RUNID" --server "$CPURL" --token "$INVOKER" >"$WORK/audit.out" 2>&1 || { cat "$WORK/audit.out"; fail "audit --server did not exit 0 for a reported run"; }
jq -e 'select(.kind=="run_closed")' "$W" >/dev/null || fail "the witness holds no run_closed for the reported run"
jq -e 'select(.kind=="report_received")' "$W" >/dev/null || fail "the witness holds no report_received for the reported run"

# (b3) recovery after an outage: a run whose control plane dies once it has
# admitted it and begun is not lost. The local ledger is the buffer; once the control
# plane is back, `point report` carries what is missing and closes the run.
WATCH_BEFORE="$(ls "$WORK/logs" | sort)"
(
	for _ in $(seq 1 600); do
		# A new local ledger means the run was admitted and has begun.
		if [ "$(ls "$WORK/logs" | sort)" != "$WATCH_BEFORE" ]; then
			kill -9 "$CPPID" >/dev/null 2>&1 || true
			exit 0
		fi
		sleep 0.02
	done
) &
WATCHER=$!
PIDS+=("$WATCHER")
RUN2="$("$AH" run software-engineer fix-bug --input "e2e keycloak outage" --token "$INVOKER" --control-plane "$CPURL" \
	--control-log "$EDGE/control.jsonl" --log-dir "$WORK/logs" --artifact-dir "$WORK/artifacts" 2>"$WORK/run2.err")" || { echo "$RUN2"; cat "$WORK/run2.err"; fail "a run must survive its control plane going away"; }
grep -q 'finished: succeeded' <<<"$RUN2" || fail "the run did not succeed through the outage"
RUNID2="$(sed -n 's/^run \(r-[a-f0-9]*\) finished.*/\1/p' <<<"$RUN2")"
[ -n "$RUNID2" ] || fail "no run id for the outage run"
wait "$WATCHER" >/dev/null 2>&1 || true
kill -0 "$CPPID" >/dev/null 2>&1 && fail "the outage was not induced; the control plane was still up"
start_cp
"$AH" audit "$RUNID2" --server "$CPURL" --token "$INVOKER" >"$WORK/audit2.out" 2>&1 && fail "an unreported run audited clean before recovery"
"$AH" point report "$RUNID2" --control-plane "$CPURL" --log-dir "$WORK/logs" >"$WORK/report2.out" 2>&1 || { cat "$WORK/report2.out"; fail "point report did not recover the run"; }
"$AH" audit "$RUNID2" --server "$CPURL" --token "$INVOKER" >"$WORK/audit2.out" 2>&1 || { cat "$WORK/audit2.out"; fail "audit --server did not exit 0 after recovery"; }
W2="$CP/points/p-org/witness/$RUNID2.jsonl"
jq -e 'select(.kind=="run_closed")' "$W2" >/dev/null || fail "the recovered run was not closed"
# The control plane now holds exactly the bytes the point wrote.
cmp -s "$WORK/logs/$RUNID2.jsonl" "$CP/points/p-org/reported/$RUNID2.jsonl" || fail "the control plane's copy of the recovered run differs from the local ledger"
# A second pass has nothing to send and exits 0.
"$AH" point report "$RUNID2" --control-plane "$CPURL" --log-dir "$WORK/logs" >"$WORK/report3.out" 2>&1 || { cat "$WORK/report3.out"; fail "a second point report failed"; }

# (c) child admission with the point token only.
admit() { # INVOKER POINT ROLE WORKFLOW -> status, body in $WORK/admit.body
	local args=(-sS -o "$WORK/admit.body" -w '%{http_code}' -X POST "$CPURL/v1/admit" -H "Content-Type: application/json")
	[ -n "$1" ] && args+=(-H "Authorization: Bearer $1")
	[ -n "$2" ] && args+=(-H "X-Agenthof-Point-Authorization: Bearer $2")
	curl "${args[@]}" -d "{\"role\":\"$3\",\"workflow\":\"$4\",\"config_hash\":\"$HASH\"}"
}
[ "$(admit "$INVOKER" "$POINT" lead-role lead-wf)" = 202 ] || fail "lead root admission was not 202: $(cat "$WORK/admit.body")"
PARENT="$(jq -r '.run_id' "$WORK/admit.body")"
CODE="$(curl -sS -o "$WORK/admit.body" -w '%{http_code}' -X POST "$CPURL/v1/admit/child" -H "Content-Type: application/json" \
	-H "X-Agenthof-Point-Authorization: Bearer $POINT" -d "{\"parent_run_id\":\"$PARENT\",\"role\":\"kid\",\"workflow\":\"kid-wf\"}")"
[ "$CODE" = 202 ] || fail "child admission was $CODE: $(cat "$WORK/admit.body")"
CHILD="$(jq -r '.run_id' "$WORK/admit.body")"
CW="$CP/points/p-org/witness/$CHILD.jsonl"
[ -f "$CW" ] || fail "no witness for the admitted child"
jq -e --arg h "$HASH" --arg p "$PARENT" 'select(.kind=="run_admitted" and .config_hash==$h and .binding.parent_run_id==$p and .binding.depth==1)' "$CW" >/dev/null || fail "the child witness is not linked to the parent: $(head -c 300 "$CW")"

# (d) the audience guard with the extra audience present.
[ "$(admit "$INVOKER" "$INVOKER" lead-role lead-wf)" = 401 ] || fail "the invoker token was accepted as the point token"
[ "$(admit "$POINT" "$POINT" lead-role lead-wf)" = 401 ] || fail "the point token was accepted as the invoker bearer"
[ "$(admit "$INVOKER" "" lead-role lead-wf)" = 401 ] || fail "a request with no point token was not refused"

# (e) an ask under the control plane reports the whole tree. The orchestrator
# and its classifier child are each admitted; with no reachable supervisor the
# child writes a lone run_refused, the ask fails (exit 1), and the ledgers of
# BOTH ids reach the control plane and close there.
ASK_LOGS="$WORK/ask-logs"
mkdir -p "$ASK_LOGS"
ASK_RC=0
"$AH" ask --token "$INVOKER" --control-plane "$CPURL" --control-log "$EDGE/control.jsonl" \
	--log-dir "$ASK_LOGS" --artifact-dir "$WORK/ask-artifacts" --approve dev/generic-chat "what is a mutex" \
	>"$WORK/ask.out" 2>"$WORK/ask.err" || ASK_RC=$?
[ "$ASK_RC" = 1 ] || { cat "$WORK/ask.out" "$WORK/ask.err"; fail "ask --control-plane exited $ASK_RC, wanted 1 (the classifier child is refused)"; }
tree_ids() { # LOGDIR -> sets ASK_ROOT and ASK_CHILD from the local ledgers
	local n=0 f
	ASK_ROOT=""; ASK_CHILD=""
	for f in "$1"/*.jsonl; do
		[ -e "$f" ] || continue
		n=$((n + 1))
		if [ "$(head -n 1 "$f" | jq -r '.type')" = run_refused ]; then
			ASK_CHILD="$(basename "$f" .jsonl)"
			ASK_ROOT="$(head -n 1 "$f" | jq -r '.binding.parent_run_id')"
		fi
	done
	[ "$n" = 2 ] || fail "the ask left $n local ledger(s), wanted 2 (orchestrator and child)"
	[ -n "$ASK_CHILD" ] && [ -n "$ASK_ROOT" ] && [ "$ASK_ROOT" != null ] || fail "no lone run_refused child ledger with a parent in $1"
	[ -f "$1/$ASK_ROOT.jsonl" ] || fail "no orchestrator ledger $ASK_ROOT.jsonl locally"
	[ "$(wc -l <"$1/$ASK_CHILD.jsonl" | tr -d ' ')" = 1 ] || fail "the child ledger is not a lone run_refused"
}
tree_ids "$ASK_LOGS"
assert_tree_reported() { # LOGDIR: both ids closed and byte-identical at the control plane
	local id w
	for id in "$ASK_ROOT" "$ASK_CHILD"; do
		w="$CP/points/p-org/witness/$id.jsonl"
		[ -f "$w" ] || fail "the control plane holds no witness for $id"
		jq -e 'select(.kind=="run_admitted")' "$w" >/dev/null || fail "the witness of $id holds no run_admitted"
		jq -e 'select(.kind=="report_received")' "$w" >/dev/null || fail "the witness of $id holds no report_received"
		jq -e 'select(.kind=="run_closed")' "$w" >/dev/null || fail "the witness of $id holds no run_closed"
		cmp -s "$1/$id.jsonl" "$CP/points/p-org/reported/$id.jsonl" || fail "the control plane's copy of $id differs from the local ledger"
	done
	jq -e 'select(.kind=="run_admitted" and .binding.parent_run_id==$p and .binding.depth==1)' --arg p "$ASK_ROOT" "$CP/points/p-org/witness/$ASK_CHILD.jsonl" >/dev/null || fail "the child witness is not linked to the orchestrator at depth 1"
	[ "$(jq -r 'select(.type=="run_refused") | .type' "$CP/points/p-org/reported/$ASK_CHILD.jsonl")" = run_refused ] || fail "the child's reported ledger is not a run_refused"
	[ "$(wc -l <"$CP/points/p-org/reported/$ASK_CHILD.jsonl" | tr -d ' ')" = 1 ] || fail "the child's reported ledger is not a lone run_refused"
}
assert_tree_reported "$ASK_LOGS"

# (f) recovery of the whole tree: the control plane is killed once the child is
# admitted (a second local ledger exists). The ask still finishes; the reports
# are lost to the outage, and `point report <orchestrator id>` carries both.
ASK_LOGS2="$WORK/ask-logs2"
mkdir -p "$ASK_LOGS2"
(
	for _ in $(seq 1 3000); do
		if [ "$(find "$ASK_LOGS2" -name '*.jsonl' | wc -l | tr -d ' ')" -ge 2 ]; then
			kill -9 "$CPPID" >/dev/null 2>&1 || true
			exit 0
		fi
		sleep 0.01
	done
) &
WATCHER2=$!
PIDS+=("$WATCHER2")
ASK_RC=0
"$AH" ask --token "$INVOKER" --control-plane "$CPURL" --control-log "$EDGE/control.jsonl" \
	--log-dir "$ASK_LOGS2" --artifact-dir "$WORK/ask-artifacts2" --approve dev/generic-chat "what is a mutex" \
	>"$WORK/ask2.out" 2>"$WORK/ask2.err" || ASK_RC=$?
[ "$ASK_RC" = 1 ] || { cat "$WORK/ask2.out" "$WORK/ask2.err"; fail "the ask through the outage exited $ASK_RC, wanted 1"; }
wait "$WATCHER2" >/dev/null 2>&1 || true
kill -0 "$CPPID" >/dev/null 2>&1 && fail "the ask outage was not induced; the control plane was still up"
OLD_ROOT="$ASK_ROOT"; OLD_CHILD="$ASK_CHILD"
tree_ids "$ASK_LOGS2"
start_cp
"$AH" audit "$ASK_ROOT" --server "$CPURL" --token "$INVOKER" >"$WORK/audit3.out" 2>&1 && fail "an unreported ask audited clean before recovery"
"$AH" point report "$ASK_ROOT" --control-plane "$CPURL" --log-dir "$ASK_LOGS2" >"$WORK/report4.out" 2>&1 || { cat "$WORK/report4.out"; fail "point report did not recover the ask tree"; }
[ "$ASK_ROOT" != "$OLD_ROOT" ] && [ "$ASK_CHILD" != "$OLD_CHILD" ] || fail "the outage ask reused the first ask's run ids"
assert_tree_reported "$ASK_LOGS2"
"$AH" audit "$ASK_ROOT" --server "$CPURL" --token "$INVOKER" >"$WORK/audit3.out" 2>&1 || { cat "$WORK/audit3.out"; fail "audit --server did not exit 0 for the recovered ask"; }
"$AH" point report "$ASK_ROOT" --control-plane "$CPURL" --log-dir "$ASK_LOGS2" >"$WORK/report5.out" 2>&1 || { cat "$WORK/report5.out"; fail "a second point report of the ask tree failed"; }

echo "$ME: PASS (issuer: Keycloak 26.8.4 realm agenthof; flows: client_credentials for the point, password for the invoker)"
