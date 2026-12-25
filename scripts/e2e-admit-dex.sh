#!/usr/bin/env bash
# e2e-admit-dex: prove the root-admission door (POST /v1/admit) against a real
# dex, over raw HTTP, by judgment (not CI). The real `agenthof serve`
# authenticates the invoker (an authorization-code token from dex's mock
# connector, audience "agenthof") AND verifies the execution point's own token
# (a password-grant token from dex's second client "agenthof-point", audience
# "agenthof-point", scope "openid" only so it carries no email) — two audiences
# at one issuer, kept distinct by AGENTHOF_POINT_AUDIENCE.
# Asserts, from the HTTP statuses and the ledgers on disk:
#   (a) a point token missing, garbage, not enrolled, or an invoker token sent
#       as the point token each answer 401 and write no witness and no run log;
#   (b) an enrolled org-operated point with a valid point token and the
#       installed configuration's hash is admitted 202, and its witness ledger
#       holds run_admitted naming the point and the vouched hash;
#   (c) a stale config_hash answers 409 and records run_refused naming the
#       point, opening no witness;
#   (d) with AGENTHOF_POINT_AUDIENCE unset the door answers 503;
#   (e) child admission (POST /v1/admit/child): a root that may spawn is
#       admitted, then a child of it is admitted 202 carrying ONLY the point
#       token (no invoker bearer, none needed), and the child's own witness
#       holds run_admitted linked to the parent at depth 1 under the root's
#       config hash; a child of an unknown parent run answers 403 with the
#       JSON refusal envelope and writes no witness.
# Issuers exercised: ONE real issuer (dex) for BOTH legs. Deferred: nothing
# here covers a user-operated point's invoker binding, revocation, or a point
# token carrying an email — those run against an in-process issuer in the
# hermetic Go journeys (cmd/agenthof/admit_integration_test.go).
# dex cannot mint machine tokens (it has no client_credentials grant), so the
# point's own token here is a password-grant token; the real client-credentials
# acquisition `run --control-plane` performs is exercised against Keycloak by
# scripts/e2e-admit-keycloak.sh (a by-judgment real-backend tier, not run in CI).
# Requires docker, go (the pinned toolchain), curl, jq. Run from the repo root.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
ME=e2e-admit-dex

if [ "$(uname)" != Darwin ]; then
	echo "$ME: SKIP — macOS is required"
	exit 0
fi
for tool in docker go curl jq; do
	command -v "$tool" >/dev/null 2>&1 || { echo "$ME: SKIP — $tool is required"; exit 0; }
done
docker info >/dev/null 2>&1 || { echo "$ME: SKIP — the docker daemon is not reachable (dex runs in it)"; exit 0; }
WANT_GO=go1.27.5   # the module's go directive; keep in sync with go.mod
if [ "$(go env GOVERSION)" != "$WANT_GO" ]; then
	echo "$ME: SKIP — the module needs $WANT_GO (found $(go env GOVERSION)); put $WANT_GO first on PATH"
	exit 0
fi

WORK="$(mktemp -d)"
PIDS=()
cleanup() {
	for p in ${PIDS[@]+"${PIDS[@]}"}; do
		kill "$p" >/dev/null 2>&1 || true
		wait "$p" >/dev/null 2>&1 || true
	done
	# Only dex is stopped; a running litellm stack is left untouched.
	LITELLM_MASTER_KEY="${LITELLM_MASTER_KEY:-unused-in-dex-e2e}" docker compose -f deploy/docker-compose.yml rm -sf dex >/dev/null 2>&1 || true
	rm -rf "$WORK"
}
trap cleanup EXIT
fail() {
	echo "$ME: FAIL — $*" >&2
	[ -f "$WORK/serve.err" ] && { echo "--- serve.err (tail)" >&2; tail -n 30 "$WORK/serve.err" >&2; }
	exit 1
}
unset AGENTHOF_TOKEN AGENTHOF_SERVER AGENTHOF_SERVER_TOKEN AGENTHOF_OIDC_AUDIENCE AGENTHOF_POINT_AUDIENCE || true

AH="$WORK/agenthof"
CTL="$WORK/cp/control.jsonl"
mkdir -p "$WORK/cp"
b64claims() { jq -R -r 'split(".")[1] | gsub("-"; "+") | gsub("_"; "/") | . + ("=" * ((4 - (length % 4)) % 4)) | @base64d'; }

# --- dex. The compose file interpolates LITELLM_MASTER_KEY even when only dex
# is targeted.
export LITELLM_MASTER_KEY="${LITELLM_MASTER_KEY:-unused-in-dex-e2e}"
docker compose -f deploy/docker-compose.yml up -d dex >/dev/null 2>&1 || fail "dex did not start"
for i in $(seq 1 30); do
	curl -fsS http://localhost:5556/dex/.well-known/openid-configuration >/dev/null 2>&1 && break
	[ "$i" = 30 ] && fail "dex never became ready"
	sleep 1
done
REDIRECT=http://localhost:8000/callback
# invoker_token: the id_token of the dex mock connector's user (groups scope
# gives it the group "authors"), via the authorization-code flow.
invoker_token() {
	local url next code="" hops=0
	url="http://localhost:5556/dex/auth/mock?client_id=agenthof&redirect_uri=http%3A%2F%2Flocalhost%3A8000%2Fcallback&response_type=code&scope=openid+email+groups&state=e2e"
	while [ "$hops" -lt 10 ]; do
		next="$(curl -sS -b "$WORK/dex.jar" -c "$WORK/dex.jar" -o /dev/null -w '%{redirect_url}' "$url")" || return 1
		[ -n "$next" ] || return 1
		case "$next" in
		"$REDIRECT"*)
			code="$(sed -n 's/.*[?&]code=\([^&]*\).*/\1/p' <<<"$next")"
			break
			;;
		esac
		url="$next"
		hops=$((hops + 1))
	done
	[ -n "$code" ] || return 1
	curl -fsS -X POST http://localhost:5556/dex/token \
		-H "Content-Type: application/x-www-form-urlencoded" \
		-d "grant_type=authorization_code" -d "code=$code" \
		-d "redirect_uri=$REDIRECT" -d "client_id=agenthof" | jq -r '.id_token'
}
# point_token EMAIL: a token for the point audience, scope openid only.
point_token() {
	curl -fsS -X POST http://localhost:5556/dex/token \
		-H "Content-Type: application/x-www-form-urlencoded" \
		-d "grant_type=password" -d "username=$1" -d "password=demo1234" \
		-d "client_id=agenthof-point" -d "scope=openid" | jq -r '.id_token'
}
INVOKER="$(invoker_token)" || fail "no invoker id_token from dex"
POINT="$(point_token dana@example.com)" || fail "no point id_token from dex"
STRANGER="$(point_token sam@example.com)" || fail "no second point id_token from dex"
PC="$(echo "$POINT" | b64claims)"
[ "$(echo "$PC" | jq -r '.aud')" = agenthof-point ] || fail "the point token's audience is not agenthof-point: $(echo "$PC" | jq -c '.aud')"
[ "$(echo "$PC" | jq -r '.email // empty')" = "" ] || fail "the point token carries an email; it would verify as a person"
POINT_ISS="$(echo "$PC" | jq -r '.iss')"
POINT_SUB="$(echo "$PC" | jq -r '.sub')"
[ -n "$POINT_SUB" ] && [ "$POINT_SUB" != null ] || fail "the point token has no subject"
echo "$INVOKER" | b64claims | jq -e '.groups | index("authors")' >/dev/null || fail "the invoker token carries no \"authors\" group"
export AGENTHOF_OIDC_ISSUER=http://localhost:5556/dex
export AGENTHOF_OIDC_CLIENT_ID=agenthof

# --- the control root: one workflow, an admin role for the enrollment, a
# worker role the dex invoker's group qualifies for.
go build -o "$AH" ./cmd/agenthof
mkdir -p "$WORK/cfg/agents" "$WORK/cfg/workflows" "$WORK/cfg/roles"
printf 'name: orch\nendpoint: http://localhost:9\n' >"$WORK/cfg/agents/orch.yaml"
printf 'name: main\nsteps:\n  - {name: s, agent: orch}\n' >"$WORK/cfg/workflows/main.yaml"
printf 'models:\n  fast: {endpoint: https://example.test/v1, model: m, api_key_env: K}\nspawn:\n  max_depth: 1\n  max_parallel: 2\n  max_total_spawns: 4\nspawn_supervisor: unix:///run/agenthof-spawn/spawn.sock\n' >"$WORK/cfg/gateway.yaml"
printf 'name: lead\nendpoint: http://localhost:9\nmay_spawn:\n  - role: kid\n    workflow: kid-wf\n' >"$WORK/cfg/agents/lead.yaml"
printf 'name: kid\nendpoint: http://localhost:9\n' >"$WORK/cfg/agents/kid.yaml"
printf 'name: lead-wf\nsteps:\n  - {name: s, agent: lead}\n' >"$WORK/cfg/workflows/lead-wf.yaml"
printf 'name: kid-wf\nsteps:\n  - {name: s, agent: kid}\n' >"$WORK/cfg/workflows/kid-wf.yaml"
printf 'name: lead-role\nworkflows: [lead-wf]\nallowed_groups: [authors]\n' >"$WORK/cfg/roles/lead-role.yaml"
printf 'name: kid\nworkflows: [kid-wf]\nallowed_groups: [authors]\n' >"$WORK/cfg/roles/kid.yaml"
printf 'name: admin\nworkflows: [main]\nallowed_groups: [ops]\ncontrol: [apply, point-enroll]\n' >"$WORK/cfg/roles/admin.yaml"
printf 'name: worker\nworkflows: [main]\nallowed_groups: [authors]\ncontrol: [pull]\n' >"$WORK/cfg/roles/worker.yaml"
"$AH" apply --config "$WORK/cfg" --control-log "$CTL" --as ci --groups ops >"$WORK/apply.out" 2>&1 || { cat "$WORK/apply.out"; fail "apply failed"; }
"$AH" point enroll --name p-org --issuer "$POINT_ISS" --subject "$POINT_SUB" --class org-operated \
	--control-log "$CTL" --as ci --groups ops >"$WORK/enroll.out" 2>&1 || { cat "$WORK/enroll.out"; fail "point enroll failed"; }

# start_serve LABEL [ENV...]: serve on an ephemeral port; sets URL.
start_serve() {
	local label="$1"
	shift
	rm -f "$WORK/serve.addr"
	env "$@" "$AH" serve --addr 127.0.0.1:0 --addr-file "$WORK/serve.addr" \
		--control-log "$CTL" --log-dir "$WORK/cp/runs" --artifact-dir "$WORK/cp/artifacts" \
		>"$WORK/serve.out" 2>"$WORK/serve.err" &
	PIDS+=($!)
	LAST_PID=$!
	for i in $(seq 1 60); do
		[ -s "$WORK/serve.addr" ] && break
		[ "$i" = 60 ] && fail "$label: serve never reported its address"
		sleep 0.5
	done
	URL="http://$(cat "$WORK/serve.addr")"
	for i in $(seq 1 30); do
		curl -fsS "$URL/healthz" >/dev/null 2>&1 && break
		[ "$i" = 30 ] && fail "$label: serve never became healthy"
		sleep 0.5
	done
}
stop_serve() {
	kill "$LAST_PID" >/dev/null 2>&1 || true
	wait "$LAST_PID" >/dev/null 2>&1 || true
}
# admit INVOKER_TOKEN POINT_TOKEN HASH [ROLE WORKFLOW]: prints the HTTP status,
# body in $WORK/admit.body.
admit() {
	local args=(-sS -o "$WORK/admit.body" -w '%{http_code}' -X POST "$URL/v1/admit" -H "Content-Type: application/json")
	[ -n "$1" ] && args+=(-H "Authorization: Bearer $1")
	[ -n "$2" ] && args+=(-H "X-Agenthof-Point-Authorization: Bearer $2")
	curl "${args[@]}" -d "{\"role\":\"${4:-worker}\",\"workflow\":\"${5:-main}\",\"config_hash\":\"$3\"}"
}
# admit_child POINT_TOKEN PARENT_RUN_ID ROLE WORKFLOW: the child door takes the
# point token only, never an invoker bearer. Prints the HTTP status, body in
# $WORK/admit.body.
admit_child() {
	local args=(-sS -o "$WORK/admit.body" -w '%{http_code}' -X POST "$URL/v1/admit/child" -H "Content-Type: application/json")
	[ -n "$1" ] && args+=(-H "X-Agenthof-Point-Authorization: Bearer $1")
	curl "${args[@]}" -d "{\"parent_run_id\":\"$2\",\"role\":\"$3\",\"workflow\":\"$4\"}"
}
witnesses() { find "$WORK/cp/points" -path '*/witness/*' -type f 2>/dev/null | wc -l | tr -d ' '; }
runlogs() { find "$WORK/cp/runs" -type f 2>/dev/null | wc -l | tr -d ' '; }
expect_status() { # LABEL WANT GOT
	[ "$3" = "$2" ] || fail "$1: want HTTP $2, got $3 ($(head -c 200 "$WORK/admit.body" 2>/dev/null))"
}

start_serve "audience configured" AGENTHOF_POINT_AUDIENCE=agenthof-point
HASH="$(curl -fsS "$URL/v1/config/hash" -H "Authorization: Bearer $INVOKER" | jq -r '.hash')" || fail "the invoker cannot read the config hash"
[ -n "$HASH" ] && [ "$HASH" != null ] || fail "no config hash"

# (a) credential refusals write nothing.
expect_status "no point token" 401 "$(admit "$INVOKER" "" "$HASH")"
expect_status "garbage point token" 401 "$(admit "$INVOKER" "not.a.jwt" "$HASH")"
expect_status "invoker token as the point token" 401 "$(admit "$INVOKER" "$INVOKER" "$HASH")"
expect_status "a point that is not enrolled" 401 "$(admit "$INVOKER" "$STRANGER" "$HASH")"
expect_status "no invoker token" 401 "$(admit "" "$POINT" "$HASH")"
[ "$(witnesses)" = 0 ] && [ "$(runlogs)" = 0 ] || fail "a credential refusal wrote a witness or a run log"

# (c) a stale hash: 409, a recorded run_refused naming the point, no witness.
expect_status "stale config_hash" 409 "$(admit "$INVOKER" "$POINT" "$(printf 'a%.0s' $(seq 1 64))")"
[ "$(witnesses)" = 0 ] || fail "a refusal opened a witness"
[ "$(runlogs)" = 1 ] || fail "want exactly one recorded refusal, found $(runlogs) run logs"
REFUSED="$(find "$WORK/cp/runs" -type f | head -1)"
jq -e 'select(.type=="run_refused" and .point=="p-org")' "$REFUSED" >/dev/null || fail "the refusal does not name the point: $(head -c 300 "$REFUSED")"
if grep -q "$WORK" "$REFUSED" "$WORK/admit.body"; then fail "a host path leaked into the recorded refusal or the response"; fi

# (b) the happy path.
expect_status "admission" 202 "$(admit "$INVOKER" "$POINT" "$HASH")"
RUN="$(jq -r '.run_id' "$WORK/admit.body")"
[ "$(jq -r '.point' "$WORK/admit.body")" = p-org ] && [ "$(jq -r '.config_hash' "$WORK/admit.body")" = "$HASH" ] || fail "unexpected admission body: $(cat "$WORK/admit.body")"
W="$WORK/cp/points/p-org/witness/$RUN.jsonl"
[ -f "$W" ] || fail "no witness ledger for the admitted run at $W"
jq -e --arg h "$HASH" 'select(.kind=="run_admitted" and .config_hash==$h and .point=="p-org" and .class=="org-operated")' "$W" >/dev/null || fail "the witness holds no matching run_admitted: $(head -c 300 "$W")"

# (e) child admission: a root that may spawn, then a point-token-only child.
HASH="$(curl -fsS "$URL/v1/config/hash" -H "Authorization: Bearer $INVOKER" | jq -r '.hash')"
expect_status "lead root admission" 202 "$(admit "$INVOKER" "$POINT" "$HASH" lead-role lead-wf)"
PARENT="$(jq -r '.run_id' "$WORK/admit.body")"
[ -n "$PARENT" ] && [ "$PARENT" != null ] || fail "no run id for the lead root: $(cat "$WORK/admit.body")"
WITNESSES_BEFORE="$(witnesses)"
expect_status "child admission" 202 "$(admit_child "$POINT" "$PARENT" kid kid-wf)"
CHILD="$(jq -r '.run_id' "$WORK/admit.body")"
jq -e --arg h "$HASH" '.outcome=="admitted" and .depth==1 and .config_hash==$h' "$WORK/admit.body" >/dev/null || fail "unexpected child admission body: $(cat "$WORK/admit.body")"
CW="$WORK/cp/points/p-org/witness/$CHILD.jsonl"
[ -f "$CW" ] || fail "no witness ledger for the admitted child at $CW"
jq -e --arg h "$HASH" --arg p "$PARENT" 'select(.kind=="run_admitted" and .config_hash==$h and .binding.parent_run_id==$p and .binding.depth==1)' "$CW" >/dev/null || fail "the child witness holds no matching run_admitted: $(head -c 300 "$CW")"
# No point token: the child door answers 401 and records nothing.
expect_status "child without a point token" 401 "$(admit_child "" "$PARENT" kid kid-wf)"
# An unknown parent: the JSON refusal envelope, no witness written.
WITNESSES_AFTER="$(witnesses)"
expect_status "child of an unknown parent" 403 "$(admit_child "$POINT" "r-$(printf '0%.0s' $(seq 1 16))" kid kid-wf)"
jq -e '.outcome=="unauthorized" and (.run_id // "") == ""' "$WORK/admit.body" >/dev/null || fail "the refusal is not the JSON envelope: $(cat "$WORK/admit.body")"
[ "$(witnesses)" = "$WITNESSES_AFTER" ] && [ "$WITNESSES_AFTER" = "$((WITNESSES_BEFORE + 1))" ] || fail "witness count changed unexpectedly (before $WITNESSES_BEFORE, after $WITNESSES_AFTER, now $(witnesses))"
if grep -q "$WORK" "$WORK/admit.body"; then fail "a host path leaked into the refusal body"; fi
stop_serve

# (d) no configured point audience: the door is not available.
start_serve "no point audience"
expect_status "no point audience" 503 "$(admit "$INVOKER" "$POINT" "$HASH")"
stop_serve

echo "$ME: PASS"
