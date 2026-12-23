#!/usr/bin/env bash
# e2e-adopt-dex: prove adopting a pinned, operator-signed configuration across
# two real roots, over HTTP, against a real dex.
# A control-plane root applies, signs with an operator key and is served by
# `agenthof serve`, which authenticates every call against dex. A SEPARATE
# consuming root pins that operator's public key, pulls the signed snapshot
# over HTTP, adopts it unaltered and runs it. Falsifiers: a snapshot with an
# edited file, a snapshot with an edited signature, a foreign key, a foreign
# ledger and a stale (below the floor) snapshot are each refused and recorded;
# a corrupted installed signature refuses a run. Finally both ledgers are read:
# the control plane's holds no pull or adoption record and verifies; the
# consuming root's installing records are all adoptions of the control plane's
# ledger and verify; and a `serve` on the consuming root answers 422.
#
# The bearer needs a role that grants `pull` (or `apply`) to one of its
# groups, and dex's password users carry no groups. So the bearer is the dex
# mock connector's user, whose token carries the group "authors" when the
# `groups` scope is asked for; the control plane's configuration is the example
# configuration plus a role granting `pull` to that group.
# Requires: docker, curl, jq, python3, go. Run from the repo root.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
ME=e2e-adopt-dex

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
	for f in serve-cp.err serve-edge.err; do
		[ -f "$WORK/$f" ] && { echo "--- $f (tail)" >&2; tail -n 30 "$WORK/$f" >&2; }
	done
	exit 1
}
unset AGENTHOF_TOKEN AGENTHOF_SERVER AGENTHOF_SERVER_TOKEN || true
# shellcheck source=scripts/acceptance-lib.sh
. "$ROOT/scripts/acceptance-lib.sh"   # sourced for its helpers; fail is defined above

AH="$WORK/agenthof"
CP="$WORK/cp"       # the control plane's root
EDGE="$WORK/edge"   # the consuming root
mkdir -p "$CP" "$EDGE"

# ledger FILE JQ-FILTER: the matching records of a control ledger, one JSON per line.
ledger() { jq -c "select($2)" "$1"; }
# ledger_count FILE JQ-FILTER: how many records match.
ledger_count() { ledger "$1" "$2" | wc -l | tr -d ' '; }
# refused_adoptions: how many adoption refusals the consuming ledger holds.
refused_adoptions() { ledger_count "$EDGE/control.jsonl" '.action=="adopted" and .outcome=="refused"'; }
# expect_refused LABEL MESSAGE-REGEX CMD...: CMD exits non-zero, prints a line
# matching the regex, and adds exactly one recorded refusal to the consuming ledger.
expect_refused() {
	local label="$1" re="$2" before after out rc=0
	shift 2
	before="$(refused_adoptions)"
	out="$("$@" 2>&1)" || rc=$?
	echo "$out"
	[ "$rc" -ne 0 ] || fail "$label: the adoption succeeded; it must be refused"
	grep -Eq "$re" <<<"$out" || fail "$label: the refusal did not say /$re/"
	after="$(refused_adoptions)"
	[ "$after" -eq $((before + 1)) ] || fail "$label: the refusal was not recorded exactly once ($before -> $after)"
	[ "$(ledger_count "$EDGE/control.jsonl" '.action=="adopted" and .outcome=="success"')" -eq "$ADOPTED_OK" ] || fail "$label: a refusal changed the number of successful adoptions"
	cmp -s "$EDGE/installed/$INSTALLED_HEX.sig" "$WORK/sig.adopted" || fail "$label: a refusal changed the installed signature"
	[ "$(cat "$EDGE/installed/current")" = "$INSTALLED_HASH" ] || fail "$label: a refusal moved the installed pointer"
}

# --- dex, and a bearer whose token carries a group. The compose file
# interpolates LITELLM_MASTER_KEY even when only dex is targeted.
export LITELLM_MASTER_KEY="${LITELLM_MASTER_KEY:-unused-in-dex-e2e}"
docker compose -f deploy/docker-compose.yml up -d dex >/dev/null 2>&1 || fail "dex did not start"
for i in $(seq 1 30); do
	curl -fsS http://localhost:5556/dex/.well-known/openid-configuration >/dev/null 2>&1 && break
	[ "$i" = 30 ] && fail "dex never became ready"
	sleep 1
done
REDIRECT=http://localhost:8000/callback
# mock_token: the id_token of the dex mock connector's user, via the
# authorization-code flow (the mock connector approves without a login page).
mock_token() {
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
TOKEN="$(mock_token)" || fail "no id_token from the dex mock connector"
[ -n "$TOKEN" ] && [ "$TOKEN" != null ] || fail "no id_token from the dex mock connector"
CLAIMS="$(echo "$TOKEN" | jq -R -r 'split(".")[1] | gsub("-"; "+") | gsub("_"; "/") | . + ("=" * ((4 - (length % 4)) % 4)) | @base64d')"
[ "$(echo "$CLAIMS" | jq -r '.email_verified')" = true ] || fail "the dex token does not carry a verified email"
echo "$CLAIMS" | jq -e '.groups | index("authors")' >/dev/null || fail "the dex token carries no \"authors\" group; the control plane's pull role names it"
export AGENTHOF_OIDC_ISSUER=http://localhost:5556/dex
export AGENTHOF_OIDC_CLIENT_ID=agenthof

# --- build, and the example fronted agent the runs reach (as e2e-dex.sh does).
go build -o "$AH" ./cmd/agenthof
go build -o "$WORK/echo-agent" ./examples/echo-agent
"$WORK/echo-agent" -addr 127.0.0.1:8080 &
PIDS+=($!)
for i in $(seq 1 30); do
	curl -fsS -o /dev/null -X POST -H "Content-Type: application/json" -d '{}' http://127.0.0.1:8080/ >/dev/null 2>&1 && break
	[ "$i" = 30 ] && fail "echo-agent never became ready"
	sleep 1
done

# --- the control plane: the example configuration plus a role that grants
# `pull` to the bearer's group; applied, signed with the operator key. The
# snapshot at version 1 is saved, then a second identical apply moves the
# control plane to version 2.
cp -R examples/config "$WORK/cpcfg"
printf 'name: config-puller\ndescription: Pulls the installed configuration\nallowed_groups: [authors]\ncontrol: [pull]\n' >"$WORK/cpcfg/roles/config-puller.yaml"
CPARGS=(--config "$WORK/cpcfg" --control-log "$CP/control.jsonl" --as ci --groups platform-eng)
"$AH" apply "${CPARGS[@]}" >"$WORK/apply1.out" 2>&1 || { cat "$WORK/apply1.out"; fail "the control plane's apply failed"; }
"$AH" config keygen --control-log "$CP/control.jsonl" >"$WORK/keygen.out" 2>&1 || { cat "$WORK/keygen.out"; fail "keygen failed"; }
"$AH" config sign --control-log "$CP/control.jsonl" >"$WORK/sign.out" 2>&1 || { cat "$WORK/sign.out"; fail "sign failed"; }
grep -q '^signed: sha256:' "$WORK/sign.out" || fail "sign did not report a signature"
"$AH" config pull --json --control-log "$CP/control.jsonl" >"$WORK/snap.v1.json" || fail "local pull of version 1 failed"
[ "$(jq -r '.version' "$WORK/snap.v1.json")" = 1 ] || fail "the saved snapshot is not version 1"
"$AH" apply "${CPARGS[@]}" >"$WORK/apply2.out" 2>&1 || { cat "$WORK/apply2.out"; fail "the control plane's second apply failed"; }
CPLOG="$(jq -r 'select(.seq==1) | .log_id' "$CP/control.jsonl")"
[[ "$CPLOG" =~ ^[0-9a-f]{32}$ ]] || fail "the control plane's ledger id is not 32 hex: $CPLOG"

"$AH" serve --addr 127.0.0.1:0 --addr-file "$WORK/serve-cp.addr" \
	--control-log "$CP/control.jsonl" --log-dir "$CP/runs" --artifact-dir "$CP/artifacts" \
	>"$WORK/serve-cp.out" 2>"$WORK/serve-cp.err" &
PIDS+=($!)
for i in $(seq 1 60); do
	[ -s "$WORK/serve-cp.addr" ] && break
	[ "$i" = 60 ] && fail "the control plane's serve never reported its address"
	sleep 0.5
done
CPURL="http://$(cat "$WORK/serve-cp.addr")"
for i in $(seq 1 30); do
	curl -fsS "$CPURL/healthz" >/dev/null 2>&1 && break
	[ "$i" = 30 ] && fail "the control plane's serve never became healthy"
	sleep 0.5
done

# The bearer must be able to pull before anything is adopted.
"$AH" config pull --server "$CPURL" --token "$TOKEN" --json >"$WORK/snap.v2.json" 2>"$WORK/pull.err" ||
	fail "the bearer cannot pull: $(cat "$WORK/pull.err" "$WORK/snap.v2.json" 2>/dev/null | head -c 300); the control plane needs a role granting pull (or apply) to the group \"authors\""
[ "$(jq -r '.version' "$WORK/snap.v2.json")" = 2 ] || fail "the served snapshot is not version 2"
jq -e '.signature.log_id == "'"$CPLOG"'"' "$WORK/snap.v2.json" >/dev/null || fail "the served signature does not name the control plane's ledger"

# --- the consuming root: pins the operator's public key, adopts over HTTP.
cp "$CP/signing.pub" "$EDGE/verify.pub"
OUT="$("$AH" config adopt --server "$CPURL" --server-token "$TOKEN" --control-log "$EDGE/control.jsonl" --as dana@example.com)" || { echo "$OUT"; fail "adopt over HTTP failed"; }
echo "$OUT"
grep -q '^adopted: sha256:' <<<"$OUT" || fail "adopt did not print adopted: sha256:"
INSTALLED_HASH="$(jq -r '.hash' "$WORK/snap.v2.json")"
INSTALLED_HEX="${INSTALLED_HASH#sha256:}"
[ "$(cat "$EDGE/installed/current")" = "$INSTALLED_HASH" ] || fail "the installed pointer is not the served hash"
[ "$(cat "$EDGE/verify.floor")" = "$CPLOG 2" ] || fail "the floor is not the control plane's ledger and version 2: $(cat "$EDGE/verify.floor")"
[ "$(ledger_count "$EDGE/control.jsonl" '.action=="adopted" and .outcome=="success" and .bootstrap==true and .adopted.version==2 and .adopted.control_log_id=="'"$CPLOG"'"')" = 1 ] ||
	fail "the consuming ledger does not hold one bootstrap adoption of the control plane at version 2"
cp "$EDGE/installed/$INSTALLED_HEX.sig" "$WORK/sig.adopted"
cmp "$WORK/sig.adopted" "$CP/installed/$INSTALLED_HEX.sig" || fail "the installed signature is not the control plane's, byte for byte"
ADOPTED_OK=1

# The consuming root runs the adopted configuration, verified under the pin.
RUN="$("$AH" run software-engineer fix-bug --input "e2e adopt" --as dana@example.com \
	--control-log "$EDGE/control.jsonl" --log-dir "$WORK/logs" --artifact-dir "$WORK/artifacts" 2>/dev/null)" || { echo "$RUN"; fail "the run on the consuming root failed"; }
echo "$RUN"
grep -q 'finished: succeeded' <<<"$RUN" || fail "the run did not succeed"
RUNID="$(sed -n 's/^run \(r-[a-f0-9]*\) finished.*/\1/p' <<<"$RUN")"
[ -n "$RUNID" ] || fail "no run id"
# shellcheck disable=SC2034 # read by verify_run
OUTS=()
verify_run "$RUNID" "the adopted run"
[ "$(count "$WORK/logs/$RUNID.jsonl" workflow_started)" = 1 ] || fail "the run's ledger does not hold exactly one workflow_started"
accounted "$WORK/logs/$RUNID.jsonl"

# adopting the same snapshot again is a no-op: nothing new is recorded.
BEFORE="$(wc -l <"$EDGE/control.jsonl")"
OUT="$("$AH" config adopt --server "$CPURL" --server-token "$TOKEN" --control-log "$EDGE/control.jsonl" --as dana@example.com)" || { echo "$OUT"; fail "the repeat adopt failed"; }
grep -q '^already adopted:' <<<"$OUT" || fail "the repeat adopt did not say already adopted"
[ "$(wc -l <"$EDGE/control.jsonl")" = "$BEFORE" ] || fail "the repeat adopt wrote to the ledger"

# The control plane moves on (a third apply of the same files) and the host
# adopts again: a new successful adoption, not a bootstrap, at version 3, with
# the control plane's new signature installed byte for byte.
"$AH" apply "${CPARGS[@]}" >"$WORK/apply3.out" 2>&1 || { cat "$WORK/apply3.out"; fail "the control plane's third apply failed"; }
OUT="$("$AH" config adopt --server "$CPURL" --server-token "$TOKEN" --control-log "$EDGE/control.jsonl" --as dana@example.com)" || { echo "$OUT"; fail "the second adoption over HTTP failed"; }
echo "$OUT"
grep -q '^adopted: sha256:' <<<"$OUT" || fail "the second adoption did not print adopted: sha256:"
[ "$(cat "$EDGE/verify.floor")" = "$CPLOG 3" ] || fail "the floor did not move to version 3: $(cat "$EDGE/verify.floor")"
[ "$(ledger_count "$EDGE/control.jsonl" '.action=="adopted" and .outcome=="success" and (.bootstrap|not) and .adopted.version==3 and .adopted.control_log_id=="'"$CPLOG"'"')" = 1 ] ||
	fail "the consuming ledger does not hold the second adoption at version 3"
cmp "$EDGE/installed/$INSTALLED_HEX.sig" "$CP/installed/$INSTALLED_HEX.sig" || fail "the new installed signature is not the control plane's, byte for byte"
! cmp -s "$EDGE/installed/$INSTALLED_HEX.sig" "$WORK/sig.adopted" || fail "the installed signature did not change with the second adoption"
cp "$EDGE/installed/$INSTALLED_HEX.sig" "$WORK/sig.adopted"
ADOPTED_OK=2
RUN="$("$AH" run software-engineer fix-bug --input "e2e adopt again" --as dana@example.com \
	--control-log "$EDGE/control.jsonl" --log-dir "$WORK/logs" --artifact-dir "$WORK/artifacts" 2>/dev/null)" || { echo "$RUN"; fail "the run after the second adoption failed"; }
grep -q 'finished: succeeded' <<<"$RUN" || fail "the run after the second adoption did not succeed"

# --- falsifiers, each refused and recorded once, the installed state untouched.
# tampered: a file byte changed.
jq '.files["gateway.yaml"] += "x"' "$WORK/snap.v2.json" >"$WORK/snap.tamper-file.json"
expect_refused "tampered file" 'does not hash as its pointer' \
	"$AH" config adopt --snapshot "$WORK/snap.tamper-file.json" --control-log "$EDGE/control.jsonl" --as dana@example.com
# tampered: a signature byte changed.
jq '.signature.sig |= (if .[0:1] == "A" then "B" + .[1:] else "A" + .[1:] end)' "$WORK/snap.v2.json" >"$WORK/snap.tamper-sig.json"
expect_refused "tampered signature" 'signature does not verify' \
	"$AH" config adopt --snapshot "$WORK/snap.tamper-sig.json" --control-log "$EDGE/control.jsonl" --as dana@example.com

# foreign key: a second control plane with its own operator key, whose
# snapshot is signed by a key this host never pinned.
CP2="$WORK/cp2"
mkdir -p "$CP2"
"$AH" apply --config "$WORK/cpcfg" --control-log "$CP2/control.jsonl" --as ci --groups platform-eng >/dev/null 2>&1 || fail "the second control plane's apply failed"
"$AH" config keygen --control-log "$CP2/control.jsonl" >/dev/null 2>&1 || fail "the second control plane's keygen failed"
"$AH" config sign --control-log "$CP2/control.jsonl" >/dev/null 2>&1 || fail "the second control plane's sign failed"
"$AH" config pull --json --control-log "$CP2/control.jsonl" >"$WORK/snap.cp2.json" || fail "the second control plane's pull failed"
expect_refused "foreign key" 'signature is by key [0-9a-f]{64}; pinned key is [0-9a-f]{64}' \
	"$AH" config adopt --snapshot "$WORK/snap.cp2.json" --control-log "$EDGE/control.jsonl" --as dana@example.com
# foreign ledger: the host pins the second plane's key, so the signature
# verifies, but it is another ledger than the one this root last verified.
cp "$CP2/signing.pub" "$EDGE/verify.pub"
expect_refused "foreign ledger" 'foreign ledger' \
	"$AH" config adopt --snapshot "$WORK/snap.cp2.json" --control-log "$EDGE/control.jsonl" --as dana@example.com
cp "$CP/signing.pub" "$EDGE/verify.pub"

# stale: the snapshot the plane served before it moved on (version 1) is below
# the floor this root has verified (version 3).
expect_refused "stale snapshot" "below this root's verified floor" \
	"$AH" config adopt --snapshot "$WORK/snap.v1.json" --control-log "$EDGE/control.jsonl" --as dana@example.com

# --- at run time: a corrupted installed signature refuses the run, recorded.
cp "$WORK/sig.adopted" "$WORK/sig.keep"
python3 - "$EDGE/installed/$INSTALLED_HEX.sig" <<'PY'
import sys
p = sys.argv[1]
lines = open(p).read().split("\n")
i = max(n for n, l in enumerate(lines) if l.startswith("signature: "))
v = lines[i][len("signature: "):]
lines[i] = "signature: " + ("B" if v[0] == "A" else "A") + v[1:]
open(p, "w").write("\n".join(lines))
PY
if OUT="$("$AH" run software-engineer fix-bug --input "e2e adopt corrupt" --as dana@example.com \
	--control-log "$EDGE/control.jsonl" --log-dir "$WORK/logs" --artifact-dir "$WORK/artifacts" 2>&1)"; then
	echo "$OUT"
	fail "a run succeeded on a corrupted installed signature"
fi
echo "$OUT"
grep -q 'configuration not verified' <<<"$OUT" || fail "the refused run did not say configuration not verified"
cp "$WORK/sig.keep" "$EDGE/installed/$INSTALLED_HEX.sig"
RUN="$("$AH" run software-engineer fix-bug --input "e2e adopt restored" --as dana@example.com \
	--control-log "$EDGE/control.jsonl" --log-dir "$WORK/logs" --artifact-dir "$WORK/artifacts" 2>/dev/null)" || fail "the run failed after the signature was restored"
grep -q 'finished: succeeded' <<<"$RUN" || fail "the run did not succeed after the signature was restored"

# --- the host is a consumer: the control-plane commands answer with the
# adopted standing, and a serve on the consuming root answers 422.
OUT="$("$AH" apply --config "$WORK/cpcfg" --control-log "$EDGE/control.jsonl" --as dana@example.com --groups platform-eng 2>&1)" && fail "apply succeeded on an adopted host"
grep -q 'this host runs an adopted configuration' <<<"$OUT" || fail "apply on an adopted host did not say so"
"$AH" serve --addr 127.0.0.1:0 --addr-file "$WORK/serve-edge.addr" \
	--control-log "$EDGE/control.jsonl" --log-dir "$WORK/logs" --artifact-dir "$WORK/artifacts" \
	>"$WORK/serve-edge.out" 2>"$WORK/serve-edge.err" &
PIDS+=($!)
for i in $(seq 1 60); do
	[ -s "$WORK/serve-edge.addr" ] && break
	[ "$i" = 60 ] && fail "the consuming root's serve never reported its address"
	sleep 0.5
done
EDGEURL="http://$(cat "$WORK/serve-edge.addr")"
for i in $(seq 1 30); do
	curl -fsS "$EDGEURL/healthz" >/dev/null 2>&1 && break
	[ "$i" = 30 ] && fail "the consuming root's serve never became healthy"
	sleep 0.5
done
CODE="$(curl -sS -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $TOKEN" "$EDGEURL/v1/config")"
[ "$CODE" = 422 ] || fail "GET /v1/config on the adopted host answered $CODE, not 422"

# --- the ledgers.
# The control plane's: no pull and no adoption are recorded, and it verifies.
[ "$(ledger_count "$CP/control.jsonl" '.action=="adopted" or .action=="pull"')" = 0 ] || fail "the control plane's ledger holds a pull or an adoption"
[ "$(ledger_count "$CP/control.jsonl" '.action=="apply"')" = 3 ] || fail "the control plane's ledger does not hold exactly its three applies"
"$AH" audit verify control --control-log "$CP/control.jsonl" >"$WORK/verify-cp.out" 2>&1 || { cat "$WORK/verify-cp.out"; fail "the control plane's ledger does not verify"; }
# The consuming root's: every successful installing record is an adoption of
# the control plane's ledger, and it verifies.
[ "$(ledger_count "$EDGE/control.jsonl" '.outcome=="success" and .action!="adopted"')" = 0 ] || fail "the consuming ledger holds a successful record that is not an adoption"
[ "$(ledger_count "$EDGE/control.jsonl" '.action=="adopted" and .outcome=="success" and .adopted.control_log_id!="'"$CPLOG"'"')" = 0 ] || fail "an adoption names a ledger other than the control plane's"
[ "$(ledger_count "$EDGE/control.jsonl" '.action=="adopted" and .outcome=="refused"')" = 5 ] || fail "the consuming ledger does not hold exactly the five refused adoptions"
"$AH" audit verify control --control-log "$EDGE/control.jsonl" >"$WORK/verify-edge.out" 2>&1 || { cat "$WORK/verify-edge.out"; fail "the consuming ledger does not verify"; }
grep -q 'matches the last recorded install (adopted)' "$WORK/verify-edge.out" || fail "the consuming audit does not name the install as adopted"
echo "$ME: PASS"
