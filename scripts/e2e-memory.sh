#!/usr/bin/env bash
# e2e-memory: prove the governed memory store against a REAL vector backend —
# the one tier that runs the memory-store MCP server (fronted by refbridge,
# governed by the agenthof BINARY through the tool door) against an actual
# Qdrant server, and proves the embedded and Qdrant backends agree.
#
# The bridge and the store run on the HOST (inside the Lima VM on macOS); Qdrant
# is a digest-pinned container published on 127.0.0.1 only, as
# scripts/e2e-embeddings.sh runs its backend. The same governed flow runs once
# per backend:
#   1. a memory-agent with a read-write grant upserts five known 4-d vectors
#      (caller ids, so each id is a derived UUID) and searches the nearest 3:
#      the ledger carries refbridge-attested tool_call events and completes;
#   2. a tool outside the search-only agent's read-only grant (memory_upsert) is
#      refused and recorded ("tool is not available to this run"), with no
#      resource and no attestation, and the forbidden record does not land;
#   3. the bridge (and so the store process) is RESTARTED, and a search from a
#      separate run still finds the data — for the embedded backend the file on
#      disk, for Qdrant the server's collection;
#   4. the credential value is in no ledger, artifact, or log.
# The seam proof then compares the two legs: the SAME top-k ids (compared by the
# derived UUID, never byte-for-byte) with the scores equal within an epsilon
# and well separated, so the ranking cannot hinge on a float32 tie. The agent
# does not print metadata from a search, so it is not part of the seam; on the
# Qdrant leg the stored payload (text, caller id, nested metadata) is instead
# read straight from the server. After the restart the writer re-upserts the
# same record, so a second session's first upsert takes the existing-collection
# path against the real server and the caller-id overwrite leaves the count at
# five.
#
# The date-range filter is proved on the same two legs, in a second collection of
# seven dated and undated notes: a filtered search returns exactly the in-window
# notes (both bounds inclusive; before, after, undated and empty-dated notes absent) and the
# two backends return the same ids. A fresh process that never upserted runs the
# filtered search against the pre-existing collection; on Qdrant that search is
# what creates the datetime index, observed on the server.
#
# Pinned: the Qdrant IMAGE, by the multi-arch INDEX digest of the v1.20.2 tag
# (resolved from the registry: the tag's Docker-Content-Digest, which `latest`
# also pointed at on 2026-11-21). The search is `exact`, so the result does not
# depend on Qdrant's approximate index.
#
# Requires: podman (rootless), go, curl, python3. Run from the repo root. On
# macOS run it inside the Lima VM (deploy/lima), as with the other real-backend
# tiers. QDRANT_PORT selects the host port (default 6333); KEEP=1 (or --keep)
# keeps the container and the work directories. Local-by-judgment only — never
# CI (a real container backend, like the podman combined run).
set -euo pipefail

ME="e2e-memory"
QDRANT_VERSION="v1.20.2"
IMAGE="docker.io/qdrant/qdrant:$QDRANT_VERSION@sha256:d277592721d2e3b73f9b797b53cf05e6a5bb2134f6d13fdbda4ca51782afbcac"
CONTAINER="agenthof-memory-e2e"
PORT="${QDRANT_PORT:-6333}"
QDRANT_URL="http://127.0.0.1:$PORT"

KEEP="${KEEP:-0}" # KEEP=1 env, or --keep (as deploy/lima/lima.sh forwards it)
for a in "$@"; do
	case "$a" in
	--keep) KEEP=1 ;;
	*)
		echo "$ME: unknown argument: $a (want: [--keep])" >&2
		exit 2
		;;
	esac
done

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

fail() {
	echo "$ME: FAIL — $*" >&2
	exit 1
}
command -v podman >/dev/null 2>&1 || fail "need rootless podman on PATH"
for tool in go python3 curl; do
	command -v "$tool" >/dev/null 2>&1 || fail "$tool is required"
done

# Short on purpose: Unix socket paths have a small OS length limit.
BASE="$(mktemp -d /tmp/me.XXXXXX)"
WORK="$(mktemp -d)"
PIDS=()
BRIDGE_PID=""
cleanup() {
	local rc=$? # must be first: later commands overwrite $?
	if [ "$KEEP" = 1 ]; then
		echo "kept: container '$CONTAINER' up on $QDRANT_URL, dirs $BASE $WORK, pids ${PIDS[*]-none} $BRIDGE_PID"
		echo "inspect: podman logs $CONTAINER ; tear down: podman rm -f $CONTAINER ; kill ${PIDS[*]-} $BRIDGE_PID ; rm -rf $BASE $WORK"
		return 0
	fi
	# On a failure, surface the server's own log before it is destroyed.
	[ "$rc" = 0 ] || podman logs --tail 40 "$CONTAINER" 2>&1 || true
	for p in ${PIDS[@]+"${PIDS[@]}"} $BRIDGE_PID; do
		kill "$p" >/dev/null 2>&1 || true
		wait "$p" >/dev/null 2>&1 || true
	done
	podman rm -f "$CONTAINER" >/dev/null 2>&1 || true
	rm -rf "$BASE" "$WORK" || true
}
trap cleanup EXIT
unset AGENTHOF_TOKEN || true

runid_of() { printf '%s\n' "$1" | sed -n 's/^run \(r-[a-f0-9]*\) finished.*/\1/p'; }
ere_escape() { printf '%s' "$1" | sed 's/[][\\.*^$+?(){}|]/\\&/g'; }

# --- 1. Qdrant: drop any leftover of THIS container, refuse a foreign
#     listener on the port, start the pinned image on loopback only. ---
podman rm -f "$CONTAINER" >/dev/null 2>&1 || true
if curl -sS -o /dev/null "$QDRANT_URL/" 2>/dev/null; then
	fail "something already listens on $QDRANT_URL (a foreign process?); set QDRANT_PORT to a free port"
fi
echo "starting Qdrant $QDRANT_VERSION (pulling the pinned image on first run may take a while)..."
podman run -d --name "$CONTAINER" -p "127.0.0.1:$PORT:6333" "$IMAGE" >/dev/null
echo "waiting for Qdrant..."
for i in $(seq 1 120); do
	curl -fsS -o /dev/null "$QDRANT_URL/readyz" 2>/dev/null && break
	[ "$i" = 120 ] && fail "Qdrant never became ready on $QDRANT_URL"
	sleep 1
done
echo "Qdrant is up on $QDRANT_URL"

# --- 2. build the binaries (run on the host). ---
echo "building agenthof, refbridge, memory-store, memory-agent..."
go build -o "$WORK/agenthof" ./cmd/agenthof
go build -o "$WORK/refbridge" ./deploy/refbridge
go build -o "$WORK/memory-store" ./examples/memory-store
go build -o "$WORK/memory-agent" ./examples/memory-agent

NONCE="$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
export MEMORY_TOKEN="memory-secret-$NONCE"
export AGENTHOF_GATEWAY_KEY="host-side-dummy-key-$NONCE" # the model route is never called; the key only lets it resolve

# Five known vectors against the query [1,0,0,0]. Cosines: a 1.0, b 0.7071,
# c 0.4472, d 0.0, e -1.0 — the top three are well separated (gaps >= 0.25), so
# neither backend's ranking can hinge on a float32 tie.
UPSERTS='[
{"collection":"seam","id":"seam-a","text":"seam a","vector":[1,0,0,0],"metadata":{"k":"a","n":{"x":1,"y":[1,2]}}},
{"collection":"seam","id":"seam-b","text":"seam b","vector":[1,1,0,0],"metadata":{"k":"b"}},
{"collection":"seam","id":"seam-c","text":"seam c","vector":[1,2,0,0],"metadata":{"k":"c"}},
{"collection":"seam","id":"seam-d","text":"seam d","vector":[0,1,0,0],"metadata":{"k":"d"}},
{"collection":"seam","id":"seam-e","text":"seam e","vector":[-1,0,0,0],"metadata":{"k":"e"}}]'
UPSERTS="$(printf '%s' "$UPSERTS" | tr -d '\n')"
UPSERT_A="$(python3 -c 'import json,sys; print(json.dumps(json.loads(sys.argv[1])[0], separators=(",",":")))' "$UPSERTS")"
QUERY='[1,0,0,0]'
COLLS="seam,dated" # the allowlist: the seam collection and the dated one (date-range filter)
SEARCH="{\"collection\":\"seam\",\"vector\":$QUERY,\"k\":3}"

# leg NAME: the whole governed flow against one backend. Leaves
# $BASE/NAME.ids (top-k "id score" lines, in rank order) for the seam proof.
leg() {
	local name="$1"
	local ldir="$BASE/$name" sock="$BASE/$name/s" bridge="$BASE/$name/b" store="$BASE/$name/d"
	local cfg="$WORK/$name/config" logs="$WORK/$name/logs" arts="$WORK/$name/artifacts"
	mkdir -p "$sock" "$bridge" "$store" "$cfg/agents" "$cfg/workflows" "$cfg/roles" "$logs" "$arts"
	chmod 0700 "$bridge" "$store"
	local store_file="$store/memory.json" cmd cmd_json
	case "$name" in
	embedded) cmd=("$WORK/memory-store" -backend embedded -store-file "$store_file" -collections "$COLLS" -credential-env MEMORY_TOKEN) ;;
	qdrant) cmd=("$WORK/memory-store" -backend qdrant -qdrant-url "$QDRANT_URL" -collections "$COLLS" -credential-env MEMORY_TOKEN) ;;
	esac
	cmd_json="$(python3 -c 'import json,sys; print(json.dumps(sys.argv[1:]))' "${cmd[@]}")"
	local egress="[]"
	[ "$name" = qdrant ] && egress="[\"127.0.0.1:$PORT\"]"
	cat >"$ldir/bridge.yaml" <<EOF
socket: $bridge/memory.sock
command: $cmd_json
credential:
  env: MEMORY_TOKEN
  materialization: env-at-spawn
env_passthrough: []
egress:
  allow: $egress
sessions:
  max: 4
  idle_timeout: 10m
  max_lifetime: 30m
EOF
	start_bridge() {
		rm -f "$bridge/memory.sock"
		"$WORK/refbridge" -config "$ldir/bridge.yaml" 2>>"$ldir/bridge.err" &
		BRIDGE_PID=$!
		for i in $(seq 1 60); do
			[ -S "$bridge/memory.sock" ] && return 0
			sleep 0.5
		done
		cat "$ldir/bridge.err" || true
		fail "$name: the bridge socket never appeared"
	}
	start_bridge
	"$WORK/memory-agent" -socket "$sock/agent.sock" 2>"$ldir/agent.err" &
	PIDS+=($!)
	for i in $(seq 1 60); do
		[ -S "$sock/agent.sock" ] && break
		[ "$i" = 60 ] && fail "$name: the agent socket never appeared"
		sleep 0.5
	done

	cat >"$cfg/gateway.yaml" <<EOF
refbox_socket_dir: $sock
models:
  fast:
    endpoint: http://127.0.0.1:9/v1
    model: fast
    api_key_env: AGENTHOF_GATEWAY_KEY
tools:
  memory:
    kind: mcp
    url: unix://$bridge/memory.sock
    runtime: refbridge
    credential_source: static_env
    token_env: MEMORY_TOKEN
    read_only_tools: [memory_search]
EOF
	local a mode
	for a in writer:read-write reader:read-only; do
		mode="${a#*:}"
		a="${a%%:*}"
		cat >"$cfg/agents/memory-$a.yaml" <<EOF
name: memory-$a
description: Memory $a (real-backend e2e)
model: fast
instruction: Run the memory script.
output: reply
execution: fronted
endpoint: unix://$sock/agent.sock
tools:
  - resource: memory
    tools: ["*"]
    mode: $mode
EOF
		cat >"$cfg/workflows/memory-$a.yaml" <<EOF
name: memory-$a
description: One step as the $a agent
steps:
  - name: call
    agent: memory-$a
EOF
	done
	cat >"$cfg/roles/memory-operator.yaml" <<EOF
name: memory-operator
description: Runs the memory e2e workflows
workflows: [memory-writer, memory-reader]
allowed_groups: ["memory-users"]
control: [apply]
EOF

	local ctl="$WORK/$name/control.jsonl"
	"$WORK/agenthof" apply --config "$cfg" --control-log "$ctl" --as ci --groups memory-users >/dev/null
	run() { # $1 = workflow, $2 = step input JSON
		"$WORK/agenthof" run memory-operator "$1" --input "$2" \
			--as ci --groups memory-users --config "$cfg" --control-log "$ctl" \
			--log-dir "$logs" --artifact-dir "$arts"
	}
	audit() { "$WORK/agenthof" audit "$1" --log-dir "$logs" --control-log "$ctl"; }
	check_audit() { # $1 = run id, $2 = what
		local a
		a="$(audit "$1")"
		echo "$a"
		grep -q "ledger integrity: verified" <<<"$a" || fail "$name: $2 ledger not verified"
		grep -q "ledger completeness: complete (" <<<"$a" || fail "$name: $2 ledger does not account for itself"
		AUDIT_OUT="$a"
	}

	# a. upsert five + search top 3, one session of the read-write agent.
	local out1 id1 ledger1 art1
	out1="$(run memory-writer "{\"upserts\":$UPSERTS,\"searches\":[$SEARCH]}" 2>"$ldir/run1.err")" || {
		cat "$ldir/run1.err" "$ldir/bridge.err" || true
		fail "$name: the upsert/search run failed"
	}
	echo "$out1"
	grep -q "finished: succeeded" <<<"$out1" || fail "$name: the upsert/search run did not succeed"
	id1="$(runid_of "$out1")"
	[ -n "$id1" ] || fail "$name: no run id for the upsert/search run"
	check_audit "$id1" "upsert/search run"
	ledger1="$logs/$id1.jsonl"
	[ "$(grep -c '"runtime_attestation":{"runtime":"refbridge"' "$ledger1")" = 6 ] || fail "$name: want six attested tool_call events (five upserts, one search)"
	[ "$(grep -Ec "tool memory_upsert — args [0-9a-f]{8} \(static_env\) \[runtime-attested: refbridge $(ere_escape "$WORK/memory-store") " <<<"$AUDIT_OUT")" = 5 ] || fail "$name: audit does not render five attested memory_upsert calls"
	art1="$(grep -rlE '^upserted ' "$arts" | head -n1 || true)"
	[ -n "$art1" ] || fail "$name: no artifact from the upsert/search run"
	[ "$(grep -Ec '^upserted [0-9a-f-]{36}$' "$art1")" = 5 ] || fail "$name: want five 'upserted <uuid>' lines"
	[ "$(grep -Ec '^hit [0-9a-f-]{36} -?[0-9]+\.[0-9]{4}$' "$art1")" = 3 ] || fail "$name: want three 'hit <uuid> <score>' lines"
	local ida idb idc
	ida="$(sed -n '1s/^upserted //p' "$art1")"
	idb="$(sed -n '2s/^upserted //p' "$art1")"
	idc="$(sed -n '3s/^upserted //p' "$art1")"
	[ "$(grep '^hit ' "$art1")" = "$(printf 'hit %s 1.0000\nhit %s 0.7071\nhit %s 0.4472' "$ida" "$idb" "$idc")" ] \
		|| fail "$name: want exactly a, b, c in that order at 1.0000, 0.7071, 0.4472"
	grep '^hit ' "$art1" | sed 's/^hit //' >"$BASE/$name.ids"
	sed -n 's/^upserted //p' "$art1" >"$BASE/$name.upserted"
	echo "$name: upsert + search: nearest three in order with exact scores — ok"
	if [ "$name" = qdrant ]; then
		# Observe Qdrant first-hand: the five points are on the server itself.
		local counted
		counted="$(curl -fsS -X POST "$QDRANT_URL/collections/seam/points/count" -H 'Content-Type: application/json' -d '{"exact":true}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["result"]["count"])')" \
			|| fail "qdrant: could not read the point count from the server"
		[ "$counted" = 5 ] || fail "qdrant: the server holds $counted points in 'seam', want 5"
		echo "qdrant: the server itself holds 5 points — ok"
		# First-hand payload shape: scroll the points and check seam-a's payload.
		curl -fsS -X POST "$QDRANT_URL/collections/seam/points/scroll" -H 'Content-Type: application/json' \
			-d '{"limit":10,"with_payload":true}' >"$ldir/scroll.json" || fail "qdrant: could not scroll the points"
		python3 - "$ldir/scroll.json" <<'PY' || fail "qdrant: the stored payload does not have the expected shape"
import json, sys
pts = json.load(open(sys.argv[1]))["result"]["points"]
by = {p["payload"].get("caller_id"): p["payload"] for p in pts}
assert set(by) == {"seam-a", "seam-b", "seam-c", "seam-d", "seam-e"}, "caller ids: %r" % sorted(k for k in by if k)
a = by["seam-a"]
assert a["text"] == "seam a", a
assert a["metadata"] == {"k": "a", "n": {"x": 1, "y": [1, 2]}}, a
assert set(a) == {"text", "caller_id", "metadata"}, "unexpected payload keys: %r" % sorted(a)
PY
		echo "qdrant: a stored point's payload holds text, caller_id and nested metadata — ok"
	fi

	# b. a tool outside the read-only grant is refused and recorded; nothing is run.
	local out2 id2 ledger2
	if out2="$(run memory-reader "{\"upserts\":[{\"collection\":\"seam\",\"text\":\"forbidden $NONCE\",\"vector\":[0,0,1,0],\"metadata\":{}}]}" 2>&1)"; then
		fail "$name: the search-only agent's memory_upsert was not refused"
	fi
	echo "$out2"
	grep -q "finished: failed" <<<"$out2" || fail "$name: the refused run did not finish failed"
	id2="$(runid_of "$out2")"
	[ -n "$id2" ] || fail "$name: no run id for the refused run"
	check_audit "$id2" "refused run"
	grep -q "tool memory_upsert refused — tool is not available to this run" <<<"$AUDIT_OUT" || fail "$name: memory_upsert was not refused with the read-only reason"
	if grep -Eq "tool memory_upsert — args" <<<"$AUDIT_OUT"; then fail "$name: the refused memory_upsert recorded a tool_call"; fi
	ledger2="$logs/$id2.jsonl"
	if grep -q '"runtime_attestation"' "$ledger2"; then fail "$name: the refused call recorded an attested tool_call"; fi
	if grep -q '"resources_touched"' "$ledger2"; then fail "$name: the refused call recorded a touched resource"; fi
	echo "$name: read-only grant: memory_upsert refused — ok"

	# c. RESTART the bridge (a new store process) and search from a separate run.
	if [ "$name" = embedded ]; then
		[ -s "$store_file" ] || fail "embedded: the store file is missing or empty after the writes"
	fi
	kill "$BRIDGE_PID" >/dev/null 2>&1 || true
	wait "$BRIDGE_PID" >/dev/null 2>&1 || true
	start_bridge
	local out3 id3 art3
	out3="$(run memory-reader "{\"searches\":[$SEARCH]}" 2>"$ldir/run3.err")" || {
		cat "$ldir/run3.err" "$ldir/bridge.err" || true
		fail "$name: the search after the restart failed"
	}
	echo "$out3"
	grep -q "finished: succeeded" <<<"$out3" || fail "$name: the search after the restart did not succeed"
	id3="$(runid_of "$out3")"
	[ -n "$id3" ] && [ "$id3" != "$id1" ] || fail "$name: the post-restart search is not a separate run"
	check_audit "$id3" "post-restart run"
	art3=""
	for f in "$arts"/*; do
		[ "$f" != "$art1" ] && grep -q '^hit ' "$f" && art3="$f"
	done
	[ -n "$art3" ] || fail "$name: no artifact from the post-restart search"
	[ "$(grep '^hit ' "$art3" | sed 's/^hit //')" = "$(cat "$BASE/$name.ids")" ] || fail "$name: the post-restart search differs from the original"
	echo "$name: persistence: the restarted store returns the same top three — ok"

	# c1. the writer, in a NEW session after the restart, re-upserts seam-a (same
	#     caller id, so the same derived id): its first upsert takes the
	#     existing-collection path, and the record is overwritten, not added.
	local out5 art5="" id5 f
	out5="$(run memory-writer "{\"upserts\":[$UPSERT_A]}" 2>"$ldir/run5.err")" || {
		cat "$ldir/run5.err" "$ldir/bridge.err" || true
		fail "$name: the re-upsert run failed"
	}
	echo "$out5"
	grep -q "finished: succeeded" <<<"$out5" || fail "$name: the re-upsert run did not succeed"
	id5="$(runid_of "$out5")"
	[ -n "$id5" ] || fail "$name: no run id for the re-upsert run"
	check_audit "$id5" "re-upsert run"
	for f in "$arts"/*; do
		[ "$f" != "$art1" ] && grep -q '^upserted ' "$f" && art5="$f"
	done
	[ -n "$art5" ] || fail "$name: no artifact from the re-upsert run"
	[ "$(sed -n 's/^upserted //p' "$art5")" = "$ida" ] || fail "$name: the re-upsert did not derive the same id"
	if [ "$name" = qdrant ]; then
		local recounted
		recounted="$(curl -fsS -X POST "$QDRANT_URL/collections/seam/points/count" -H 'Content-Type: application/json' -d '{"exact":true}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["result"]["count"])')" \
			|| fail "qdrant: could not read the point count after the re-upsert"
		[ "$recounted" = 5 ] || fail "qdrant: the server holds $recounted points after the re-upsert, want 5 (overwrite, not add)"
	fi
	local out6 art6=""
	# k=4 (not 3) so the artifact differs from the earlier search's: artifacts are content-addressed.
	out6="$(run memory-reader "{\"searches\":[{\"collection\":\"seam\",\"vector\":$QUERY,\"k\":4}]}" 2>"$ldir/run6.err")" || {
		cat "$ldir/run6.err" "$ldir/bridge.err" || true
		fail "$name: the search after the re-upsert failed"
	}
	echo "$out6"
	for f in "$arts"/*; do
		[ "$f" != "$art1" ] && [ "$f" != "$art3" ] && grep -q '^hit ' "$f" && art6="$f"
	done
	[ -n "$art6" ] || fail "$name: no artifact from the post-overwrite search"
	[ "$(grep '^hit ' "$art6" | head -n 3 | sed 's/^hit //')" = "$(cat "$BASE/$name.ids")" ] || fail "$name: the search after the overwrite differs from the original"
	echo "$name: a second session's re-upsert overwrote in place; the same top three — ok"

	# c2. the forbidden record did not land: a wide search finds exactly the five.
	local out4 id4 art4=""
	out4="$(run memory-reader "{\"searches\":[{\"collection\":\"seam\",\"vector\":[0,0,1,0],\"k\":10}]}" 2>"$ldir/run4.err")" || {
		cat "$ldir/run4.err" "$ldir/bridge.err" || true
		fail "$name: the wide search failed"
	}
	echo "$out4"
	id4="$(runid_of "$out4")"
	[ -n "$id4" ] || fail "$name: no run id for the wide search"
	for f in "$arts"/*; do
		[ "$f" != "$art1" ] && [ "$f" != "$art3" ] && [ "$f" != "$art6" ] && grep -q '^hit ' "$f" && art4="$f"
	done
	[ -n "$art4" ] || fail "$name: no artifact from the wide search"
	[ "$(grep -c '^hit ' "$art4")" = 5 ] || fail "$name: the store holds $(grep -c '^hit ' "$art4") records, want 5 (a refused write landed?)"
	echo "$name: the refused write left no record (five records in the store) — ok"

	# c3. date-range filter. A second collection holds seven notes: three inside the
	#     window 2026-03-01..2026-03-31 (one exactly on each bound, to prove both
	#     are inclusive), one before it, one after it, one with NO date, and one with an EMPTY date (the shape the
	#     ingest agents write today). The
	#     writer upserts them, then the bridge (and so the store process) is
	#     RESTARTED and a filtered search runs from a fresh process that never
	#     upserted — the pre-existing-collection path: on Qdrant the datetime
	#     index must be created by the SEARCH, not left over from an upsert.
	local dated dated_in="$BASE/$name.dated" dbefore dnew dfile
	dated='[
{"collection":"dated","id":"d-mid","text":"mid","vector":[1,0,0,0],"metadata":{"date":"2026-03-10","k":"mid"}},
{"collection":"dated","id":"d-from","text":"on from","vector":[1,1,0,0],"metadata":{"date":"2026-03-01","k":"from"}},
{"collection":"dated","id":"d-to","text":"on to","vector":[1,2,0,0],"metadata":{"date":"2026-03-31","k":"to"}},
{"collection":"dated","id":"d-before","text":"before","vector":[1,3,0,0],"metadata":{"date":"2026-02-28","k":"before"}},
{"collection":"dated","id":"d-after","text":"after","vector":[1,4,0,0],"metadata":{"date":"2026-04-01","k":"after"}},
{"collection":"dated","id":"d-undated","text":"undated","vector":[1,5,0,0],"metadata":{"k":"undated"}},
{"collection":"dated","id":"d-empty","text":"empty date","vector":[1,6,0,0],"metadata":{"date":"","k":"empty"}}]'
	dated="$(printf '%s' "$dated" | tr -d '\n')"
	dbefore="$(ls "$arts")"
	local outd
	outd="$(run memory-writer "{\"upserts\":$dated}" 2>"$ldir/run7.err")" || {
		cat "$ldir/run7.err" "$ldir/bridge.err" || true
		fail "$name: the dated upsert run failed"
	}
	echo "$outd"
	printf '%s\n' "$outd" >"$ldir/run7.out"
	grep -q "finished: succeeded" <<<"$outd" || fail "$name: the dated upsert run did not succeed"
	dnew="$(comm -13 <(printf '%s\n' "$dbefore") <(ls "$arts"))"
	[ "$(printf '%s\n' "$dnew" | grep -c .)" = 1 ] || fail "$name: want exactly one new artifact from the dated upsert"
	dfile="$arts/$dnew"
	[ "$(grep -Ec '^upserted [0-9a-f-]{36}$' "$dfile")" = 7 ] || fail "$name: want seven 'upserted <uuid>' lines for the dated notes"
	local dmid dfrom dto dbef daft dund dempty
	dmid="$(sed -n '1s/^upserted //p' "$dfile")"
	dfrom="$(sed -n '2s/^upserted //p' "$dfile")"
	dto="$(sed -n '3s/^upserted //p' "$dfile")"
	dbef="$(sed -n '4s/^upserted //p' "$dfile")"
	daft="$(sed -n '5s/^upserted //p' "$dfile")"
	dund="$(sed -n '6s/^upserted //p' "$dfile")"
	dempty="$(sed -n '7s/^upserted //p' "$dfile")"
	sed -n 's/^upserted //p' "$dfile" >"$BASE/$name.dated.upserted"
	if [ "$name" = qdrant ]; then
		# Nothing has searched with a filter yet, so no date index exists on the
		# server: the search below is what must create it.
		curl -fsS "$QDRANT_URL/collections/dated" >"$ldir/dated-before.json" || fail "qdrant: could not read the 'dated' collection"
		python3 - "$ldir/dated-before.json" <<'PY' || fail "qdrant: a date index already exists before any filtered search"
import json, sys
schema = json.load(open(sys.argv[1]))["result"]["payload_schema"]
assert "metadata.date" not in schema, schema
PY
	fi

	kill "$BRIDGE_PID" >/dev/null 2>&1 || true
	wait "$BRIDGE_PID" >/dev/null 2>&1 || true
	start_bridge

	# filtered_hits RUN-LABEL FILTER-JSON K: a reader search of the dated collection
	# with a filter; prints the artifact's hit ids (sorted) on stdout. The run
	# output goes to stderr and to $ldir/RUN-LABEL.out (for the credential scan),
	# and the artifact is copied to $ldir/RUN-LABEL.art for the caller to inspect
	# (the function runs in a command substitution, so no variable reaches the caller).
	filtered_hits() {
		local before new FOUT
		before="$(ls "$arts")"
		FOUT="$(run memory-reader "{\"searches\":[{\"collection\":\"dated\",\"vector\":$QUERY,\"k\":$3,\"filter\":$2}]}" 2>"$ldir/$1.err")" || {
			cat "$ldir/$1.err" "$ldir/bridge.err" || true
			fail "$name: the filtered search ($1) failed"
		}
		echo "$FOUT" >&2
		printf '%s\n' "$FOUT" >"$ldir/$1.out"
		grep -q "finished: succeeded" <<<"$FOUT" || fail "$name: the filtered search ($1) did not succeed"
		new="$(comm -13 <(printf '%s\n' "$before") <(ls "$arts"))"
		[ "$(printf '%s\n' "$new" | grep -c .)" = 1 ] || fail "$name: want exactly one new artifact from the filtered search ($1)"
		cp "$arts/$new" "$ldir/$1.art"
		grep '^hit ' "$arts/$new" | sed 's/^hit \([0-9a-f-]*\) .*/\1/' | sort || true
	}
	local window='{"date":{"from":"2026-03-01","to":"2026-03-31"}}' got want
	got="$(filtered_hits run8 "$window" 10)"
	want="$(printf '%s\n%s\n%s\n' "$dmid" "$dfrom" "$dto" | sort)"
	[ "$got" = "$want" ] || fail "$name: filtered window returned [${got//$'\n'/ }], want exactly mid, from-bound, to-bound [${want//$'\n'/ }]"
	printf '%s\n' "$got" >"$dated_in"
	# falsifier: out-of-window and undated notes are absent (named explicitly).
	for gone in "$dbef" "$daft" "$dund" "$dempty"; do
		if grep -qF "$gone" <<<"$got"; then fail "$name: a note outside the window (or undated, or empty-dated) appeared under the filter: $gone"; fi
	done
	# the applied-filter echo crossed the gateway and bridge: the agent saw it in the
	# structured result and wrote it into the artifact.
	[ "$(grep -c '^filter ' "$ldir/run8.art")" = 1 ] || fail "$name: want exactly one applied-filter echo line in the filtered artifact"
	grep -qx 'filter 2026-03-01..2026-03-31 count 3' "$ldir/run8.art" ||
		fail "$name: the filtered search's artifact lacks the applied-filter echo 'filter 2026-03-01..2026-03-31 count 3'"
	echo "$name: filtered search: the three in-window notes (both bounds inclusive); before, after, undated and empty-dated absent — ok"
	# the same search, unfiltered, DOES return all seven, so the absences above are the filter's doing.
	local unf unfnew unfbefore
	unfbefore="$(ls "$arts")"
	outd="$(run memory-reader "{\"searches\":[{\"collection\":\"dated\",\"vector\":$QUERY,\"k\":10}]}" 2>"$ldir/run9.err")" || fail "$name: the unfiltered dated search failed"
	printf '%s\n' "$outd" >"$ldir/run9.out"
	unfnew="$(comm -13 <(printf '%s\n' "$unfbefore") <(ls "$arts"))"
	[ "$(printf '%s\n' "$unfnew" | grep -c .)" = 1 ] || fail "$name: want exactly one new artifact from the unfiltered dated search"
	unf="$(grep '^hit ' "$arts/$unfnew" | sed 's/^hit \([0-9a-f-]*\) .*/\1/' | sort)"
	[ "$unf" = "$(sort "$BASE/$name.dated.upserted")" ] || fail "$name: the unfiltered search did not return all seven dated notes"
	# control: with no filter there is no echo line.
	if grep -q '^filter ' "$arts/$unfnew"; then fail "$name: the unfiltered search's artifact carries a filter echo"; fi
	echo "$name: unfiltered search returns all seven, so the filter is what excluded four — ok"
	if [ "$name" = qdrant ]; then
		curl -fsS "$QDRANT_URL/collections/dated" >"$ldir/dated-after.json" || fail "qdrant: could not read the 'dated' collection after the search"
		python3 - "$ldir/dated-after.json" <<'PY' || fail "qdrant: the filtered search did not create the datetime index on metadata.date"
import json, sys
schema = json.load(open(sys.argv[1]))["result"]["payload_schema"]
assert schema.get("metadata.date", {}).get("data_type") == "datetime", schema
PY
		echo "qdrant: the search from a fresh process created the datetime index on a pre-existing collection — ok"
	fi
	# a window of a single day that is exactly a bound returns just that note.
	got="$(filtered_hits run10 '{"date":{"from":"2026-03-31","to":"2026-03-31"}}' 10)"
	[ "$got" = "$dto" ] || fail "$name: the single-day window on the upper bound returned [${got//$'\n'/ }], want just the to-bound note"
	echo "$name: single-day window on a bound returns exactly that note — ok"

	# d. the credential is in no ledger, artifact, or log, nor in any run output.
	if printf '%s\n' "$out1" "$out2" "$out3" "$out4" "$out5" "$out6" | grep -qF -- "$MEMORY_TOKEN"; then
		fail "$name: the credential value reached agenthof's output"
	fi
	if grep -rqF -- "$MEMORY_TOKEN" "$logs" "$arts" "$ctl" "$ldir/bridge.err" "$ldir/agent.err" "$ldir/run1.err" "$ldir/run3.err" "$ldir/run4.err" "$ldir/run5.err" "$ldir/run6.err" "$ldir/run7.err" "$ldir/run8.err" "$ldir/run9.err" "$ldir/run10.err" "$ldir/run7.out" "$ldir/run8.out" "$ldir/run9.out" "$ldir/run10.out" "$store"; then
		fail "$name: the credential value reached a ledger, artifact, log, or the store"
	fi
	echo "$name: the credential value is in no ledger, artifact, or log — ok"

	kill "$BRIDGE_PID" >/dev/null 2>&1 || true
	wait "$BRIDGE_PID" >/dev/null 2>&1 || true
	BRIDGE_PID=""
}

leg embedded
leg qdrant

# --- the seam proof: both backends agree. Ids are compared as the derived
# UUIDs, never byte-for-byte on a payload; scores within an epsilon (float32
# both sides) and well separated. ---
python3 - "$BASE/embedded.ids" "$BASE/qdrant.ids" "$BASE/embedded.upserted" "$BASE/qdrant.upserted" "$BASE/embedded.dated" "$BASE/qdrant.dated" "$BASE/embedded.dated.upserted" "$BASE/qdrant.dated.upserted" <<'PY' || fail "the embedded and Qdrant backends disagree"
import sys
def rows(p):
    return [(l.split()[0], float(l.split()[1])) for l in open(p) if l.strip()]
emb, qd = rows(sys.argv[1]), rows(sys.argv[2])
assert [i for i, _ in emb] == [i for i, _ in qd], "top-k ids differ: %r vs %r" % (emb, qd)
assert len(set(i for i, _ in emb)) == 3, "top-k ids are not three distinct ids"
EPS = 5e-4  # the artifact rounds to four decimals; float32 on both sides
for (i, a), (_, b) in zip(emb, qd):
    assert abs(a - b) <= EPS, "score for %s differs: %s vs %s" % (i, a, b)
scores = [s for _, s in emb]
assert all(scores[k] - scores[k + 1] >= 0.2 for k in range(len(scores) - 1)), "top-k scores are not well separated: %r" % scores
ue = [l.strip() for l in open(sys.argv[3]) if l.strip()]
uq = [l.strip() for l in open(sys.argv[4]) if l.strip()]
assert ue == uq and len(ue) == 5, "upserted (derived) ids differ: %r vs %r" % (ue, uq)
de = [l.strip() for l in open(sys.argv[5]) if l.strip()]
dq = [l.strip() for l in open(sys.argv[6]) if l.strip()]
due = [l.strip() for l in open(sys.argv[7]) if l.strip()]
duq = [l.strip() for l in open(sys.argv[8]) if l.strip()]
assert due == duq and len(due) == 7, "dated derived ids differ: %r vs %r" % (due, duq)
assert de == dq and len(de) == 3, "date-filtered ids differ: %r vs %r" % (de, dq)
assert set(de) == set(due[:3]), "date-filtered ids are not the three in-window notes: %r" % de
print("seam: embedded and Qdrant return the same date-filtered ids %s" % de)
print("seam: embedded and Qdrant return the same top-3 derived ids %s with scores within %g" % ([i for i, _ in emb], EPS))
PY

echo "$ME: PASS (Qdrant $QDRANT_VERSION: embedded and Qdrant legs both govern upsert/search/refusal/restart, and agree on the top-3 ids and scores and on the date-range filter)"
