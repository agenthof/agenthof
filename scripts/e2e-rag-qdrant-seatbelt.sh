#!/usr/bin/env bash
# e2e-rag-qdrant-seatbelt: the real-Qdrant tier of the grounded RAG loop. It
# proves ingest -> retrieve against a REAL Qdrant container (not the embedded
# store) over the FOLDER provider serving the committed demo corpus — so the
# Gemini note layouts the tune added (title-first, document:-first, legacy,
# undated) are parsed and dated end to end — plus the containment falsifier for
# the notes directory. Deterministic: the model/embeddings provider is
# scripts/fake-openai-provider.py, so this exercises the wiring and the date
# filter, not embedding quality.
#
# BY-JUDGMENT, real-backend test. NEVER CI (the standing real-sandbox rule; and
# it needs a container engine). Run it after a change to the rag agents, the
# folder provider, the memory store, the Qdrant backend, or the confiner.
#
# It uses its OWN Qdrant container on a dedicated port (default 6399, NOT the
# Compose 6333), dropped at teardown, so it never shares a collection with the
# Compose stack or the Ollama walkthrough: collection "notes" fixes the vector
# dimension at first upsert, and the fake embedder's dimension differs from a
# real model's.
#
# Asserts:
#   (ingest)    `ask` runs rag-gnotes-ingest over the folder provider (empty
#               match-all query), parses each note's date, chunks, embeds and
#               memory_upserts into REAL Qdrant. Read first-hand from the server:
#               every demo note has points with id "<folderId>#<n>" and the right
#               metadata.date (harbor-lane 2026-10-01, riverside 2026-11-12,
#               maple-street 2026-12-15, book-club 2026-03-04), garden-committee
#               has points with NO date; the artifact's undated count equals the
#               garden point count (> 0);
#   (date range) a retrieve whose extraction returns 2026-11-01..2026-11-30 (only
#               riverside is in window) discloses the narrowed window and
#               "undated notes excluded", and the riverside passage reaches the
#               logged generation request — the date filter flowed through Qdrant;
#   (falsifier) an exec-door `cat` of a file under the read-denied notes dir exits
#               1, recorded first-hand by refexec under seatbelt, while an ordinary
#               host file reads; the refused read returns nothing to its own ledger.
#               This is a kernel demonstration: a seatbelt compartment configured
#               with the notes dir in deny_read (the same entry the agent leaf's
#               refspawn carries) refuses the read. It does NOT exercise the leaf's
#               own refspawn-derived profile; the leaf's containment is refspawn's
#               deny_read, which scripts/local-round-trip.sh's startup check
#               guarantees names the notes dir. Qdrant storage is a container
#               volume, so there is no host store path to deny.
#
# Environment: HUB_DIR (required; skips when unset, off macOS/sandbox-exec, wrong
# toolchain, no container engine, the port is busy, or the pinned hash does not
# reproduce). RAG_QDRANT_PORT overrides the host port. KEEP=1 keeps the scratch
# and the container. Run from the repo root (or `make acceptance-rag-qdrant`).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

ME="e2e-rag-qdrant-seatbelt"
if [ -z "${HUB_DIR:-}" ]; then
	echo "$ME: SKIP — set HUB_DIR to an agents hub checkout"
	exit 0
fi
if [ "$(uname)" != Darwin ] || [ ! -x /usr/bin/sandbox-exec ]; then
	echo "$ME: SKIP — macOS with /usr/bin/sandbox-exec is required"
	exit 0
fi
ENGINE=""
for e in docker podman; do command -v "$e" >/dev/null 2>&1 && { ENGINE="$e"; break; }; done
[ -n "$ENGINE" ] || { echo "$ME: SKIP — docker or podman is required for the Qdrant container"; exit 0; }
for tool in go curl python3 pgrep; do
	command -v "$tool" >/dev/null 2>&1 || { echo "$ME: FAIL — $tool is required"; exit 1; }
done
AGENTS="router-chat rag-gnotes-ingest rag-retrieve rag-research"
[ -f "$HUB_DIR/scripts/build.sh" ] || { echo "$ME: FAIL — HUB_DIR is not an agents hub checkout"; exit 1; }
for a in $AGENTS; do
	[ -f "$HUB_DIR/agents/$a/card.json" ] || { echo "$ME: FAIL — the hub has no agents/$a/card.json"; exit 1; }
done
HUB_DIR="$(cd "$HUB_DIR" && pwd)"
HUB_GO=go1.27.5
if [ "$(go env GOVERSION)" != "$HUB_GO" ]; then
	echo "$ME: SKIP — the hub's pinned hashes reproduce only on $HUB_GO (found $(go env GOVERSION)); put $HUB_GO first on PATH"
	exit 0
fi

QDRANT_VERSION="v1.20.2"
QIMAGE="docker.io/qdrant/qdrant:$QDRANT_VERSION@sha256:d277592721d2e3b73f9b797b53cf05e6a5bb2134f6d13fdbda4ca51782afbcac"
QPORT="${RAG_QDRANT_PORT:-6399}"
QURL="http://127.0.0.1:$QPORT"
QNAME="agenthof-rag-qdrant-e2e-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
NOTES_DIR="$(cd -P "$ROOT/examples/local-round-trip/notes" && pwd -P)"

SOCK_DIR="$(mktemp -d /tmp/rq.XXXXXX)"
SUP_DIR="$(mktemp -d /tmp/rq.XXXXXX)"
SPAWN_ROOT="$(mktemp -d /tmp/rq.XXXXXX)"
DRIVE_DIR="$(mktemp -d /tmp/rqd.XXXXXX)"
MEM_DIR="$(mktemp -d /tmp/rqm.XXXXXX)"
EXEC_DIR="$(mktemp -d /tmp/rqx.XXXXXX)"
WORK="$(mktemp -d /tmp/rq.XXXXXX)"
chmod 0700 "$DRIVE_DIR" "$MEM_DIR" "$EXEC_DIR"
STORE_ROOT="$WORK/stores"
PID_DIR="$WORK/pids"
PIDS=()
PROVIDER_PID=""
cleanup() {
	[ -z "$PROVIDER_PID" ] || { kill "$PROVIDER_PID" >/dev/null 2>&1 || true; wait "$PROVIDER_PID" >/dev/null 2>&1 || true; }
	for p in ${PIDS[@]+"${PIDS[@]}"}; do kill "$p" >/dev/null 2>&1 || true; wait "$p" >/dev/null 2>&1 || true; done
	if [ "${KEEP:-0}" = 1 ]; then
		echo "$ME: KEEP=1 — left $WORK and the container '$QNAME' on $QURL" >&2
		return 0
	fi
	"$ENGINE" rm -f "$QNAME" >/dev/null 2>&1 || true
	rm -rf "$SOCK_DIR" "$SUP_DIR" "$SPAWN_ROOT" "$DRIVE_DIR" "$MEM_DIR" "$EXEC_DIR" "$WORK"
}
trap cleanup EXIT
fail() {
	echo "$ME: FAIL — $*"
	for f in refspawn.err drive-bridge.err mem-bridge.err agent.err exec-agent.err ask.err; do
		[ -f "$WORK/$f" ] && { echo "--- $f (tail)"; tail -n 40 "$WORK/$f"; } >&2
	done
	exit 1
}
unset AGENTHOF_TOKEN || true
# shellcheck source=scripts/acceptance-lib.sh
. "$ROOT/scripts/acceptance-lib.sh"
# shellcheck source=scripts/enroll-lib.sh
. "$ROOT/scripts/enroll-lib.sh"

CURATOR_KID=f07e492a38568409cbcb459b1feac8b70e08eec00149ac1981b4f9c053412404
CURATOR_KEY=k2troapQ5SHzGpMeckKzHBUNcI517qZmiX/bw9Bl05o=
sha_of() { printf 'sha256:%s' "$(shasum -a 256 "$1" | awk '{print $1}')"; }

# Grounding/filter sentinels. P_RIVER is unique to one riverside chunk (in
# window). P_HARBOR ("Marcus Webb") is in the harbor-lane attendees chunk (Oct 1,
# out of window) and the garden attendees chunk (undated) — never in riverside —
# and that harbor-lane chunk ranks in this query's unfiltered top-k, so it is the
# control: retrievable all-dates, excluded once the window applies.
P_RIVER="moves the till to the left"
P_HARBOR="Marcus Webb"

# --- Qdrant on a dedicated port (refuse a foreign listener; our own container).
"$ENGINE" rm -f "$QNAME" >/dev/null 2>&1 || true
if curl -sS -o /dev/null "$QURL/" 2>/dev/null; then
	echo "$ME: FAIL — something already listens on $QURL (a foreign process or a leftover container); set RAG_QDRANT_PORT to a free port"
	exit 1
fi
echo "$ME: starting Qdrant $QDRANT_VERSION on $QURL (first pull may be slow)..."
"$ENGINE" run -d --name "$QNAME" -p "127.0.0.1:$QPORT:6333" "$QIMAGE" >/dev/null
for i in $(seq 1 120); do
	curl -fsS -o /dev/null "$QURL/readyz" 2>/dev/null && break
	[ "$i" = 120 ] && fail "Qdrant never became ready on $QURL"
	sleep 1
done

# --- build everything.
go build -o "$WORK/agenthof" ./cmd/agenthof
go build -o "$WORK/refexec" ./deploy/refexec
go build -o "$WORK/refspawn" ./deploy/refspawn
go build -o "$WORK/refbridge" ./deploy/refbridge
go build -o "$WORK/memory-store" ./examples/memory-store
go build -o "$WORK/fake-drive-mcp" ./examples/fake-drive-mcp
go build -o "$WORK/echo-agent" ./examples/echo-agent
for a in $AGENTS; do
	BUILT="$("$HUB_DIR/scripts/build.sh" "$a" darwin arm64 "$WORK/$a")" || fail "the hub build of $a failed"
	HASH="$(sha_of "$WORK/$a")"
	[ "$BUILT" = "$HASH" ] || fail "the hub build of $a reported $BUILT but the bytes hash to $HASH"
	if ! grep -q "$HASH" "$HUB_DIR/agents/$a/card.json"; then
		echo "$ME: SKIP — this $HUB_GO build does not reproduce $a's pinned darwin/arm64 hash ($HASH)"
		exit 0
	fi
done
hash_of() { sha_of "$WORK/$1"; }

# --- the fake provider (router/chat/embed), restarted per phase.
PROVIDER_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')"
NONCE="$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
CANNED="answered:$NONCE"
EXTRACT_MARKER="a date range for filtering notes"
NO_WINDOW='{"from":null,"to":null}'
start_provider() { # $1 classifier pick; $2 log; $3 extraction reply
	if [ -n "$PROVIDER_PID" ]; then kill "$PROVIDER_PID" >/dev/null 2>&1 || true; wait "$PROVIDER_PID" >/dev/null 2>&1 || true; fi
	: >"$2"
	python3 scripts/fake-openai-provider.py --bind "127.0.0.1:$PROVIDER_PORT" --reply "$CANNED" \
		--reply-for "router=$1" --reply-when-containing "$EXTRACT_MARKER=${3:-$NO_WINDOW}" \
		--log "$2" >/dev/null 2>>"$WORK/provider.err" &
	PROVIDER_PID=$!
	for i in $(seq 1 60); do
		curl -s -o /dev/null "http://127.0.0.1:$PROVIDER_PORT/" && return 0
		[ "$i" = 60 ] && fail "the fake provider never came up"
		sleep 0.2
	done
}
export AGENTHOF_GATEWAY_KEY="host-side-dummy-key-$NONCE" MEMORY_TOKEN="memory-secret-$NONCE" DRIVE_BRIDGE_BEARER="drive-secret-$NONCE"

# --- refbridges: drive -> fake-drive-mcp (folder mode), memory -> memory-store (qdrant).
for which in drive memory; do
	case "$which" in
	drive) dir="$DRIVE_DIR"; cmd="[\"$WORK/fake-drive-mcp\", \"-notes-dir\", \"$NOTES_DIR\"]"; env=DRIVE_BRIDGE_BEARER; egress="[]" ;;
	*) dir="$MEM_DIR"; cmd="[\"$WORK/memory-store\", \"-backend\", \"qdrant\", \"-qdrant-url\", \"$QURL\", \"-collections\", \"notes\", \"-credential-env\", \"MEMORY_TOKEN\"]"; env=MEMORY_TOKEN; egress="[\"127.0.0.1:$QPORT\"]" ;;
	esac
	cat >"$WORK/$which-bridge.yaml" <<EOC
socket: $dir/$which.sock
command: $cmd
credential:
  env: $env
  materialization: env-at-spawn
env_passthrough: []
egress:
  allow: $egress
sessions:
  max: 4
  idle_timeout: 10m
  max_lifetime: 30m
EOC
	"$WORK/refbridge" -config "$WORK/$which-bridge.yaml" 2>>"$WORK/$which-bridge.err" &
	PIDS+=($!)
done

# --- config dir + control root (both denied), plus the notes dir denied: the
# leaf reaches notes only through the drive door, never off the disk.
CFG="$WORK/config"
mkdir -p "$CFG/agents" "$CFG/workflows" "$CFG/roles"
CFG_REAL="$(cd "$CFG" && pwd -P)"
CTL_DIR="$WORK/control"
mkdir -p "$CTL_DIR"
CTL_REAL="$(cd "$CTL_DIR" && pwd -P)"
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
  - $NOTES_DIR
images:
  router-chat: $WORK/router-chat
  rag-gnotes-ingest: $WORK/rag-gnotes-ingest
  rag-retrieve: $WORK/rag-retrieve
  rag-research: $WORK/rag-research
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

# A standalone refexec for the exec-door falsifier: a seat-exec host agent cats
# a file under the read-denied notes dir. Its deny_read names the notes dir —
# the same shared-deny shape the agent leaf runs under.
EXEC_STORE_ROOT="$WORK/exec-stores"
EXEC_PID_DIR="$WORK/exec-pids"
SEAT_STORE="seat-work"
(umask 077 && mkdir -p "$EXEC_STORE_ROOT/$SEAT_STORE" "$EXEC_PID_DIR")
cat >"$WORK/refexec.yaml" <<EOC
confiner: seatbelt
socket: $EXEC_DIR/refexec.sock
store_root: $EXEC_STORE_ROOT
pid_dir: $EXEC_PID_DIR
workspace:
  store: $SEAT_STORE
deny_read:
  - $NOTES_DIR
limits:
  memory: 256m
  cpus: "1"
  pids: 64
compartments:
  max: 2
env_allow: []
timeout: 2m
EOC
REFEXEC_BIN="$WORK/refexec" REFEXEC_CONFIG="$WORK/refexec.yaml" deploy/refexec/refexec-run-seatbelt.sh 2>>"$WORK/refexec.err" &
PIDS+=($!)

# Two host agents: the orchestrator endpoint, and a seat-exec endpoint (its
# workspace is the refexec store) for the exec-door falsifier.
mkdir -p "$WORK/lead-ws"
"$WORK/echo-agent" -socket "$SOCK_DIR/agent.sock" -workspace "$WORK/lead-ws" 2>"$WORK/agent.err" &
PIDS+=($!)
"$WORK/echo-agent" -socket "$SOCK_DIR/exec-agent.sock" -workspace "$EXEC_STORE_ROOT/$SEAT_STORE" 2>"$WORK/exec-agent.err" &
PIDS+=($!)
for i in $(seq 1 60); do
	[ -S "$SUP_DIR/refspawn.sock" ] && [ -S "$SOCK_DIR/agent.sock" ] && [ -S "$SOCK_DIR/exec-agent.sock" ] && [ -S "$DRIVE_DIR/drive.sock" ] && [ -S "$MEM_DIR/memory.sock" ] && [ -S "$EXEC_DIR/refexec.sock" ] && break
	[ "$i" = 60 ] && fail "a socket never appeared"
	sleep 0.5
done
start_provider 1 "$WORK/boot.jsonl"

# --- installed config: three models, the two governed tools, refspawn.
cat >"$CFG/gateway.yaml" <<EOC
refbox_socket_dir: $SOCK_DIR
spawn_supervisor: unix://$SUP_DIR/refspawn.sock
spawn:
  max_depth: 3
  max_parallel: 2
  max_total_spawns: 8
step_timeout: 3m
models:
  router: {endpoint: "http://127.0.0.1:$PROVIDER_PORT", model: router, api_key_env: AGENTHOF_GATEWAY_KEY}
  chat: {endpoint: "http://127.0.0.1:$PROVIDER_PORT", model: chat, api_key_env: AGENTHOF_GATEWAY_KEY}
  embed: {endpoint: "http://127.0.0.1:$PROVIDER_PORT", model: embed, api_key_env: AGENTHOF_GATEWAY_KEY}
tools:
  drive:
    kind: mcp
    url: unix://$DRIVE_DIR/drive.sock
    runtime: refbridge
    credential_source: static_env
    token_env: DRIVE_BRIDGE_BEARER
    read_only_tools: [search, readGoogleDoc]
  memory:
    kind: mcp
    url: unix://$MEM_DIR/memory.sock
    runtime: refbridge
    credential_source: static_env
    token_env: MEMORY_TOKEN
    read_only_tools: [memory_search]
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
printf 'name: ask\ndescription: ask\nsteps:\n  - name: ask\n    agent: orchestrator\n' >"$CFG/workflows/ask.yaml"
printf 'name: orchestrator\ndescription: Runs ask\nworkflows: [ask]\nallowed_groups: ["spawn-users"]\n' >"$CFG/roles/orchestrator.yaml"
cat >"$CFG/agents/lead.yaml" <<EOC
name: lead
description: the enrolling role's host agent
model: chat
instruction: Run the script.
output: output
execution: fronted
endpoint: unix://$SOCK_DIR/agent.sock
may_spawn:
EOC
printf 'name: lead-wf\ndescription: lead\nsteps:\n  - name: lead\n    agent: lead\n' >"$CFG/workflows/lead-wf.yaml"
cat >"$CFG/roles/lead.yaml" <<EOC
name: lead
description: Enrolls agents
workflows: [lead-wf]
allowed_groups: ["spawn-users"]
control: [apply, enroll]
EOC
# The exec-door probe agent for the falsifier (no drive/memory grant).
cat >"$CFG/agents/seat-exec.yaml" <<EOC
name: seat-exec
description: a host agent whose exec door is served by refexec under seatbelt
model: chat
instruction: Run the command.
output: output
execution: fronted
endpoint: unix://$SOCK_DIR/exec-agent.sock
exec:
  runtime: refexec
  url: unix://$EXEC_DIR/refexec.sock
  timeout: 2m
  allow:
    - exe: cat
EOC
printf 'name: seat-exec\ndescription: exec\nsteps:\n  - name: call\n    agent: seat-exec\n' >"$CFG/workflows/seat-exec.yaml"
cat >"$CFG/roles/seat-operator.yaml" <<EOC
name: seat-operator
description: Runs the exec falsifier
workflows: [seat-exec]
allowed_groups: ["spawn-users"]
control: [apply]
EOC

ARGS=(--config "$CFG" --control-log "$CTL_DIR/control.jsonl" --as ci --groups spawn-users)
"$WORK/agenthof" apply "${ARGS[@]}" >"$WORK/apply.out" 2>&1 || { cat "$WORK/apply.out"; fail "apply of the base config failed"; }

# shellcheck disable=SC2034
ENROLL_ARGS=("${ARGS[@]}")
# shellcheck disable=SC2034
AGENTHOF="$WORK/agenthof"
for a in $AGENTS; do
	enroll_agent "$HUB_DIR/agents/$a/card.json" "$a" "$CFG"
	printf '%s\n' "$ENROLL_OUT" | grep -q "seatbelt (program \"$a\"" || { echo "$ENROLL_OUT"; fail "enroll of $a did not offer the program mapping"; }
done
stamp() {
	! grep -q '^grounding:' "$CFG/agents/$1.yaml" || fail "the card already sets grounding for $1"
	printf 'grounding: %s\n' "$2" >>"$CFG/agents/$1.yaml"
}
stamp rag-retrieve grounded
stamp rag-research mixed
for a in router-chat rag-gnotes-ingest rag-retrieve rag-research; do enroll_allow_spawn "$CFG/agents/orchestrator.yaml" "$a"; done
"$WORK/agenthof" apply "${ARGS[@]}" >"$WORK/apply.out" 2>&1 || { cat "$WORK/apply.out"; fail "apply of the enrolled agents failed"; }

ledger() { echo "$CTL_DIR/runs/$1.jsonl"; }
ask() {
	local prompt="$1"; shift
	SUP_AT="$(wc -l <"$WORK/refspawn.err" | tr -d ' ')"
	ASK_RC=0
	ASK_OUT="$(printf '' | "$WORK/agenthof" ask "$@" "${ARGS[@]}" --log-dir "$CTL_DIR/runs" --artifact-dir "$CTL_DIR/artifacts" "$prompt" 2>"$WORK/ask.err")" || ASK_RC=$?
	tail -n "+$((SUP_AT + 1))" "$WORK/refspawn.err" >"$WORK/sup-tail.err"
	cat "$WORK/ask.err"
}
ran_ok() { # assert the ask succeeded and the classifier picked $1/$1
	local a="$1"
	[ "$ASK_RC" = 0 ] || fail "ask for $a exited $ASK_RC"
	grep -q "picked $a/$a" "$WORK/ask.err" || fail "ask did not report picking $a/$a"
}

# Qdrant REST helpers.
qpoints() { curl -fsS -X POST "$QURL/collections/notes/points/scroll" -H 'Content-Type: application/json' -d '{"limit":256,"with_payload":true}'; }

# --------------------------------------------------------------------- ingest
start_provider 1 "$WORK/ing.jsonl"
ask "index my notes $NONCE" --approve rag-gnotes-ingest/rag-gnotes-ingest
ran_ok rag-gnotes-ingest
printf '%s\n' "$ASK_OUT" | grep -Eq '^indexed [0-9]+ chunks \([0-9]+ undated, 0 skipped\)$' || { echo "stdout: $ASK_OUT"; fail "the ingest artifact is not \"indexed N chunks (M undated, 0 skipped)\" (the folder has no unreadable fixture, so K=0)"; }
M="$(printf '%s\n' "$ASK_OUT" | sed -n 's/^indexed [0-9]* chunks (\([0-9]*\) undated, 0 skipped)$/\1/p')"
qpoints >"$WORK/points.json" || fail "could not scroll Qdrant points"
python3 - "$WORK/points.json" "$M" <<'PY' || fail "Qdrant does not hold the demo corpus with the expected dates"
import json, re, sys
pts = json.load(open(sys.argv[1]))["result"]["points"]
want_dates = {
    "harbor-lane-huddle": "2026-10-01",
    "riverside-market-stall": "2026-11-12",
    "maple-street-budget": "2026-12-15",
    "book-club-march": "2026-03-04",
}
undated_docs = {"garden-committee"}
by_doc = {}
garden = 0
for p in pts:
    pay = p["payload"]
    cid = pay.get("caller_id", "")
    m = re.fullmatch(r"([a-z0-9_-]+)#(\d+)", cid)
    assert m, "point id %r is not <folderId>#<n>" % cid
    doc = m.group(1)
    md = pay.get("metadata") or {}
    by_doc.setdefault(doc, 0)
    by_doc[doc] += 1
    if doc in want_dates:
        assert md.get("date") == want_dates[doc], "doc %s: date %r, want %s" % (doc, md.get("date"), want_dates[doc])
    elif doc in undated_docs:
        assert "date" not in md, "undated doc %s carries a date: %r" % (doc, md)
        garden += 1
    else:
        raise AssertionError("unexpected doc %r" % doc)
assert set(by_doc) == set(want_dates) | undated_docs, "indexed docs %r, want %r" % (sorted(by_doc), sorted(set(want_dates) | undated_docs))
assert garden > 0, "garden-committee produced no points, so the undated case proves nothing"
assert str(garden) == sys.argv[2], "artifact says %s undated, but Qdrant holds %d garden (undated) points" % (sys.argv[2], garden)
print("Qdrant holds %d points across %d docs; %s undated (garden)" % (len(pts), len(by_doc), garden))
PY
echo "ingest: the demo corpus is in REAL Qdrant with the parsed dates; undated count M=$M matches the garden points — ok"

# ------------------------------------------------- retrieve with a date window
# The filter proof needs a CONTROL: the harbor-lane attendees chunk (P_HARBOR,
# Oct 1) ranks in this query's unfiltered top-k, so all-dates it reaches the
# generation request; under the November window it must disappear. The
# difference is the date filter's doing, applied through Qdrant.
#
# control — all dates (no window):
start_provider 2 "$WORK/ret-all.jsonl"
ask "the till and the samples table" --approve rag-retrieve/rag-retrieve
ran_ok rag-retrieve
[ "$ASK_OUT" = "$CANNED"$'\n\n'"Searched all dates." ] || { echo "stdout: $ASK_OUT"; fail "the all-dates control did not disclose 'Searched all dates.'"; }
grep -Fq "$P_HARBOR" "$WORK/ret-all.jsonl" || fail "control: the out-of-window harbor-lane chunk is not retrievable for this query all-dates, so excluding it under a window would prove nothing"
#
# filtered — the November window leaves only riverside eligible:
start_provider 2 "$WORK/ret.jsonl" '{"from":"2026-11-01","to":"2026-11-30"}'
ask "the till and the samples table" --approve rag-retrieve/rag-retrieve
ran_ok rag-retrieve
[ "$ASK_OUT" = "$CANNED"$'\n\n'"Searched 2026-11-01..2026-11-30; undated notes excluded." ] || { echo "stdout: $ASK_OUT"; fail "the dated retrieve did not disclose the window"; }
grep -Fq "$P_RIVER" "$WORK/ret.jsonl" || fail "the riverside passage never reached the provider under the window"
python3 - "$WORK/ret.jsonl" "$P_RIVER" "$P_HARBOR" <<'PY' || fail "the dated retrieve's grounding/filter proof failed"
import json, sys
river, harbor = sys.argv[2], sys.argv[3]
rows = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
gens = [r for r in rows if r.get("path") == "/v1/chat/completions" and r.get("model") != "router"]
def user_side(r): return json.dumps([m for m in (r.get("messages") or []) if not (isinstance(m, dict) and m.get("role") == "system")])
def sys_side(r): return json.dumps([m for m in (r.get("messages") or []) if isinstance(m, dict) and m.get("role") == "system"])
assert any(river in user_side(g) for g in gens), "the riverside passage is in no generation request's non-system messages"
for g in gens:
    assert river not in sys_side(g), "the passage is in a system prompt: the prompt, not retrieval, carried it"
for r in rows:
    assert harbor not in json.dumps(r), "the out-of-window harbor-lane chunk (retrievable all-dates) reached the provider under the window: the date filter did not exclude it"
print("under the window: riverside retrieved; the out-of-window harbor-lane chunk excluded though it WAS retrievable all-dates")
PY
echo "retrieve: the harbor-lane chunk is retrieved all-dates; the November window excludes it while keeping riverside — the date filter flowed through Qdrant — ok"

# ---------------------------------------------------- containment falsifier
# A positive read control, then a cat of a file under the read-denied notes dir
# must fail (exit 1), recorded first-hand by refexec under seatbelt.
printf 'ordinary-%s\n' "$NONCE" >"$WORK/open.txt"
run_exec() { # $1 = command string; sets EX_OUT, EX_RUN, EX_AUDIT
	EX_OUT="$("$WORK/agenthof" run seat-operator seat-exec --input "exec-run:$1" "${ARGS[@]}" --log-dir "$CTL_DIR/runs" --artifact-dir "$CTL_DIR/artifacts" 2>>"$WORK/run.err" || true)"
	EX_RUN="$(printf '%s\n' "$EX_OUT" | sed -n 's/^run \(r-[a-f0-9]*\) finished.*/\1/p')"
	[ -n "$EX_RUN" ] || { echo "$EX_OUT"; fail "no run id for the exec probe"; }
	EX_AUDIT="$("$WORK/agenthof" audit "$EX_RUN" --log-dir "$CTL_DIR/runs" --control-log "$CTL_DIR/control.jsonl")"
}
NOTE_FILE="$NOTES_DIR/harbor-lane-huddle.txt"
[ -r "$NOTE_FILE" ] || fail "the unsandboxed control cannot read $NOTE_FILE"
run_exec "cat $WORK/open.txt"
printf '%s\n' "$EX_OUT" | grep -q "finished: succeeded" || fail "a contained read of an ordinary host file failed, so a denial below could be deny-everything"
run_exec "cat $NOTE_FILE"
printf '%s\n' "$EX_OUT" | grep -q "finished: failed" || { echo "$EX_OUT"; fail "a contained cat of a file under the denied notes dir must fail"; }
printf '%s\n' "$EX_AUDIT" | grep -Eq "exec cat .*harbor-lane-huddle.txt — exit [1-9][0-9]* \(runtime\) \[runtime-attested: refexec cat .*; confiner: seatbelt" || { echo "$EX_AUDIT"; fail "the denied notes read was not recorded first-hand under seatbelt"; }
# The denied read returned nothing: scoped to THIS run's ledger, with a sentinel
# from the TOP of the denied file (inside any preview cap), so a leak would be
# caught. (The INGEST leaf's ledger does carry bounded readGoogleDoc previews by
# design — lifecycle-rag.md says so — so this is not a claim about every ledger,
# only that the refused exec read returned nothing to record.)
if grep -qF "Harbor Lane Bakery weekly huddle" "$(ledger "$EX_RUN")" 2>/dev/null; then fail "the denied notes read leaked the file content into the exec probe's ledger"; fi
echo "falsifier: the exec compartment's cat of a file under the read-denied notes dir is refused (exit 1, first-hand) and returns nothing to its ledger; Qdrant storage is a container volume, so no host store path to deny — ok"

echo "$ME: PASS (Qdrant $QDRANT_VERSION: the demo corpus indexed with parsed dates, the date window flowed through the real store, and the notes dir is contained)"
