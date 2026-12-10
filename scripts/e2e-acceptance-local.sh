#!/usr/bin/env bash
# e2e-acceptance-local: the combined acceptance run, hermetically. One real
# LangChain agent (examples/langchain-agent), in ONE governed run of the REAL
# agenthof binary, drives every door — a model call, a first-hand exec
# through refexec, an on-behalf-of HTTP tool call, a stdio tool call fronted
# by refbridge, and two parallel sub-agent runs whose children each make a
# governed model call of their own — and the audit shows all of it bound to
# the invoking human, every ledger verified. No container runtime: the
# provider is a loopback stand-in, the IdP and the per-user upstream are
# examples/obo-idp and examples/obo-upstream, refbridge fronts
# examples/stdio-tool over a Unix socket, and refexec and refspawn are the
# stand-ins built from their own test trees, in which a fake podman runs each
# "compartment" as a host process. This proves GOVERNANCE and AUDIT. It
# proves nothing about containment or egress — the compartments here are
# host processes; the walls are the podman proofs' job (scripts/e2e-refbox.sh,
# e2e-refexec.sh, e2e-refbridge.sh and e2e-refspawn.sh).
# Asserts: the combined run succeeds under a verified OIDC invoker and its
# ledger carries one model_call, one runtime-attested exec, one tool_call
# with auth_mode token_exchange, one runtime-attested tool_call through
# refbridge and two succeeded spawn events; the provider saw each governed
# call with the host key injected and no X-Agenthof-* header, and the
# model_call event carries no reply body; the step artifact is exactly six
# lines and carries the upstream's "acting as: <sub>" (the on-behalf-of
# proof, with the issuer's token log), the provider's nonce'd reply,
# exactly the allowlisted variable from the exec, and the bridged echo;
# every event of every run in this script — the parent, each child, each
# refused run — is bound to that run and invoked by the same human, and
# every child event is linked to the parent (parent_run_id, depth 1); each
# child has its own ledger with its own model_call, in a compartment the
# supervisor provisioned, both of the parent's spawn requests were in flight
# before either child returned (they ran in parallel), and the supervisor tore
# every set down; investigate --run shows the tree; an
# off-allowlist exec (nothing runs, no later door is reached) and a
# may_spawn-denied spawn (no child, nothing provisioned, the run's model,
# exec and tool legs still recorded) are recorded refusals on runs of their
# own, each failing the step with the agent's fixed reason; audit verify
# passes on the parent, on each child, and on each refused run separately;
# and no secret — the subject token, every exchanged token (each in full
# and by its payload and signature segments alone), the broker's client secret, the
# bridged tool's credential, the provider key — reaches any ledger, any
# artifact, the control log, agenthof's operational log, the stand-ins' and
# the agent's stderr logs, or agenthof's captured output.
# Last, against a Rekor v1 stand-in (internal/anchor/anchortest, run as its own
# process) and a root whose integrity.yaml says anchor_runs: on-demand with the
# log's key pinned: no request reached the log while the runs ran; the parent
# is anchored by hand, the sweep (audit anchor --pending) files every other
# run, each run verifies on its own as independently verified, and runs prune
# takes every proof away with its ledger.
# Requires go and a python with examples/langchain-agent/
# requirements.txt installed (PYTHON=... selects it; default python3). Runs
# on macOS and Linux. Other scripts source this file (ACCEPTANCE_* knobs; see
# the top of the file) to run the same harness with another driver or a real
# provider. The ledger helpers and the config generator live in
# scripts/acceptance-lib.sh, which this file sources.
set -euo pipefail

# BASH_SOURCE, not $0: when another script sources this file, $0 is that script.
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
PYTHON="${PYTHON:-python3}"
ME="${ME:-e2e-acceptance-local}"   # the name failures carry; a sourcing script sets its own

# Knobs for the scripts that build on this harness (scripts/e2e-acceptance-llm-local.sh,
# scripts/showcase-combined.sh). Every default is this gate's own behaviour, so
# running the file as-is is the scripted gate exactly as before.
ACCEPTANCE_DRIVER="${ACCEPTANCE_DRIVER:-scripted}"        # the host agent's --driver
ACCEPTANCE_AGENT_ARGS="${ACCEPTANCE_AGENT_ARGS:-}"         # extra host-agent flags, word-split
ACCEPTANCE_PROVIDER_ARGS="${ACCEPTANCE_PROVIDER_ARGS:-}"   # extra fake-provider flags, word-split
ACCEPTANCE_PROVIDER_URL="${ACCEPTANCE_PROVIDER_URL:-}"     # a provider origin to use INSTEAD of the fake (no /v1)
ACCEPTANCE_PROVIDER_MODEL="${ACCEPTANCE_PROVIDER_MODEL:-fast}"  # the provider-side model name of the "fast" route
ACCEPTANCE_HARNESS_ONLY="${ACCEPTANCE_HARNESS_ONLY:-}"     # set, and sourced: stop after apply, leave the harness up

"$PYTHON" -c 'import langchain_openai, httpx, mcp' 2>/dev/null || {
	echo "$ME: $PYTHON lacks the pinned deps; run: $PYTHON -m pip install -r examples/langchain-agent/requirements.txt"
	exit 1
}

# Short on purpose: Unix socket paths have a small OS length limit. Every
# socket directory is separate and mode 0700 (mktemp makes them so): the
# gateway's, the bridge's, the exec runtime's, the supervisor's, and the
# spawn root — the runtimes and the gateway all insist on it, and none may
# sit inside another.
SOCK_DIR="$(mktemp -d /tmp/ac.XXXXXX)"
BRIDGE_DIR="$(mktemp -d /tmp/ac.XXXXXX)"
EXEC_DIR="$(mktemp -d /tmp/ac.XXXXXX)"
SUP_DIR="$(mktemp -d /tmp/ac.XXXXXX)"
SPAWN_ROOT="$(mktemp -d /tmp/ac.XXXXXX)"
VOLROOT="$(mktemp -d /tmp/ac.XXXXXX)"
WORK="$(mktemp -d /tmp/ac.XXXXXX)"
PIDS=()
cleanup() {
	# ${PIDS[@]+...}: an empty array under set -u is an error on bash 3.2 (macOS).
	# wait after kill: otherwise bash prints a "Terminated" line per child at exit.
	for p in ${PIDS[@]+"${PIDS[@]}"}; do
		kill "$p" >/dev/null 2>&1 || true
		wait "$p" >/dev/null 2>&1 || true
	done
	rm -rf "$SOCK_DIR" "$BRIDGE_DIR" "$EXEC_DIR" "$SUP_DIR" "$SPAWN_ROOT" "$VOLROOT" "$WORK"
}
trap cleanup EXIT
unset AGENTHOF_TOKEN || true

fail() {
	echo "$ME: FAIL — $*"
	exit 1
}
# shellcheck source-path=SCRIPTDIR
# shellcheck source=acceptance-lib.sh
. "$ROOT/scripts/acceptance-lib.sh"
free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()'; }
wait_port() { # $1 = port, $2 = what
	for i in $(seq 1 60); do
		python3 -c "import socket; socket.create_connection(('127.0.0.1', $1), 1).close()" >/dev/null 2>&1 && return 0
		[ "$i" = 60 ] && { cat "$WORK"/*.err || true; fail "$2 never listened"; }
		sleep 0.2
	done
}
wait_socket() { # $1 = socket path, $2 = what, $3 = log to show on failure
	for i in $(seq 1 60); do
		[ -S "$1" ] && return 0
		[ "$i" = 60 ] && { cat "$3" >&2 || true; fail "$2 never appeared"; }
		sleep 0.5
	done
}
# starved: no secret this script will export later is in the environment
# NOW. Called right before the stand-ins start, because the refspawn
# stand-in's fake podman starts every child agent with its own environment:
# a secret exported earlier would be inherited by every "compartment".
starved() {
	for v in AGENTHOF_GATEWAY_KEY OBO_CLIENT_SECRET E2E_TOOL_TOKEN; do
		[ -z "${!v:-}" ] || fail "$v is exported before the stand-ins start; every child agent would inherit it"
	done
}

go build -o "$WORK/agenthof" ./cmd/agenthof
go build -o "$WORK/obo-idp" ./examples/obo-idp
go build -o "$WORK/obo-upstream" ./examples/obo-upstream
go build -o "$WORK/refbridge" ./deploy/refbridge
go build -o "$WORK/stdio-tool" ./examples/stdio-tool
go test -c -o "$WORK/refexec-stub" ./deploy/refexec
go test -c -o "$WORK/refspawn-stub" ./deploy/refspawn
go test -c -o "$WORK/rekor-fake" ./internal/anchor/anchortest

NONCE="${ACCEPTANCE_NONCE:-$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')}"
OUTS=()
PROVIDER_PORT="$(free_port)"
IDP_PORT="$(free_port)"
UP_PORT="$(free_port)"
ISSUER="http://127.0.0.1:$IDP_PORT"
UP_AUD="https://obo-upstream.example"
# An export attribute the caller's environment gave one of these names would
# survive a plain assignment and carry the secret into every stand-in and child.
unset GATEWAY_KEY IDP_SECRET TOOL_SECRET
IDP_SECRET="idp-side-secret-$NONCE"
TOOL_SECRET="tool-secret-$NONCE"
# The key is a shell variable, never exported: it reaches agenthof per command
# only (see --- 3.). A caller hands it in through the ACCEPTANCE_PROVIDER_KEY
# environment variable, so that variable is dropped from the environment right
# here — before any stand-in starts, since every child agent inherits the
# environment (see starved).
GATEWAY_KEY="${ACCEPTANCE_PROVIDER_KEY:-host-side-dummy-key-$NONCE}"
unset ACCEPTANCE_PROVIDER_KEY
export OBO_CLIENT_ID=agenthof-broker   # an id, not a secret: the broker reads it by name

# --- 1. The stand-ins, BEFORE any secret is exported (see starved). The
# IdP's own secret is a per-command variable on its line, nowhere else.
starved
if [ -z "$ACCEPTANCE_PROVIDER_URL" ]; then
	# shellcheck disable=SC2086  # the extra flags are meant to be word-split
	python3 scripts/fake-openai-provider.py --bind "127.0.0.1:$PROVIDER_PORT" --reply "governed:$NONCE" --log "$WORK/provider.jsonl" $ACCEPTANCE_PROVIDER_ARGS >/dev/null 2>"$WORK/provider.err" &
	PIDS+=($!)
	PROVIDER_URL="http://127.0.0.1:$PROVIDER_PORT"
else
	PROVIDER_URL="$ACCEPTANCE_PROVIDER_URL"
fi
OBO_IDP_CLIENT_SECRET="$IDP_SECRET" "$WORK/obo-idp" -addr "127.0.0.1:$IDP_PORT" -client-id "$OBO_CLIENT_ID" -client-secret-env OBO_IDP_CLIENT_SECRET \
	-audiences "$UP_AUD" -subject-token-type urn:ietf:params:oauth:token-type:id_token \
	-token-log "$WORK/issued.jsonl" 2>"$WORK/idp.err" &
PIDS+=($!)
wait_port "$IDP_PORT" "obo-idp"
"$WORK/obo-upstream" -addr "127.0.0.1:$UP_PORT" -jwks-url "$ISSUER/keys" -audience "$UP_AUD" 2>"$WORK/upstream.err" &
PIDS+=($!)

# The transparency-log stand-in: a Rekor v1 fake in its own process, so the
# real agenthof binary anchors against a log it reaches over HTTP. It writes
# its URL and signing key to files and appends one line per request to a log,
# which section 8 counts to prove nothing is sent unasked.
REKOR_LOG="$WORK/rekor-requests.log"
"$WORK/rekor-fake" -rekor-test-stub -url-file "$WORK/rekor.url" -pubkey-file "$WORK/rekor.pub" -request-log "$REKOR_LOG" 2>"$WORK/rekor.err" &
PIDS+=($!)
for i in $(seq 1 60); do
	[ -s "$WORK/rekor.url" ] && break
	[ "$i" = 60 ] && { cat "$WORK/rekor.err" >&2 || true; fail "the transparency-log stand-in never published its URL"; }
	sleep 0.2
done
REKOR_URL="$(cat "$WORK/rekor.url")"

# refbridge fronts the stdio tool over a Unix socket; the credential it
# materializes comes from the gateway per session, never from this script's
# environment.
cat >"$WORK/bridge.yaml" <<EOF
socket: $BRIDGE_DIR/tool.sock
command: ["$WORK/stdio-tool", "-credential-env", "DEMO_TOKEN"]
credential:
  env: DEMO_TOKEN
  materialization: env-at-spawn
env_passthrough: ["REFBRIDGE_E2E_MARKER"]
egress:
  allow: []
sessions:
  max: 4
  idle_timeout: 10m
  max_lifetime: 30m
EOF
REFBRIDGE_E2E_MARKER=1 "$WORK/refbridge" -config "$WORK/bridge.yaml" 2>"$WORK/bridge.err" &
PIDS+=($!)

# The exec runtime stand-in: its fake podman gives the command an environment
# of exactly the allowlist, so `env` prints the one marker and nothing else —
# the proof that it was refexec that ran it, and that it ran it clean.
cat >"$WORK/refexec.yaml" <<EOF
confiner: podman
socket: $EXEC_DIR/exec.sock
image: example.test/exec:1
workspace:
  store: acceptance-work
  path: /work
timeout: 30s
limits:
  memory: 256m
  cpus: "1"
  pids: 64
compartments:
  max: 2
env_allow: ["ACCEPTANCE_E2E_MARKER"]
EOF
ACCEPTANCE_E2E_MARKER=1 "$WORK/refexec-stub" -refexec-test-stub -config "$WORK/refexec.yaml" 2>"$WORK/refexec.err" &
PIDS+=($!)

# The sub-agent "image": the supervisor stand-in's fake podman execs this
# path with "-socket <sock> -workspace <dir>" appended. Each child is the
# same LangChain agent in its one-model-call mode, on the Python this script
# runs with.
cat >"$WORK/langchain-image" <<EOF
#!/usr/bin/env bash
exec "$PYTHON" "$ROOT/examples/langchain-agent/agent.py" --driver model --model fast "\$@"
EOF
chmod 0755 "$WORK/langchain-image"
cat >"$WORK/refspawn.yaml" <<EOF
confiner: podman
socket: $SUP_DIR/refspawn.sock
spawn_root: $SPAWN_ROOT
images:
  acceptance-sub: $WORK/langchain-image
timeout: 10m
ready_timeout: 60s
limits:
  memory: 256m
  cpus: "1"
  pids: 64
max_compartments: 2
refexec:
  command: [$WORK/refexec-stub, -refexec-test-stub]
  image: example.test/exec:1
  timeout: 30s
  limits:
    memory: 256m
    cpus: "1"
    pids: 64
  max_compartments: 2
  env_allow: []
EOF
REFSPAWN_TEST_VOLROOT="$VOLROOT" "$WORK/refspawn-stub" -refspawn-test-stub -config "$WORK/refspawn.yaml" 2>"$WORK/refspawn.err" &
PIDS+=($!)

# The host agent: the scripted driver, every door in a fixed order — or the
# driver a building script asked for.
# shellcheck disable=SC2086  # the extra flags are meant to be word-split
"$PYTHON" examples/langchain-agent/agent.py -socket "$SOCK_DIR/lc.sock" --model fast --driver "$ACCEPTANCE_DRIVER" \
	--exec-argv env --obo-tool whoami --bridge-tool echo \
	--spawn-role acceptance-worker --spawn-workflow acceptance-sub --spawns 2 $ACCEPTANCE_AGENT_ARGS 2>"$WORK/agent.err" &
PIDS+=($!)

wait_port "$UP_PORT" "obo-upstream"
[ -n "$ACCEPTANCE_PROVIDER_URL" ] || wait_port "$PROVIDER_PORT" "the provider stand-in"
wait_socket "$BRIDGE_DIR/tool.sock" "the bridge socket" "$WORK/bridge.err"
wait_socket "$EXEC_DIR/exec.sock" "the exec runtime socket" "$WORK/refexec.err"
wait_socket "$SUP_DIR/refspawn.sock" "the supervisor socket" "$WORK/refspawn.err"
wait_socket "$SOCK_DIR/lc.sock" "the agent socket" "$WORK/agent.err"

TOKEN="$(mint u-dana agenthof acceptance-users)"
# The ledger records the token's sub as the subject and its verified email.
BOUND_EMAIL=dana@example.com
[ -n "$TOKEN" ] || fail "the issuer minted no token"

# --- 2. A hermetic Agenthof config, written from scratch by the shared
# generator: every door in one agent, a sub-agent the supervisor launches,
# and two variants of the main agent for the recorded refusals. Only where
# things listen is this run's own.
AC_SOCK_DIR="$SOCK_DIR"
AC_PROVIDER_URL="$PROVIDER_URL"
AC_PROVIDER_MODEL="$ACCEPTANCE_PROVIDER_MODEL"
AC_UP_URL="http://127.0.0.1:$UP_PORT/"
AC_ISSUER="$ISSUER"
AC_UP_AUD="$UP_AUD"
AC_BRIDGE_URL="unix://$BRIDGE_DIR/tool.sock"
AC_EXEC_URL="unix://$EXEC_DIR/exec.sock"
AC_SUP_URL="unix://$SUP_DIR/refspawn.sock"
acceptance_config "$WORK/config"
# The root's integrity posture, beside the control log: the transparency log
# the stand-in plays, run anchoring on demand, and the log's key pinned in
# anchor.pub so every verdict below is independent of what the log serves.
cat >"$WORK/integrity.yaml" <<EOF
anchor: tlog
anchor_backend:
  url: $REKOR_URL
anchor_runs: on-demand
EOF
cp "$WORK/rekor.pub" "$WORK/anchor.pub"

# --- 3. Secrets, only now: everything that could inherit them is running.
# The provider key is never exported at all: it rides each agenthof command
# line (apply here, run below), so no helper process — not even this
# script's own python3 one-liners — ever has it in its environment. Even a key
# a caller supplied through ACCEPTANCE_PROVIDER_KEY left the environment at
# the top (unset as it was read), before the stand-ins started.
export OBO_CLIENT_SECRET="$IDP_SECRET"
export E2E_TOOL_TOKEN="$TOOL_SECRET"
export AGENTHOF_OIDC_ISSUER="$ISSUER"
export AGENTHOF_OIDC_CLIENT_ID=agenthof
export AGENTHOF_OIDC_SUBJECT_TOKEN_TYPE=urn:ietf:params:oauth:token-type:id_token

AGENTHOF_GATEWAY_KEY="$GATEWAY_KEY" "$WORK/agenthof" apply --config "$WORK/config" --control-log "$WORK/control.jsonl" --as ci --groups acceptance-users
echo "apply: the combined config is valid — ok"

run() { # $1 = workflow; sets OUT, RUNID, AUDIT. Identity is the verified
	# token, never --as: an on-behalf-of workflow under --as is refused
	# before the engine, and the children inherit the token's invoker.
	OUT="$(AGENTHOF_GATEWAY_KEY="$GATEWAY_KEY" "$WORK/agenthof" run acceptance-operator "$1" --input "drive-$NONCE" --token "$TOKEN" \
		--config "$WORK/config" --control-log "$WORK/control.jsonl" --log-dir "$WORK/logs" --artifact-dir "$WORK/artifacts" \
		--log-level debug 2>>"$WORK/agenthof.err" || true)"
	OUTS+=("$OUT")
	echo "$OUT"
	RUNID="$(echo "$OUT" | sed -E -n 's/^run (r-[a-f0-9]+) (finished|refused).*/\1/p')"
	[ -n "$RUNID" ] || fail "no run id in the output of $1"
	AUDIT="$(out_of "$WORK/agenthof" audit "$RUNID" --log-dir "$WORK/logs" --control-log "$WORK/control.jsonl")"
	OUTS+=("$AUDIT")
	echo "$AUDIT"
	grep -q "ledger integrity: verified" <<<"$AUDIT" || fail "$1: ledger not verified"
	grep -q "ledger completeness: complete (" <<<"$AUDIT" || fail "$1: ledger does not account for itself"
}
ledger() { echo "$WORK/logs/$1.jsonl"; }
parent_artifact() { # $1 = run id: the full step artifact body
	local sha
	sha="$(field "$(ledger "$1")" step_succeeded artifact_sha | tail -1)"
	[ -n "$sha" ] || fail "run $1 has no step_succeeded artifact"
	[ -s "$WORK/artifacts/$sha" ] || fail "run $1 names artifact $sha, but the store holds no such body"
	cat "$WORK/artifacts/$sha"
}
provisioned_count() { out_of grep -c "set provisioned" "$WORK/refspawn.err"; }
torn_down_count() { out_of grep -c "set torn down" "$WORK/refspawn.err"; }

# A building script that sourced this file with ACCEPTANCE_HARNESS_ONLY set
# wants the harness up and the helpers defined, and runs its own sections 4-7.
if [ -n "$ACCEPTANCE_HARNESS_ONLY" ]; then
	# shellcheck disable=SC2317  # the fail is reachable: `return` errors when the file is run, not sourced
	return 0 2>/dev/null || fail "ACCEPTANCE_HARNESS_ONLY is for a script that sources this file, not for running it"
fi

# --- 4. The combined run: every door, one step, one human.
run acceptance
grep -q "finished: succeeded" <<<"$OUT" || { cat "$WORK/agent.err"; fail "the combined run did not succeed"; }
PARENT="$RUNID"
L="$(ledger "$PARENT")"
grep -q "invoked by dana@example.com (oidc, issuer $ISSUER)" <<<"$AUDIT" || fail "the run is not attributed to the verified human"
bound "$L" "$PARENT" u-dana
accounted "$L"
[ "$(count "$L" step_succeeded)" = 1 ] || fail "expected exactly one succeeded step"
ART="$(parent_artifact "$PARENT")"
echo "$ART"
# One line per leg: model, exec, two tools, two spawns — and nothing an
# upstream's text could have added.
[ "$(grep -c '' <<<"$ART")" = 6 ] || fail "the artifact is not exactly six lines (model, exec, two tool calls, two spawns)"

# 4a. The model door: one model_call, the provider's nonce'd reply in the
#     artifact — and what reached the provider: three calls so far (the
#     parent's and each child's), each with the HOST key injected (never the
#     run token), the logical model, the chat-completions route, and no
#     X-Agenthof-* header. Checked here, before the refused runs add calls.
[ "$(count "$L" model_call succeeded)" = 1 ] || fail "expected exactly one succeeded model_call on the parent"
[ "$(count "$L" model_call)" = 1 ] || fail "the parent recorded a model_call that did not succeed"
grep -qF "model fast — 3 prompt / 5 completion tokens" <<<"$AUDIT" || fail "audit did not render the model_call"
grep -qxF "model: governed:$NONCE" <<<"$ART" || fail "the artifact does not carry the provider's reply"
python3 - "$WORK/provider.jsonl" "$GATEWAY_KEY" <<'PY' || fail "the provider did not see exactly three governed calls with the host key injected"
import json, sys
lines = [json.loads(l) for l in open(sys.argv[1], encoding="utf-8") if l.strip()]
assert len(lines) == 3, "expected three provider calls (parent + two children), saw %d" % len(lines)
for r in lines:
    assert r["path"] == "/v1/chat/completions", r["path"]
    assert r["authorization"] == "Bearer " + sys.argv[2], "the provider did not see the host key"
    assert r["model"] == "fast", r["model"]
    assert not [h for h in r["headers"] if h.startswith("x-agenthof")], r["headers"]
print("provider saw: 3 calls, host key injected, model fast, /v1/chat/completions, no X-Agenthof-* headers")
PY

# 4b. The exec door, first-hand: mode runtime, refexec's attestation names
#     env, and the output is exactly the allowlisted variable — nothing of
#     this script's environment reached the compartment.
[ "$(count "$L" exec succeeded)" = 1 ] || fail "expected exactly one succeeded exec"
[ "$(count "$L" exec)" = 1 ] || fail "the parent recorded an exec that did not succeed"
[ "$(field "$L" exec mode succeeded)" = runtime ] || fail "the exec is not mode runtime"
EXEC_ATT="$(field "$L" exec runtime_attestation succeeded)"
case "$EXEC_ATT" in *'"runtime": "refexec"'*) ;; *) fail "no refexec attestation on the exec" ;; esac
case "$EXEC_ATT" in *'"command": ["env"]'*) ;; *) fail "the attestation does not name env" ;; esac
grep -Eq "exec env — exit 0 \(runtime\) \[runtime-attested: refexec env pid [0-9]+ spawn 1; confiner: podman[^]]*\]" <<<"$AUDIT" || fail "audit did not render the first-hand exec"
grep -qxF "exec: ACCEPTANCE_E2E_MARKER=1 TMPDIR=/tmp" <<<"$ART" || fail "the exec output is not exactly the allowlisted variable (the compartment's environment was not the allowlist)"
EXEC_LINE="$(out_of grep '"type":"exec"' "$L")"
[ -n "$EXEC_LINE" ] || fail "no exec line in the parent's ledger, so the absence check below would prove nothing"
case "$EXEC_LINE" in *ACCEPTANCE_E2E_MARKER=1*) fail "the exec output body reached the exec event" ;; esac

# 4c. The tool door, on behalf of the human: the upstream answered with her
#     sub, which is in the artifact and (by design) in the tool_call preview;
#     the issuer's log shows the exchange for her, audienced to the upstream.
[ "$(tool_field "$L" whoami status)" = succeeded ] || fail "whoami did not succeed"
[ "$(tool_field "$L" whoami auth_mode)" = token_exchange ] || fail "whoami is not auth_mode token_exchange"
grep -Eq "tool whoami — args [0-9a-f]{8} \(token_exchange\)" <<<"$AUDIT" || fail "audit did not render the token_exchange call"
grep -qxF "tool whoami: acting as: u-dana" <<<"$ART" || fail "the upstream did not see the human's sub"
[ -s "$WORK/issued.jsonl" ] || fail "the issuer logged no exchanged token"
grep -q '"sub":"u-dana"' "$WORK/issued.jsonl" || fail "the issuer exchanged for nobody in particular"
grep -q "\"aud\":\"$UP_AUD\"" "$WORK/issued.jsonl" || fail "the issuer exchanged for no token audienced to the upstream"

# 4d. The tool door, bridged: refbridge's first-hand attestation on the call.
[ "$(tool_field "$L" echo status)" = succeeded ] || fail "echo did not succeed"
[ "$(tool_field "$L" echo auth_mode)" = static_env ] || fail "echo is not auth_mode static_env"
ECHO_ATT="$(tool_field "$L" echo runtime_attestation)"
case "$ECHO_ATT" in *'"runtime": "refbridge"'*) ;; *) fail "no refbridge attestation on the bridged call" ;; esac
grep -Eq "tool echo — args [0-9a-f]{8} \(static_env\) \[runtime-attested: refbridge $(ere_escape "$WORK/stdio-tool") -credential-env DEMO_TOKEN pid [0-9]+ spawn 1\]" <<<"$AUDIT" || fail "audit did not render the bridged call's attestation"
grep -qxF "tool echo: drive-$NONCE" <<<"$ART" || fail "the bridged tool did not echo the step input"
[ "$(count "$L" tool_call)" = 2 ] || fail "expected exactly two tool_call events (one per resource)"

# 4e. The spawn door: two succeeded spawns, two children, each a governed
#     run of its own under the same human, each with its own model_call,
#     each in a compartment the supervisor provisioned, overlapping in time.
[ "$(count "$L" spawn succeeded)" = 2 ] || fail "expected exactly two succeeded spawns"
[ "$(count "$L" spawn)" = 2 ] || fail "the parent recorded a spawn that did not succeed"
CHILDREN="$(field "$L" spawn child_run_id succeeded)"
[ "$(echo "$CHILDREN" | sort -u | wc -l | tr -d ' ')" = 2 ] || fail "the two spawn events do not name two distinct children"
for c in $CHILDREN; do
	CL="$(ledger "$c")"
	[ -f "$CL" ] || fail "child $c has no ledger of its own"
	bound "$CL" "$c" u-dana "$PARENT"
	accounted "$CL"
	[ "$(field "$CL" workflow_finished status)" = succeeded ] || fail "child $c did not finish succeeded"
	[ "$(count "$CL" model_call succeeded)" = 1 ] || fail "child $c did not make exactly one governed model call"
	CSHA="$(field "$CL" step_succeeded artifact_sha)"
	[ "$(cat "$WORK/artifacts/$CSHA")" = "governed:$NONCE" ] || fail "child $c's artifact is not the provider's reply"
	grep -qxF "spawn: succeeded $c governed:$NONCE" <<<"$ART" || fail "child $c's preview did not reach the parent's artifact"
	grep -q "spawn acceptance-worker/acceptance-sub → run $c succeeded (depth 1) — artifact ${CSHA:0:8}" <<<"$AUDIT" || fail "audit did not render the spawn of $c"
	grep -q "compartment started.*child=$c.*compartment=agenthof-spawn-$c-acceptance-sub" "$WORK/refspawn.err" || fail "child $c's agent did not run in a compartment the supervisor provisioned"
	CA="$(out_of "$WORK/agenthof" audit "$c" --log-dir "$WORK/logs" --control-log "$WORK/control.jsonl")"
	OUTS+=("$CA")
	grep -q "ledger integrity: verified" <<<"$CA" || fail "child $c's ledger does not verify"
	grep -q "ledger completeness: complete (" <<<"$CA" || fail "child $c's ledger does not account for itself"
	grep -q "invoked by dana@example.com (oidc, issuer $ISSUER)" <<<"$CA" || fail "child $c is not attributed to the verified human"
	grep -qF "model fast — 3 prompt / 5 completion tokens" <<<"$CA" || fail "child $c's audit shows no model_call"
done
# Informational only: the ledgers' time spans. Event times are the engine's
# clock and a child's first event can follow its start by a while, so this
# is a hint, not the parallelism proof (that is the supervisor's order below).
# shellcheck disable=SC2086  # run ids are hex and space-free: word-splitting them into two argv slots is the point
if python3 - "$WORK/logs" $CHILDREN <<'PY'; then
import json, sys
from datetime import datetime
logs, a, b = sys.argv[1:4]
def parse(ts):
    base, _, frac = ts.rstrip("Z").partition(".")
    t = datetime.strptime(base, "%Y-%m-%dT%H:%M:%S")
    return t.replace(microsecond=int((frac + "000000")[:6]))
def span(run):
    ts = [parse(json.loads(l)["time"]) for l in open(f"{logs}/{run}.jsonl") if l.strip()]
    return min(ts), max(ts)
(a0, a1), (b0, b1) = span(a), span(b)
sys.exit(0 if a0 < b1 and b0 < a1 else 1)
PY
	echo "ledger spans: the two children's events overlap in time (informational)"
else
	echo "ledger spans: the two children's events do not overlap in time (informational; the supervisor's order below decides)"
fi
# The supervisor took every set back once the children were over.
for i in $(seq 1 60); do
	[ "$(provisioned_count)" = 2 ] && [ "$(torn_down_count)" = 2 ] && [ -z "$(ls -A "$SPAWN_ROOT")" ] && break
	[ "$i" = 60 ] && fail "the supervisor provisioned $(provisioned_count) sets and tore down $(torn_down_count); something is still there"
	sleep 0.25
done
# Parallel, by the gateway's own serialized order. The parent agent fires both
# spawn requests from a thread pool; the gateway logs "spawn started" before it
# calls the spawner and "spawn finished" before it answers — one process,
# serialized by slog. If the children truly overlapped, BOTH of the parent's
# "spawn started" lines precede the FIRST "spawn finished"; run one after the
# other, a finish falls between the two starts. (The supervisor's own
# compartment-start vs teardown timestamps are NOT a sound discriminator here:
# a sequential second start routinely races the first set's ~20 ms teardown and
# wins. Match the message text + the raw parent run-id so this holds for
# --log-format text or json.)
[ -f "$WORK/agenthof.err" ] || fail "no agenthof.err, so the parallel order could not be checked"
par_rc=0
awk -v parent="$PARENT" '
	index($0, "spawn started")  && index($0, parent) { started++; if (started == 2) second_start = NR }
	index($0, "spawn finished") && index($0, parent) && !first_finish { first_finish = NR }
	END {
		if (started < 2)   exit 2
		if (!first_finish) exit 3
		exit (second_start < first_finish ? 0 : 1)
	}
' "$WORK/agenthof.err" || par_rc=$?
case "$par_rc" in
	0) echo "parallel: both of the parent's spawn requests were in flight before either child returned (agenthof.err) — ok" ;;
	2) fail "the gateway logged fewer than two 'spawn started' lines for the parent run; the parallel order could not be proven" ;;
	3) fail "the gateway logged no 'spawn finished' line for the parent run; the parallel order could not be proven" ;;
	*) fail "a child's spawn finished before the second spawn started: the children ran one after another, not in parallel" ;;
esac
# The model_call event carries the logical model and token counts, never the
# reply body (the step_succeeded event's artifact preview does carry the
# artifact's first line, by design — that is the step's output, not the door's).
MODEL_LINE="$(out_of grep '"type":"model_call"' "$L")"
[ -n "$MODEL_LINE" ] || fail "no model_call line to check, so the absence below would prove nothing"
case "$MODEL_LINE" in *"governed:$NONCE"*) fail "the model reply body reached the model_call event" ;; esac

# 4f. The tree, merged: investigate shows the parent and both children under it.
TREE="$("$WORK/agenthof" investigate --run "$PARENT" --log-dir "$WORK/logs" --control-log "$WORK/control.jsonl")"
OUTS+=("$TREE")
echo "$TREE"
grep -q "^[0-9].* run workflow_started — dana@example.com" <<<"$TREE" || fail "investigate --run does not show the parent"
[ "$(out_of grep -c "^  [0-9].* run workflow_started — dana@example.com .*parent=$PARENT" <<<"$TREE")" = 2 ] || fail "investigate --run does not show both children under the parent"
echo "combined run: model, first-hand exec, on-behalf-of tool, bridged tool, two parallel children — one timeline, one human — ok"

# --- 5. The recorded refusals, each on a run of its own so the combined
# run above stays a pure positive. The driver is the same; the config is
# what says no.

# 5a. Off-allowlist exec: the driver asks for env, this agent's allowlist
#     says true. Refused before the runtime is asked, recorded, and the
#     driver stops there with its fixed reason — no tool call, no spawn.
BEFORE_EXEC="$(out_of grep -c 'compartment started' "$WORK/refexec.err")"
[ "$BEFORE_EXEC" -ge 1 ] || fail "the exec runtime logged no compartment for the combined run, so the count below would prove nothing"
run acceptance-noexec
grep -q "finished: failed" <<<"$OUT" || fail "an off-allowlist exec must fail the step"
NOEXEC="$RUNID"
LN="$(ledger "$NOEXEC")"
bound "$LN" "$NOEXEC" u-dana
[ "$(count "$LN" model_call succeeded)" = 1 ] || fail "the model leg before the refusal was not recorded"
[ "$(count "$LN" exec refused)" = 1 ] || fail "expected exactly one refused exec"
[ "$(count "$LN" exec)" = 1 ] || fail "the refused run recorded an exec that was not the refusal"
[ "$(field "$LN" exec reason refused)" = "command is not on the exec allowlist" ] || fail "the exec refusal is not the allowlist reason"
grep -qF "exec env refused — command is not on the exec allowlist" <<<"$AUDIT" || fail "audit did not render the exec refusal"
grep -qE '^refused: [0-9]+ refusals? in this run$' <<<"$AUDIT" || fail "audit did not headline the exec refusal"
grep -qF "step drive (agent acceptance-noexec) failed — exec call failed" <<<"$AUDIT" || fail "the agent did not report the exec leg's fixed reason"
[ "$(count "$LN" tool_call)" = 0 ] || fail "the driver went on to the tool door after a refused exec"
[ "$(count "$LN" spawn)" = 0 ] || fail "the driver went on to the spawn door after a refused exec"
[ "$(out_of grep -c 'compartment started' "$WORK/refexec.err")" = "$BEFORE_EXEC" ] || fail "the runtime was asked to run an off-allowlist command"
echo "off-allowlist exec: refused, recorded, nothing ran, the step failed with the fixed reason — ok"

# 5b. may_spawn-denied children: the four other legs run and are recorded,
#     both spawns are refused by the door, no child starts, nothing is
#     provisioned, and the step fails with the spawn leg's fixed reason.
BEFORE="$(provisioned_count)"
[ "$BEFORE" -ge 1 ] || fail "the supervisor logged no provisioned set for the combined run, so the count below would prove nothing"
run acceptance-nospawn
grep -q "finished: failed" <<<"$OUT" || fail "a may_spawn-denied spawn must fail the step"
NOSPAWN="$RUNID"
LS="$(ledger "$NOSPAWN")"
bound "$LS" "$NOSPAWN" u-dana
[ "$(count "$LS" model_call succeeded)" = 1 ] || fail "the model leg was not recorded on the no-spawn run"
[ "$(count "$LS" exec succeeded)" = 1 ] || fail "the exec leg was not recorded on the no-spawn run"
[ "$(count "$LS" tool_call succeeded)" = 2 ] || fail "the two tool legs were not recorded on the no-spawn run"
[ "$(count "$LS" spawn refused)" = 2 ] || fail "expected exactly two refused spawns"
[ "$(count "$LS" spawn succeeded)" = 0 ] || fail "a child ran although nothing is on may_spawn"
[ "$(field "$LS" spawn reason refused | sort -u)" = "spawn target is not on the agent's may_spawn list" ] || fail "the spawn refusals are not the may_spawn reason"
[ -z "$(field "$LS" spawn child_run_id refused)" ] || fail "a may_spawn refusal must start no child"
[ "$(provisioned_count)" = "$BEFORE" ] || fail "a may_spawn refusal provisioned a set"
[ "$(out_of grep -cF "spawn acceptance-worker/acceptance-sub → no child run refused (depth 1) — spawn target is not on the agent's may_spawn list" <<<"$AUDIT")" = 2 ] || fail "audit did not render both spawn refusals"
grep -qF "step drive (agent acceptance-nospawn) failed — spawn call failed" <<<"$AUDIT" || fail "the agent did not report the spawn leg's fixed reason"
echo "may_spawn-denied spawns: both refused and recorded, no child, nothing provisioned, the step failed with the fixed reason — ok"

# --- 6. Verify is per run: the parent, each child, and each refused run,
# every one on its own. There is no tree-wide verify, and this proves none
# was assumed. (verify_run is in scripts/acceptance-lib.sh.)
verify_run "$PARENT" "the combined run"
for c in $CHILDREN; do verify_run "$c" "a child run"; done
verify_run "$NOEXEC" "the off-allowlist run"
verify_run "$NOSPAWN" "the no-spawn run"
echo "verify: parent, both children, and both refused runs each verify on their own — ok"

# --- 7. Nothing secret reached anywhere it must not. An absence proves
# something only where the places searched are populated and the same
# search finds what IS there, so positive controls run first through the
# identical grep.
[ "$(find "$WORK/logs" -name '*.jsonl' | wc -l | tr -d ' ')" -ge 5 ] || fail "fewer ledgers than runs (parent, two children, two refusals), so the leak checks would search an incomplete tree"
[ -n "$(ls -A "$WORK/artifacts")" ] || fail "the artifact store is empty, so the leak checks would search nothing there"
[ -s "$WORK/agenthof.err" ] || fail "the operational log is empty, so the leak checks would search nothing"
grep -q "level=DEBUG" "$WORK/agenthof.err" || fail "the operational log carries no debug records"
[ -s "$WORK/control.jsonl" ] || fail "the control log is empty"
for f in provider idp upstream bridge refexec refspawn agent; do
	[ -f "$WORK/$f.err" ] || fail "$WORK/$f.err is missing, so the leak checks would skip that process"
done
grep -rqF "drive-$NONCE" "$WORK/logs" "$WORK/artifacts" || fail "the positive control (the step input, echoed into a tool_call preview and the artifact) is missing, so the identical search for a secret would prove nothing"
grep -qF "listening" "$WORK/agent.err" || fail "the agent's log is empty, so the search across process logs would prove nothing there"
# Written to a file, not piped: once the captured output outgrows the pipe
# buffer, a grep -q that matches early would SIGPIPE the writer and fail the
# pipeline under pipefail — reporting "no match" exactly when there is one.
printf '%s\n' "${OUTS[@]}" >"$WORK/outs.txt"
grep -qF "spawn acceptance-worker/acceptance-sub" "$WORK/outs.txt" || fail "no captured output names a spawn, so the search below would prove nothing"
no_leak "$TOKEN" "the subject token"
no_leak "$(jwt_payload "$TOKEN")" "the subject token's payload"
no_leak "${TOKEN##*.}" "the subject token's signature"
no_leak "$IDP_SECRET" "the broker's client secret"
no_leak "$TOOL_SECRET" "the bridged tool's credential"
no_leak "$GATEWAY_KEY" "the provider key"
# Tokens are base64url: no whitespace, so word-splitting the output is safe,
# and a plain for loop (not a piped while) runs no_leak in THIS shell, where
# its fail exits the script.
EXCHANGED=0
for exchanged in $(python3 -c 'import json, sys; [print(json.loads(l)["token"]) for l in open(sys.argv[1]) if l.strip()]' "$WORK/issued.jsonl"); do
	no_leak "$exchanged" "an exchanged token"
	no_leak "$(jwt_payload "$exchanged")" "an exchanged token's payload"
	no_leak "${exchanged##*.}" "an exchanged token's signature"
	EXCHANGED=$((EXCHANGED + 1))
done
[ "$EXCHANGED" -ge 1 ] || fail "the issuer's token log named no exchanged token, so the absence check above proved nothing"
echo "no leak: subject token, $EXCHANGED exchanged token(s) (each also by its payload and signature), client secret, tool credential, provider key — in no ledger, artifact, log, or output — ok"

# --- 8. Anchoring a run, on demand. The posture (section 2) allows it and the
# log's key is pinned, but nothing above sent the log a single request: a run
# is never submitted unasked. Then the invoker anchors the parent by hand, the
# sweep files every other run, each run verifies independently under the
# pinned key, and prune takes a run's proof away with its ledger.
req_count() { wc -l <"$REKOR_LOG" | tr -d ' '; }
[ -f "$REKOR_LOG" ] || fail "the stand-in's request log is missing, so the zero below would prove nothing"
[ "$(req_count)" = 0 ] || fail "the transparency log saw $(req_count) request(s) before anything was anchored: $(cat "$REKOR_LOG")"
RUNS="$(find "$WORK/logs" -name '*.jsonl' | wc -l | tr -d ' ')"
[ "$RUNS" -ge 5 ] || fail "only $RUNS run ledger(s); the sweep below needs the parent, two children and two refused runs"
[ -z "$(find "$WORK/logs" -name '*.anchor')" ] || fail "a proof exists although nothing was anchored"
[ "$(anchor_state "$PARENT")" = "ledger anchor: not anchored" ] || fail "the parent reads as anchored before anything anchored it"
ANCHOR_ARGS=(--as ci --groups acceptance-users --log-dir "$WORK/logs" --control-log "$WORK/control.jsonl")

# 8a. By hand: the parent only.
A="$(out_of "$WORK/agenthof" audit anchor --run "$PARENT" "${ANCHOR_ARGS[@]}")"
OUTS+=("$A")
echo "$A"
grep -q "^anchored run $PARENT: events=[0-9]* sha256=[0-9a-f]\{64\}$" <<<"$A" || fail "audit anchor --run did not report the anchored parent"
[ -f "$WORK/logs/$PARENT.anchor" ] || fail "no proof was written beside the parent's ledger"
AFTER_PARENT="$(req_count)"
[ "$AFTER_PARENT" = 1 ] || fail "anchoring the parent sent $AFTER_PARENT request(s); with the log's key pinned it is one (the submit, no key fetch)"
for c in $CHILDREN "$NOEXEC" "$NOSPAWN"; do
	[ ! -e "$WORK/logs/$c.anchor" ] || fail "run $c was anchored by anchoring the parent"
done
LAST="$(tail -n 1 "$WORK/control.jsonl")"
case "$LAST" in *"\"run_id\":\"$PARENT\""*) ;; *) fail "the control ledger's last record does not name the parent run" ;; esac
case "$LAST" in *'"proof"'*) fail "the control ledger's record carries the proof; it belongs beside the run" ;; esac
case "$(anchor_state "$PARENT")" in "ledger anchor: independently verified ("*) ;; *) fail "the parent is not independently verified: $(anchor_state "$PARENT")" ;; esac
echo "anchor: the parent run, by hand — proof beside its ledger, a run-scoped record with no proof on the chain, one request — ok"

# 8b. By sweep: every run not yet anchored (both children and both refused
# runs), the parent skipped. One filing per run, so the log's request count
# grows by exactly N.
N=$((RUNS - 1))
BEFORE_SWEEP="$(req_count)"
S="$(out_of "$WORK/agenthof" audit anchor --pending "${ANCHOR_ARGS[@]}")"
OUTS+=("$S")
echo "$S"
grep -qxF "pending: $N anchored, 0 skipped (not anchorable), 0 remaining" <<<"$S" || fail "the sweep did not anchor exactly the $N other runs"
[ "$(($(req_count) - BEFORE_SWEEP))" = "$N" ] || fail "the sweep sent $(($(req_count) - BEFORE_SWEEP)) request(s); $N run(s), one each, should send $N"
[ "$(find "$WORK/logs" -name '*.anchor' | wc -l | tr -d ' ')" = "$RUNS" ] || fail "not every run has a proof beside it"

# 8c. Every run verifies on its own, independently, under the pinned key.
for r in "$PARENT" $CHILDREN "$NOEXEC" "$NOSPAWN"; do
	case "$(anchor_state "$r")" in "ledger anchor: independently verified ("*) ;; *) fail "run $r is not independently verified: $(anchor_state "$r")" ;; esac
done

# 8d. Prune takes a run's ledger and its proof together. (Retention takes a
# positive duration; 1ns makes every run old enough.) The anchoring lock is
# not a proof and may remain.
P="$(out_of "$WORK/agenthof" runs prune --older-than 1ns --log-dir "$WORK/logs" --artifact-dir "$WORK/artifacts" --control-log "$WORK/control.jsonl" --as ci --groups acceptance-users)"
OUTS+=("$P")
echo "$P"
grep -q "^pruned $RUNS run(s) " <<<"$P" || fail "prune did not report all $RUNS runs"
[ -z "$(find "$WORK/logs" \( -name '*.jsonl' -o -name '*.anchor' \))" ] || fail "prune left a ledger or a proof behind: $(find "$WORK/logs" \( -name '*.jsonl' -o -name '*.anchor' \))"
echo "anchor: parent on demand, the rest by the sweep, all independently verified, pruned together — ok"
echo "e2e-acceptance-local: PASS"
