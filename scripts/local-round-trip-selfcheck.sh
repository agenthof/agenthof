#!/usr/bin/env bash
# local-round-trip-selfcheck: hermetic checks of scripts/local-round-trip.sh's
# preflight. Needs no Docker, Ollama or hub checkout to pass. Asserts:
#   (a) a missing/invalid HUB_DIR exits nonzero with a remedy on stderr;
#   (b) shellcheck is clean on the runner (skipped with a notice if absent);
#   (c) a wrong Go toolchain exits nonzero naming go1.27.4.
# Run from anywhere.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RUNNER="$ROOT/scripts/local-round-trip.sh"
TMP="$(mktemp -d /tmp/lrt-selfcheck.XXXXXX)"
trap 'rm -rf "$TMP"' EXIT
fail() { echo "local-round-trip-selfcheck: FAIL — $*" >&2; exit 1; }

[ -x "$RUNNER" ] || fail "$RUNNER is missing or not executable"
[ -d "$ROOT/examples/local-round-trip" ] || fail "examples/local-round-trip templates are missing"

# (a) invalid HUB_DIR.
rc=0
HUB_DIR=/nonexistent "$RUNNER" --setup-only >"$TMP/a.out" 2>"$TMP/a.err" || rc=$?
[ "$rc" -ne 0 ] || fail "(a) a nonexistent HUB_DIR exited 0"
grep -q "set HUB_DIR to an agents hub checkout" "$TMP/a.err" || { cat "$TMP/a.err" >&2; fail "(a) no remedy on stderr"; }
rc=0
env -u HUB_DIR "$RUNNER" --setup-only >"$TMP/a2.out" 2>"$TMP/a2.err" || rc=$?
[ "$rc" -ne 0 ] || fail "(a) an unset HUB_DIR exited 0"
grep -q "set HUB_DIR to an agents hub checkout" "$TMP/a2.err" || fail "(a) unset HUB_DIR gave no remedy"
echo "ok (a): missing/invalid HUB_DIR refuses with a remedy"

# (b) shellcheck.
if command -v shellcheck >/dev/null 2>&1; then
	shellcheck -x "$RUNNER" "$ROOT/scripts/local-round-trip-selfcheck.sh" || fail "(b) shellcheck reported issues"
	echo "ok (b): shellcheck clean"
else
	echo "notice (b): shellcheck not installed; skipping the lint assertion"
fi

# (c) wrong toolchain: a fake go earlier on PATH reports a wrong GOVERSION.
mkdir -p "$TMP/bin" "$TMP/hub/scripts" "$TMP/hub/agents/generic-chat" "$TMP/hub/agents/router-chat"
cat >"$TMP/bin/go" <<'GO'
#!/bin/sh
# fake go: only `go env GOVERSION` is answered
[ "$1" = env ] && [ "$2" = GOVERSION ] && { echo go1.26.2; exit 0; }
exit 1
GO
chmod +x "$TMP/bin/go"
: >"$TMP/hub/scripts/build.sh"
: >"$TMP/hub/agents/generic-chat/card.json"
: >"$TMP/hub/agents/router-chat/card.json"
rc=0
PATH="$TMP/bin:$PATH" HUB_DIR="$TMP/hub" "$RUNNER" --setup-only >"$TMP/c.out" 2>"$TMP/c.err" || rc=$?
[ "$rc" -ne 0 ] || fail "(c) a wrong toolchain exited 0"
grep -q "go1.27.4" "$TMP/c.err" || { cat "$TMP/c.err" >&2; fail "(c) stderr does not name go1.27.4"; }
echo "ok (c): wrong toolchain refuses naming go1.27.4"
echo "local-round-trip-selfcheck: PASS"
