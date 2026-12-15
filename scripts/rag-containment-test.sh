#!/usr/bin/env bash
# rag-containment-test: hermetic unit test of rag_containment_check (the
# fail-closed notes-dir check for local-round-trip.sh --rag). No sandbox, no
# network, no model — just real directories and a rendered-shape refspawn.yaml.
# Asserts the three refusal cases the plan names and the one pass.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=scripts/rag-containment-lib.sh
. "$ROOT/scripts/rag-containment-lib.sh"

BASE="$(mktemp -d)"
trap 'rm -rf "$BASE"' EXIT
mk() { (umask 077 && mkdir -p "$BASE/$1"); }
yaml() { # yaml OUT STORE SPAWN DENY...: write a refspawn-shape file
	local out="$1" store="$2" spawn="$3"; shift 3
	{ echo "store_root: $store"; echo "spawn_root: $spawn"; echo "deny_read:"; for d in "$@"; do echo "  - $d"; done; } >"$out"
}
pass=0 fail=0
ok() { echo "ok: $1"; pass=$((pass + 1)); }
bad() { echo "FAIL: $1"; fail=$((fail + 1)); }

mk a/notes; mk a/ctl; mk b/stores; mk b/spawn
NOTES="$BASE/a/notes"; CTL="$BASE/a/ctl"; STORE="$BASE/b/stores"; SPAWN="$BASE/b/spawn"

# pass: notes under a deny entry, disjoint from store/spawn.
yaml "$BASE/y-pass" "$STORE" "$SPAWN" "$CTL" "$NOTES"
if rag_containment_check "$NOTES" "$BASE/y-pass" 2>/dev/null; then ok "a denied, disjoint notes dir is accepted"; else bad "the valid case was refused"; fi

# (a) notes under no deny entry → refuse.
yaml "$BASE/y-a" "$STORE" "$SPAWN" "$CTL"
if rag_containment_check "$NOTES" "$BASE/y-a" 2>/dev/null; then bad "(a) a notes dir under no deny entry was accepted"; else ok "(a) notes under no deny entry is refused"; fi

# (b) notes is an ANCESTOR of store_root → refuse. notes=$BASE/b, deny covers it.
yaml "$BASE/y-b" "$STORE" "$SPAWN" "$BASE/b"
if rag_containment_check "$BASE/b" "$BASE/y-b" 2>/dev/null; then bad "(b) a notes dir that is an ancestor of store_root was accepted"; else ok "(b) notes ancestor of store_root is refused"; fi

# (c) notes is UNDER spawn_root → refuse.
mk b/spawn/notes
yaml "$BASE/y-c" "$STORE" "$SPAWN" "$BASE/b/spawn/notes"
if rag_containment_check "$BASE/b/spawn/notes" "$BASE/y-c" 2>/dev/null; then bad "(c) a notes dir under spawn_root was accepted"; else ok "(c) notes under spawn_root is refused"; fi

# shared_host_scratch: notes under /private/tmp is refused only when the knob is set.
STMP="$(cd -P "$(mktemp -d /tmp/rct.XXXXXX)" && pwd -P)"
mk_stmp() { :; }
yaml "$BASE/y-s" "$STORE" "$SPAWN" "$STMP"
echo "shared_host_scratch: true" >>"$BASE/y-s"
if rag_containment_check "$STMP" "$BASE/y-s" 2>/dev/null; then bad "(s) a notes dir under /private/tmp accepted despite shared_host_scratch"; else ok "(s) notes under /private/tmp refused under shared_host_scratch"; fi
rm -rf "$STMP"

echo "rag-containment-test: $pass ok, $fail failed"
[ "$fail" = 0 ] || exit 1
