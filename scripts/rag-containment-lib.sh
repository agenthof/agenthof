#!/usr/bin/env bash
# rag-containment-lib.sh — the fail-closed notes-dir containment check for the
# local round trip's --rag path (Seatbelt tier). Sourced by local-round-trip.sh.
#
# Seatbelt's baseline allows host-wide reads, so a notes directory served to the
# agents over the drive door is readable OFF THE DISK by every compartment unless
# it is listed in refspawn's deny_read. This is a SCRIPTED CONVENTION, not
# containment by construction: no single component knows both the notes path and
# refspawn's deny list, so the check lives here. An operator who forgets to deny
# the notes dir must get an error, not a silent hole where a compartment reads the
# real notes with no grant and no tool_call. Hardening it (a start-wizard-owned
# check, or refspawn learning the notes path) is roadmap item R20.

# _rc_canon P: canonical real path (resolves symlinks and case), or empty + rc 1.
_rc_canon() { cd -P "$1" 2>/dev/null && pwd -P; }

# _rc_under A B: true when path A is equal to or under path B (both canonical).
_rc_under() {
	[ "$1" = "$2" ] && return 0
	case "$1/" in "$2"/*) return 0 ;; esac
	return 1
}

# rag_containment_check NOTES_DIR REFSPAWN_YAML
# Fails (rc 1, message on stderr) unless the notes dir is (i) equal to or under an
# entry of the rendered deny_read, AND (ii) path-disjoint in BOTH directions from
# store_root, spawn_root, and (when shared_host_scratch is true) /private/tmp.
# Every path is canonicalised with `cd -P && pwd -P` — a string prefix test can
# pass falsely because the kernel matches case-insensitively.
rag_containment_check() {
	local notes="$1" yaml="$2"
	local nreal
	nreal="$(_rc_canon "$notes")" || { echo "containment: notes dir '$notes' does not exist" >&2; return 1; }

	# (i) the notes dir is covered by a deny_read entry.
	local covered=0 e ereal
	while IFS= read -r e; do
		[ -n "$e" ] || continue
		ereal="$(_rc_canon "$e")" || continue
		if _rc_under "$nreal" "$ereal"; then covered=1; break; fi
	done < <(sed -n '/^deny_read:/,/^[^[:space:]-]/p' "$yaml" | sed -n 's/^[[:space:]]*-[[:space:]]*//p')
	if [ "$covered" != 1 ]; then
		echo "containment: the notes dir ($nreal) is under no refspawn deny_read entry; a Seatbelt compartment could read it off the disk with no grant and no tool_call. Add it to deny_read." >&2
		return 1
	fi

	# (ii) two-way-disjoint from the re-opened roots.
	local store spawn sreal preal
	store="$(sed -n 's/^store_root:[[:space:]]*//p' "$yaml" | head -1)"
	spawn="$(sed -n 's/^spawn_root:[[:space:]]*//p' "$yaml" | head -1)"
	sreal="$(_rc_canon "$store" || true)"
	preal="$(_rc_canon "$spawn" || true)"
	local disallow=()
	[ -n "$sreal" ] && disallow+=("$sreal")
	[ -n "$preal" ] && disallow+=("$preal")
	if grep -Eq '^shared_host_scratch:[[:space:]]*true([[:space:]]|$)' "$yaml"; then
		disallow+=("$(_rc_canon /private/tmp || echo /private/tmp)")
	fi
	local x
	for x in ${disallow[@]+"${disallow[@]}"}; do
		if _rc_under "$nreal" "$x" || _rc_under "$x" "$nreal"; then
			echo "containment: the notes dir ($nreal) is not path-disjoint from $x; a compartment re-opens that subtree read-write, so the notes must live outside store_root, spawn_root (and /private/tmp when shared_host_scratch is set)." >&2
			return 1
		fi
	done
	return 0
}
