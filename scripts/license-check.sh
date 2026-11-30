#!/usr/bin/env bash
# license-check: fail closed on any dependency license outside the permissive
# allow-list (Apache-2.0, MIT, BSD-2-Clause, BSD-3-Clause, ISC), protecting the
# Apache-2.0-forever guarantee. Builds the pinned go-licenses for the host, then
# runs its analysis with GOROOT pinned and GOOS=linux so a non-Linux developer
# reproduces the Linux CI verdict:
#   - building the tool itself under GOOS=linux would cross-compile it and fail
#     to exec off Linux, so only the analysis is GOOS=linux, not the build;
#   - an unpinned GOROOT under a `-trimpath` build makes go-licenses treat every
#     package as stdlib and pass vacuously, so GOROOT is pinned explicitly.
# A non-vacuity floor then refuses an analysis that saw no module at all. Vetted
# exceptions, if any, come from scripts/license-allowlist-exceptions.txt as
# --ignore prefixes. Requires go. Runs on macOS and Linux. Exit code is
# go-licenses': 0 = all clear.
set -euo pipefail

readonly GOLICENSES_VERSION=v1.6.0
readonly ALLOWED=Apache-2.0,MIT,BSD-2-Clause,BSD-3-Clause,ISC
readonly MAIN_MODULE=github.com/agenthof/agenthof

repo_root=$(cd "$(dirname "$0")/.." && pwd)
cd "$repo_root"

# Build the pinned tool for the HOST (no GOOS) into a temp dir, so GOOS=linux
# below governs only the dependency analysis, not the tool binary.
toolbin=$(mktemp -d)
trap 'rm -rf "$toolbin"' EXIT
GOBIN="$toolbin" go install "github.com/google/go-licenses@${GOLICENSES_VERSION}"

# Vetted exceptions -> --ignore <package-path-prefix> args (empty file -> none).
# Take the first whitespace-separated field of each non-comment line; the `||`
# guard also reads a final line that lacks a trailing newline.
ignore_args=()
exceptions_file=scripts/license-allowlist-exceptions.txt
if [[ -f $exceptions_file ]]; then
	while read -r first _ || [[ -n $first ]]; do
		[[ -z $first || $first == '#'* ]] && continue
		ignore_args+=(--ignore "$first")
	done <"$exceptions_file"
fi

goroot=$(go env GOROOT)
go mod download

# Non-vacuity floor: the analysis must see the main module. Catches a vacuous
# "analysed nothing, all clear" pass (a -trimpath / empty-GOROOT build that
# classifies every package as stdlib, or an over-broad --ignore entry).
if ! GOROOT="$goroot" GOOS=linux "$toolbin/go-licenses" report --include_tests \
	${ignore_args[@]+"${ignore_args[@]}"} ./... 2>/dev/null | grep -q "^${MAIN_MODULE},"; then
	echo "license-check: analysis saw no ${MAIN_MODULE} package — refusing a vacuous pass" >&2
	exit 1
fi

GOROOT="$goroot" GOOS=linux "$toolbin/go-licenses" check \
	--allowed_licenses="$ALLOWED" \
	--include_tests \
	${ignore_args[@]+"${ignore_args[@]}"} \
	./...
