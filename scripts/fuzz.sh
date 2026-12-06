#!/usr/bin/env bash
# fuzz: run one Go fuzz target actively for a bounded time.
#   usage: scripts/fuzz.sh <pkg-path> <FuzzName> [fuzztime]
# <pkg-path> is relative to the repo root (for example internal/ledger);
# fuzztime defaults to 30s. The seed corpus already runs under plain
# `go test`; this script adds the coverage-guided search. A crashing input is
# written under <pkg-path>/testdata/fuzz/<FuzzName>/ by the go tool. Requires
# go on PATH. Runs on macOS and Linux. Exit code is `go test`'s.
set -euo pipefail

if [[ $# -lt 2 || $# -gt 3 ]]; then
	echo "usage: scripts/fuzz.sh <pkg-path> <FuzzName> [fuzztime]" >&2
	exit 2
fi

repo_root=$(cd "$(dirname "$0")/.." && pwd)
cd "$repo_root"

export GOTOOLCHAIN=local
go test -run='^$' -fuzz="^$2\$" -fuzztime="${3:-30s}" ./"$1"
