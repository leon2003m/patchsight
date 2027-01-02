#!/bin/sh
# Deadcode gate: functions unreachable from the production entry points (cmd/...) must match the
# committed baseline ci/deadcode.baseline. A NEW unreachable function fails the gate. A baseline
# entry that is gone (deleted or now used) prints a hint: tighten the baseline.
# Line numbers are dropped, so unrelated edits do not change the entries.
# Update the baseline: sh scripts/deadcode-check.sh --update
set -eu
root=$(git rev-parse --show-toplevel)
cd "$root"
bin=${DEADCODE:-$(go env GOPATH)/bin/deadcode}
base=ci/deadcode.baseline
[ -x "$bin" ] || { echo "deadcode missing: make sec-tools"; exit 1; }
cur=$(mktemp)
trap 'rm -f "$cur"' EXIT INT TERM
"$bin" ./cmd/... | sed -E 's/^([^:]+):[0-9]+:[0-9]+: unreachable func: /\1: /' | sort -u >"$cur"
if [ "${1:-}" = "--update" ]; then
	cp "$cur" "$base"
	echo "baseline updated: $(wc -l <"$base") entries"
	exit 0
fi
new=$(comm -13 "$base" "$cur")
gone=$(comm -23 "$base" "$cur")
if [ -n "$gone" ]; then
	echo "deadcode: baseline entries no longer unreachable (run: sh scripts/deadcode-check.sh --update):"
	echo "$gone" | sed 's/^/  /'
fi
if [ -n "$new" ]; then
	echo "deadcode: NEW unreachable functions (delete them, or use them from cmd/...):" >&2
	echo "$new" | sed 's/^/  /' >&2
	exit 1
fi
echo "deadcode: ok ($(wc -l <"$cur") known unreachable, none new)"
