#!/bin/sh
# Splits the top-level tests of one Go package into N shards for parallel CI jobs.
#
#   sh ci/shard-tests.sh INDEX N PKG    print the go test -run regex for shard INDEX (1..N)
#   sh ci/shard-tests.sh -c N PKG       check: every test is in exactly one shard
#
# Names come from `go test -list` (sorted). The shards are balanced by the measured weights in
# ci/store-test-weights (PW_TEST_WEIGHTS): heaviest test first, each into the lightest shard so far.
# A test that is not listed counts 2. Set PW_TEST_LIST to a file with one test name per line to skip
# the go call (offline checks).
set -eu

weights=${PW_TEST_WEIGHTS:-$(dirname "$0")/store-test-weights}

names() { # sorted top-level test names of $1
	if [ -n "${PW_TEST_LIST:-}" ]; then cat "$PW_TEST_LIST"; else go test -list '.*' "$1"; fi |
		grep -E '^(Test|Fuzz|Example)[^[:space:]/]*$' | LC_ALL=C sort -u
}

shard() { # shard INDEX N: the names of one shard, one per line
	awk -v wf="$weights" '
		BEGIN { while ((getline line < wf) > 0) { split(line, a, " "); if (line !~ /^#/) w[a[1]] = a[2] } }
		{ print (($1 in w) ? w[$1] : 2), $1 }' |
		LC_ALL=C sort -k1,1nr -k2,2 |
		awk -v i="$1" -v n="$2" '
		{ best = 1; for (s = 2; s <= n; s++) if (load[s] + 0 < load[best] + 0) best = s
		  load[best] += $1; if (best == i) print $2 }'
}

regex() { # names on stdin -> ^(A|B|C)$
	paste -sd'|' - | sed 's/^/^(/; s/$/)$/'
}

if [ "${1:-}" = "-c" ]; then
	[ $# -eq 3 ] || { echo "usage: $0 -c N PKG" >&2; exit 2; }
	n=$2
	all=$(names "$3")
	total=$(printf '%s\n' "$all" | grep -c .)
	[ "$total" -gt 0 ] || { echo "shard check: no tests found in $3" >&2; exit 1; }
	got=$(i=1; while [ "$i" -le "$n" ]; do printf '%s\n' "$all" | shard "$i" "$n"; i=$((i + 1)); done | LC_ALL=C sort)
	if [ "$got" != "$(printf '%s\n' "$all" | LC_ALL=C sort)" ]; then
		echo "shard check: shards do not cover each test exactly once" >&2
		exit 1
	fi
	echo "shard check ok: $total tests in $n shards of $3"
	exit 0
fi

[ $# -eq 3 ] || { echo "usage: $0 INDEX N PKG | -c N PKG" >&2; exit 2; }
idx=$1 n=$2
case "$idx$n" in *[!0-9]*) echo "INDEX and N must be numbers" >&2; exit 2 ;; esac
if [ "$idx" -lt 1 ] || [ "$idx" -gt "$n" ]; then echo "INDEX must be 1..N" >&2; exit 2; fi
out=$(names "$3" | shard "$idx" "$n" | regex)
[ "$out" != "^()$" ] || { echo "shard $idx of $n is empty" >&2; exit 1; }
printf '%s\n' "$out"
