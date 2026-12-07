#!/bin/sh
# Clone gate: copy-paste in product Go code (non-test files under cmd/ and internal/, without the
# test-only support in internal/testsupport, and internal/web/splitstore.go, which holds only one-line
# forwarders to the read pool and so repeats by design) must match the
# committed baseline ci/dupl.baseline. A NEW clone group fails the gate. A baseline entry that is
# gone (merged or changed) prints a hint: tighten the baseline.
# Each clone group is keyed by a hash of the whitespace- and comment-normalized text of its
# occurrences, plus the files they sit in. Line numbers are not part of the key, so an unrelated
# edit above a clone does not change the entry. Editing the clone itself does.
# Update the baseline: sh scripts/dupl-check.sh --update
set -eu
root=$(git rev-parse --show-toplevel)
cd "$root"
bin=${DUPL:-$(go env GOPATH)/bin/dupl}
base=ci/dupl.baseline
threshold=${DUPL_THRESHOLD:-50}
[ -x "$bin" ] || { echo "dupl missing: make sec-tools"; exit 1; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM
find cmd internal -name '*.go' ! -name '*_test.go' ! -path 'internal/testsupport/*' ! -path 'internal/web/splitstore.go' | LC_ALL=C sort >"$tmp/files"
# dupl prints each group as a cycle "A: duplicate of B", "B: duplicate of C", ... "Z: duplicate of A".
# The awk step numbers the groups and prints "group file first last".
"$bin" -files -plumbing -t "$threshold" <"$tmp/files" |
	awk -F': duplicate of ' '
		first == "" { first = $1; g++ }
		{ split($1, a, /[:-]/); print g, a[1], a[2], a[3] }
		$2 == first { first = "" }' >"$tmp/occ"
: >"$tmp/entries"
groups=$(awk '{print $1}' "$tmp/occ" | sort -un)
for g in $groups; do
	awk -v g="$g" '$1 == g { print $2, $3, $4 }' "$tmp/occ" | while read -r f a b; do
		h=$(sed -n "${a},${b}p" "$f" | sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//' | grep -v -e '^$' -e '^//' | sha1sum | cut -c1-12)
		echo "$f $h"
	done | LC_ALL=C sort >"$tmp/g"
	key=$(sha1sum <"$tmp/g" | cut -c1-12)
	echo "$key $(awk '{print $1}' "$tmp/g" | tr '\n' ' ' | sed 's/ $//')" >>"$tmp/entries"
done
LC_ALL=C sort -u "$tmp/entries" >"$tmp/cur"
if [ "${1:-}" = "--update" ]; then
	cp "$tmp/cur" "$base"
	echo "baseline updated: $(wc -l <"$base") clone groups"
	exit 0
fi
new=$(LC_ALL=C comm -13 "$base" "$tmp/cur")
gone=$(LC_ALL=C comm -23 "$base" "$tmp/cur")
if [ -n "$gone" ]; then
	echo "dupl: baseline groups no longer present (run: sh scripts/dupl-check.sh --update):"
	echo "$gone" | sed 's/^/  /'
fi
if [ -n "$new" ]; then
	echo "dupl: NEW clone groups (merge the copies into one helper; key and files):" >&2
	echo "$new" | sed 's/^/  /' >&2
	echo "dupl: show the lines with: dupl -files -t $threshold < (list of non-test .go files under cmd and internal)" >&2
	exit 1
fi
echo "dupl: ok ($(wc -l <"$tmp/cur") known clone groups, none new)"
