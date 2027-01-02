#!/bin/sh
# Agent shell tests (lab/scripts/test-pw-*.sh) with each awk the agents meet: mawk, gawk, busybox.
# Runs as root in a throwaway Debian container (CI image), installs the tools, then runs the tests as an
# unprivileged user (some tests skip as root). Usage: sh ci/shell-tests.sh   (from the repo root)
set -eu

apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
	bash coreutils findutils sudo util-linux shellcheck mawk gawk busybox python3 dpkg jq >/dev/null

repo=$(pwd)
useradd -m ci
mkdir -p /opt/awk-busybox
ln -s "$(command -v busybox)" /opt/awk-busybox/awk
chown -R ci: "$repo"

fail=0
for awk in mawk gawk busybox; do
	case "$awk" in
	busybox) pre=/opt/awk-busybox ;;
	*)
		pre=''
		update-alternatives --set awk "/usr/bin/$awk" >/dev/null
		;;
	esac
	echo "=== awk: $awk ($(PATH="${pre:+$pre:}$PATH" command -v awk))"
	for t in lab/scripts/test-pw-*.sh; do
		echo "--- $t"
		case "$(head -1 "$t")" in *bash*) shell=bash ;; *) shell="sh" ;; esac
		out=$(mktemp)
		if ! su ci -c "cd '$repo' && PATH='${pre:+$pre:}$PATH' $shell '$t'" >"$out" 2>&1; then
			fail=1
			echo "FAILED: $t with $awk"
		fi
		cat "$out"
		if grep -q '^SKIP' "$out"; then echo "::warning::skipped parts in $t ($awk)"; fi
		rm -f "$out"
	done
done
exit "$fail"
