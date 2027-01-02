#!/bin/sh
# Prints the Go packages of one CI test group (internal/store has its own sharded job).
#
#   sh ci/package-group.sh web|cmd|other   packages of that group
#   sh ci/package-group.sh -c              check: the groups plus internal/store are all packages, no overlap
set -eu

mod=$(go list -m)
pkgs() { go list ./... | grep -v "^$mod/internal/store\$"; }
heavy_web="$mod/internal/web"
heavy_cmd='/cmd/|/internal/(mcpapi|statusapi|vuln)$'

group() {
	case "$1" in
	web) pkgs | grep -x "$heavy_web" ;;
	cmd) pkgs | grep -E "$heavy_cmd" ;;
	other) pkgs | grep -vx "$heavy_web" | grep -vE "$heavy_cmd" ;;
	*) echo "usage: $0 web|cmd|other | -c" >&2; exit 2 ;;
	esac
}

if [ "${1:-}" = "-c" ]; then
	want=$(go list ./... | LC_ALL=C sort)
	got=$( { echo "$mod/internal/store"; group web; group cmd; group other; } | LC_ALL=C sort)
	if [ "$want" != "$got" ]; then echo "package groups do not cover every package exactly once" >&2; exit 1; fi
	echo "package groups ok: $(echo "$want" | grep -c .) packages"
	exit 0
fi
[ $# -eq 1 ] || { echo "usage: $0 web|cmd|other | -c" >&2; exit 2; }
group "$1"
