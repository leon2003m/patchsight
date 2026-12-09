#!/bin/bash
# patchsight.rpm.updates  -- ZABBIX-KEYS "rpm-updates" v1 (Red Hat family and SUSE hosts)
#   <name>\t<current_version>\t<candidate_version>\t<repository_id>
# versions are "[epoch:]version-release" (the epoch only when it is not 0).
#
# What the package manager of the host would upgrade, from the metadata it already has:
#   * dnf:    `dnf --cacheonly repoquery --upgrades`, with the system cache /var/cache/dnf
#             (kept fresh by dnf-makecache.timer). yum (Red Hat 7) uses `yum -C check-update`.
#   * zypper: `zypper --no-refresh list-updates` (zypper's own cache, refreshed by the host).
# Nothing is refreshed, installed or locked: the answer is as fresh as the host's own metadata
# refresh. If the cache does not exist the tool fails and so does this script (the item turns
# "unsupported"): an empty list is only printed when the package manager really says
# "nothing to upgrade". A host with none of dnf, yum and zypper (a Debian host) prints "@absent".
#
# Only upgrades of installed packages are listed; the current version is the highest installed
# one (kernels are installed several times). Names and versions that do not match the
# contract are dropped here as defence in depth.
set -euo pipefail
export LC_ALL=C LANG=C

tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT

# installed: "<name>.<arch>\t<version>" for every installed package, highest version last per name
installed() {
  rpm -qa --queryformat '%{NAME}.%{ARCH}\t%|EPOCH?{%{EPOCH}:}|%{VERSION}-%{RELEASE}\n' |
    sed -E 's/\t0:/\t/' | sort -t $'\t' -k1,1 -k2,2V
}

if command -v dnf >/dev/null 2>&1; then
  # name, arch, evr, repository of the best candidate of every package with an upgrade
  dnf -q -C --setopt=cachedir=/var/cache/dnf repoquery --upgrades --latest-limit=1 \
    --queryformat '%{name}\t%{arch}\t%{evr}\t%{repoid}\n' </dev/null >"$tmp/avail"
  installed >"$tmp/inst"
elif command -v yum >/dev/null 2>&1; then
  # yum check-update: "name.arch  [epoch:]version-release  repo"; exit 100 = updates exist.
  rc=0
  yum -q -C check-update </dev/null >"$tmp/raw" || rc=$?
  { [ "$rc" -eq 0 ] || [ "$rc" -eq 100 ]; } || { echo "yum check-update failed ($rc)" >&2; exit 1; }
  awk 'NF == 3 && $1 ~ /\.[A-Za-z0-9_]+$/ && $2 ~ /^[0-9]+:?[^ ]*-[^ ]*$|^[^ ]+-[^ ]+$/ { n = $1; a = n; sub(/.*\./, "", a); sub(/\.[^.]*$/, "", n); print n "\t" a "\t" $2 "\t" $3 }
       /^Obsoleting Packages/ { exit }' "$tmp/raw" >"$tmp/avail"
  installed >"$tmp/inst"
elif command -v zypper >/dev/null 2>&1; then
  # table: "v | Repository | Name | Current Version | Available Version | Arch"
  zypper -q --no-refresh --non-interactive list-updates --type package </dev/null >"$tmp/raw"
  awk -F' *\\| *' 'BEGIN { OFS = "\t" } $1 == "v" { gsub(/ +$/, "", $6); print $3, $6, $5, $2 }' "$tmp/raw" >"$tmp/avail"
  installed >"$tmp/inst"
else
  printf '#pw-v1 rpm-updates\n@absent\n'
  exit 0
fi

[ -s "$tmp/inst" ] || { echo "no installed packages found" >&2; exit 1; }
rows=$(awk -F'\t' '
  BEGIN { OFS = "\t" }
  FNR == NR { cur[$1] = $2; next }              # last (= highest) installed version per name.arch
  {
    name = $1; arch = $2; cand = $3; repo = $4
    sub(/^0:/, "", cand)
    gsub(/[^A-Za-z0-9._:\/@+-]/, "_", repo); repo = substr(repo, 1, 64)
    old = cur[name "." arch]
    if (old == "") next                         # not installed (or another architecture)
    if (name !~ /^[A-Za-z0-9][A-Za-z0-9+._-]*$/) next
    if (old  !~ /^[A-Za-z0-9.+:~_^-]+$/)        next
    if (cand !~ /^[A-Za-z0-9.+:~_^-]+$/)        next
    if (old == cand) next
    print name, old, cand, repo
  }' "$tmp/inst" "$tmp/avail")
# The header comes after the last call that can fail: a failed run never
# delivers a header with a partial list.
printf '#pw-v1 rpm-updates\n'
if [ -n "$rows" ]; then printf '%s\n' "$rows"; fi
