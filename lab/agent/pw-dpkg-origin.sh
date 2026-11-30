#!/bin/bash
# patchsight.dpkg.origin  -- ZABBIX-KEYS "dpkg-origin" v1
#   @distro\tknown|unknown
#   <name>\t<version>\t<origin>          (only packages NOT from a Debian/Ubuntu archive)
#
# Which installed packages did NOT come from Debian or Ubuntu? Trivy only knows
# distro packages, so for these a CVE scan result of "0" means "not covered".
#
# Decided from apt's own metadata, not from mirror URLs (internal mirrors and
# proxies are fine): `apt-cache policy` lists for every package file its
# Release "o=" (Origin). The distro is "known" if at least one configured
# archive has o=Debian or o=Ubuntu. Then, for the INSTALLED version of each
# package, the sources are looked at:
#   * any source with o=Debian / o=Ubuntu   -> distro package, not reported
#   * else the first other source's o= value -> reported with that origin
#   * else only /var/lib/dpkg/status         -> reported as "dpkg-status"
#     (locally installed .deb, or a version no archive carries any more)
# If no Debian/Ubuntu archive is configured, or apt's lists are missing, the
# answer is a single host-level "@distro unknown" and no package lines: every
# package would otherwise be flagged, which says nothing.
#
# Read-only, runs as the unprivileged zabbix user (in-memory apt caches, like
# pw-apt-upgradable.sh); reads /var/lib/apt/lists, never runs apt-get update.
# Any failure exits non-zero (item "unsupported") instead of delivering a
# truncated list. Two apt-cache calls in total (run in parallel), no per-package processes.
set -euo pipefail
export LC_ALL=C LANG=C

opts=(-o Debug::NoLocking=1 -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache=)

# Same package set as pw-dpkg.sh: every state except not-installed/config-files
# (held, half-installed, unpacked ... packages are on disk too).
mapfile -t names < <(dpkg-query -W -f='${db:Status-Status} ${binary:Package}\n' | awk '$1 != "not-installed" && $1 != "config-files" { print $2 }')
[ "${#names[@]}" -gt 0 ] || { echo "no installed packages found" >&2; exit 1; }

# Each apt-cache call builds the whole package cache in memory (no cache file is allowed),
# which is where the time goes on a big host; the two calls are independent, so they run
# side by side. A failure of either one fails the run (wait returns its status).
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
apt-cache policy "${opts[@]}" </dev/null >"$tmp/files" &
pid=$!
apt-cache policy "${opts[@]}" "${names[@]}" </dev/null >"$tmp/pols"
wait "$pid"
files=$(<"$tmp/files")
pols=$(<"$tmp/pols")

printf '#pw-v1 dpkg-origin\n'
printf '%s\n@@SPLIT\n%s\n' "$files" "$pols" | awk '
  BEGIN { OFS = "\t" }
  /^@@SPLIT$/ { phase = 2; next }
  phase != 2 {                               # "Package files:" section
    if ($0 ~ /^Package files:/)   { inpf = 1; next }
    if ($0 ~ /^Pinned packages:/) { inpf = 0 }
    if (inpf && $0 ~ /^ +-?[0-9]+ /) { key = $0; sub(/^ +-?[0-9]+ /, "", key); next }
    if (inpf && $0 ~ /^ +release /) {
      o = ""
      if (match($0, /(^|[ ,])o=[^,]*/)) { o = substr($0, RSTART, RLENGTH); sub(/^[ ,]?o=/, "", o) }
      org[key] = o
      if (o == "Debian" || o == "Ubuntu") known = 1
    }
    next
  }
  /^[^ ].*:$/ {                              # "name:" or "name:arch:"
    pkg = $0; sub(/:$/, "", pkg); cur = 0; next
  }
  /^  (Installed|Candidate): / || /^  Version table:/ { next }
  /^ \*\*\* / { cur = 1; ver[pkg] = $2; if (!(pkg in order)) { order[pkg] = ++n; list[n] = pkg }; next }
  /^     [^ ]/ { cur = 0; next }              # another (not installed) version
  /^        / && cur {
    src = $0; sub(/^ +-?[0-9]+ /, "", src)
    if (src == "/var/lib/dpkg/status") next
    o = (src in org) ? org[src] : ""
    if (o == "Debian" || o == "Ubuntu") { distro[pkg] = 1; next }
    if (!(pkg in other)) other[pkg] = (o == "" ? "unlabeled" : o)
  }
  END {
    print "@distro", (known ? "known" : "unknown")
    if (!known) exit
    for (i = 1; i <= n; i++) {
      p = list[i]
      if (distro[p]) continue
      name = p; sub(/:.*/, "", name)
      if (name in done) continue
      done[name] = 1
      o = (p in other) ? other[p] : "dpkg-status"
      gsub(/[^A-Za-z0-9._+-]/, "_", o); o = substr(o, 1, 64)
      print name, ver[p], o
    }
  }'
