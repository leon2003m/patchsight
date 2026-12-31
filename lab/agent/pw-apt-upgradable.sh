#!/bin/bash
# patchsight.apt.upgradable  -- ZABBIX-KEYS "apt-upgradable" v1
#   <name>\t<current_version>\t<candidate_version>\t<origin_suite>
#
# How it stays read-only and root-free:
#   * `apt-get -s` (simulate) never changes the system.
#   * Debug::NoLocking=1 skips the dpkg/apt lock files, which only root can
#     open for writing. Simulation as a normal user is supported by apt.
#   * The binary package caches are redirected to "" so apt keeps them in
#     memory instead of trying to (re)write /var/cache/apt/*.bin.
#   * It reads /var/lib/apt/lists, so the result is exactly as fresh as the
#     host's own `apt-get update` (apt-daily.timer / unattended-upgrades).
#     This script deliberately never runs `apt-get update`.
#
# Only genuine upgrades are reported: "Inst <pkg> [old] (new origin [arch])".
# New installs/removals that dist-upgrade would also do are ignored on purpose
# (no current version to report). Lines that do not match the contract's
# character classes are dropped here as defence in depth.
set -euo pipefail
export LC_ALL=C LANG=C

# A host without apt (Red Hat family, SUSE) answers "@absent": see pw-rpm-updates.sh for those hosts.
if ! command -v apt-get >/dev/null 2>&1; then
  printf '#pw-v1 apt-upgradable\n@absent\n'
  exit 0
fi

sim=$(apt-get -s -q \
        -o Debug::NoLocking=1 \
        -o Dir::Cache::pkgcache= \
        -o Dir::Cache::srcpkgcache= \
        dist-upgrade </dev/null)

printf '#pw-v1 apt-upgradable\n'
printf '%s\n' "$sim" | awk '
  BEGIN { OFS = "\t" }
  /^Inst [^ ]+ \[[^]]+\] \(/ {
    name = $2
    cur  = $3; gsub(/^\[|\]$/, "", cur)
    cand = $4; sub(/^\(/, "", cand)
    # origin list sits between the candidate version and the final " [arch])"
    rest = $0
    sub(/^Inst [^ ]+ \[[^]]+\] \([^ ]+ ?/, "", rest)
    sub(/ ?\[[^]]*\]\).*$/, "", rest)
    n = split(rest, origins, /, ?/)
    suite = ""
    for (i = 1; i <= n; i++) {
      o = origins[i]
      # "Origin:Version/Suite" (Debian:13.1/trixie-security); flat repos without a
      # Version print "Origin:Suite".
      s = (index(o, "/") ? substr(o, index(o, "/") + 1) : (index(o, ":") ? substr(o, index(o, ":") + 1) : ""))
      if (suite == "" ) suite = s
      if (o ~ /security/ && s != "") { suite = s; break }   # prefer the security pocket
    }
    if (name !~ /^[a-z0-9][a-z0-9+.-]*$/)        next
    if (cur  !~ /^[A-Za-z0-9.+:~_-]+$/)          next
    if (cand !~ /^[A-Za-z0-9.+:~_-]+$/)          next
    if (suite !~ /^[A-Za-z0-9._\/-]*$/)          suite = ""
    print name, cur, cand, suite
  }'
