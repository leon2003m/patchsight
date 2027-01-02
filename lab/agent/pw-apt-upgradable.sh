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
# (no current version to report). A package of a foreign architecture is sent as "name:arch", unless the
# native package has the same candidate (then one row by the plain name). Lines that do not match the contract's
# character classes are sent as "@invalid", which the server rejects, so the list counts as incomplete.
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
    # apt names a package of a foreign architecture "libfoo:i386"; the native one has no suffix.
    arch = ""
    if (match(name, /:[a-z0-9-]+$/)) { arch = substr(name, RSTART + 1); name = substr(name, 1, RSTART - 1) }
    # A package whose candidate is architecture "all" (or that apt names "name:all") has no foreign variant:
    # it is reported by its plain name, never dropped, and never merged away as a foreign row.
    ba = $0; sub(/\]\).*$/, "", ba); sub(/^.*\[/, "", ba)
    if (arch == "all" || ba == "all") arch = ""
    # A row that fails a check is sent as a marker the server rejects, so the list counts as
    # incomplete instead of silently missing an upgrade.
    if (name !~ /^[a-z0-9][a-z0-9+.-]*$/ || cur !~ /^[A-Za-z0-9.+:~_-]+$/ || cand !~ /^[A-Za-z0-9.+:~_-]+$/) { print "@invalid"; next }
    if (suite !~ /^[A-Za-z0-9._\/-]*$/)          suite = ""
    sec = (suite ~ /security/)
    if (arch == "") { if (name in ncand) { if (sec && !nsec[name]) { nsuite[name] = suite; nsec[name] = 1 }; next }
      order[++n_native] = name; ncur[name] = cur; ncand[name] = cand; nsuite[name] = suite; nsec[name] = sec; next }
    key = name ":" arch
    forder[++n_foreign] = key; fname[key] = name; fcur[key] = cur; fcand[key] = cand; fsuite[key] = suite; fsec[key] = sec
  }
  END {
    # Same upgrade for both architectures: one row by the plain name, the security source wins.
    for (i = 1; i <= n_foreign; i++) {
      key = forder[i]; nm = fname[key]
      if ((nm in ncand) && fcand[key] == ncand[nm]) {
        merged[key] = 1
        if (fsec[key] && !nsec[nm]) { nsuite[nm] = fsuite[key]; nsec[nm] = 1 }
      }
    }
    for (i = 1; i <= n_native; i++) { nm = order[i]; print nm, ncur[nm], ncand[nm], nsuite[nm] }
    # Every other foreign row keeps its architecture, so an upgrade command names the right package.
    for (i = 1; i <= n_foreign; i++) { key = forder[i]; if (!(key in merged)) print key, fcur[key], fcand[key], fsuite[key] }
  }'
