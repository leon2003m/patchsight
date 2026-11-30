#!/bin/bash
# pw-lang-scan.sh  -- writes the ZABBIX-KEYS "lang" v1 file (Python, npm and composer packages)
#   #pw-v1 lang
#   @generated\t<UTC timestamp>
#   @truncated\t0|1
#   <ecosystem>\t<name>\t<version>\t<sample path>\t<count>
#
# Python (pip, venvs, per-user installs) and npm packages are invisible to dpkg
# and therefore to the CVE scan. This script finds them from package METADATA
# only, never executing anything it finds:
#   Python  *.dist-info/METADATA, *.egg-info/PKG-INFO inside site-packages or
#           dist-packages               (Name:, Version:)
#   npm     node_modules/<name>/package.json and node_modules/@scope/<name>/
#           package.json, nested node_modules included (name, version; the name
#           must match the directory, so stray package.json files are ignored)
#   composer  PHP applications installed from release tarballs and their bundled
#           libraries:
#           vendor/composer/installed.json  every package (Composer 1 and 2
#                                           layout; name, version, a leading "v"
#                                           is dropped; dev/branch versions are
#                                           not matchable and are skipped)
#           vendor/composer/installed.php   the root package (the application
#                                           itself) 'name' and 'pretty_version'
#           The role is the metadata file in the path column: installed.php is the
#           application, installed.json a library. Both can share name and version
#           (different paths), so they are deduplicated separately.
#           A root version that is a placeholder or branch ("dev-main",
#           "1.0.0+no-version-set") is not usable. Then the application is still
#           listed, with the version "unknown": detected but not covered.
#           Release tarballs that ship a "version/<x.y.z>" marker next to vendor/
#           (GLPI does, its composer root is only the placeholder glpi/glpi) take
#           the version from that file name.
# Roots python/npm: /home /root /opt /srv /var/www /var/opt /usr/local /usr/lib/node_modules
#                   /usr/lib/python3
# Roots composer:   /var/www /srv /opt /usr/local /usr/share /home /root
# (/var/www and /var/opt hold web applications with node_modules or a venv, /usr/local
# more than just lib). Container storage is never scanned: /var/lib/docker, /var/lib/containers,
# /var/lib/lxc, /var/lib/lxd, /var/lib/incus and /var/snap/lxd are no roots, and rootless
# podman/docker storage below a home or root (.local/share/containers, .local/share/docker,
# .local/share/incus) or a nested containers/storage is pruned. The images behind them have their
# own inventory. The directories are found, not read: roots overlap-free, results deduplicated.
# Files owned by a dpkg package are skipped (the deb inventory already covers
# them); the dpkg file lists are read once, no dpkg -S per file.
#
# Home directories are 0700, so this runs as root from pw-lang-scan.service
# (hardened, only CAP_DAC_READ_SEARCH) and writes the result atomically to
# /var/lib/patchsight/lang.txt (0644). The Zabbix UserParameter (pw-lang.sh)
# only cats that file. On any failure the old file stays untouched and ages out:
# PatchSight then treats the state as unknown, never as "0 packages".
#
# Usage: pw-lang-scan.sh [output-file]
set -euo pipefail
export LC_ALL=C
OUT=${1:-/var/lib/patchsight/lang.txt}
MAX=5000       # lines; more are cut and marked "@truncated 1"
DEPTH=14

roots=()
for d in /home /root /opt /srv /var/www /var/opt /usr/local /usr/lib/node_modules /usr/lib/python3; do
  if [ -d "$d" ]; then roots+=("$d"); fi
done
croots=()
for d in /var/www /srv /opt /usr/local /usr/share /home /root; do
  if [ -d "$d" ]; then croots+=("$d"); fi
done

# Directories never descended: VCS data, caches and container storage (see header).
prune=( \( -name .git -o -name .cache
        -o -path '*/.local/share/containers' -o -path '*/.local/share/docker' -o -path '*/.local/share/incus'
        -o -path '*/containers/storage' -o -path '/var/lib/docker' -o -path '/var/lib/containers'
        -o -path '/var/lib/lxc' -o -path '/var/lib/lxd' -o -path '/var/lib/incus' -o -path '/var/snap/lxd' \) -prune -o )

outdir=$(dirname "$OUT")
work=$(mktemp -d)
tmp=$(mktemp "$outdir/.lang.XXXXXX")
trap 'rm -rf "$work"; rm -f "$tmp"' EXIT

# Paths owned by dpkg, sorted (also the usrmerge /lib spelling of /usr/lib).
if ! compgen -G '/var/lib/dpkg/info/*.list' >/dev/null; then
  echo "no dpkg file lists found" >&2
  exit 1
fi
cat /var/lib/dpkg/info/*.list | sed -e 'p' -e 's|^/usr/lib/|/lib/|' | sort -u >"$work/owned"

# Candidate metadata files. Only plain file names (the -regex) so that a hostile
# directory name cannot inject lines or fields; .git and caches are not descended.
# Any find error (unreadable tree, file gone during the walk) fails the run: the
# old file stays and ages out, a partial list is never written.
find_failed() {
  cat "$work/find.err" >&2
  echo "file search failed, old file kept" >&2
  exit 1
}
: >"$work/cand"
if [ "${#roots[@]}" -gt 0 ]; then
  find "${roots[@]}" -maxdepth "$DEPTH" \
    "${prune[@]}" \
    -type f -regex '/[A-Za-z0-9._+/@-]*' \
    \( \( \( -path '*/site-packages/*' -o -path '*/dist-packages/*' \) \
          \( -path '*.dist-info/METADATA' -o -path '*.egg-info/PKG-INFO' \) \) \
       -o -path '*/node_modules/*/package.json' \) -print >>"$work/cand" 2>"$work/find.err" || find_failed
fi
# composer: installed.json / installed.php below a vendor/composer directory, and
# the optional version/<x.y.z> marker file of release tarballs.
if [ "${#croots[@]}" -gt 0 ]; then
  find "${croots[@]}" -maxdepth "$DEPTH" \
    "${prune[@]}" -name node_modules -prune -o \
    -type f -regex '/[A-Za-z0-9._+/@-]*' \
    \( -path '*/vendor/composer/installed.json' -o -path '*/vendor/composer/installed.php' \
       -o -regex '.*/version/[0-9][A-Za-z0-9.+_-]*' \) -print >>"$work/cand" 2>"$work/find.err" || find_failed
fi
sort -u "$work/cand" >"$work/cand.sorted"
comm -23 "$work/cand.sorted" "$work/owned" >"$work/all"
# Version markers are only data for the composer root (awk BEGIN reads them);
# they hold no content that is parsed.
grep -E '/version/[0-9][A-Za-z0-9.+_-]*$' "$work/all" >"$work/markers" || : >"$work/markers"
grep -vE '/version/[0-9][A-Za-z0-9.+_-]*$' "$work/all" >"$work/files" || : >"$work/files"

# One awk over all files. Prints "eco name version path" (space separated: every
# field is validated to contain no whitespace).
: >"$work/found"
if [ -s "$work/files" ]; then
  # shellcheck disable=SC2016  # awk program, no shell expansion wanted
  xargs -d '\n' -n 500 awk -v markers="$work/markers" '
    BEGIN {
      # app directory -> version of its version/<x.y.z> marker (ambiguous = none)
      while ((getline m < markers) > 0) {
        if (match(m, /\/version\/[0-9][A-Za-z0-9.+_-]*$/)) {
          d = substr(m, 1, RSTART - 1); v = substr(m, RSTART + 9)
          mcount[d]++; mver[d] = v
        }
      }
      close(markers)
    }
    # composer: a leading "v" is dropped; dev/branch versions and the composer
    # placeholder are not versions ("" = unusable)
    function normver(v) {
      if (v ~ /^v[0-9]/) v = substr(v, 2)
      if (v !~ /^[0-9][A-Za-z0-9.+_-]*$/ || length(v) > 64) return ""
      if (tolower(v) ~ /dev|no-version-set/) return ""
      return v
    }
    function emit(eco, n, v, p) {
      if (((eco == "pypi" && n ~ /^[A-Za-z0-9][A-Za-z0-9._-]*$/) ||
           (eco == "npm" && n ~ /^(@[A-Za-z0-9][A-Za-z0-9._~-]*\/)?[A-Za-z0-9][A-Za-z0-9._~-]*$/) ||
           (eco == "composer" && n ~ /^[a-z0-9][a-z0-9._-]*\/[a-z0-9][a-z0-9._-]*$/)) && length(n) <= 214 &&
          v ~ /^[A-Za-z0-9][A-Za-z0-9.+_~!-]*$/ && length(v) <= 64)
        print eco, n, v, p
    }
    function flush(   rest, i, dir, v) {
      if (file == "") return
      if (kind == "npm") {
        # name must equal the directory name(s) after the last node_modules/
        rest = file
        while ((i = index(rest, "/node_modules/")) > 0) rest = substr(rest, i + 14)
        if (rest ~ /^(@[^\/]+\/)?[^\/]+\/package\.json$/) {
          sub(/\/package\.json$/, "", rest)
          if (jname == rest) emit("npm", jname, jver, file)
        }
      } else if (kind == "pip") emit("pypi", pname, pver, file)
      else if (kind == "cphp" && rname ~ /^[a-z0-9][a-z0-9._-]*\/[a-z0-9][a-z0-9._-]*$/) {
        v = normver(rver)
        dir = file; sub(/\/vendor\/composer\/installed\.php$/, "", dir)
        if (v != "") emit("composer", rname, v, file)
        else if (mcount[dir] == 1 && normver(mver[dir]) != "")
          emit("composer", rname, normver(mver[dir]), file)
        else emit("composer", rname, "unknown", file)
      }
    }
    FNR == 1 {
      flush()
      file = FILENAME
      kind = (file ~ /\/package\.json$/) ? "npm" : (file ~ /\/installed\.json$/) ? "cjson" : (file ~ /\/installed\.php$/) ? "cphp" : "pip"
      pname = pver = jname = jver = rname = rver = cname = ""; hdr = 1; lines = 0; inroot = 0; ind = 0
      if (kind == "cjson") ind = ($0 ~ /^\[/) ? 8 : ($0 ~ /^\{/) ? 12 : 0
    }
    { lines++; sub(/[ \t\r]+$/, "") }
    kind == "cjson" {
      # Composer writes pretty-printed JSON; package fields sit at a fixed indent
      # (8 spaces: Composer 1 list, 12: Composer 2 "packages"), deeper keys are
      # authors, autoload, ... and are ignored.
      if (ind == 0) next
      match($0, /^ */)
      if (RLENGTH != ind) next
      s = substr($0, ind + 1)
      if (s ~ /^"name": "[^"\\]*",?$/) {
        sub(/^"name": "/, "", s); sub(/",?$/, "", s); cname = s
      } else if (cname != "" && s ~ /^"version": "[^"\\]*",?$/) {
        sub(/^"version": "/, "", s); sub(/",?$/, "", s)
        s = normver(s)
        if (s != "") emit("composer", cname, s, file)
        cname = ""
      }
      next
    }
    kind == "cphp" {
      if (lines > 200) next
      gsub(/\047/, "\"")
      if ($0 ~ /^    "root" => array\($/) { inroot = 1; next }
      if (inroot && $0 ~ /^    \),?$/) { inroot = 0; next }
      if (inroot && $0 ~ /^        "name" => "[^"\\]*",?$/) {
        s = $0; sub(/^        "name" => "/, "", s); sub(/",?$/, "", s); rname = s
      } else if (inroot && $0 ~ /^        "pretty_version" => "[^"\\]*",?$/) {
        s = $0; sub(/^        "pretty_version" => "/, "", s); sub(/",?$/, "", s); rver = s
      }
      next
    }
    kind == "npm" {
      if (lines > 400) next
      if (jname == "" && match($0, /"name"[ \t]*:[ \t]*"[^"\\]*"/)) {
        s = substr($0, RSTART, RLENGTH); sub(/^"name"[ \t]*:[ \t]*"/, "", s); sub(/"$/, "", s); jname = s
      }
      if (jver == "" && match($0, /"version"[ \t]*:[ \t]*"[^"\\]*"/)) {
        s = substr($0, RSTART, RLENGTH); sub(/^"version"[ \t]*:[ \t]*"/, "", s); sub(/"$/, "", s); jver = s
      }
      next
    }
    hdr {
      if ($0 == "") { hdr = 0; next }
      if (pname == "" && $0 ~ /^Name: /) pname = substr($0, 7)
      if (pver == "" && $0 ~ /^Version: /) pver = substr($0, 10)
    }
    END { flush() }
  ' <"$work/files" >"$work/found" 2>/dev/null || { echo "metadata scan failed" >&2; exit 1; }
fi

# Normalise python names like PEP 503 for deduplication only (Trivy side does
# its own); dedupe by (ecosystem, name, version, role), keep the first path, count.
{
  printf '#pw-v1 lang\n'
  printf '@generated\t%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  sort -k1,1 -k2,2 -k3,3 -k4,4 "$work/found" | awk -v max="$MAX" '
    BEGIN { OFS = "\t" }
    { key = $1 SUBSEP tolower($2) SUBSEP $3 SUBSEP ($1 == "composer" && $4 ~ /\/vendor\/composer\/installed\.php$/)
      if (!(key in cnt)) { order[++n] = key; eco[key] = $1; nm[key] = $2; ver[key] = $3; path[key] = $4 }
      cnt[key]++ }
    END {
      for (i = 1; i <= n; i++) {
        k = order[i]
        if (i > max) { trunc = 1; break }
        lines[i] = eco[k] OFS nm[k] OFS ver[k] OFS path[k] OFS cnt[k]
      }
      print "@truncated" OFS (trunc ? 1 : 0)
      for (i = 1; i <= n && i <= max; i++) print lines[i]
    }'
} >"$tmp"
chmod 0644 "$tmp"
mv -f "$tmp" "$OUT"
