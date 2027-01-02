#!/bin/bash
# pw-lang-scan.sh  -- writes the ZABBIX-KEYS "lang" v1 file (Python, npm and composer packages)
#   #pw-v1 lang
#   @generated\t<UTC timestamp>
#   @truncated\t0|1
#   <ecosystem>\t<name>\t<version>\t<sample path>\t<count>
#   @unreadable <path>        (optional, after the header: a path that find could not open; not scanned)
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
#   plugin  (only with PW_PLUGINS=1, off by default) plugins, themes and modules of web
#           applications, from their metadata files; the files are read, never run or included.
#           The name column is "<app>/<kind>/<slug>", the version "unknown" when the metadata has
#           no usable version:
#             WordPress  wp-content/plugins/<slug>/*.php and wp-content/plugins/<slug>.php
#                        (header "Plugin Name:" and "Version:"), wp-content/themes/<slug>/style.css
#             Drupal     modules, themes and profiles *.info.yml ("type:", "version:"); core is skipped
#             Nextcloud  apps/<id>/appinfo/info.xml and custom_apps/<id>/appinfo/info.xml
#                        (ownCloud has the same layout and is listed as nextcloud)
#             GLPI       plugins/<dir>/setup.php (define PLUGIN_<NAME>_VERSION)
#             Joomla     extension manifests: administrator/components/com_*/*.xml, modules/mod_*,
#                        plugins/<group>/<name>, templates/<name>/templateDetails.xml
#             Moodle     <type>/<name>/version.php, only below a directory that holds lib/moodlelib.php
#           Not covered: Drupal 7 *.info files, WordPress mu-plugins, plugins that ship no metadata
#           file in these places, and plugins of other applications. At most MAXPLUG rows
#           (more are cut, "@truncated 1") and at most MAXPLUGFILES metadata files are read.
#           PW_LANG_ROOTS and PW_LANG_DPKG_LISTS (see below) also apply to the plugin scan.
#   cargo   Cargo.lock: every [[package]] with a "source" (registry or git); the
#           workspace's own crates have none and are skipped
#   golang  go.mod: every "require" entry (single line or block, indirect ones too)
#           with name and version. Go 1.17 and later list the full build list there.
#           A go.mod with an older (or no) "go" directive, a "replace" directive or an
#           unreadable line is not a full list: see "not covered" below.
#   maven   pom.xml: every <dependency> of the project (also in profiles) with a literal
#           version, or one from the same file's <properties> or <dependencyManagement>.
#           A dependency whose version cannot be resolved there (parent POM, BOM
#           import, range) makes the project "not covered". Transitive dependencies are
#           not in a pom.xml.
#   maven   gradle.lockfile (and *-gradle.lockfile): group:artifact:version=configs lines.
#   maven   Maven metadata of built artifacts: META-INF/maven/<group>/<artifact>/pom.properties
#           inside *.jar / *.war files (read with unzip -p, never extracted), and the same
#           file as a plain file (unpacked war). A jar without that metadata, or one that
#           holds nested jars (Spring Boot, war: BOOT-INF/lib, WEB-INF/lib), is not a
#           complete list: see "not covered" below. Without unzip no jar is read.
#   golang/cargo  Compiled programs without a lockfile, only when PW_LANG_BINARIES=1 (off by default; the
#           unit file reads /etc/patchsight/lang-scan.env). Executable ELF files of 100 KiB to 256 MiB
#           below the roots (not dpkg files) that hold a Go build info marker, a "/rustc/" path or a
#           ".dep-v0" section name:
#           Go (1.18 and later)  build info block: "golang stdlib <go version>" and one row per "dep"
#                                module (the replacement for "=>"). Older formats are not readable.
#                                The program itself (the "mod" line) is the row "gomain <module> <version> <path>":
#                                its version is the release version of the line, else the value of a linker flag
#                                "-X <name>=<value>" whose name ends in version or Version, else a pseudo version
#                                from vcs.revision and vcs.time, else "unknown". A module path without a dot in its
#                                first element (command-line-arguments) names no product and gets no row.
#           Rust cargo-auditable ".dep-v0" ELF64 section (zlib JSON): one "cargo" row per package whose
#                                source is not "local".
#           A Go or Rust program without a readable list adds the "unparsed-lockfile" row of its
#           ecosystem. At most 3000 programs and 240 seconds; beyond that "@truncated 1".
#   Lockfile problems: when a lockfile, pom.xml or jar cannot be parsed, is too big, or is not
#           complete (see above), the scanner adds one row "<eco> unparsed-lockfile unknown <path> N".
#           PatchSight counts such a row as not covered, never as clean. The row is never
#           CVE-matched. Limits: Cargo.lock and gradle.lockfile 8 MiB, go.mod 1 MiB, pom.xml 2 MiB,
#           at most 2000 jars (each read has a time limit); the rest is reported as not read.
#           Plain pom.properties files: at most 5000 files and 2 MiB; beyond that "@truncated 1".
#           Search roots and prunes as for python/npm, plus: node_modules, vendor, pkg/mod,
#           .m2, .gradle, .cargo/registry are not descended (dependency caches hold the lock
#           files of other projects).
# Roots python/npm: /home /root /opt /srv /var/www /var/opt /usr/local /usr/lib/node_modules
#                   /usr/lib/python3
# Roots composer:   /var/www /srv /opt /usr/local /usr/share /home /root
# (/var/www and /var/opt hold web applications with node_modules or a venv, /usr/local
# more than just lib). Container storage is never scanned: /var/lib/docker, /var/lib/containers,
# /var/lib/lxc, /var/lib/lxd, /var/lib/incus and /var/snap/lxd are no roots, and rootless
# podman/docker storage below a home or root (.local/share/containers, .local/share/docker,
# .local/share/incus) or a nested containers/storage is pruned. The images behind them have their
# own inventory. The directories are found, not read: roots overlap-free, results deduplicated.
# Files owned by a system package are skipped (the package inventory already covers
# them); the file lists of dpkg, rpm, pacman or apk are read once, no lookup per file.
#
# Home directories are 0700, so this runs as root from pw-lang-scan.service
# (hardened, only CAP_DAC_READ_SEARCH) and writes the result atomically to
# /var/lib/patchsight/lang.txt (0640, root and the Zabbix agent group: the paths below 0700 homes
# are not for every user). The Zabbix UserParameter (pw-lang.sh) only cats that file. On any failure the old file stays untouched and ages out:
# PatchSight then treats the state as unknown, never as "0 packages". A file or folder that a local user
# removes during the scan is dropped and logged and the result gets "@truncated 1" (partial).
#
# Usage: pw-lang-scan.sh [output-file]
set -euo pipefail
export LC_ALL=C
OUT=${1:-/var/lib/patchsight/lang.txt}
MAX=5000       # lines; more are cut and marked "@truncated 1"
MAXPLUG=2000   # plugin rows on top of MAX; more are cut and marked "@truncated 1"
MAXPLUGFILES=20000  # plugin metadata files read; more are cut and marked "@truncated 1"
DEPTH=14
PLUGINS=${PW_PLUGINS:-0}
MAXJARS=2000   # jars read for Maven metadata; more are reported as not read
JARBUDGET=240  # seconds for all jars and plain pom.properties files together
MAXPOMPROPS=${PW_LANG_MAXPOMPROPS:-5000}      # plain pom.properties files read; more are not read, "@truncated 1"
MAXPROPBYTES=${PW_LANG_MAXPROPBYTES:-2097152} # bytes of all plain pom.properties files together; same rule
# (A hardlink farm makes thousands of paths of one small file; a cap keeps the work and the temporary file small.)
# PW_LANG_ROOTS (space separated directories), PW_LANG_PYLIBS, PW_LANG_DPKG_LISTS and PW_LANG_OWNED_CMD replace the fixed
# search roots and the package file lists. They exist for the unit tests only, as does PW_LANG_AWK_TIMEOUT.
AWKTMO=${PW_LANG_AWK_TIMEOUT:-120}  # seconds for one call of a file reading awk (500 files)

roots=()
# shellcheck disable=SC2086  # the override is a word list on purpose
for d in ${PW_LANG_ROOTS:-/home /root /opt /srv /var/www /var/opt /usr/local /usr/lib/node_modules}; do
  if [ -d "$d" ]; then roots+=("$d"); fi
done
# The system Python folders: python3 (Debian family) and the versioned python3.N (rpm and Arch hosts), in lib and
# lib64. A lib64 that is a link to lib (Arch) is resolved, so that nothing counts twice. PW_LANG_PYLIBS names the
# lib folders (unit tests); with PW_LANG_ROOTS alone none is searched.
pylibs=${PW_LANG_PYLIBS-}
if [ -z "${PW_LANG_ROOTS:-}${PW_LANG_PYLIBS:-}" ]; then pylibs="/usr/lib /usr/lib64"; fi
croots=()
# shellcheck disable=SC2086
for d in ${PW_LANG_ROOTS:-/var/www /srv /opt /usr/local /usr/share /home /root}; do
  if [ -d "$d" ]; then croots+=("$d"); fi
done

# Directories never descended: VCS data, caches and container storage (see header).
prune=( \( -name .git -o -name .cache
        -o -path '*/.local/share/containers' -o -path '*/.local/share/docker' -o -path '*/.local/share/incus'
        -o -path '*/containers/storage' -o -path '/var/lib/docker' -o -path '/var/lib/containers'
        -o -path '/var/lib/lxc' -o -path '/var/lib/lxd' -o -path '/var/lib/incus' -o -path '/var/snap/lxd' \) -prune -o )

# Result file access: root and the group of the Zabbix agent user only (mode 0640). The agent user is
# "zabbix" on Debian, RHEL and Alpine packages; PW_AGENT_GROUP or PW_AGENT_USER (for example in
# /etc/patchsight/lang-scan.env) name another one. When no group is found the file stays root-only (0600)
# and the item becomes unsupported (unknown), never world-readable.
restrict_file() {
  local f=$1 g=${PW_AGENT_GROUP:-}
  if [ -z "$g" ]; then g=$(id -gn "${PW_AGENT_USER:-zabbix}" 2>/dev/null) || g=""; fi
  if [ -n "$g" ] && chgrp -- "$g" "$f" 2>/dev/null; then
    chmod 0640 -- "$f"
  else
    echo "warning: no agent group found (set PW_AGENT_GROUP): $f stays root-only, the Zabbix item will be unsupported" >&2
    chmod 0600 -- "$f"
  fi
}

outdir=$(dirname "$OUT")
work=$(mktemp -d)
tmp=$(mktemp "$outdir/.lang.XXXXXX")
trap 'rm -rf "$work"; rm -f "$tmp"' EXIT

# Paths owned by the package manager, sorted (also the usrmerge /lib spelling of /usr/lib): the dpkg file
# lists, else the list in PW_LANG_OWNED_FILE (see pw-lang-scan.service), else rpm -qal (Red Hat family, SUSE),
# pacman -Qlq (Arch) or the apk database (Alpine). PW_LANG_OWNED_CMD
# replaces the non-dpkg command (unit tests only). No package manager found is an error: without the list the
# scan would report every packaged Python module as a separate install.
dpkglists=${PW_LANG_DPKG_LISTS:-/var/lib/dpkg/info/*.list}
owned_files() {
  if [ -n "${PW_LANG_OWNED_CMD:-}" ]; then bash -c "$PW_LANG_OWNED_CMD"; return; fi
  if compgen -G "$dpkglists" >/dev/null; then
    # shellcheck disable=SC2086  # a glob on purpose
    cat $dpkglists
  elif [ -n "${PW_LANG_OWNED_FILE:-}" ] && [ -s "$PW_LANG_OWNED_FILE" ] && [ -z "${PW_LANG_DPKG_LISTS:-}" ]; then
    # written by the unprotected ExecStartPre= of pw-lang-scan.service: SELinux refuses rpm under NoNewPrivileges=
    cat -- "$PW_LANG_OWNED_FILE"
  elif command -v rpm >/dev/null 2>&1 && [ -z "${PW_LANG_DPKG_LISTS:-}" ]; then
    rpm -qal
  elif command -v pacman >/dev/null 2>&1 && [ -z "${PW_LANG_DPKG_LISTS:-}" ]; then
    pacman -Qlq
  elif [ -r /lib/apk/db/installed ] && [ -z "${PW_LANG_DPKG_LISTS:-}" ]; then
    awk -F: '$1 == "F" { d = "/" $2 } $1 == "R" { print d "/" $2 }' /lib/apk/db/installed
  else
    echo "no package file lists found (dpkg, rpm, pacman or apk)" >&2
    return 1
  fi
}
owned_files >"$work/owned.raw" || exit 1
sed -e 'p' -e 's|^/usr/lib/|/lib/|' "$work/owned.raw" | sort -u >"$work/owned"
rm -f "$work/owned.raw"

# Lockfile names (cargo, golang, maven), found below the python/npm roots.
lockre='.*/(Cargo\.lock|go\.mod|pom\.xml|[A-Za-z0-9._-]*gradle\.lockfile)'

# Candidate metadata files. Only plain file names (the -regex) so that a hostile
# directory name cannot inject lines or fields; .git and caches are not descended.
# A user can delete or replace its own files while this runs as root. So an entry that is gone
# during the walk ("No such file or directory") is dropped, logged, and the result is marked
# partial ("@truncated 1"). "Permission denied" (an NFS export with root squash, a tree that even
# root may not open) is written as an "@unreadable <path>" line after the header, so that
# PatchSight shows it as "not scanned (no read permission)" and never as clean. Every other find
# error (EIO, ...) fails the run: the old file stays and ages out, a partial list is never
# written without the marker.
vtrunc=0   # 1 = an entry vanished during the scan: the result is partial
: >"$work/unread"
# note_oversize <list>: candidates that were not read because of a size cap. Unless dpkg owns all of them, the result
# is partial ("@truncated 1").
note_oversize() {
  local n
  n=$(sort -u "$1" | comm -23 - "$work/owned" | wc -l)
  if [ "$n" -gt 0 ]; then
    echo "$n file(s) over the size cap are not read (result marked partial)" >&2
    vtrunc=1
  fi
}
# find_failed: sorts the lines of find.err. Permission denied -> unreadable list, vanished entry ->
# partial result, anything else (or no message at all) fails the run.
find_failed() {
  local line p bad=0 gone=0
  while IFS= read -r line; do
    case "$line" in
      # GNU find quotes the path, busybox find (Alpine) does not
      "find: "*": Permission denied")
        p=${line#find: }; p=${p%: Permission denied}
        case "$p" in \'*\') p=${p#?}; p=${p%?} ;; esac
        case "$p" in /*) printf '%s\n' "$p" >>"$work/unread" ;; *) bad=1 ;; esac ;;
      "find: "*": No such file or directory") gone=1 ;;
      *) bad=1 ;;
    esac
  done <"$work/find.err"
  if [ "$bad" -eq 1 ]; then cat "$work/find.err" >&2; fi
  if [ "$bad" -eq 1 ] || [ ! -s "$work/find.err" ]; then echo "file search failed, old file kept" >&2; exit 1; fi
  if [ "$gone" -eq 1 ]; then
    echo "entries vanished during the file search (dropped, result marked partial):" >&2
    grep 'No such file or directory' "$work/find.err" >&2
    vtrunc=1
  fi
}
# run_find <output file> <find arguments...>: appends the paths found to the output file.
run_find() {
  local out=$1 rc=0
  shift
  find "$@" >>"$out" 2>"$work/find.err" || rc=$?
  if [ "$rc" -ne 0 ]; then find_failed; fi
}
# The system Python folders (see pylibs above). Every error goes the same way as in the file search: a folder
# that cannot be read or entered is an "@unreadable" line, never dropped without a word.
: >"$work/pyfound"
for lib in $pylibs; do
  [ -e "$lib" ] || continue
  run_find "$work/pyfound" -H "$lib" -mindepth 1 -maxdepth 1 \( -name python3 -o -name 'python3.*' \) -print
done
pyseen=" "
while IFS= read -r d; do
  if p=$(cd -P -- "$d" 2>/dev/null && pwd -P); then
    case "$pyseen" in *" $p "*) continue ;; esac
    pyseen+="$p "
    roots+=("$p")
  elif [ -d "$d" ]; then
    printf '%s\n' "$d" >>"$work/unread"
  else
    # a file, a link to nothing, or a link whose target cannot be looked at (find says which)
    run_find /dev/null -L "$d" -maxdepth 0
  fi
done <"$work/pyfound"
# run_awk_files <file list> <awk program file> <output file> <label> [awk options]: runs awk over the
# listed files, 500 per call, each call with a time limit (a FIFO or device that replaced a file
# would block the read). A call that fails is repeated file by file: a file that is gone or is no
# longer a regular file is dropped and the result marked partial; a real read error, or a time
# limit, fails the run.
run_awk_files() {
  local list=$1 prog=$2 out=$3 label=$4 c f rc cdir
  shift 4
  cdir="$work/chunks.$label"
  mkdir -p "$cdir"
  split -l 500 -d -a 6 "$list" "$cdir/c."
  for c in "$cdir"/c.*; do
    rc=0
    timeout "$AWKTMO" xargs -d '\n' -a "$c" awk "$@" -f "$prog" >"$work/batch.out" 2>"$work/batch.err" || rc=$?
    if [ "$rc" -eq 0 ]; then
      cat "$work/batch.out" >>"$out"
      continue
    fi
    cat "$work/batch.err" >&2
    if [ "$rc" -eq 124 ]; then
      echo "$label scan timed out (a file blocks reads?), old file kept" >&2
      exit 1
    fi
    while IFS= read -r f; do
      if [ ! -f "$f" ]; then
        echo "dropped (gone, or no longer a regular file): $f" >&2
        vtrunc=1
        continue
      fi
      rc=0
      timeout 20 awk "$@" -f "$prog" "$f" >"$work/one.out" 2>"$work/one.err" || rc=$?
      if [ "$rc" -eq 0 ]; then
        cat "$work/one.out" >>"$out"
      elif [ "$rc" -ne 124 ] && [ ! -f "$f" ]; then
        echo "dropped (gone while read): $f" >&2
        vtrunc=1
      else
        cat "$work/one.err" >&2
        echo "$label scan failed on $f (status $rc), old file kept" >&2
        exit 1
      fi
    done <"$c"
  done
}
: >"$work/cand"
if [ "${#roots[@]}" -gt 0 ]; then
  run_find "$work/cand" "${roots[@]}" -maxdepth "$DEPTH" \
    "${prune[@]}" \
    -type f -regex '/[A-Za-z0-9._+/@-]*' \
    \( \( \( -path '*/site-packages/*' -o -path '*/dist-packages/*' \) \
          \( -path '*.dist-info/METADATA' -o -path '*.egg-info/PKG-INFO' -o -path '*.egg-info' \) \) \
       -o -path '*/node_modules/*/package.json' \) -print
fi
# composer: installed.json / installed.php below a vendor/composer directory, and
# the optional version/<x.y.z> marker file of release tarballs.
if [ "${#croots[@]}" -gt 0 ]; then
  run_find "$work/cand" "${croots[@]}" -maxdepth "$DEPTH" \
    "${prune[@]}" -name node_modules -prune -o \
    -type f -regex '/[A-Za-z0-9._+/@-]*' \
    \( -path '*/vendor/composer/installed.json' -o -path '*/vendor/composer/installed.php' \
       -o -regex '.*/version/[0-9][A-Za-z0-9.+_-]*' \) -print
fi
# lockfiles: cargo, golang, maven (pom.xml, gradle.lockfile), then jars and unpacked
# pom.properties. Dependency caches are not descended (they hold other projects' files).
: >"$work/jarcand"
if [ "${#roots[@]}" -gt 0 ]; then
  run_find "$work/cand" "${roots[@]}" -maxdepth "$DEPTH" \
    "${prune[@]}" \( -name node_modules -o -name vendor -o -path '*/pkg/mod' -o -name .m2 -o -name .gradle \
                      -o -path '*/.cargo/registry' \) -prune -o \
    -type f -regex '/[A-Za-z0-9._+/@-]*' \
    \( -name Cargo.lock -o -name go.mod -o -name pom.xml -o -name '*gradle.lockfile' \) -print
  run_find "$work/jarcand" "${roots[@]}" -maxdepth "$DEPTH" \
    "${prune[@]}" \( -name node_modules -o -name .m2 -o -name .gradle -o -path '*/.cargo/registry' \) -prune -o \
    -type f -regex '/[A-Za-z0-9._+/@-]*' \
    \( -name '*.jar' -o -name '*.war' -o -path '*/META-INF/maven/*/*/pom.properties' \) -print
fi
# plugins of web applications (off by default): metadata files only
: >"$work/pcand"
ptrunc=0
if [ "$PLUGINS" = 1 ] && [ "${#croots[@]}" -gt 0 ]; then
  run_find "$work/pcand" "${croots[@]}" -maxdepth "$DEPTH" \
    "${prune[@]}" -name node_modules -prune -o \
    -type f -regextype posix-extended -regex '/[A-Za-z0-9._+/@-]*' \
    \( -regex '.*/wp-content/plugins/[^/]+\.php' -o -regex '.*/wp-content/plugins/[^/]+/[^/]+\.php' \
       -o -regex '.*/wp-content/themes/[^/]+/style\.css' \
       -o -regex '.*/(modules|themes|profiles)/([^/]+/)*[^/]+\.info\.yml' \
       -o -regex '.*/(custom_)?apps/[^/]+/appinfo/info\.xml' \
       -o -regex '.*/plugins/[^/]+/setup\.php' \
       -o -regex '.*/administrator/components/com_[^/]+/[^/]+\.xml' \
       -o -regex '.*/modules/mod_[^/]+/mod_[^/]+\.xml' \
       -o -regex '.*/plugins/[^/]+/[^/]+/[^/]+\.xml' \
       -o -regex '.*/templates/[^/]+/templateDetails\.xml' \
       -o -regex '.*/(mod|blocks|local|theme|auth|enrol|filter|report|repository|qtype|format|admin/tool)/[^/]+/version\.php' \
       -o -regex '.*/lib/moodlelib\.php' \) -print
  sort -u "$work/pcand" | comm -23 - "$work/owned" >"$work/pcand.sorted"
  if [ "$(wc -l <"$work/pcand.sorted")" -gt "$MAXPLUGFILES" ]; then
    ptrunc=1
  fi
  grep -E '/lib/moodlelib\.php$' "$work/pcand.sorted" >"$work/moodle" || : >"$work/moodle"
  grep -vE '/lib/moodlelib\.php$' "$work/pcand.sorted" | sed -n "1,${MAXPLUGFILES}p" >"$work/pfiles" || : >"$work/pfiles"
fi
sort -u "$work/cand" >"$work/cand.sorted"
comm -23 "$work/cand.sorted" "$work/owned" >"$work/all"
# Version markers are only data for the composer root (awk BEGIN reads them);
# they hold no content that is parsed.
grep -E '/version/[0-9][A-Za-z0-9.+_-]*$' "$work/all" >"$work/markers" || : >"$work/markers"
grep -vE '/version/[0-9][A-Za-z0-9.+_-]*$' "$work/all" | grep -vE "^$lockre\$" >"$work/files" || : >"$work/files"
grep -E "^$lockre\$" "$work/all" >"$work/lockfiles" || : >"$work/lockfiles"

# One awk over all files. Prints "eco name version path" (space separated: every
# field is validated to contain no whitespace).
: >"$work/found"
if [ -s "$work/files" ]; then
  cat >"$work/meta.awk" <<'AWK'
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
AWK
  run_awk_files "$work/files" "$work/meta.awk" "$work/found" metadata -v markers="$work/markers"
fi

# Lockfiles (cargo, golang, maven): one awk reads each file itself (bounded size and line
# count, see the header). Sizes come from stat and only regular files get a size: a file that is gone or
# is no regular file any more (a FIFO would block the read) is "not read" (an "unparsed-lockfile" row).
: >"$work/locksizes"
if [ -s "$work/lockfiles" ]; then
  xargs -d '\n' stat -c '%F %s %n' <"$work/lockfiles" 2>/dev/null |
    sed -n -E 's/^regular (empty )?file //p' >"$work/locksizes" || :
fi
if [ -s "$work/lockfiles" ]; then
  cat >"$work/lock.awk" <<'AWK'
# Reads a list of lockfile paths (one per record), parses each in place with getline
# and prints "eco name version path" rows (the same format as the metadata awk).
# A file that is too big, unreadable or incomplete adds "eco unparsed-lockfile unknown path".
BEGIN {
  while ((getline l < sizes) > 0) { n = index(l, " "); size[substr(l, n + 1)] = substr(l, 1, n - 1) + 0 }
  close(sizes)
}
function okver(v) { return v ~ /^[A-Za-z0-9][A-Za-z0-9.+_~!-]*$/ && length(v) <= 64 }
# emit one package; returns 0 when name or version is not acceptable (the file is then incomplete)
function emit(eco, n, v, p) {
  if (!okver(v)) return 0
  if (eco == "cargo" && !(n ~ /^[A-Za-z0-9_][A-Za-z0-9_-]*$/ && length(n) <= 64)) return 0
  if (eco == "golang" && !(n ~ /^[A-Za-z0-9][A-Za-z0-9._~\/-]*$/ && length(n) <= 214)) return 0
  if (eco == "maven" && !(n ~ /^[A-Za-z0-9_][A-Za-z0-9._-]*:[A-Za-z0-9_][A-Za-z0-9._-]*$/ && length(n) <= 200)) return 0
  print eco, n, v, p
  return 1
}
function bad(eco, p) { print eco, "unparsed-lockfile", "unknown", p }
function trim(s) { sub(/^[ \t\r]+/, "", s); sub(/[ \t\r]+$/, "", s); return s }
function unq(s) { sub(/^"/, "", s); sub(/"$/, "", s); return s }

# ---- Cargo.lock ----
function cargo_flush() {
  if (cin && csrc != "") { if (cname == "" || cver == "" || !emit("cargo", cname, cver, cpath)) cok = 0 }
  cname = cver = csrc = ""
}
function parse_cargo(p,   line, r, cnt, npk) {
  cpath = p; cin = 0; cok = 1; cname = cver = csrc = ""; cnt = 0; npk = 0
  while ((r = (getline line < p)) > 0) {
    if (++cnt > 300000) { cok = 0; break }
    line = trim(line)
    if (line == "[[package]]") { cargo_flush(); cin = 1; npk++; continue }
    if (line ~ /^\[/) { cargo_flush(); cin = 0; continue }
    if (!cin) continue
    if (line ~ /^name = "[^"\\]*"$/) cname = unq(substr(line, 8))
    else if (line ~ /^version = "[^"\\]*"$/) cver = unq(substr(line, 11))
    else if (line ~ /^source = "[^"\\]*"$/) csrc = unq(substr(line, 10))
  }
  if (r < 0) cok = 0
  close(p)
  cargo_flush()
  if (npk == 0) cok = 0
  if (!cok) bad("cargo", p)
}

# ---- go.mod ----
function go_req(line, p,   f, n) {
  # "module version" (comment already removed)
  n = split(line, f, /[ \t]+/)
  if (n != 2 || f[2] !~ /^v[0-9]/ || !emit("golang", f[1], f[2], p)) return 0
  return 1
}
function parse_gomod(p,   line, r, cnt, ok, inblock, blk, hasmod, gov, minor, repl, c) {
  ok = 1; inblock = 0; blk = ""; hasmod = 0; gov = ""; repl = 0; cnt = 0
  while ((r = (getline line < p)) > 0) {
    if (++cnt > 100000) { ok = 0; break }
    sub(/[ \t]*\/\/.*$/, "", line)
    line = trim(line)
    if (line == "") continue
    if (inblock) {
      if (line == ")") { inblock = 0; continue }
      if (blk == "require") { if (!go_req(line, p)) ok = 0 }
      else if (blk == "replace") repl = 1
      continue
    }
    if (line ~ /^[a-z]+[ \t]*\($/) { blk = line; sub(/[ \t]*\($/, "", blk); inblock = 1; if (blk == "replace") repl = 1; continue }
    if (line ~ /^module[ \t]/) { hasmod = 1; continue }
    if (line ~ /^go[ \t]+[0-9]/) { gov = trim(substr(line, 3)); continue }
    if (line ~ /^require[ \t]/) { if (!go_req(trim(substr(line, 8)), p)) ok = 0; continue }
    if (line ~ /^replace[ \t]/) { repl = 1; continue }
    if (line ~ /^(toolchain|godebug|exclude|retract|tool|ignore)[ \t]/) continue
    ok = 0
  }
  if (r < 0 || inblock) ok = 0
  close(p)
  if (!hasmod) ok = 0
  # Go 1.17 and later list every module of the build in go.mod (older ones omit indirect ones)
  c = 0
  if (match(gov, /^1\.[0-9]+/)) { minor = substr(gov, 3, RLENGTH - 2) + 0; c = (minor >= 17) }
  if (!ok || !c || repl) bad("golang", p)
}

# ---- gradle.lockfile ----
function parse_gradle(p,   line, r, cnt, ok, a, n) {
  ok = 1; cnt = 0
  while ((r = (getline line < p)) > 0) {
    if (++cnt > 300000) { ok = 0; break }
    line = trim(line)
    if (line == "" || line ~ /^#/ || line ~ /^empty=/) continue
    n = split(line, a, /[:=]/)
    if (n < 3 || line !~ /^[^:=]+:[^:=]+:[^:=]+=/ || !emit("maven", a[1] ":" a[2], a[3], p)) ok = 0
  }
  if (r < 0) ok = 0
  close(p)
  if (!ok) bad("maven", p)
}

# ---- pom.xml ----
# A small tag scanner (no XML library): enough for the dependency lists of real POMs.
# Comments are removed; CDATA, odd element names and unbalanced tags make the file "not parsed".
function pom_isdep(pa) {
  return pa == "project/dependencies/dependency" || pa == "project/dependencyManagement/dependencies/dependency" ||
         pa == "project/profiles/profile/dependencies/dependency" || pa == "project/profiles/profile/dependencyManagement/dependencies/dependency"
}
function pom_text(t) { if (depth > 0 && length(txt[depth]) < 600) txt[depth] = txt[depth] t }
function pom_close(   pa, v, k) {
  pa = ppath[depth]; v = trim(txt[depth])
  if (pa ~ /^project\/properties\/[^\/]+$/) { k = pa; sub(/^project\/properties\//, "", k); prop[k] = v }
  else if (pa == "project/version") pver = v
  else if (pa == "project/groupId") pgid = v
  else if (pa == "project/parent/version") parver = v
  else if (pa == "project/parent/groupId") pargid = v
  else if (depth > 1 && pa ~ /\/dependency\/(groupId|artifactId|version)$/ && pom_isdep(ppath[depth - 1])) {
    k = pa; sub(/^.*\/dependency\//, "", k)
    if (k == "groupId") dg = v; else if (k == "artifactId") da = v; else dv = v
  } else if (pom_isdep(pa)) {
    nd++; DG[nd] = dg; DA[nd] = da; DV[nd] = dv; DM[nd] = (pa ~ /dependencyManagement/)
  }
}
function pom_tag(tag,   nm, sc) {
  if (tag ~ /^<[?!]/) return
  if (tag ~ /^<\//) {
    nm = trim(substr(tag, 3, length(tag) - 3))
    if (depth < 1 || stk[depth] != nm) { pbad = 1; return }
    pom_close(); depth--
    return
  }
  sc = (tag ~ /\/>$/) ? 1 : 0
  nm = trim(substr(tag, 2, length(tag) - 2 - sc)); sub(/[ \t\r].*$/, "", nm)
  if (nm == "" || nm ~ /[^A-Za-z0-9._:-]/) { pbad = 1; return }
  depth++; stk[depth] = nm; ppath[depth] = (depth == 1 ? nm : ppath[depth - 1] "/" nm); txt[depth] = ""
  if (depth == 1) { if (nm != "project") pbad = 1; sawproj = 1 }
  if (pom_isdep(ppath[depth])) { dg = ""; da = ""; dv = "" }
  if (sc) { pom_close(); depth-- }
}
function pom_feed(s,   t, tg, i) {
  pend = pend s " "
  while (match(pend, /<[^<>]*>/)) {
    t = substr(pend, 1, RSTART - 1); tg = substr(pend, RSTART, RLENGTH); pend = substr(pend, RSTART + RLENGTH)
    pom_text(t); pom_tag(tg)
  }
  if ((i = index(pend, "<")) > 0) { pom_text(substr(pend, 1, i - 1)); pend = substr(pend, i) }
  else { pom_text(pend); pend = "" }
  if (length(pend) > 100000) pbad = 1
}
# ${name} from the file's own properties and project/parent coordinates; "" = unresolved
function pom_resolve(s,   it, k, v) {
  for (it = 0; it < 8 && s ~ /\$\{/; it++) {
    if (!match(s, /\$\{[^}]*\}/)) return ""
    k = substr(s, RSTART + 2, RLENGTH - 3)
    if (k in prop) v = prop[k]
    else if (k == "project.version" || k == "pom.version" || k == "version") v = (pver != "" ? pver : parver)
    else if (k == "project.groupId" || k == "pom.groupId" || k == "groupId") v = (pgid != "" ? pgid : pargid)
    else if (k == "project.parent.version") v = parver
    else return ""
    s = substr(s, 1, RSTART - 1) v substr(s, RSTART + RLENGTH)
  }
  return (s ~ /\$\{/ ? "" : s)
}
function parse_pom(p,   line, r, cnt, i, ok, g, a, v) {
  delete prop; delete stk; delete ppath; delete txt; delete DG; delete DA; delete DV; delete DM; delete MV
  depth = 0; nd = 0; pbad = 0; sawproj = 0; pend = ""; pver = ""; pgid = ""; parver = ""; pargid = ""; incom = 0; cnt = 0; ok = 1
  while ((r = (getline line < p)) > 0) {
    if (++cnt > 60000 || pbad) { ok = 0; break }
    if (index(line, "<![CDATA[") > 0) { ok = 0; break }
    # strip comments (they may span lines)
    while (line != "") {
      if (incom) { i = index(line, "-->"); if (!i) { line = ""; break } line = substr(line, i + 3); incom = 0; continue }
      i = index(line, "<!--")
      if (!i) { pom_feed(line); line = ""; break }
      pom_feed(substr(line, 1, i - 1)); line = substr(line, i + 4); incom = 1
    }
  }
  if (r < 0) ok = 0
  close(p)
  if (pbad || incom || depth != 0 || !sawproj) ok = 0
  if (ok) {
    for (i = 1; i <= nd; i++) if (DM[i]) { v = pom_resolve(DV[i]); g = pom_resolve(DG[i]); a = pom_resolve(DA[i]); if (g != "" && a != "" && v != "") MV[g ":" a] = v }
    for (i = 1; i <= nd; i++) {
      if (DM[i]) continue
      g = pom_resolve(DG[i]); a = pom_resolve(DA[i]); v = pom_resolve(DV[i])
      if (v == "" && ((g ":" a) in MV)) v = MV[g ":" a]
      if (g == "" || a == "" || v == "" || v !~ /^[0-9]/ || !emit("maven", g ":" a, v, p)) ok = 0
    }
  }
  if (!ok) bad("maven", p)
}

# ---- one record = one file ----
{
  path = $0
  if (path ~ /\/Cargo\.lock$/) { eco = "cargo"; lim = 8388608 }
  else if (path ~ /\/go\.mod$/) { eco = "golang"; lim = 1048576 }
  else if (path ~ /\/pom\.xml$/) { eco = "maven"; lim = 2097152 }
  else { eco = "maven"; lim = 8388608 }
  if (!(path in size) || size[path] > lim) { bad(eco, path); next }
  if (eco == "cargo") parse_cargo(path)
  else if (eco == "golang") parse_gomod(path)
  else if (path ~ /\/pom\.xml$/) parse_pom(path)
  else parse_gradle(path)
}
AWK
  timeout "$AWKTMO" awk -v sizes="$work/locksizes" -f "$work/lock.awk" <"$work/lockfiles" >>"$work/found" 2>"$work/lock.err" ||
    { cat "$work/lock.err" >&2; echo "lockfile scan failed (or timed out), old file kept" >&2; exit 1; }
fi

# Maven metadata of built artifacts. Unpacked pom.properties files are read as they are, jars and
# wars with "unzip -p" (members are never extracted or run). A listing of the jar finds nested
# jars (Spring Boot, war), whose content is not read: the jar is then not a complete list.
sort -u "$work/jarcand" | comm -23 - "$work/owned" >"$work/jarlist"
: >"$work/jarprops"
nonce="@@$RANDOM$RANDOM$RANDOM$RANDOM"
njar=0
nprop=0
propbytes=0
proptrunc=0
start=$SECONDS
have_unzip=0
if command -v unzip >/dev/null 2>&1; then have_unzip=1; fi
while IFS= read -r f; do
  case "$f" in
    */META-INF/maven/*/*/pom.properties)
      # plain file: at most 64 lines of at most 1 KiB each. Only a regular file is opened (a FIFO would
      # block), and the read has a time limit. A file that is gone gives no record: "not covered".
      # The number of files, their total bytes and the time are capped. A file beyond a cap is not read
      # and the result is partial ("@truncated 1"), never clean.
      nprop=$((nprop + 1))
      if [ "$nprop" -gt "$MAXPOMPROPS" ] || [ "$propbytes" -ge "$MAXPROPBYTES" ] || [ $((SECONDS - start)) -gt "$JARBUDGET" ]; then
        if [ "$proptrunc" -eq 0 ]; then echo "pom.properties files: count, size or time cap reached, the rest is not read (result marked partial)" >&2; fi
        proptrunc=1
        vtrunc=1
        continue
      fi
      printf '%s J %s\n' "$nonce" "$f" >>"$work/jarprops"
      if [ -f "$f" ]; then
        chunk=$(timeout 10 head -n 64 -- "$f" 2>/dev/null | cut -c 1-1024) || chunk=""
        propbytes=$((propbytes + ${#chunk} + 1))
        printf '%s\n' "$chunk" >>"$work/jarprops"
      fi
      printf '%s E\n' "$nonce" >>"$work/jarprops"
      continue ;;
  esac
  njar=$((njar + 1))
  printf '%s J %s\n' "$nonce" "$f" >>"$work/jarprops"
  if [ "$njar" -gt "$MAXJARS" ] || [ $((SECONDS - start)) -gt "$JARBUDGET" ] || [ "$have_unzip" -eq 0 ]; then
    printf '%s X\n%s E\n' "$nonce" "$nonce" >>"$work/jarprops" # not read
    continue
  fi
  jsize=$(stat -c %s -- "$f" 2>/dev/null || echo 0)
  if [ "$jsize" -le 0 ] || [ "$jsize" -gt 536870912 ] || ! listing=$(timeout 10 unzip -Z1 -- "$f" 2>/dev/null); then
    printf '%s X\n%s E\n' "$nonce" "$nonce" >>"$work/jarprops"
    continue
  fi
  case $'\n'"$listing"$'\n' in
    *$'\n'BOOT-INF/lib/*.jar$'\n'* | *$'\n'WEB-INF/lib/*.jar$'\n'* | *$'\n'APP-INF/lib/*.jar$'\n'* | *$'\n'lib/*.jar$'\n'*)
      printf '%s X\n' "$nonce" >>"$work/jarprops" ;;
  esac
  # unzip exits 11 when no member matches: that is a jar without Maven metadata
  case $'\n'"$listing"$'\n' in
    *$'\n'META-INF/maven/*/pom.properties$'\n'*)
      timeout 10 unzip -p -- "$f" 'META-INF/maven/*/*/pom.properties' 2>/dev/null | head -c 262144 | cut -c 1-1024 >>"$work/jarprops" || :
      ;;
    *) printf '%s X\n' "$nonce" >>"$work/jarprops" ;;
  esac
  printf '%s E\n' "$nonce" >>"$work/jarprops"
done <"$work/jarlist"
if [ -s "$work/jarprops" ]; then
  # shellcheck disable=SC2016  # awk program, no shell expansion wanted
  awk -v nonce="$nonce" '
    function flush() {
      if (!inj) return
      if (g != "" || a != "" || v != "") {
        if (g ~ /^[A-Za-z0-9_][A-Za-z0-9._-]*$/ && a ~ /^[A-Za-z0-9_][A-Za-z0-9._-]*$/ &&
            v ~ /^[A-Za-z0-9][A-Za-z0-9.+_~!-]*$/ && length(g) <= 99 && length(a) <= 99 && length(v) <= 64)
          print "maven", g ":" a, v, path
        else x = 1
      }
      g = a = v = ""
    }
    $1 == nonce && $2 == "J" { inj = 1; path = substr($0, length(nonce) + 4); g = a = v = ""; x = 0; got = 0; next }
    $1 == nonce && $2 == "X" { x = 1; next }
    $1 == nonce && $2 == "E" {
      flush()
      # no usable record, or a flagged one: the jar is not a complete list
      if (x || !got) print "maven", "unparsed-lockfile", "unknown", path
      inj = 0; next
    }
    !inj { next }
    {
      sub(/\r$/, "")
      if (match($0, /^(groupId|artifactId|version)=/)) {
        k = substr($0, 1, RLENGTH - 1); val = substr($0, RLENGTH + 1)
        # a key seen twice starts the next artifact record (shaded jars hold many)
        if ((k == "groupId" && g != "") || (k == "artifactId" && a != "") || (k == "version" && v != "")) { flush() }
        if (k == "groupId") g = val; else if (k == "artifactId") a = val; else v = val
        got = 1
      }
    }
  ' "$work/jarprops" >>"$work/found" 2>/dev/null || { echo "jar scan failed" >&2; exit 1; }
fi

# Compiled programs without a lockfile: Go build info and Rust cargo-auditable data. Off unless
# PW_LANG_BINARIES=1 (the unit file reads /etc/patchsight/lang-scan.env). Files are only read,
# never run. A Go or Rust program that gives no readable dependency list becomes a marker row.
bintrunc=0
# "tail | head -c" ends the writer with SIGPIPE: the pipelines below must not fail for that
set +o pipefail
if [ "${PW_LANG_BINARIES:-0}" = 1 ] && [ "${#roots[@]}" -gt 0 ]; then
  MAXBIN=3000    # candidate programs; more are cut and "@truncated 1" is set
  BINBUDGET=240  # seconds for all programs together
  gomagic=$(printf '\377 Go buildinf:')

  # Prints rows "golang name version path" for one Go program (the Go version as module "stdlib").
  # Exit status 1: the build info cannot be read.
  go_scan() {
    local f=$1 off hdr l gv m nb i b sentinel
    off=$(timeout 20 grep -a -b -o -F -m1 -- "$gomagic" "$f" 2>/dev/null | head -n1 | cut -d: -f1) || return 1
    case "$off" in '' | *[!0-9]*) return 1 ;; esac
    # shellcheck disable=SC2207
    hdr=($(tail -c +$((off + 1)) -- "$f" 2>/dev/null | head -c 200 | od -An -v -tu1)) || return 1
    [ "${#hdr[@]}" -ge 40 ] || return 1
    # flag bit 2: version and module text follow inline (Go 1.18 and later); older files hold pointers
    [ $((hdr[15] & 2)) -ne 0 ] || return 1
    l=${hdr[32]}
    [ "$l" -ge 3 ] && [ "$l" -lt 128 ] || return 1
    gv=$(tail -c +$((off + 1 + 33)) -- "$f" 2>/dev/null | head -c "$l")
    [[ "$gv" =~ ^go(1\.[0-9]+(\.[0-9]+)?((rc|beta)[0-9]+)?)([[:space:]].*)?$ ]] || return 1
    gv=${BASH_REMATCH[1]}
    if [[ "$gv" =~ ^1\.[0-9]+$ ]]; then gv="$gv.0"; fi
    printf 'golang stdlib %s %s\n' "$gv" "$f"
    # module text: a varint length, 16 marker bytes, tab separated lines, 16 marker bytes
    m=0; nb=0
    for ((i = 0; i < 4; i++)); do
      b=${hdr[33 + l + i]:-}
      [ -n "$b" ] || return 1
      m=$((m + ((b & 127) << (7 * i)))); nb=$((nb + 1))
      if [ "$b" -lt 128 ]; then break; fi
    done
    if [ "$m" -eq 0 ]; then return 0; fi
    [ "$m" -ge 33 ] && [ "$m" -le 4194304 ] || return 1
    sentinel=$(tail -c +$((off + 1 + 33 + l + nb)) -- "$f" 2>/dev/null | head -c 16 | od -An -v -tx1 | tr -d ' \n')
    [ "$sentinel" = 3077af0c9274080241e1c107e6d618e6 ] || return 1
    tail -c +$((off + 1 + 33 + l + nb + 16)) -- "$f" 2>/dev/null | head -c $((m - 32)) | awk -F'\t' -v p="$f" '
      function flush() {
        if (!have) return
        have = 0
        if (v ~ /^v[0-9][A-Za-z0-9.+_~!-]*$/ && length(v) <= 64 && n ~ /^[A-Za-z0-9][A-Za-z0-9._~\/-]*$/ && length(n) <= 214) print "golang", n, v, p
        else bad = 1
      }
      # Version value of a "-X name=value" linker flag: digits and dots, an optional leading "v".
      function xver(s) {
        sub(/^v/, "", s)
        if (s ~ /^[0-9]+(\.[0-9]+)+([-+.~][A-Za-z0-9.+_~!-]*)?$/ && length(s) <= 60) return "v" s
        return ""
      }
      # The program itself (the "mod" line). A real release version is used as it is. "(devel)" or an empty
      # version (a build from a source tree) takes the version from the build settings: the -X flag of the linker
      # whose variable name ends in "version" or "Version", else the VCS revision as a pseudo version.
      # Prints "gomain <module> <version> <path>"; the version "unknown" when nothing usable exists.
      function mainrow(   mver, d, k, a, i, name, val, last, pass, ts) {
        if (mn !~ /^[A-Za-z0-9][A-Za-z0-9._~\/-]*$/ || length(mn) > 214) return
        # a downloadable module path: the first element has a dot and there is a second element
        # ("command-line-arguments" and "main" name no product)
        if (mn !~ /^[^\/]*\.[^\/]*\/./) return
        mver = mv
        if (mver !~ /^v[0-9][A-Za-z0-9.+_~!-]*$/ || length(mver) > 64) mver = ""
        if (mver == "") {
          d = ld; gsub(/[\\"\047]/, " ", d)
          k = split(d, a, /[ ]+/)
          for (pass = 1; pass <= 2 && mver == ""; pass++) {
            for (i = 1; i <= k && mver == ""; i++) {
              val = ""
              if (a[i] == "-X" && i < k) val = a[i + 1]
              else if (a[i] ~ /^-X=/) val = substr(a[i], 4)
              if (val == "" || index(val, "=") == 0) continue
              name = substr(val, 1, index(val, "=") - 1); val = substr(val, index(val, "=") + 1)
              last = name; sub(/^.*[.\/]/, "", last)
              if (pass == 1 ? tolower(last) == "version" : name ~ /[Vv]ersion$/) mver = xver(val)
            }
          }
        }
        if (mver == "" && length(rev) >= 12 && length(rev) <= 64 && rev !~ /[^0-9a-f]/) {
          ts = vt
          if (ts ~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z$/) gsub(/[-:TZ]/, "", ts)
          else ts = "00010101000000"
          mver = "v0.0.0-" ts "-" substr(rev, 1, 12)
        }
        print "gomain", mn, (mver == "" ? "unknown" : mver), p
      }
      $1 == "mod" { mn = $2; mv = $3; next }
      $1 == "build" {
        if ($2 ~ /^-ldflags=/) ld = ld " " substr($2, 10)
        else if ($2 ~ /^vcs\.revision=/) rev = substr($2, 14)
        else if ($2 ~ /^vcs\.time=/) vt = substr($2, 10)
        next
      }
      $1 == "dep" { flush(); n = $2; v = $3; have = 1; next }
      $1 == "=>" { if (have) { n = $2; v = $3 }; next }  # replaced module: the replacement is what is built
      END { flush(); if (mn != "") mainrow(); if (bad) exit 3 }
    ' || return 1
  }

  # Prints rows "cargo name version path" for one Rust program with a cargo-auditable ".dep-v0"
  # section (a zlib compressed JSON list). Exit status 1: no readable list.
  rust_scan() {
    local f=$1 id shoff shent shnum shstr rows str soff ssize sec off size
    id=$(od -An -v -tu1 -j4 -N2 -- "$f" 2>/dev/null | tr -s ' ') || return 1
    [ "$id" = " 2 1" ] || return 1 # ELF64, little endian
    shoff=$(od -An -v -tu8 -j40 -N8 -- "$f" | tr -d ' ')
    shent=$(od -An -v -tu2 -j58 -N2 -- "$f" | tr -d ' ')
    shnum=$(od -An -v -tu2 -j60 -N2 -- "$f" | tr -d ' ')
    shstr=$(od -An -v -tu2 -j62 -N2 -- "$f" | tr -d ' ')
    [ "$shent" = 64 ] && [ "${shnum:-0}" -gt 0 ] && [ "$shnum" -le 200 ] && [ "${shstr:-0}" -lt "$shnum" ] &&
      [ "${shoff:-0}" -gt 0 ] || return 1
    rows=$(od -An -v -tu8 -w64 -j "$shoff" -N $((shnum * 64)) -- "$f" 2>/dev/null) || return 1
    # file offset and size of the section name table (words of a section header: name|type<<32, flags,
    # address, offset, size, ...)
    str=$(printf '%s\n' "$rows" | awk -v idx="$shstr" 'NR == idx + 1 { print $4, $5 }')
    soff=${str% *}; ssize=${str#* }
    [ -n "$soff" ] && [ "$ssize" -gt 0 ] && [ "$ssize" -le 65536 ] || return 1
    sec=$( { printf '%s\n' "$rows"; echo '--'; od -An -v -tu1 -w1 -j "$soff" -N "$ssize" -- "$f"; } | awk '
      $1 == "--" { instr = 1; next }
      !instr { nm[NR] = $1 % 4294967296; so[NR] = $4; ss[NR] = $5; cnt = NR; next }
      { S = S ($1 == 0 ? "|" : sprintf("%c", $1 + 0)) }
      END { for (i = 1; i <= cnt; i++) if (substr(S, nm[i] + 1, 8) == ".dep-v0|") { print so[i], ss[i]; exit } }
    ') || return 1
    [ -n "$sec" ] || return 1
    off=${sec% *}; size=${sec#* }
    [ "$size" -gt 8 ] && [ "$size" -le 4194304 ] || return 1
    # zlib data: skip the 2 byte header, put a gzip header in front (gzip then writes the data
    # and only complains about the missing trailer)
    { printf '\037\213\010\000\000\000\000\000\000\003'; tail -c +$((off + 1)) -- "$f" | head -c "$size" | tail -c +3; } |
      gzip -dc 2>/dev/null | head -c 16777216 | awk -v p="$f" '
        BEGIN { RS = "\001" }
        function okname(n) { return n ~ /^[A-Za-z0-9_][A-Za-z0-9_-]*$/ && length(n) <= 64 }
        function okver(v) { return v ~ /^[A-Za-z0-9][A-Za-z0-9.+_~!-]*$/ && length(v) <= 64 }
        function fld(s, k,   r) {
          if (!match(s, "\"" k "\":\"[^\"\\\\]*\"")) return ""
          r = substr(s, RSTART + length(k) + 4, RLENGTH - length(k) - 5)
          return r
        }
        { if ($0 !~ /^\{"packages":\[/) exit 3
          n = split($0, el, /\},\{/)
          for (i = 1; i <= n; i++) {
            nm = fld(el[i], "name"); v = fld(el[i], "version"); src = fld(el[i], "source")
            if (nm == "" && v == "") continue
            if (src == "local") continue          # the crates of the workspace itself
            if (!okname(nm) || !okver(v)) { bad = 1; continue }
            print "cargo", nm, v, p; got++
          }
        }
        END { if (bad || !got) exit 3 }
      ' || return 1
  }

  # find executables of a plausible size (a Go or Rust program is never tiny); dpkg files are skipped
  : >"$work/bincand"
  run_find "$work/bincand" "${roots[@]}" -maxdepth "$DEPTH" \
    "${prune[@]}" \( -name .m2 -o -name .gradle -o -path '*/.cargo/registry' -o -path '*/pkg/mod' \) -prune -o \
    -type f -perm /111 -size +100k -regex '/[A-Za-z0-9._+/@-]*' \( -size -262144k -print -o -fprint "$work/over.bin" \)
  note_oversize "$work/over.bin"
  sort -u "$work/bincand" | comm -23 - "$work/owned" >"$work/binlist"
  if [ "$(wc -l <"$work/binlist")" -gt "$MAXBIN" ]; then
    head -n "$MAXBIN" "$work/binlist" >"$work/binlist.cut"
    mv -f "$work/binlist.cut" "$work/binlist"
    bintrunc=1
  fi
  # one grep pass keeps the files with a Go build info marker, a Rust toolchain path or a cargo-auditable section name
  : >"$work/binhit"
  if [ -s "$work/binlist" ]; then
    rc=0
    timeout "$BINBUDGET" xargs -d '\n' -n 20 grep -a -l -F -e "$gomagic" -e '/rustc/' -e '.dep-v0' -- \
      <"$work/binlist" >"$work/binhit" 2>/dev/null || rc=$?
    if [ "$rc" -eq 124 ]; then bintrunc=1; fi
  fi
  binstart=$SECONDS
  while IFS= read -r f; do
    if [ $((SECONDS - binstart)) -gt "$BINBUDGET" ]; then bintrunc=1; break; fi
    magic=$(head -c 4 -- "$f" 2>/dev/null | od -An -v -tx1 | tr -d ' \n') || continue
    [ "$magic" = 7f454c46 ] || continue # ELF only
    if timeout 20 grep -a -q -F -- "$gomagic" "$f" 2>/dev/null; then
      if ! go_scan "$f" >"$work/bin.out" 2>/dev/null; then
        printf 'golang unparsed-lockfile unknown %s\n' "$f" >>"$work/found"
      fi
      cat "$work/bin.out" >>"$work/found"
    else
      if ! rust_scan "$f" >"$work/bin.out" 2>/dev/null; then
        printf 'cargo unparsed-lockfile unknown %s\n' "$f" >>"$work/found"
      fi
      cat "$work/bin.out" >>"$work/found"
    fi
  done <"$work/binhit"
fi
set -o pipefail

# ---- Ruby gems, Perl distributions and metadata probes ("software modules" outside the package manager) ----
# All of it is read from files, nothing is run. Every file name is checked against the plain path alphabet by find.
# Extra gem directories (GEM_HOME of a service user) can be named in PW_GEM_HOMES (space separated).
groots=("${roots[@]}")
gdirs=${PW_GEM_HOMES:-}
if [ -z "${PW_LANG_ROOTS:-}" ]; then gdirs="/var/lib/gems $gdirs"; fi
# shellcheck disable=SC2086  # a word list on purpose
for d in $gdirs; do
  if [ -d "$d" ]; then groots+=("$d"); fi
done
: >"$work/gemcand"
: >"$work/wrapcand"
: >"$work/cpancand"
: >"$work/probecand"
if [ "${#groots[@]}" -gt 0 ]; then
  run_find "$work/gemcand" "${groots[@]}" -maxdepth "$DEPTH" \
    "${prune[@]}" -name node_modules -prune -o \
    -type f -regex '/[A-Za-z0-9._+/@-]*\.gemspec' -path '*/specifications/*' \( -size -256k -print -o -fprint "$work/over.gem" \)
  note_oversize "$work/over.gem"
  # RubyGems wrapper scripts: small executables below a bin directory
  run_find "$work/wrapcand" "${groots[@]}" -maxdepth "$DEPTH" \
    "${prune[@]}" -name node_modules -prune -o \
    -type f -perm /111 -size -16k -regex '/[A-Za-z0-9._+/@-]*' -path '*/bin/*' -print
fi
if [ "${#roots[@]}" -gt 0 ]; then
  # Perl distribution metadata below a directory named perl, perl5 or perl<version>
  run_find "$work/cpancand" "${roots[@]}" -maxdepth "$DEPTH" \
    "${prune[@]}" -name node_modules -prune -o \
    -type f -regextype posix-extended -regex '/[A-Za-z0-9._+/@-]*' \
    -regex '.*/perl[0-9.]*/.*/(MYMETA\.json|META\.json|MYMETA\.yml|META\.yml|\.packlist)' \
    \( -size -256k -print -o -fprint "$work/over.cpan" \)
  note_oversize "$work/over.cpan"
  # version files and headers of known programs, and generic VERSION files
  run_find "$work/probecand" "${roots[@]}" -maxdepth "$DEPTH" \
    "${prune[@]}" \( -name node_modules -o -name vendor -o -name site-packages -o -name dist-packages -o -name .m2 \
                      -o -name .gradle -o -path '*/pkg/mod' -o -path '*/.cargo/registry' \) -prune -o \
    -type f -regextype posix-extended -regex '/[A-Za-z0-9._+/@-]*' \
    \( -regex '.*/lib/GLPI/Agent/Version\.pm' -o -regex '.*/inc/define\.php' -o -regex '.*/src/autoload/constants\.php' \
       -o -regex '.*/include/(apache2/)?ap_release\.h' -o -regex '.*/webdavcgi/(sources/)?(CHANGELOG|VERSION)' \
       -o -name VERSION -o -name version.txt \) \( -size -256k -print -o -fprint "$work/over.probe" \)
  note_oversize "$work/over.probe"
fi

# gemspecs: name and version from the spec, which must agree with the file name "<name>-<version>[-<platform>].gemspec"
sort -u "$work/gemcand" | comm -23 - "$work/owned" >"$work/gemfiles"
if [ -s "$work/gemfiles" ]; then
  cat >"$work/gem.awk" <<'AWK'
    function q(s,   t) {
      if (!match(s, /=[ \t]*["'][^"'\\]+["']/)) return ""
      t = substr(s, RSTART, RLENGTH); sub(/^=[ \t]*["']/, "", t); sub(/["']$/, "", t); return t
    }
    function flush(   base) {
      if (file == "") return
      base = file; sub(/^.*\//, "", base); sub(/\.gemspec$/, "", base)
      if (n ~ /^[A-Za-z0-9][A-Za-z0-9._-]*$/ && v ~ /^[0-9][A-Za-z0-9.]*$/ && length(n) <= 214 && length(v) <= 64 &&
          (base == n "-" v || index(base, n "-" v "-") == 1))
        print "gem", n, v, file
    }
    FNR == 1 { flush(); file = FILENAME; n = v = ""; l = 0 }
    { l++ }
    l > 150 { nextfile }
    n == "" && $0 ~ /^[ \t]*[A-Za-z_]+\.name[ \t]*=/ { n = q($0) }
    v == "" && $0 ~ /^[ \t]*[A-Za-z_]+\.version[ \t]*=/ { v = q($0) }
    END { flush() }
AWK
  run_awk_files "$work/gemfiles" "$work/gem.awk" "$work/found" gemspec
fi

# gem wrappers: "Gem.activate_bin_path('<gem>', ..." in a ruby script. The gem version is the one installed (several: the
# highest, which is what the wrapper starts), or the one the wrapper pins with: version = "= x.y.z".
sort -u "$work/wrapcand" | comm -23 - "$work/owned" >"$work/wrapfiles"
: >"$work/wraphit"
if [ -s "$work/wrapfiles" ]; then
  set +o pipefail
  rc=0
  timeout "$AWKTMO" xargs -d '\n' -n 50 grep -a -l -E 'Gem\.(activate_bin_path|bin_path)\(' -- <"$work/wrapfiles" >"$work/wraphit" 2>/dev/null || rc=$?
  set -o pipefail
  if [ "$rc" -eq 124 ]; then echo "gem wrapper scan timed out, old file kept" >&2; exit 1; fi
fi
if [ -s "$work/wraphit" ]; then
  cat >"$work/wrap.awk" <<'AWK'
    function vcmp(a, b,   x, y, i, m, na, nb) {
      na = split(a, x, "."); nb = split(b, y, "."); m = (na > nb) ? na : nb
      for (i = 1; i <= m; i++) {
        if (x[i] == y[i]) continue
        if (x[i] ~ /^[0-9]+$/ && y[i] ~ /^[0-9]+$/) return (x[i] + 0 > y[i] + 0) ? 1 : -1
        return (x[i] > y[i]) ? 1 : -1
      }
      return 0
    }
    BEGIN {
      while ((getline line < gems) > 0) {
        split(line, f, " ")
        if (f[1] != "gem") continue
        have[f[2] SUBSEP f[3]] = 1
        if (!(f[2] in best) || vcmp(f[3], best[f[2]]) > 0) best[f[2]] = f[3]
      }
      close(gems)
    }
    function flush(   v) {
      if (file == "") return
      if (ok && name ~ /^[A-Za-z0-9][A-Za-z0-9._-]*$/ && length(name) <= 214) {
        v = "unknown"
        if (pin != "" && (name SUBSEP pin) in have) v = pin
        else if (pin == "" && (name in best)) v = best[name]
        print "gemmain", name, v, file
      }
    }
    FNR == 1 { flush(); file = FILENAME; name = pin = ""; ok = ($0 ~ /^#!.*ruby/); l = 0 }
    { l++ }
    l > 80 { nextfile }
    name == "" && match($0, /Gem\.(activate_bin_path|bin_path)\([ \t]*["'][A-Za-z0-9._-]+["']/) {
      s = substr($0, RSTART, RLENGTH); sub(/^.*\([ \t]*["']/, "", s); sub(/["']$/, "", s); name = s
    }
    pin == "" && match($0, /^version[ \t]*=[ \t]*"= [0-9][0-9A-Za-z.]*"/) {
      s = substr($0, RSTART, RLENGTH); sub(/^.*"= /, "", s); sub(/"$/, "", s); pin = s
    }
    END { flush() }
AWK
  grep '^gem ' "$work/found" >"$work/gemrows" || : >"$work/gemrows"
  run_awk_files "$work/wraphit" "$work/wrap.awk" "$work/found" gemwrap -v gems="$work/gemrows"
fi

# Perl distributions: META/MYMETA (name and version of the distribution) and .packlist (only the name from the
# auto/<Module>/ directory, version unknown; dropped when a META file names the same distribution).
sort -u "$work/cpancand" | comm -23 - "$work/owned" >"$work/cpanfiles"
if [ -s "$work/cpanfiles" ]; then
  cat >"$work/cpan.awk" <<'AWK'
    function val(s,   t) {
      if (match(s, /:[ \t]*"[^"\\]*"/)) { t = substr(s, RSTART, RLENGTH); sub(/^:[ \t]*"/, "", t); sub(/"$/, "", t); return t }
      if (match(s, /:[ \t]*[0-9][0-9.]*[ \t]*,?[ \t]*$/)) { t = substr(s, RSTART, RLENGTH); sub(/^:[ \t]*/, "", t); sub(/[ \t,]*$/, "", t); return t }
      return ""
    }
    function yval(s,   t) {
      t = s; sub(/^[^:]*:[ \t]*/, "", t); gsub(/^["']|["']$/, "", t); return t
    }
    function flush(   d, rest) {
      if (file == "") return
      if (kind == "packlist") {
        rest = file
        if (match(rest, /\/auto\/.*\/\.packlist$/)) {
          d = substr(rest, RSTART + 6, RLENGTH - 6 - 10); gsub(/\//, "-", d)
          if (d ~ /^[A-Za-z0-9][A-Za-z0-9_-]*$/ && length(d) <= 214) packlist[d] = file
        }
      } else if (n ~ /^[A-Za-z0-9][A-Za-z0-9._-]*$/ && length(n) <= 214 && v ~ /^v?[0-9][A-Za-z0-9._-]*$/ && length(v) <= 64) {
        if (!((n SUBSEP v) in seen)) { seen[n SUBSEP v] = 1; metaname[n] = 1; print "cpan", n, v, file }
      }
    }
    FNR == 1 {
      flush(); file = FILENAME; n = v = ""; l = 0; ind = -1
      kind = (file ~ /\.packlist$/) ? "packlist" : (file ~ /\.json$/) ? "json" : "yaml"
    }
    { l++; sub(/\r$/, "") }
    l > 400 || kind == "packlist" { nextfile }
    kind == "json" {
      # the top-level keys sit at the indent of the first key line (JSON::PP writes 3 spaces, others 2 or a tab)
      if (ind < 0 && $0 ~ /^[ \t]+"/) { match($0, /^[ \t]*/); ind = RLENGTH }
      if (ind < 0) next
      match($0, /^[ \t]*/)
      if (RLENGTH != ind) next
      s = substr($0, ind + 1)
      if (n == "" && s ~ /^"name"[ \t]*:/) n = val(s)
      else if (v == "" && s ~ /^"version"[ \t]*:/) v = val(s)
      next
    }
    kind == "yaml" {
      if (n == "" && $0 ~ /^name:/) n = yval($0)
      else if (v == "" && $0 ~ /^version:/) v = yval($0)
    }
    END {
      flush()
      for (d in packlist) if (!(d in metaname)) print "cpan", d, "unknown", packlist[d]
    }
AWK
  run_awk_files "$work/cpanfiles" "$work/cpan.awk" "$work/found" cpan
  # awk reads the files in chunks: a .packlist can be in another chunk than the META file of its distribution
  awk '$1 == "cpan" && $3 != "unknown" { m[$2] = 1 } { l[++n] = $0; k[n] = ($1 == "cpan" && $3 == "unknown") ? $2 : "" }
    END { for (i = 1; i <= n; i++) if (k[i] == "" || !(k[i] in m)) print l[i] }' "$work/found" >"$work/found.cpan"
  mv -f "$work/found.cpan" "$work/found"
fi

# Probes: the files of known programs, read for the version only. A probe row is "probe <id> <version> <install dir>".
# The id is in the shipped list (internal/knownmod/known_probes.toml) that holds the NVD product, if there is one.
sort -u "$work/probecand" | comm -23 - "$work/owned" >"$work/probefiles"
if [ -s "$work/probefiles" ]; then
  cat >"$work/probe.awk" <<'AWK'
    function qv(s,   t) {
      if (!match(s, /["'][^"']*["']/)) return ""
      t = substr(s, RSTART + 1, RLENGTH - 2); return t
    }
    function dotted(v) { return (v ~ /^[0-9]+(\.[0-9]+)?(\.[0-9]+)?(\.[0-9]+)?$/ && length(v) <= 32) ? v : "unknown" }
    function emit(id, v, dir) {
      if (dir ~ /^\/[A-Za-z0-9._+\/@-]*$/ && length(dir) > 1) print "probe", id, dotted(v), dir
    }
    function flush(   dir, b) {
      if (file == "") return
      if (kind == "glpiagent") { dir = file; sub(/\/lib\/GLPI\/Agent\/Version\.pm$/, "", dir); emit("glpi-agent", v, dir) }
      else if (kind == "glpi" && seen) { dir = file; sub(/\/(inc\/define|src\/autoload\/constants)\.php$/, "", dir); emit("glpi", v, dir) }
      else if (kind == "apache") {
        dir = file; sub(/\/include(\/apache2)?\/ap_release\.h$/, "", dir)
        if (seen) emit("apache-httpd", (maj != "" && min != "" && pat != "") ? maj "." min "." pat : "unknown", dir)
      }
      else if (kind == "webdavcgi") { dir = file; sub(/\/(sources\/)?(CHANGELOG|VERSION)$/, "", dir); if (seen) emit("webdavcgi", v, dir) }
      else if (kind == "generic" && v != "") print "verfile", file, v
    }
    FNR == 1 {
      flush(); file = FILENAME; v = maj = min = pat = ""; seen = 0; l = 0
      kind = "generic"
      if (file ~ /\/lib\/GLPI\/Agent\/Version\.pm$/) kind = "glpiagent"
      else if (file ~ /\/(inc\/define|src\/autoload\/constants)\.php$/) kind = "glpi"
      else if (file ~ /\/ap_release\.h$/) kind = "apache"
      else if (file ~ /\/webdavcgi\/(sources\/)?(CHANGELOG|VERSION)$/) kind = "webdavcgi"
      if (kind == "webdavcgi") seen = 1
    }
    { l++; sub(/\r$/, "") }
    l > 400 { nextfile }
    kind == "glpiagent" && v == "" && $0 ~ /^[ \t]*(our[ \t]+)?\$VERSION[ \t]*=/ { v = qv($0); if (v == "") v = "unknown"; seen = 1 }
    kind == "glpi" && v == "" && match($0, /define\([ \t]*["']GLPI_VERSION["'][ \t]*,[ \t]*["'][^"']*["']/) {
      v = $0; v = substr(v, RSTART, RLENGTH); sub(/^.*,[ \t]*["']/, "", v); sub(/["']$/, "", v); seen = 1
    }
    kind == "apache" && $0 ~ /^[ \t]*#[ \t]*define[ \t]+AP_SERVER_MAJORVERSION_NUMBER[ \t]+[0-9]+[ \t]*$/ { maj = $NF; seen = 1 }
    kind == "apache" && $0 ~ /^[ \t]*#[ \t]*define[ \t]+AP_SERVER_MINORVERSION_NUMBER[ \t]+[0-9]+[ \t]*$/ { min = $NF; seen = 1 }
    kind == "apache" && $0 ~ /^[ \t]*#[ \t]*define[ \t]+AP_SERVER_PATCHLEVEL_NUMBER[ \t]+[0-9]+[ \t]*$/ { pat = $NF; seen = 1 }
    # WebDAV CGI: a VERSION file holds the version alone; a CHANGELOG starts with it (first non-empty line)
    kind == "webdavcgi" && v == "" && $0 != "" {
      s = $0; sub(/^[ \t]*(Version|version|v|V)?[ \t]*/, "", s)
      if (match(s, /^[0-9]+(\.[0-9]+)+/)) { v = substr(s, 1, RLENGTH); rest = substr(s, RLENGTH + 1); if (rest != "" && rest !~ /^[ \t:,(-]/) v = "unknown" }
      else v = "unknown"
    }
    # a generic VERSION file is one line with a dotted version
    kind == "generic" && l == 1 { if ($0 ~ /^v?[0-9]+\.[0-9]+(\.[0-9]+)?(\.[0-9]+)?$/) { v = $0; sub(/^v/, "", v) } }
    END { flush() }
AWK
  : >"$work/probeout"
  run_awk_files "$work/probefiles" "$work/probe.awk" "$work/probeout" probe
  grep '^probe ' "$work/probeout" >>"$work/found" || :
  is_exe() { [ -f "$1" ] && [ -x "$1" ]; }
  # generic version files count only next to an executable of the same name as the directory (or in its bin/)
  while read -r kind vf ver; do
    [ "$kind" = verfile ] || continue
    dir=${vf%/*}
    base=${dir##*/}
    [ -n "$dir" ] || continue
    id=$(printf '%s' "$base" | tr 'A-Z._' 'a-z--')
    if ! printf '%s' "$id" | grep -qE '^[a-z][a-z0-9-]{1,56}$'; then continue; fi
    if is_exe "$dir/$base" || is_exe "$dir/bin/$base"; then
      printf 'probe file-%s %s %s\n' "$id" "$ver" "$dir" >>"$work/found"
    fi
  done <"$work/probeout"
fi

# Plugins of web applications: one awk over the metadata files. Prints
# "plugin <app>/<kind>/<slug> <version> <path>". Only the head of each file is read.
if [ -s "$work/pfiles" ]; then
  cat >"$work/plugin.awk" <<'AWK'
    BEGIN {
      while ((getline m < moodle) > 0) { sub(/\/lib\/moodlelib\.php$/, "", m); mroot[m] = 1 }
      close(moodle)
    }
    # value between the first pair of quotes after the first "=" or ":" ("" = none)
    function quoted(s) {
      if (!match(s, /[\047"][^\047"]*[\047"]/)) return ""
      return substr(s, RSTART + 1, RLENGTH - 2)
    }
    function trim(v) { gsub(/^[ \t]+/, "", v); gsub(/[ \t\r]+$/, "", v); return v }
    function emit(app, kind, slug, ver, p) {
      if (slug !~ /^[A-Za-z0-9][A-Za-z0-9._-]*$/ || length(slug) > 100) return
      if (ver !~ /^[A-Za-z0-9][A-Za-z0-9.+_~!-]*$/ || length(ver) > 64) ver = "unknown"
      print "plugin", app "/" kind "/" slug, ver, p
    }
    function flush(   slug, m, t, c, dir, ver) {
      if (file == "") return
      if (ft == "wpp") {
        if (pn) emit("wordpress", "plugin", wslug, pv == "" ? "unknown" : pv, file)
      } else if (ft == "wpt") {
        if (pn) emit("wordpress", "theme", wslug, pv == "" ? "unknown" : pv, file)
      } else if (ft == "drupal") {
        if ((dtype == "module" || dtype == "theme" || dtype == "profile") && pv != "VERSION") {
          slug = file; sub(/^.*\//, "", slug); sub(/\.info\.yml$/, "", slug)
          emit("drupal", dtype, slug, pv == "" ? "unknown" : pv, file)
        }
      } else if (ft == "nc") {
        if (pn) emit("nextcloud", "app", pn_id, pv == "" ? "unknown" : pv, file)
      } else if (ft == "glpi") {
        if (pn) { slug = file; sub(/\/setup\.php$/, "", slug); sub(/^.*\//, "", slug); emit("glpi", "plugin", tolower(slug), pv == "" ? "unknown" : pv, file) }
      } else if (ft == "joomla") {
        if (jtype != "") {
          slug = ""
          if (jtype == "component" && match(file, /\/administrator\/components\/com_[^\/]+\//)) { slug = substr(file, RSTART + 26, RLENGTH - 27) }
          else if (jtype == "module" && match(file, /\/mod_[^\/]+\/[^\/]+\.xml$/)) { slug = substr(file, RSTART + 1); sub(/\/.*$/, "", slug) }
          else if (jtype == "plugin" && match(file, /\/plugins\/[^\/]+\/[^\/]+\/[^\/]+\.xml$/)) {
            slug = substr(file, RSTART + 9); sub(/\/[^\/]+\.xml$/, "", slug); gsub(/\//, "_", slug); slug = "plg_" slug
          } else if (jtype == "template" && match(file, /\/templates\/[^\/]+\/templateDetails\.xml$/)) {
            slug = substr(file, RSTART + 11); sub(/\/.*$/, "", slug); slug = "tpl_" slug
          }
          if (slug != "") emit("joomla", jtype, slug, pv == "" ? "unknown" : pv, file)
        }
      } else if (ft == "moodle") {
        if (mseen) {
          slug = file; sub(/\/version\.php$/, "", slug)
          dir = slug; sub(/^.*\//, "", dir)
          t = slug; sub(/\/[^\/]+$/, "", t); sub(/^.*\//, "", t)
          if (t == "blocks") t = "block"
          if (mcomp ~ /^[a-z0-9]+_[a-z0-9_]+$/) c = mcomp; else c = t "_" dir
          ver = mrel != "" ? mrel : mver
          emit("moodle", "plugin", c, ver == "" ? "unknown" : ver, file)
        }
      }
    }
    FNR == 1 {
      flush()
      file = FILENAME; ft = ""; lines = 0; lim = 120
      pn = 0; pv = ""; dtype = ""; jtype = ""; mseen = 0; mcomp = mrel = mver = ""; pn_id = ""; jstart = 0
      if (file ~ /\/wp-content\/plugins\/[^\/]+(\/[^\/]+)?\.php$/) {
        ft = "wpp"; lim = 60
        wslug = file; sub(/^.*\/wp-content\/plugins\//, "", wslug); sub(/\/.*$/, "", wslug); sub(/\.php$/, "", wslug)
      } else if (file ~ /\/wp-content\/themes\/[^\/]+\/style\.css$/) {
        ft = "wpt"; lim = 60
        wslug = file; sub(/^.*\/wp-content\/themes\//, "", wslug); sub(/\/.*$/, "", wslug)
      } else if (file ~ /\.info\.yml$/) {
        if (file !~ /\/core\// && file !~ /\/tests?\//) ft = "drupal"
      } else if (file ~ /\/appinfo\/info\.xml$/) ft = "nc"
      else if (file ~ /\/plugins\/[^\/]+\/setup\.php$/) ft = "glpi"
      else if (file ~ /\.xml$/) ft = "joomla"
      else if (file ~ /\/version\.php$/) {
        t = file; sub(/\/version\.php$/, "", t)
        d = t; sub(/\/[^\/]+$/, "", d)         # the type directory
        if (d ~ /\/admin\/tool$/) { sub(/\/admin\/tool$/, "", d) } else { sub(/\/[^\/]+$/, "", d) }
        if (d in mroot) ft = "moodle"
      }
      if (ft == "") nextfile
    }
    { lines++; sub(/[ \t\r]+$/, "") }
    lines > lim { nextfile }
    ft == "wpp" || ft == "wpt" {
      if (!pn && $0 ~ /^[ \t\/*#@]*(Plugin|Theme) Name:/) pn = 1
      if (pv == "" && match($0, /^[ \t\/*#@]*Version:[ \t]*/)) {
        v = substr($0, RLENGTH + 1); sub(/[ \t]*\*\/.*$/, "", v); pv = trim(v)
      }
      next
    }
    ft == "drupal" {
      if (dtype == "" && $0 ~ /^type:/) { v = $0; sub(/^type:[ \t]*/, "", v); gsub(/[\047" \t]/, "", v); dtype = v }
      if (pv == "" && $0 ~ /^version:/) { v = $0; sub(/^version:[ \t]*/, "", v); sub(/[ \t]*#.*$/, "", v); gsub(/[\047" \t]/, "", v); pv = v }
      next
    }
    ft == "nc" {
      if (pn_id == "" && match($0, /<id>[^<]*<\/id>/)) { pn_id = substr($0, RSTART + 4, RLENGTH - 9); pn = 1 }
      if (pv == "" && match($0, /<version>[^<]*<\/version>/)) pv = trim(substr($0, RSTART + 9, RLENGTH - 19))
      next
    }
    ft == "glpi" {
      if ($0 ~ /define\([ \t]*[\047"]PLUGIN_[A-Za-z0-9_]+_VERSION[\047"]/) {
        pn = 1
        v = $0; sub(/^.*PLUGIN_[A-Za-z0-9_]+_VERSION[\047"][ \t]*,/, "", v); pv = quoted(v)
      }
      next
    }
    ft == "joomla" {
      if (jtype == "" && !jstart && $0 ~ /<(extension|install)[ \t>]/) jstart = 1
      if (jtype == "" && jstart && match($0, /type="[a-z]+"/)) {
        t = substr($0, RSTART + 6, RLENGTH - 7)
        if (t == "component" || t == "module" || t == "plugin" || t == "template") jtype = t
      }
      if (jtype != "" && pv == "" && match($0, /<version>[^<]*<\/version>/)) pv = trim(substr($0, RSTART + 9, RLENGTH - 19))
      next
    }
    ft == "moodle" {
      if ($0 ~ /^[ \t]*\$plugin->component[ \t]*=/) { v = $0; sub(/^[^=]*=/, "", v); mcomp = quoted(v); mseen = 1 }
      if ($0 ~ /^[ \t]*\$plugin->release[ \t]*=/) { v = $0; sub(/^[^=]*=/, "", v); v = quoted(v); sub(/[ \t].*$/, "", v); mrel = v; mseen = 1 }
      if ($0 ~ /^[ \t]*\$plugin->version[ \t]*=/) { v = $0; sub(/^[^=]*=/, "", v); gsub(/[^0-9]/, "", v); mver = v; mseen = 1 }
      next
    }
    END { flush() }
AWK
  run_awk_files "$work/pfiles" "$work/plugin.awk" "$work/found" plugin -v moodle="$work/moodle"
fi

# Normalise python names like PEP 503 for deduplication only (Trivy side does
# its own); dedupe by (ecosystem, name, version, role; probes also by path), keep the first path, count.
{
  printf '#pw-v1 lang\n'
  printf '@generated\t%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  sort -k1,1 -k2,2 -k3,3 -k4,4 "$work/found" | awk -v max="$MAX" -v maxp="$MAXPLUG" -v ptrunc="$ptrunc" -v bintrunc="$bintrunc" -v vtrunc="$vtrunc" '
    BEGIN { OFS = "	"; trunc = (ptrunc + 0 || bintrunc + 0 || vtrunc + 0) ? 1 : 0 }
    { key = $1 SUBSEP (($1 == "golang" || $1 == "maven" || $1 == "cpan") ? $2 : tolower($2)) SUBSEP $3 SUBSEP ($1 == "composer" && $4 ~ /\/vendor\/composer\/installed\.php$/)
      if ($1 == "probe") key = key SUBSEP $4   # the same program in two install directories is two modules
      if (!(key in cnt)) { order[++n] = key; eco[key] = $1; nm[key] = $2; ver[key] = $3; path[key] = $4 }
      cnt[key]++ }
    END {
      for (i = 1; i <= n; i++) {
        k = order[i]
        if (eco[k] == "plugin") { if (++np > maxp) { trunc = 1; continue } }
        else if (++nl > max) { trunc = 1; continue }
        out[++m] = eco[k] OFS nm[k] OFS ver[k] OFS path[k] OFS cnt[k]
      }
      print "@truncated" OFS (trunc ? 1 : 0)
      for (i = 1; i <= m; i++) print out[i]
    }'
  # Paths that could not be read (at most 200, characters outside the path alphabet become "_").
  sort -u "$work/unread" | head -n 200 | sed -e 's|[^A-Za-z0-9._+/@-]|_|g' -e 's|^|@unreadable |'
} >"$tmp"
restrict_file "$tmp"
mv -f "$tmp" "$OUT"
