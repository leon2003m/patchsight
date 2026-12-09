#!/bin/bash
# patchsight.docker.image.pkgs  -- ZABBIX-KEYS "docker image packages" v1
# The OS packages of the container images of this host. PatchSight cannot pull an image
# that was built on the host (docker build, compose "build:"; no registry digest), so it
# matches the package list with the Trivy database instead (the same way as the packages
# of the host). Docker with the containerd image store gives such an image a RepoDigest
# that looks like the one of a pulled image, so the host cannot tell them apart. The
# script therefore also reads the images that have a digest, after the ones without. PatchSight
# uses the list of an image with a digest only when the scan from the registry
# is not possible or does not find the image.
#
#   #pw-v1 docker-image-pkgs
#   @image\t<image_id>\t<status>\t<format>\t<pretty_name>      one block per image
#   <package row> ...                                         only when status is "ok"
#   @skipped\t<n>                                             optional: images that were not read
#   @end                                                      required last line
#
# image_id    sha256:<64 hex>, the local image ID (the 8th field of patchsight.docker.containers).
# status      ok | cut | no-os-release | no-pkg-db | unsupported-db | rpm-no-tool | rpm-unreadable | copy-failed
#             Only "ok" has package rows. Every other status means "not scanned", never "no packages".
# format      deb | rpm | pacman | apk (the package database that was read), "-" without one.
# pretty_name PRETTY_NAME of /etc/os-release of the image (PatchSight maps it to the OS like the host OS).
# Package rows (the fields of the host items, "\t" between them):
#   deb     name version arch source source_version      (as patchsight.dpkg)
#   rpm     name epoch version release arch source_rpm   (as patchsight.rpm)
#   pacman  name version arch                            (as patchsight.pacman, without the origin)
#   apk     name version arch origin                     (origin = source package, from /lib/apk/db/installed)
#
# How: the files come out of the container as a tar stream. With the PatchSight Docker info service
# (unix socket /run/patchsight/docker.sock, cmd/pw-docker-info) the service copies only the allowlisted
# package database paths and returns them as a tar. Otherwise (insecure legacy) the script calls
# "docker cp -L <container>:<path> -". Nothing runs inside the container, no code of the image is
# started, no image is pulled. Only plain files of the image are read: /etc/os-release, /var/lib/dpkg/status,
# /var/lib/pacman/local/*/desc, /lib/apk/db/installed and the rpm database directory. The rpm database is binary: it is
# unpacked to a private temporary directory (only if the tar has regular files and directories) and read
# with the rpm tool of the host. A host without the rpm tool reports "rpm-no-tool".
#
# Limits (a limit that is hit never gives a silently partial list: the image is "cut"):
#   PW_IMAGES_MAX      images per host (default 10); the rest is counted in "@skipped". Images
#                      without a registry digest come first, then the ones with a digest.
#   PW_IMAGE_PKGS_MAX  package rows per image (default 4000)
#   PW_IMAGES_BYTES    bytes of all package rows of the host (default 160000; the value must
#                      fit into the 64 KB Zabbix text item after gzip and base64)
#   PW_TAR_MAX         bytes of one tar stream from docker cp (default 134217728)
#
# Docker access is the same as for pw-docker-containers.sh, in the same order: the info service socket
# (PW_DOCKER_INFO_SOCK moves it; needs curl), then INSECURE /etc/patchsight/docker-host or PW_DOCKER_HOST
# (a warning goes to stderr), then the docker CLI default. See the header of pw-docker-containers.sh.
# Failure of the docker daemon makes the script fail (no header): never an empty list.
set -euo pipefail
export LC_ALL=C

PW_IMAGES_MAX=${PW_IMAGES_MAX:-10}
PW_IMAGE_PKGS_MAX=${PW_IMAGE_PKGS_MAX:-4000}
PW_IMAGES_BYTES=${PW_IMAGES_BYTES:-160000}
PW_TAR_MAX=${PW_TAR_MAX:-134217728}

info_sock=${PW_DOCKER_INFO_SOCK:-/run/patchsight/docker.sock}
use_info=0
if [ -S "$info_sock" ]; then
  command -v curl >/dev/null 2>&1 || { echo "curl is needed for the PatchSight Docker info service" >&2; exit 1; }
  use_info=1
fi

if [ "$use_info" -eq 0 ] && ! command -v docker >/dev/null 2>&1; then
  # pw-docker-containers.sh fails on a host with another runtime; here no docker means no local images.
  printf '#pw-v1 docker-image-pkgs\n@end\n'
  exit 0
fi

if [ "$use_info" -eq 1 ]; then
  :
elif [ -n "${PW_DOCKER_HOST:-}" ]; then
  export DOCKER_HOST="$PW_DOCKER_HOST"
  echo "WARNING: insecure Docker access: PW_DOCKER_HOST lets its users read container environment variables. Install pw-docker-info instead." >&2
elif [ -r /etc/patchsight/docker-host ]; then
  DOCKER_HOST=$(head -n1 /etc/patchsight/docker-host)
  export DOCKER_HOST
  echo "WARNING: insecure Docker access: /etc/patchsight/docker-host lets its users read container environment variables. Install pw-docker-info instead." >&2
fi

tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT

clean() { printf '%s' "$1" | tr -d '\000-\037\177'; }

# info <path>: GET from the info service
info() { curl --silent --show-error --fail --max-time 60 --unix-socket "$info_sock" "http://pw$1"; }

# docker_cp <container> <path>: the tar of <path> on stdout. On an error it writes the reason to stderr
# ("Could not find the file", or "too large" for a service answer over its size cap) and fails.
docker_cp() {
  local c=$1 p=$2 code
  if [ "$use_info" -eq 0 ]; then docker cp -L "$c:$p" -; return; fi
  code=$(curl --silent --show-error --max-time 120 --unix-socket "$info_sock" --get --data-urlencode "path=$p" \
    -o "$tmp/info.body" -w '%{http_code}' "http://pw/v1/containers/$c/files") || return 1
  case "$code" in
    200) cat "$tmp/info.body" ;;
    404) echo "Could not find the file $p" >&2; return 1 ;;
    413) echo "too large" >&2; return 1 ;;
    *) echo "info service answered $code" >&2; return 1 ;;
  esac
}

# fetch <container> <path> <out>: the plain file <path> of the container into <out>.
# 0 = ok, 1 = the path does not exist, 2 = longer than PW_TAR_MAX, 3 = another error.
fetch() {
  local c=$1 p=$2 out=$3 size
  docker_cp "$c" "$p" 2>"$tmp/cp.err" | head -c "$((PW_TAR_MAX + 1))" >"$tmp/cp.tar" || true
  size=$(stat -c %s "$tmp/cp.tar")
  if [ "$size" -eq 0 ]; then
    if grep -q -e 'Could not find the file' -e 'No such file or directory' "$tmp/cp.err"; then return 1; fi
    if grep -q 'too large' "$tmp/cp.err"; then return 2; fi
    return 3
  fi
  [ "$size" -le "$PW_TAR_MAX" ] || return 2
  # exactly one entry, a regular file
  [ "$(tar -tvf "$tmp/cp.tar" 2>/dev/null | wc -l)" -eq 1 ] || return 3
  case "$(tar -tvf "$tmp/cp.tar" 2>/dev/null)" in -*) ;; *) return 3 ;; esac
  tar -xOf "$tmp/cp.tar" >"$out" 2>/dev/null || return 3
}

# fetch_dir <container> <path>: the directory <path> into the tar $tmp/cp.tar (same return codes).
fetch_dir() {
  local c=$1 p=$2 size
  docker_cp "$c" "$p" 2>"$tmp/cp.err" | head -c "$((PW_TAR_MAX + 1))" >"$tmp/cp.tar" || true
  size=$(stat -c %s "$tmp/cp.tar")
  if [ "$size" -eq 0 ]; then
    if grep -q -e 'Could not find the file' -e 'No such file or directory' "$tmp/cp.err"; then return 1; fi
    if grep -q 'too large' "$tmp/cp.err"; then return 2; fi
    return 3
  fi
  [ "$size" -le "$PW_TAR_MAX" ] || return 2
}

# deb_rows <status file>: package rows of a dpkg status file, as patchsight.dpkg.
# A package counts when its state (third word of Status) has files on disk: everything except
# not-installed and config-files (the rule of pw-dpkg.sh).
deb_rows() {
  tr -d '\r' <"$1" | awk 'BEGIN { OFS = "\t" }
    function flush() {
      if (pkg != "" && state != "not-installed" && state != "config-files") {
        sn = pkg; sv = ver
        if (src != "") {
          sn = src; i = index(src, " (")
          if (i > 0) { sn = substr(src, 1, i - 1); sv = substr(src, i + 2); sub(/\)$/, "", sv) }
        }
        gsub(/\t/, " ", pkg); gsub(/\t/, " ", ver)
        print pkg, ver, arch, sn, sv
      }
      pkg = ver = arch = src = state = ""
    }
    /^$/ { flush(); next }
    /^Package: /      { pkg = substr($0, 10) }
    /^Version: /      { ver = substr($0, 10) }
    /^Architecture: / { arch = substr($0, 15) }
    /^Source: /       { src = substr($0, 9) }
    /^Status: /       { n = split(substr($0, 9), w, " "); state = w[3] }
    END { flush() }'
}

# pacman_rows <tar of the local database directory>: name, version, architecture of every package
pacman_rows() {
  tar -xOf "$1" --wildcards '*/desc' 2>/dev/null | tr -d '\r' | awk 'BEGIN { OFS = "\t" }
    function flush() { if (name != "") print name, ver, arch; name = ver = arch = ""; want = "" }
    /^%NAME%$/ { flush(); want = "name"; next }
    /^%VERSION%$/ { want = "ver"; next }
    /^%ARCH%$/ { want = "arch"; next }
    /^%/ { want = ""; next }
    /^$/ { want = ""; next }
    want == "name" { name = $0; want = ""; next }
    want == "ver"  { ver = $0; want = ""; next }
    want == "arch" { arch = $0; want = ""; next }
    END { flush() }'
}

# apk_rows <installed file>: name, version, architecture and origin of every package of an Alpine image
apk_rows() {
  tr -d '\r' <"$1" | awk 'BEGIN { OFS = "\t" }
    function flush() { if (name != "") print name, ver, arch, (origin != "" ? origin : name); name = ver = arch = origin = "" }
    /^$/ { flush(); next }
    /^P:/ { name = substr($0, 3) }
    /^V:/ { ver = substr($0, 3) }
    /^A:/ { arch = substr($0, 3) }
    /^o:/ { origin = substr($0, 3) }
    END { flush() }'
}

# One block: sets $status, $format, $pretty and writes the package rows to $tmp/rows.
read_image() {
  local c=$1 rc os=""
  status=ok; format="-"; pretty=""; : >"$tmp/rows"
  rc=0; fetch "$c" /etc/os-release "$tmp/os" || rc=$?
  if [ "$rc" -eq 1 ]; then rc=0; fetch "$c" /usr/lib/os-release "$tmp/os" || rc=$?; fi
  case "$rc" in
    0) os=$(sed -n 's/^PRETTY_NAME=//p' "$tmp/os" | head -n1 | tr -d '\r') ;;
    1) status=no-os-release; return 0 ;;
    2) status="cut"; return 0 ;;
    *) status=copy-failed; return 0 ;;
  esac
  os=${os#\"}; os=${os%\"}; os=${os#\'}; os=${os%\'}
  if ! [[ $os =~ ^[A-Za-z0-9\ ._/()+-]{1,128}$ ]]; then status=no-os-release; return 0; fi
  pretty=$os

  rc=0; fetch "$c" /var/lib/dpkg/status "$tmp/dpkg" || rc=$?
  case "$rc" in
    0) format=deb; deb_rows "$tmp/dpkg" | sort >"$tmp/rows"; return 0 ;;
    2) format=deb; status="cut"; return 0 ;;
    3) status=copy-failed; return 0 ;;
  esac
  rc=0; fetch_dir "$c" /var/lib/pacman/local || rc=$?
  case "$rc" in
    0) format=pacman; pacman_rows "$tmp/cp.tar" | sort >"$tmp/rows"; return 0 ;;
    2) format=pacman; status="cut"; return 0 ;;
    3) status=copy-failed; return 0 ;;
  esac
  local dir
  for dir in /var/lib/rpm /usr/lib/sysimage/rpm; do
    rc=0; fetch_dir "$c" "$dir" || rc=$?
    case "$rc" in
      0) format=rpm; rpm_rows; return 0 ;;
      2) format=rpm; status="cut"; return 0 ;;
      3) status=copy-failed; return 0 ;;
    esac
  done
  rc=0; fetch "$c" /lib/apk/db/installed "$tmp/apk" || rc=$?
  case "$rc" in
    0) format=apk; apk_rows "$tmp/apk" | sort >"$tmp/rows"; return 0 ;;
    2) format=apk; status="cut"; return 0 ;;
    3) status=copy-failed; return 0 ;;
  esac
  status=no-pkg-db
}

# rpm_rows: the tar $tmp/cp.tar holds an rpm database directory. Unpack it only if every entry is a
# regular file or a directory (no link or device: nothing can point out of the temporary directory).
rpm_rows() {
  if ! command -v rpm >/dev/null 2>&1; then status=rpm-no-tool; return 0; fi
  if tar -tvf "$tmp/cp.tar" 2>/dev/null | cut -c1 | grep -q -v -e '^-' -e '^d'; then status=rpm-unreadable; return 0; fi
  rm -rf "$tmp/rpmdb"; mkdir "$tmp/rpmdb"
  tar -xf "$tmp/cp.tar" -C "$tmp/rpmdb" --no-same-owner --no-same-permissions 2>/dev/null || { status=rpm-unreadable; return 0; }
  local d
  d=$(find "$tmp/rpmdb" -mindepth 1 -maxdepth 1 -type d | head -n1)
  [ -n "$d" ] || { status=rpm-unreadable; return 0; }
  if timeout 120 rpm --dbpath "$d" -qa --queryformat '%{NAME}\t%|EPOCH?{%{EPOCH}}:{}|\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n' >"$tmp/rpm.out" 2>/dev/null; then
    awk -F'\t' '$1 != "gpg-pubkey" { print }' "$tmp/rpm.out" | sort >"$tmp/rows"
    # an rpm database without a package is an unreadable one, not an empty image
    [ -s "$tmp/rows" ] || status=rpm-unreadable
  else
    status=rpm-unreadable
  fi
}

# Container list: the list is read before anything is printed, so a daemon error gives no header.
# PW_CONTAINER_FILTER (test only): a docker "--filter" expression, e.g. name=pwtest
# (with the info service only name=<text> works: the container name contains <text>)
filter=()
[ -z "${PW_CONTAINER_FILTER:-}" ] || filter=(--filter "$PW_CONTAINER_FILTER")
declare -A seen=()
ids=()       # images without a registry digest
regids=()    # images with a registry digest, read after them

# $tmp/pairs: "container id <US> image id" lines
if [ "$use_info" -eq 1 ]; then
  list=$(info "/v1/containers?format=tsv")
  nameq=${PW_CONTAINER_FILTER:-}; nameq=${nameq#name=}
  while IFS=$'\x1f' read -r cid name _ imgid _; do
    [ -z "${PW_CONTAINER_FILTER:-}" ] || [[ $name == *"$nameq"* ]] || continue
    [ -z "$cid" ] || printf '%s\x1f%s\n' "$cid" "$imgid"
  done <<<"$list" >"$tmp/pairs"
else
  list=$(docker container ls -a -q --no-trunc "${filter[@]}")
  : >"$tmp/pairs"
  if [ -n "$list" ]; then
    mapfile -t cids <<<"$list"
    docker container inspect --format '{{.Id}}{{"\x1f"}}{{.Image}}' "${cids[@]}" >"$tmp/pairs" || true
  fi
fi

# has_digest <image id>: the image has a registry digest
has_digest() {
  if [ "$use_info" -eq 1 ]; then
    info "/v1/images/$1/repodigests?format=text" 2>/dev/null | grep -q '@sha256:[0-9a-f]'
  else
    docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$1" 2>/dev/null | grep -q '@sha256:[0-9a-f]'
  fi
}

while IFS=$'\x1f' read -r cid imgid; do
  imgid=$(clean "$imgid")
  case "$imgid" in sha256:[0-9a-f]*) ;; *) continue ;; esac
  [ -z "${seen[$imgid]:-}" ] || continue
  # a registry digest means PatchSight scans the image from the registry (same rule as pw-docker-containers.sh)
  seen[$imgid]=$cid
  if has_digest "$imgid"; then
    regids+=("$imgid")
  else
    ids+=("$imgid")
  fi
done <"$tmp/pairs"

body=$tmp/body
: >"$body"
total=0
n=0
skipped=0
while IFS= read -r imgid; do
  [ -n "$imgid" ] || continue
  if [ "$n" -ge "$PW_IMAGES_MAX" ]; then skipped=$((skipped + 1)); continue; fi
  n=$((n + 1))
  read_image "${seen[$imgid]}"
  if [ "$status" = ok ]; then
    rows=$(wc -l <"$tmp/rows")
    size=$(wc -c <"$tmp/rows")
    if [ "$rows" -eq 0 ]; then
      status=no-pkg-db   # a package database without a package is not an empty image
    elif [ "$rows" -gt "$PW_IMAGE_PKGS_MAX" ] || [ $((total + size)) -gt "$PW_IMAGES_BYTES" ]; then
      status="cut"
    fi
  fi
  printf '@image\t%s\t%s\t%s\t%s\n' "$imgid" "$status" "$format" "$pretty" >>"$body"
  if [ "$status" = ok ]; then
    cat "$tmp/rows" >>"$body"
    total=$((total + size))
  fi
done < <({ printf '%s\n' "${ids[@]}" | sort; printf '%s\n' "${regids[@]}" | sort; })
[ "$skipped" -eq 0 ] || printf '@skipped\t%s\n' "$skipped" >>"$body"

printf '#pw-v1 docker-image-pkgs\n'
cat "$body"
printf '@end\n'
