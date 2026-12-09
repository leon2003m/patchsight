#!/bin/bash
# Self-test of lab/agent/pw-docker-image-pkgs.sh with a fake docker (no daemon needed):
#   bash lab/scripts/test-pw-docker-image-pkgs.sh
# The fake docker serves "docker cp" from fixture directories, as a tar stream on stdout.
# Proves: dpkg, pacman and rpm package lists are read, the other cases give a status and NO
# package rows (never an empty list), images with a registry digest are read after the others, limits cut
# the list, and a daemon error makes the script fail without a header.
# "A && B || C" builds the failure text of check on purpose
# shellcheck disable=SC2015
set -uo pipefail
here=$(dirname -- "$(readlink -f -- "$0")")
script=$here/../agent/pw-docker-image-pkgs.sh
d=$(mktemp -d)
trap 'rm -rf -- "$d"' EXIT
fail=0
bash=$(command -v bash)
mkdir -p "$d/bin" "$d/fs"

# fake docker: container "cN" runs image "sha256:<N repeated>"; fixtures in $d/fs/cN/
cat >"$d/bin/docker" <<'EOT'
#!/bin/bash
fs=$PW_FAKE_FS
case "$1 $2" in
  "container ls") [ -z "${PW_FAKE_LSFAIL:-}" ] || { echo "Cannot connect to the Docker daemon" >&2; exit 1; }
    for c in "$fs"/c*; do basename "$c"; done ;;
  "container inspect")
    shift 2; [ "$1" = --format ] && shift 2
    for c in "$@"; do n=${c#c}; printf '%s\x1fsha256:%s\n' "$c" "$(printf "%064d" "$n")"; done ;;
  "image inspect")
    id=${*: -1}; n=$((10#${id#sha256:}))
    [ -f "$fs/c$n/.registry" ] && echo "reg/img@sha256:$(printf 'a%.0s' $(seq 64))"; exit 0 ;;
  "cp -L")
    src=$3; c=${src%%:*}; p=${src#*:}
    [ -e "$fs/$c$p" ] || { echo "Error response from daemon: Could not find the file $p in container $c" >&2; exit 1; }
    tar -C "$fs/$c$(dirname "$p")" -cf - "$(basename "$p")" ;;
  *) echo "fake docker: $*" >&2; exit 9 ;;
esac
EOT
chmod +x "$d/bin/docker"

mk() { # mk <n> : fresh fixture dir c<n>
  rm -rf "$d/fs/c$1"; mkdir -p "$d/fs/c$1/etc" "$d/fs/c$1/var/lib/dpkg"
}
debstatus() {
  cat <<'EOT'
Package: libc6
Status: install ok installed
Architecture: amd64
Source: glibc
Version: 2.36-9+deb12u7

Package: openssl
Status: install ok installed
Architecture: amd64
Version: 3.0.11-1~deb12u2
Description: multi
 line

Package: oldpkg
Status: deinstall ok config-files
Architecture: all
Version: 1.0

Package: lastpkg
Status: install ok installed
Architecture: all
Source: srcname (4.5-1)
Version: 4.5-1+b1
EOT
}
check() { # check <name> <condition result>
  if [ "$2" = ok ]; then echo "PASS  $1"; else echo "FAIL  $1: $2"; fail=1; fi
}

# 1: Debian image
mk 1; echo 'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"' >"$d/fs/c1/etc/os-release"; debstatus >"$d/fs/c1/var/lib/dpkg/status"
# 2: image with a registry digest (read after the images without one)
mk 2; touch "$d/fs/c2/.registry"
echo 'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"' >"$d/fs/c2/etc/os-release"; debstatus >"$d/fs/c2/var/lib/dpkg/status"
# 3: no os-release
mk 3; debstatus >"$d/fs/c3/var/lib/dpkg/status"
# 4: os-release but no package database
mk 4; echo 'PRETTY_NAME="Weird 1"' >"$d/fs/c4/etc/os-release"
# 5: Alpine
mk 5; echo 'PRETTY_NAME="Alpine Linux v3.20"' >"$d/fs/c5/etc/os-release"; mkdir -p "$d/fs/c5/lib/apk/db"; printf 'C:Q1abc=\nP:musl\nV:1.2.5-r0\nA:x86_64\no:musl\nT:the musl c library\n\nC:Q1def=\nP:libcrypto3\nV:3.3.2-r0\nA:x86_64\no:openssl\n\nP:busybox\nV:1.36.1-r0\nA:x86_64\n' >"$d/fs/c5/lib/apk/db/installed"
# 9: Alpine without an apk database file
mk 9; echo 'PRETTY_NAME="Alpine Linux v3.20"' >"$d/fs/c9/etc/os-release"
# 6: Arch (pacman)
mk 6; echo 'PRETTY_NAME="Arch Linux"' >"$d/fs/c6/etc/os-release"
mkdir -p "$d/fs/c6/var/lib/pacman/local/glibc-2.39-1" "$d/fs/c6/var/lib/pacman/local/bash-5.2-2"
printf '%%NAME%%\nglibc\n\n%%VERSION%%\n2.39-1\n\n%%ARCH%%\nx86_64\n\n%%DEPENDS%%\nx\n' >"$d/fs/c6/var/lib/pacman/local/glibc-2.39-1/desc"
printf '%%NAME%%\nbash\n\n%%VERSION%%\n1:5.2-2\n\n%%ARCH%%\nany\n' >"$d/fs/c6/var/lib/pacman/local/bash-5.2-2/desc"
echo 'x' >"$d/fs/c6/var/lib/pacman/local/bash-5.2-2/files"
# 7: rpm database (a directory with a file)
mk 7; echo 'PRETTY_NAME="Rocky Linux 9.3 (Blue Onyx)"' >"$d/fs/c7/etc/os-release"; mkdir -p "$d/fs/c7/var/lib/rpm"; echo db >"$d/fs/c7/var/lib/rpm/rpmdb.sqlite"

out=$(env PATH="$d/bin:$PATH" PW_FAKE_FS="$d/fs" "$bash" "$script" 2>"$d/err"); rc=$?
check "exit 0" "$([ "$rc" -eq 0 ] && echo ok || echo "rc=$rc $(cat "$d/err")")"
check "header" "$([ "$(echo "$out" | head -n1)" = '#pw-v1 docker-image-pkgs' ] && echo ok || echo no)"
check "end line" "$([ "$(echo "$out" | tail -n1)" = '@end' ] && echo ok || echo no)"
blk() { printf '%s\n' "$out" | awk -v id="sha256:$(printf '%064d' "$1")" '/^@/ { on = ($1 == "@image" && $2 == id) } on { print }'; }
b1=$(blk 1)
check "debian ok + pretty" "$(echo "$b1" | head -n1 | grep -qP '^@image\tsha256:0+1\tok\tdeb\tDebian GNU/Linux 12 \(bookworm\)$' && echo ok || echo "$b1")"
check "debian libc6 with source" "$(echo "$b1" | grep -qP '^libc6\t2.36-9\+deb12u7\tamd64\tglibc\t2.36-9\+deb12u7$' && echo ok || echo "$b1")"
check "debian openssl source = itself" "$(echo "$b1" | grep -qP '^openssl\t3.0.11-1~deb12u2\tamd64\topenssl\t3.0.11-1~deb12u2$' && echo ok || echo "$b1")"
check "debian config-files package left out" "$(echo "$b1" | grep -q oldpkg && echo present || echo ok)"
check "debian Source with version" "$(echo "$b1" | grep -qP '^lastpkg\t4.5-1\+b1\tall\tsrcname\t4.5-1$' && echo ok || echo "$b1")"
check "image with a registry digest has a block, after the ones without" "$(blk 2 | head -n1 | grep -qP '\tok\tdeb\t' && [ "$(printf '%s\n' "$out" | grep -n '^@image' | grep -P 'sha256:0+2\t' | cut -d: -f1)" -gt "$(printf '%s\n' "$out" | grep -n '^@image' | grep -P 'sha256:0+9\t' | cut -d: -f1)" ] && echo ok || blk 2)"
check "no os-release" "$(blk 3 | head -n1 | grep -qP '\tno-os-release\t-\t$' && echo ok || blk 3)"
check "no package database" "$(blk 4 | head -n1 | grep -qP '\tno-pkg-db\t-\tWeird 1$' && echo ok || blk 4)"
b5=$(blk 5)
check "alpine apk rows with origin (own name when none)" "$(echo "$b5" | head -n1 | grep -qP '\tok\tapk\tAlpine Linux v3.20$' && echo "$b5" | grep -qP '^libcrypto3\t3.3.2-r0\tx86_64\topenssl$' && echo "$b5" | grep -qP '^busybox\t1.36.1-r0\tx86_64\tbusybox$' && [ "$(echo "$b5" | wc -l)" -eq 4 ] && echo ok || echo "$b5")"
check "alpine without apk database" "$(blk 9 | head -n1 | grep -qP '\tno-pkg-db\t-\t' && echo ok || blk 9)"
b6=$(blk 6)
check "pacman rows" "$(echo "$b6" | grep -qP '^glibc\t2.39-1\tx86_64$' && echo "$b6" | grep -qP '^bash\t1:5.2-2\tany$' && echo "$b6" | head -n1 | grep -qP '\tok\tpacman\tArch Linux$' && echo ok || echo "$b6")"
check "rpm without rpm tool" "$(blk 7 | head -n1 | grep -qP '\trpm-no-tool\trpm\t' && [ "$(blk 7 | wc -l)" -eq 1 ] && echo ok || blk 7)"

# rpm with a fake rpm tool
cat >"$d/bin/rpm" <<'EOT'
#!/bin/bash
[ -f "$2/rpmdb.sqlite" ] || exit 1
printf 'openssl-libs\t1\t3.0.7\t24.el9\tx86_64\topenssl-3.0.7-24.el9.src.rpm\ngpg-pubkey\t(none)\t1\t2\t(none)\t(none)\nbash\t\t5.1.8\t9.el9\tx86_64\tbash-5.1.8-9.el9.src.rpm\n'
EOT
chmod +x "$d/bin/rpm"
out=$(env PATH="$d/bin:$PATH" PW_FAKE_FS="$d/fs" "$bash" "$script" 2>/dev/null)
b7=$(blk 7)
check "rpm rows via rpm tool, gpg-pubkey left out" "$(echo "$b7" | head -n1 | grep -qP '\tok\trpm\t' && echo "$b7" | grep -qP '^bash\t\t5.1.8\t9.el9\tx86_64\t' && ! echo "$b7" | grep -q gpg-pubkey && echo ok || echo "$b7")"
printf '#!/bin/bash\nexit 1\n' >"$d/bin/rpm"
out=$(env PATH="$d/bin:$PATH" PW_FAKE_FS="$d/fs" "$bash" "$script" 2>/dev/null)
check "rpm tool fails: rpm-unreadable" "$(blk 7 | head -n1 | grep -qP '\trpm-unreadable\t' && echo ok || blk 7)"
rm -f "$d/bin/rpm"

# a symlink in the rpm tar is refused
mk 8; echo 'PRETTY_NAME="Rocky Linux 9.3"' >"$d/fs/c8/etc/os-release"; mkdir -p "$d/fs/c8/var/lib/rpm"; ln -s /etc/passwd "$d/fs/c8/var/lib/rpm/evil"
printf '#!/bin/bash\nexit 0\n' >"$d/bin/rpm"; chmod +x "$d/bin/rpm"
out=$(env PATH="$d/bin:$PATH" PW_FAKE_FS="$d/fs" "$bash" "$script" 2>/dev/null)
check "rpm tar with a symlink is not unpacked" "$(blk 8 | head -n1 | grep -qP '\trpm-unreadable\t' && echo ok || blk 8)"
rm -rf "$d/fs/c8" "$d/bin/rpm"

# limits: too many rows per image -> cut, no rows; too many images -> @skipped
out=$(env PATH="$d/bin:$PATH" PW_FAKE_FS="$d/fs" PW_IMAGE_PKGS_MAX=1 "$bash" "$script" 2>/dev/null)
check "row limit: image is cut, no rows" "$(blk 1 | head -n1 | grep -qP '\tcut\tdeb\t' && [ "$(blk 1 | wc -l)" -eq 1 ] && echo ok || blk 1)"
out=$(env PATH="$d/bin:$PATH" PW_FAKE_FS="$d/fs" PW_IMAGES_BYTES=60 "$bash" "$script" 2>/dev/null)
check "byte limit: image is cut" "$(blk 1 | head -n1 | grep -qP '\tcut\tdeb\t' && echo ok || blk 1)"
out=$(env PATH="$d/bin:$PATH" PW_FAKE_FS="$d/fs" PW_IMAGES_MAX=2 "$bash" "$script" 2>/dev/null)
check "image limit: @skipped" "$(printf '%s\n' "$out" | grep -qP '^@skipped\t[1-9]' && echo ok || echo "$out")"
out=$(env PATH="$d/bin:$PATH" PW_FAKE_FS="$d/fs" PW_TAR_MAX=100 "$bash" "$script" 2>/dev/null)
check "tar limit: cut" "$(blk 1 | head -n1 | grep -qP '\t(cut|no-os-release)\t' && echo ok || blk 1)"

# daemon error: no header, exit != 0
out=$(env PATH="$d/bin:$PATH" PW_FAKE_FS="$d/fs" PW_FAKE_LSFAIL=1 "$bash" "$script" 2>/dev/null); rc=$?
check "daemon error: failure without header" "$([ "$rc" -ne 0 ] && [ -z "$out" ] && echo ok || echo "rc=$rc out=$out")"

# no docker CLI: header and end only
out=$(env PATH="$d/nopath" "$bash" "$script" 2>/dev/null)
check "no docker CLI: empty list" "$([ "$out" = $'#pw-v1 docker-image-pkgs\n@end' ] && echo ok || echo "$out")"

# through the compression wrapper
cp "$here/../agent/pw-compress.sh" "$d/"; cp "$script" "$d/"; chmod +x "$d/pw-docker-image-pkgs.sh"
z=$(env PATH="$d/bin:$PATH" PW_FAKE_FS="$d/fs" "$d/pw-compress.sh" pw-docker-image-pkgs.sh 2>/dev/null)
back=$(printf '%s' "${z#'#pw-gz1 '}" | base64 -d | gzip -dc)
check "compressed value round trips" "$(printf '%s\n' "$back" | head -n1 | grep -q '^#pw-v1 docker-image-pkgs$' && echo ok || echo "$z")"
exit "$fail"
