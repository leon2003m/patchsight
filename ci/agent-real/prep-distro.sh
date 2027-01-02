#!/bin/sh
# Runs inside the image build (distro.Dockerfile). Installs systemd (not on Alpine) and the tools the item scripts
# need. No sudo: the agent side must work without it.
set -eu
if command -v apt-get >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq --no-install-recommends systemd systemd-sysv bash coreutils findutils procps util-linux gzip ca-certificates
elif command -v dnf >/dev/null 2>&1; then
  dnf install -y -q --setopt=install_weak_deps=False systemd diffutils findutils procps-ng util-linux gzip
elif command -v zypper >/dev/null 2>&1; then
  zypper --non-interactive --quiet install systemd findutils procps util-linux gzip gawk
elif command -v apk >/dev/null 2>&1; then
  apk add --quiet bash coreutils findutils gzip shadow
else
  echo "prep-distro: no known package manager" >&2
  exit 1
fi
