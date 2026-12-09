#!/bin/sh
# Runs INSIDE a fresh test container (piped in by run.sh). Test harness only: it installs what
# Ansible needs on a target (python3, sudo for become) and the harmless package "tree" that the
# package-remove test removes. The playbooks themselves never install python or use raw.
# Usage: prep.sh <python-package> <extra packages...>
set -eu
py="$1"; shift
if command -v apt-get >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq "$py" python3-apt sudo tree "$@"
elif command -v dnf >/dev/null 2>&1; then
  if command -v dnf5 >/dev/null 2>&1; then bind=python3-libdnf5; else bind=python3-dnf; fi
  dnf install -y -q --setopt=install_weak_deps=False "$py" "$bind" sudo tree "$@"
elif command -v zypper >/dev/null 2>&1; then
  zypper --non-interactive --quiet install "$py" sudo tree "$@"
elif command -v apk >/dev/null 2>&1; then
  apk add --quiet "$py" sudo tree "$@"
elif command -v pacman >/dev/null 2>&1; then
  # Arch is rolling: the image tag is old, so synchronise and upgrade first (a partial upgrade is not supported).
  pacman -Syu --noconfirm --quiet
  pacman -S --noconfirm --quiet --needed "$py" sudo tree "$@"
else
  echo "prep: no known package manager" >&2
  exit 1
fi
