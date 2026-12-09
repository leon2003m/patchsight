#!/bin/bash
# patchsight.rpm.origin  -- ZABBIX-KEYS "rpm-origin" v1 (Red Hat family and SUSE hosts)
#   @distro\tknown|unknown
#   <name>\t<version>\t<origin>\t<label>\t<repo>   (only packages NOT from the vendor of the distribution)
#   origin = the RPM vendor of the package with every character outside A-Za-z0-9._+- replaced
#   by "-" ("Docker, Inc." becomes "Docker-Inc."), "unknown-vendor" if the package has none;
#   label and repo are empty (RPM does not record the repository).
#
# Which installed packages did NOT come from the distribution? Trivy only knows the packages of
# the distribution, so for these a CVE scan result of "0" means "not covered". The vendor tag of
# the package is the test: Red Hat family hosts accept their own vendor and "Red Hat, Inc." (the
# clones rebuild Red Hat sources), SUSE hosts accept "SUSE LLC" and openSUSE. EPEL packages
# (vendor "Fedora Project") are reported on a Red Hat family host.
# The distro is "known" if os-release names one of these distributions; otherwise the answer is
# the single line "@distro unknown" and no package lines.
#
# Read-only, one rpm call. Any failure exits non-zero (item "unsupported"). A host without rpm
# (a Debian host) prints "@absent". PW_OS_RELEASE overrides /etc/os-release for the test.
set -euo pipefail
export LC_ALL=C

if ! command -v rpm >/dev/null 2>&1; then
  printf '#pw-v1 rpm-origin\n@absent\n'
  exit 0
fi

id=""
osr=${PW_OS_RELEASE:-/etc/os-release}
if [ -r "$osr" ]; then
  id=$(. "$osr" >/dev/null 2>&1; printf '%s' "${ID:-}")
fi
case "$id" in
  rhel) vendors='^Red Hat' ;;
  centos) vendors='^(CentOS|Red Hat)' ;;
  rocky) vendors='^(Rocky|Red Hat)' ;;
  almalinux) vendors='^(AlmaLinux|Red Hat)' ;;
  ol) vendors='^(Oracle|Red Hat)' ;;
  fedora) vendors='^(Fedora Project|Red Hat)' ;;
  sles | sled | sle-micro) vendors='^SUSE' ;;
  opensuse-leap) vendors='^(openSUSE|SUSE)' ;;
  *) vendors='' ;;
esac

rows=""
if [ -n "$vendors" ]; then
  rows=$(rpm -qa --queryformat '%{NAME}\t%|EPOCH?{%{EPOCH}:}|%{VERSION}-%{RELEASE}\t%{VENDOR}\n' |
    awk -F'\t' -v vendors="$vendors" '
      BEGIN { OFS = "\t" }
      $1 == "gpg-pubkey" { next }
      $3 ~ vendors { next }
      {
        v = $3
        if (v == "" || v == "(none)") v = "unknown-vendor"
        gsub(/[^A-Za-z0-9._+-]/, "-", v); gsub(/-+/, "-", v); sub(/^-/, "", v); sub(/-$/, "", v)
        v = substr(v, 1, 64)
        if (v == "") v = "unknown-vendor"
        sub(/^0:/, "", $2)
        if ($1 !~ /^[A-Za-z0-9][A-Za-z0-9+._-]*$/ || $2 !~ /^[A-Za-z0-9.+:~_^-]+$/) next
        print $1, $2, v, "", ""
      }' | sort)
fi

# The header comes after the last call that can fail: a failed run never
# delivers a header with a partial list.
printf '#pw-v1 rpm-origin\n'
if [ -z "$vendors" ]; then
  printf '@distro\tunknown\n'
else
  printf '@distro\tknown\n'
  if [ -n "$rows" ]; then printf '%s\n' "$rows"; fi
fi
