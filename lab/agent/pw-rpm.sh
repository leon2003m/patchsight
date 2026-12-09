#!/bin/bash
# patchsight.rpm  -- ZABBIX-KEYS "rpm" v1 (Red Hat family and SUSE hosts)
# One line per installed RPM package:
#   <name>\t<epoch>\t<version>\t<release>\t<arch>\t<source_rpm>
# epoch is empty when the package has none; source_rpm is the file name of the source
# package ("openssl-3.0.7-24.el9.src.rpm") or "(none)". The public key pseudo packages
# (gpg-pubkey) are left out. Read-only: it only queries the RPM database, which every user
# can read (on a host with SELinux the Zabbix agent domain needs read access to it, see
# docs/INSTALL.md).
#
# A host without rpm (every Debian or Ubuntu host: the template is linked to all hosts) prints
# the header and "@absent": that is a valid answer, not an error. Any other failure exits
# non-zero (the item turns "unsupported"), so a truncated inventory is never delivered.
set -euo pipefail
export LC_ALL=C

if ! command -v rpm >/dev/null 2>&1; then
  printf '#pw-v1 rpm\n@absent\n'
  exit 0
fi

rows=$(rpm -qa --queryformat '%{NAME}\t%|EPOCH?{%{EPOCH}}:{}|\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n' |
  awk -F'\t' '$1 != "gpg-pubkey" { print }' | sort)
# A Debian host that has the rpm tool installed has an empty database: absent as well.
if [ -z "$rows" ]; then
  printf '#pw-v1 rpm\n@absent\n'
  exit 0
fi
# The header comes after the last call that can fail: a failed run never
# delivers a header with a partial list.
printf '#pw-v1 rpm\n'
printf '%s\n' "$rows"
