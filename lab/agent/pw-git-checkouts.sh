#!/bin/bash
# patchsight.git.checkouts  -- ZABBIX-KEYS "git" v1
# Lists the git checkouts in admin-configured directories (default /opt and /srv). PatchSight uses the list
# to find the main software of a host that is a git checkout (for example /opt/mailcow-dockerized) and to
# compare its tag with the latest release. Read-only: runs as the zabbix user, never changes a file, never
# opens a network connection, never runs code of the checkout (no hooks, no build).
#
# Output: "#pw-v1 git", then one tab separated row per checkout:
#   path  remote_url  head_commit  describe  commit_date
# remote_url is the URL of the remote "origin" with any user:password@ and any query removed ("" = no origin). In an
# https URL a removed user or password leaves the text "redacted@": PatchSight then knows that the repository is likely
# private and does not name it to GitHub.
# describe is the output of "git describe --tags" ("" = no tag reachable from HEAD).
# commit_date is the date of the HEAD commit, YYYY-MM-DD ("" = not readable). PatchSight uses it as the version of a
# checkout without a tag. An old agent prints only the first four columns; PatchSight reads both, but never names a
# repository of a four column row to GitHub (that agent leaves no "redacted@" mark).
# "@absent" is the only line after the header when git is not installed. "@truncated" is the last line when the list is
# not complete (more checkouts than the row cap, or a search or a checkout ran out of time).
#
# Which directories: the environment PW_GIT_DIRS (colon separated), else the file /etc/patchsight/git-dirs (one
# absolute directory per line, "#" starts a comment), else /opt and /srv. Only absolute directories that exist.
# Bounds: a checkout is at most 3 directory levels below a search directory (the search sees ".git" at depth
# 4 at the most), at most PW_GIT_MAX rows (default 50), every external command runs under timeout
# (PW_GIT_TIMEOUT seconds, default 5). A tool that fails for one checkout skips that checkout.
set -uo pipefail
export LC_ALL=C
export GIT_OPTIONAL_LOCKS=0 GIT_TERMINAL_PROMPT=0 GIT_CONFIG_NOSYSTEM=1
# No transport at all, and no fetch of a missing object of a partial clone: a checkout can name a program as its remote.
# The variable is stronger than every protocol.* setting of a repository; "none" is no existing protocol.
export GIT_ALLOW_PROTOCOL=none GIT_NO_LAZY_FETCH=1

MAX=${PW_GIT_MAX:-50}
TMO=${PW_GIT_TIMEOUT:-5}
GIT=${PW_GIT_BIN:-git}

printf '#pw-v1 git\n'
if ! command -v "$GIT" >/dev/null 2>&1; then
  printf '@absent\n'
  exit 0
fi

dirs=()
if [ -n "${PW_GIT_DIRS:-}" ]; then
  IFS=: read -r -a dirs <<<"$PW_GIT_DIRS"
elif [ -r /etc/patchsight/git-dirs ]; then
  while IFS= read -r l; do
    l=${l%%#*}
    l=${l//[[:space:]]/}
    [ -n "$l" ] && dirs+=("$l")
  done </etc/patchsight/git-dirs
else
  dirs=(/opt /srv)
fi

# clean: one field, no control characters (tab, newline), at most 300 bytes.
clean() { printf '%s' "$1" | tr -d '\000-\037\177' | cut -c1-300; }
# strip: remove user:password@ of the authority (https: put "redacted@" there) and any query or fragment of a URL.
strip() {
  local u=${1%%\?*}
  u=${u%%#*}
  u=${u#"${u%%[![:space:]]*}"} # no leading blanks: the expressions below are anchored
  printf '%s' "$u" | sed -E -e 's#^([Hh][Tt][Tt][Pp][Ss]://)[^/]*@#\1redacted@#' -e t -e 's#^([A-Za-z][A-Za-z0-9+.-]*://)[^/]*@#\1#'
}

rows=0
cut=0   # 1 = the list is not complete: "@truncated" is the last line
declare -A seen=()
for d in ${dirs[@]+"${dirs[@]}"}; do
  case "$d" in /*) ;; *) continue ;; esac
  [ -d "$d" ] || continue
  while IFS= read -r -d '' g; do
    case "$g" in
      rc=*) [ "${g#rc=}" -le 1 ] || cut=1; continue ;;   # 1 = an unreadable folder; more = time-out or failure
      */.git) ;;
      *) continue ;;   # the empty record before "rc=", or a path cut by the time limit
    esac
    dir=${g%/.git}
    [ -z "${seen[$dir]:-}" ] || continue
    if [ "$rows" -ge "$MAX" ]; then cut=1; break 2; fi
    seen[$dir]=1
    # safe.directory='*' lets the zabbix user read a checkout of another owner. That owner could put settings into
    # .git/config that run a program; these -c settings and the exports above switch off every such setting the read commands use.
    gitc=("$GIT" -c safe.directory='*' -c core.fsmonitor=false -c core.hooksPath=/dev/null -c core.sshCommand=false
      -c core.pager=cat -c core.askPass=false -c protocol.allow=never -c diff.external= -c core.alternateRefsCommand=
      -c log.showSignature=false -c gpg.program=false -c gpg.openpgp.program=false -c gpg.ssh.program=false -c gpg.x509.program=false -C "$dir")
    head=$(timeout "$TMO" "${gitc[@]}" rev-parse HEAD 2>/dev/null) || { case $? in 124 | 137 | 143) cut=1 ;; esac; continue; }
    remote=$(timeout "$TMO" "${gitc[@]}" config --no-includes --get remote.origin.url 2>/dev/null) || remote=""
    desc=$(timeout "$TMO" "${gitc[@]}" describe --tags 2>/dev/null) || desc=""
    cdate=$(timeout "$TMO" "${gitc[@]}" log -1 --no-show-signature --date=short --format=%cd HEAD 2>/dev/null) || cdate=""
    case "$cdate" in [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]) ;; *) cdate="" ;; esac
    printf '%s\t%s\t%s\t%s\t%s\n' "$(clean "$dir")" "$(clean "$(strip "$remote")")" "$(clean "$head")" "$(clean "$desc")" "$cdate"
    rows=$((rows + 1))
  done < <(timeout "$TMO" find "$d" -maxdepth 4 -name .git -prune -print0 2>/dev/null; printf '\0rc=%s\0' "$?")
done
[ "$cut" -eq 0 ] || printf '@truncated\n'
exit 0
