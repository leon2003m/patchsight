#!/bin/bash
# patchsight.git.checkouts  -- ZABBIX-KEYS "git" v1
# Lists the git checkouts in admin-configured directories (default /opt and /srv). PatchSight uses the list
# to find the main software of a host that is a git checkout (for example /opt/mailcow-dockerized) and to
# compare its tag with the latest release. Read-only: runs as the zabbix user, never changes a file, never
# opens a network connection, never runs code of the checkout (no hooks, no build).
#
# Output: "#pw-v1 git", then one tab separated row per checkout:
#   path  remote_url  head_commit  describe
# remote_url is the URL of the remote "origin" with any user:password@ and any query removed ("" = no origin).
# describe is the output of "git describe --tags" ("" = no tag reachable from HEAD).
# "@absent" is the only line after the header when git is not installed.
#
# Which directories: the environment PW_GIT_DIRS (colon separated), else the file /etc/patchsight/git-dirs (one
# absolute directory per line, "#" starts a comment), else /opt and /srv. Only absolute directories that exist.
# Bounds: a checkout is at most 3 directory levels below a search directory (the search sees ".git" at depth
# 4 at the most), at most PW_GIT_MAX rows (default 50), every external command runs under timeout
# (PW_GIT_TIMEOUT seconds, default 5). A tool that fails for one checkout skips that checkout.
set -uo pipefail
export LC_ALL=C
export GIT_OPTIONAL_LOCKS=0 GIT_TERMINAL_PROMPT=0 GIT_CONFIG_NOSYSTEM=1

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
# strip: remove user:password@ of the authority and any query or fragment of a URL.
strip() {
  local u=${1%%\?*}
  u=${u%%#*}
  printf '%s' "$u" | sed -E 's#^([A-Za-z][A-Za-z0-9+.-]*://)[^/]*@#\1#'
}

rows=0
declare -A seen=()
for d in "${dirs[@]}"; do
  case "$d" in /*) ;; *) continue ;; esac
  [ -d "$d" ] || continue
  while IFS= read -r -d '' g; do
    [ "$rows" -lt "$MAX" ] || break 2
    dir=${g%/.git}
    [ -z "${seen[$dir]:-}" ] || continue
    seen[$dir]=1
    # safe.directory='*' lets the zabbix user read a checkout of another owner. That owner could put settings into
    # .git/config that run a program; these -c settings switch off every such setting the three read commands use.
    gitc=("$GIT" -c safe.directory='*' -c core.fsmonitor=false -c core.hooksPath=/dev/null -c core.sshCommand=false
      -c core.pager=cat -c core.askPass=false -c protocol.allow=never -c diff.external= -c core.alternateRefsCommand= -C "$dir")
    head=$(timeout "$TMO" "${gitc[@]}" rev-parse HEAD 2>/dev/null) || continue
    remote=$(timeout "$TMO" "${gitc[@]}" config --get remote.origin.url 2>/dev/null) || remote=""
    desc=$(timeout "$TMO" "${gitc[@]}" describe --tags 2>/dev/null) || desc=""
    printf '%s\t%s\t%s\t%s\n' "$(clean "$dir")" "$(clean "$(strip "$remote")")" "$(clean "$head")" "$(clean "$desc")"
    rows=$((rows + 1))
  done < <(timeout "$TMO" find "$d" -maxdepth 4 -name .git -prune -print0 2>/dev/null)
done
exit 0
