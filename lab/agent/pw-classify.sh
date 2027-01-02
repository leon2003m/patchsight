#!/bin/bash
# pw-classify.sh  -- library of the PatchSight agent, sourced by pw-unmanaged-files.sh and pw-discover-scan.sh.
# It has no output of its own and does nothing when it is run. See ZABBIX-KEYS "unmanaged-files".
#
# pw_class <logical path> <real path>   sets REPLY to a class, or to "" (unknown: the default, and the safe side)
# The logical path is the path on the host; the real path is where the file is now (only a test differs).
# A class says what a path is by its PROPERTIES, never by a list of names. It is no vulnerability finding and
# no judgement that the software is safe. PatchSight shows the class and does not count the path as unknown.
#   own-script     a small text file in /usr/local/bin or /usr/local/sbin that starts with "#!" and names a shell or
#                  Python interpreter. Not a symlink, at most 64 KiB, no NUL byte in the first 4 KiB. A script that
#                  carries a marker of a package ecosystem (a RubyGems or pip entry-point wrapper, node_modules)
#                  came from third-party software and stays unknown.
#   compose-stack  a directory that holds a Compose file (compose.yaml, compose.yml, docker-compose.yaml or
#                  docker-compose.yml) and no program (see data-dir). The containers of a stack are scanned by the Docker items.
#   data-dir       a directory below /srv, /var/www/html itself, or one of the FHS data directories of
#                  /usr/local/share (ca-certificates, sgml, xml, man) that holds no program: no file with an execute bit, no
#                  file of a program language (php, cgi, perl, python, ruby, shell, jsp, asp, JavaScript, Java, ...) and no
#                  compiled program (so, dll, exe, wasm). Looked at to depth 4; a folder deeper than that makes it unknown.
# Read-only. It opens a file only to read its first bytes and never runs one. Every find runs under timeout.
# An unreadable or too big path, a time-out or any doubt gives "" (unknown).
#
# The library also holds two helpers that both scripts share:
#   pw_find_programs <seconds> <dir>      prints (NUL separated) the executable regular files up to 4 levels below <dir>
#                                         and the symlinks in a "bin" folder; it never follows a symlink, never crosses into
#                                         another file system and skips trees that hold no user programs. Exit 124 = time-out.
#                                         The stderr of find goes to $PW_FIND_ERR (default: dropped).
#   pw_restrict_file <file>               mode 0640, group of the agent user (PW_AGENT_GROUP or the group of PW_AGENT_USER,
#                                         default zabbix); without a group the file stays root-only (0600).
PW_CLASS_MAXSCRIPT=65536

pw_find_programs() {
  local left=$1 r=$2
  if command -v timeout >/dev/null 2>&1; then set -- timeout "$left" find; else set -- find; fi
  "$@" "$r" -xdev -maxdepth 4 \
    \( -name node_modules -o -name .cache -o -name .git -o -name .npm -o -name .rustup -o -name snap \
       -o -path '*/.cargo/registry' -o -path '*/.local/share' -o -path '*/go/pkg' \) -prune -o \
    \( \( -type f -perm /111 \) -o \( -type l -path '*/bin/*' \) \) -print0 2>"${PW_FIND_ERR:-/dev/null}"
}

# pw_denied_path <stderr line of find>: true for "Permission denied", REPLY = the path. GNU find quotes the path,
# busybox find (Alpine) does not.
pw_denied_path() {
  case "$1" in "find: "*": Permission denied") REPLY=${1#find: }; REPLY=${REPLY%: Permission denied} ;; *) return 1 ;; esac
  case "$REPLY" in \'*\') REPLY=${REPLY#?}; REPLY=${REPLY%?} ;; esac
  case "$REPLY" in /*) ;; *) return 1 ;; esac
}

pw_restrict_file() {
  local f=$1 g=${PW_AGENT_GROUP:-}
  if [ -z "$g" ]; then g=$(id -gn "${PW_AGENT_USER:-zabbix}" 2>/dev/null) || g=""; fi
  if [ -n "$g" ] && chgrp -- "$g" "$f" 2>/dev/null; then
    chmod 0640 -- "$f"
  else
    echo "warning: no agent group found (set PW_AGENT_GROUP): $f stays root-only, the Zabbix item will be unsupported" >&2
    chmod 0600 -- "$f"
  fi
}

pw_class() {
  local lp=$1 rp=$2 line first rest interp t f
  REPLY=
  [ -L "$rp" ] && return 0
  if [ -f "$rp" ]; then
    case "$lp" in
      /usr/local/bin/*/* | /usr/local/sbin/*/*) return 0 ;;   # directly in the folder only
      /usr/local/bin/* | /usr/local/sbin/*) ;;
      *) return 0 ;;
    esac
    t=$(stat -c %s -- "$rp" 2>/dev/null) || return 0
    [ "$t" -le "$PW_CLASS_MAXSCRIPT" ] || return 0
    [ "$(head -c 2 -- "$rp" 2>/dev/null)" = '#!' ] || return 0
    # text: no NUL byte in the first 4 KiB
    [ "$(head -c 4096 -- "$rp" 2>/dev/null | tr -d '\000' | wc -c)" = "$(head -c 4096 -- "$rp" 2>/dev/null | wc -c)" ] || return 0
    line=$(head -n 1 -- "$rp" 2>/dev/null | tr -d '\r') || return 0
    line=${line#'#!'}
    # "#!/usr/bin/env [-S] interpreter": the interpreter is the first word that is not an option
    read -r first rest <<<"$line"
    interp=${first##*/}
    if [ "$interp" = env ]; then
      interp=
      for t in $rest; do case "$t" in -*) ;; *) interp=${t##*/}; break ;; esac; done
    fi
    case "$interp" in
      sh | bash | dash | ash | ksh | zsh | python | python2 | python3 | python3.[0-9] | python3.[0-9][0-9]) ;;
      *) return 0 ;;
    esac
    if grep -qaE 'RubyGems|pkg_resources|__requires__|console_scripts|importlib[._]metadata|node_modules' -- "$rp" 2>/dev/null; then return 0; fi
    REPLY=own-script
    return 0
  fi
  [ -d "$rp" ] || return 0
  for f in compose.yaml compose.yml docker-compose.yaml docker-compose.yml; do
    if [ -f "$rp/$f" ] && [ ! -L "$rp/$f" ]; then
      # a source tree can ship a Compose file and run natively: only a folder without any program is a stack
      if pw_no_program "$rp"; then REPLY=compose-stack; fi
      return 0
    fi
  done
  case "$lp" in
    /var/www/html | /usr/local/share/ca-certificates | /usr/local/share/sgml | /usr/local/share/xml | /usr/local/share/man) ;;
    /srv/*/*) return 0 ;;   # only the folders directly below /srv
    /srv/*) ;;
    *) return 0 ;;
  esac
  if pw_no_program "$rp"; then REPLY=data-dir; fi
  return 0
}

# pw_no_program <dir>: true only when the folder surely holds no program: no file with an execute bit, no file of a program
# language or a compiled program, and no folder deeper than the search looks. Any error or time-out is false (unknown).
pw_no_program() {
  local hit rc=0
  hit=$(timeout 2 find -P "$1" -maxdepth 4 \( -type f \( -perm /111 -o -iname '*.php' -o -iname '*.php[0-9]' -o -iname '*.phtml' \
    -o -iname '*.phar' -o -iname '*.cgi' -o -iname '*.fcgi' -o -iname '*.pl' -o -iname '*.pm' -o -iname '*.py' -o -iname '*.pyc' \
    -o -iname '*.rb' -o -iname '*.sh' -o -iname '*.jsp' -o -iname '*.asp' -o -iname '*.aspx' -o -iname '*.js' -o -iname '*.mjs' \
    -o -iname '*.cjs' -o -iname '*.jar' -o -iname '*.war' -o -iname '*.ear' -o -iname '*.class' -o -iname '*.dll' -o -iname '*.exe' \
    -o -iname '*.so' -o -iname '*.so.*' -o -iname '*.node' -o -iname '*.wasm' \) \) \
    -print -quit 2>/dev/null) || rc=$?
  [ "$rc" -eq 0 ] && [ -z "$hit" ] || return 1
  # a folder at the last level holds files that were not looked at (-mindepth: the folder name is never read as a pattern)
  hit=$(timeout 2 find -P "$1" -mindepth 4 -maxdepth 4 -type d -print -quit 2>/dev/null) || return 1
  [ -z "$hit" ]
}
