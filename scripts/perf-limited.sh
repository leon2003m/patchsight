#!/usr/bin/env bash
# Limited-resource load test (docs/SCALE.md, "Load test under resource limits").
#
# Runs the static patchsight binary in Docker with the CPU and memory limits of a small
# production container, on a COPY of a scale database, against a fake Zabbix that serves a
# real-looking fleet (cmd/pw-fakezabbix). The inventory refresh runs every few seconds and
# really writes. The script times the status API and the main UI pages while that goes on
# and prints p50, p95 and max per path. It exits 1 when a limit is broken
# (status API p95 over 1 s, a UI page p95 over 2 s, or any request failed).
#
# Usage: scripts/perf-limited.sh [-d seconds] [-s db-file] [-k keep]
# Environment (all optional):
#   PW_PERF_DB          scale database (default ~/.cache/patchsight-scale/300k.db; a .snap.json must sit next to it)
#   PW_PERF_SECONDS     length of the measured run (default 240)
#   PW_PERF_POLL        poll_interval of the test (default 30s; the refresh runs this often)
#   PW_PERF_CPUS        --cpus (default 2)   PW_PERF_MEM  --memory and --memory-swap (default 2g)
#   PW_PERF_GOMEMLIMIT  GOMEMLIMIT of the container (default 1400MiB)
#   PW_PERF_DEVICE      block device for the throttle, e.g. /dev/sda; with PW_PERF_READ_BPS,
#                       PW_PERF_WRITE_BPS (e.g. 60m), PW_PERF_READ_IOPS, PW_PERF_WRITE_IOPS
#   PW_PERF_START_WAIT  seconds to wait for the start (default 600; the start is slow on a throttled disk)
#   PW_PERF_DOCKER_ARGS extra arguments for docker run (for example -e NAME=value)
#   PW_PERF_BIN         a patchsight binary to test instead of building this tree (compare commits; must be static)
#   PW_PERF_CHURN       hosts whose package list changes at each refresh (default 10)
#   PW_PERF_IMAGE       Docker image that runs the binary (default python:3.13-alpine; any image with /bin/sh)
#   PW_PERF_DIR         work directory (default ~/.cache/pw-perf); never /tmp
#   PW_PERF_HEAVY      1 = also run 3 loops of heavy pages at the same time (/packages, /proposals, /vulns, /hosts,
#                      /history/trends in all ranges, /history/day), a part of them abandoned after 1 s
#   PW_PERF_PORT        base port: UI, status API, fake Zabbix = base, base+1, base+2 (default 28770; ports 18xxx are used by other labs)
set -euo pipefail
export LC_ALL=C

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
work="${PW_PERF_DIR:-$HOME/.cache/pw-perf}"
db="${PW_PERF_DB:-$HOME/.cache/patchsight-scale/300k.db}"
secs="${PW_PERF_SECONDS:-240}"
poll="${PW_PERF_POLL:-30s}"
cpus="${PW_PERF_CPUS:-2}"
mem="${PW_PERF_MEM:-2g}"
gml="${PW_PERF_GOMEMLIMIT:-1400MiB}"
churn="${PW_PERF_CHURN:-10}"
image="${PW_PERF_IMAGE:-python:3.13-alpine}"
port="${PW_PERF_PORT:-28770}"
keep=0
while getopts "d:s:k" o; do
  case "$o" in
    d) secs="$OPTARG" ;;
    s) db="$OPTARG" ;;
    k) keep=1 ;;
    *) echo "usage: $0 [-d seconds] [-s db-file] [-k]" >&2; exit 2 ;;
  esac
done
case "$work" in /tmp|/tmp/*) echo "PW_PERF_DIR must not be under /tmp" >&2; exit 2 ;; esac
[ -f "$db" ] || { echo "scale database $db not found (build one: pw-scalegen, docs/SCALE.md)" >&2; exit 2; }
[ -f "$db.snap.json" ] || { echo "$db.snap.json not found (pw-scalegen writes it next to the database)" >&2; exit 2; }

ui="127.0.0.1:$port"; st="127.0.0.1:$((port+1))"; zb="127.0.0.1:$((port+2))"
for a in "$port" "$((port+1))" "$((port+2))"; do
  if ss -ltn 2>/dev/null | awk '{print $4}' | grep -q ":$a\$"; then echo "port $a is in use; set PW_PERF_PORT" >&2; exit 2; fi
done
name="pw-perf-$port"
run="$work/run-$port"
mkdir -p "$work" "$HOME/.cache/pwmc"
rm -rf "$run"; mkdir -p "$run/data"; chmod 700 "$run"
zpid=""; probe_pids=()

cleanup() {
  for p in "${probe_pids[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null || true; done
  [ -n "$zpid" ] && kill "$zpid" 2>/dev/null || true
  docker rm -f "$name" >/dev/null 2>&1 || true
  [ "$keep" = 1 ] || rm -rf "$run"
}
trap cleanup EXIT

echo "== build (static binaries)"
export TMPDIR="$HOME/.cache/pwmc"
(cd "$root" && CGO_ENABLED=0 GOFLAGS="-mod=vendor -buildvcs=false" go build -trimpath -o "$work/pw-fakezabbix" ./cmd/pw-fakezabbix)
if [ -n "${PW_PERF_BIN:-}" ]; then
  cp "$PW_PERF_BIN" "$work/patchsight"   # a binary built from another commit, to compare
else
  (cd "$root" && CGO_ENABLED=0 GOFLAGS="-mod=vendor -buildvcs=false" go build -trimpath -o "$work/patchsight" ./cmd/patchsight)
fi

echo "== copy database ($(du -h "$db" | cut -f1))"
cp --reflink=auto "$db" "$run/data/patchsight.db"
chmod 600 "$run/data/patchsight.db"
umask 077
printf 'perf-test-token\n' > "$run/data/zabbix_token"
cat > "$run/data/config.toml" <<EOF
listen = "$ui"
allow_tcp_listen = true
status_listen = "$st"
admin_group = "patchsight-admin"
viewer_group = "patchsight-viewer"
db_path = "/data/patchsight.db"
kill_switch_path = "/data/KILL"
cookie_secure = false

[zabbix]
url = "http://$zb/api_jsonrpc.php"
allow_http = true
token_file = "/data/zabbix_token"
timeout = "15s"
poll_interval = "$poll"

[history]
enabled = true

# The feeds are ON, as in production, but their address does not answer: a refresh fails and keeps
# the stored data. With the feeds off the start would first delete the stored KEV and EPSS data.
[exploit]
kev_url = "http://127.0.0.1:9/kev.json"
epss_url = "http://127.0.0.1:9/epss.csv.gz"
allow_http = true
EOF

echo "== start fake Zabbix on $zb"
"$work/pw-fakezabbix" -snap "$db.snap.json" -listen "$zb" -churn "$churn" > "$run/zabbix.log" 2>&1 &
zpid=$!

limits=(--cpus="$cpus" --memory="$mem" --memory-swap="$mem" -e "GOMEMLIMIT=$gml")
if [ -n "${PW_PERF_DEVICE:-}" ]; then
  [ -n "${PW_PERF_READ_BPS:-}" ] && limits+=(--device-read-bps "$PW_PERF_DEVICE:$PW_PERF_READ_BPS")
  [ -n "${PW_PERF_WRITE_BPS:-}" ] && limits+=(--device-write-bps "$PW_PERF_DEVICE:$PW_PERF_WRITE_BPS")
  [ -n "${PW_PERF_READ_IOPS:-}" ] && limits+=(--device-read-iops "$PW_PERF_DEVICE:$PW_PERF_READ_IOPS")
  [ -n "${PW_PERF_WRITE_IOPS:-}" ] && limits+=(--device-write-iops "$PW_PERF_DEVICE:$PW_PERF_WRITE_IOPS")
fi
# shellcheck disable=SC2206
[ -n "${PW_PERF_DOCKER_ARGS:-}" ] && limits+=($PW_PERF_DOCKER_ARGS)
echo "== start patchsight in Docker: ${limits[*]}"
docker rm -f "$name" >/dev/null 2>&1 || true
docker run -d --name "$name" --network host --user "$(id -u):$(id -g)" "${limits[@]}" \
  -v "$work/patchsight:/pw/patchsight:ro" -v "$run/data:/data" \
  --entrypoint /pw/patchsight "$image" -config /data/config.toml >/dev/null

hdr=(-H "X-Forwarded-Email: perf@example.org" -H "X-Forwarded-User: perf" -H "X-Forwarded-Groups: patchsight-admin")
wait_s="${PW_PERF_START_WAIT:-600}"
start_t=$SECONDS
for i in $(seq 1 "$wait_s"); do
  curl -fsS -m 3 "http://$st/api/v1/status" -o /dev/null 2>/dev/null && break
  [ "$i" = "$wait_s" ] && { echo "patchsight did not come up in ${wait_s}s" >&2; docker logs "$name" > "$run/patchsight.log" 2>&1; tail -20 "$run/patchsight.log" >&2; keep=1; exit 1; }
  sleep 1
done
host="$(curl -fsS -m 10 "http://$st/api/v1/status" | grep -o '"name":"[^"]*"' | head -1 | cut -d'"' -f4)"
echo "== up after $((SECONDS - start_t))s; sample host $host"

paths=("/" "/hosts" "/hosts/$host" "/vulns" "/fix" "/fix/kev" "/history/day" "/hosts/$host/report" "/containers" "/packages" "/proposals" "/history/trends?range=30d" "/history/trends?range=90d" "/history/trends?range=365d")
heavy=("/packages" "/proposals" "/vulns" "/hosts" "/history/trends?range=all" "/history/trends?range=365d" "/history/trends?range=90d" "/history/day")
out="$run/samples"; : > "$out"

# probe NAME URL [headers]: one request, one line "name seconds http-code end-time".
probe() {
  local n="$1" u="$2"; shift 2
  local r
  r="$(curl -s -m 30 -o /dev/null -w '%{time_total} %{http_code}' "$@" "$u" 2>/dev/null || true)"
  [ -n "$r" ] || r="30.000 000"
  echo "$n $r $(date +%s.%N | cut -c1-14)" >> "$out"
}

echo "== measure for ${secs}s (refresh every $poll)"
(
  end=$((SECONDS + secs))
  while [ $SECONDS -lt $end ]; do probe "status" "http://$st/api/v1/status"; sleep 0.5; done
) &
probe_pids+=($!)
(
  end=$((SECONDS + secs))
  while [ $SECONDS -lt $end ]; do
    for p in "${paths[@]}"; do probe "ui:$p" "http://$ui$p" "${hdr[@]}"; sleep 0.2; done
  done
) &
probe_pids+=($!)
if [ "${PW_PERF_HEAVY:-0}" = 1 ]; then
  for k in 1 2 3; do
    (
      end=$((SECONDS + secs)); i=$k
      while [ $SECONDS -lt $end ]; do
        p="${heavy[$((i % ${#heavy[@]}))]}"; i=$((i + 1))
        if [ $((i % 3)) = 0 ]; then curl -s -m 1 -o /dev/null "${hdr[@]}" "http://$ui$p" 2>/dev/null || true   # abandoned
        else curl -s -m 30 -o /dev/null "${hdr[@]}" "http://$ui$p" 2>/dev/null || true; fi
      done
    ) &
    probe_pids+=($!)
  done
fi
(
  end=$((SECONDS + secs)); : > "$run/mem"
  while [ $SECONDS -lt $end ]; do docker stats --no-stream --format '{{.MemUsage}}' "$name" 2>/dev/null | cut -d/ -f1 >> "$run/mem" || true; sleep 2; done
) &
probe_pids+=($!)
wait "${probe_pids[@]}"
probe_pids=()

echo "== result (seconds; $cpus cpus, $mem memory, GOMEMLIMIT $gml, poll $poll)"
refreshes="$(grep -c 'host.get' "$run/zabbix.log" || true)"
echo "refreshes during the run: $refreshes"
fail=0
printf '%-32s %6s %8s %8s %8s %6s\n' path n p50 p95 max bad
for n in $(cut -d' ' -f1 "$out" | sort -u); do
  grep "^$n " "$out" | sort -k2 -n | awk -v name="$n" '
    { t[NR]=$2; if ($3 != "200") bad++ }
    END {
      p50 = t[int((NR+1)/2)]; i = int(NR*0.95); if (i < NR*0.95) i++; if (i < 1) i = 1; p95 = t[i]
      lim = (name == "status") ? 1 : 2
      printf "%-32s %6d %8.3f %8.3f %8.3f %6d%s\n", name, NR, p50, p95, t[NR], bad, (p95 > lim || bad > 0) ? "  FAIL" : ""
      exit (p95 > lim || bad > 0) ? 1 : 0
    }' || fail=1
done
docker logs "$name" > "$run/patchsight.log" 2>&1 || true
echo "peak memory sampled: $(sed 's/ //g' "$run/mem" | awk '/GiB/{v=$1+0;v*=1024} /MiB/{v=$1+0} /KiB/{v=$1/1024} v>m{m=v} END{printf "%.0f MiB", m}')"
echo "OOM kills: $(docker inspect -f '{{.State.OOMKilled}} restarts={{.RestartCount}}' "$name" 2>/dev/null)"
echo "== container stats at the end"
docker stats --no-stream --format 'cpu {{.CPUPerc}}  mem {{.MemUsage}}' "$name" || true
if [ "$fail" = 1 ]; then echo "perf-limited: FAILED (limits: status p95 <= 1 s, UI p95 <= 2 s, no failed request)"; exit 1; fi
echo "perf-limited: ok"
