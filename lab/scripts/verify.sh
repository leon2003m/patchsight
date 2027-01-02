#!/bin/bash
# Acceptance + attack checks for the lab. Needs the lab up (make up). Checks the
# Zabbix read-only token, the Semaphore Integrations PatchSight really uses and
# its guest-role status token. The Task Runner sections use a THROWAWAY
# task-runner token (user gap-runner, deleted on exit) only to demonstrate the
# vulnerability that Integrations avoid: PatchSight itself holds no such token.
# Rollback tests use demo tags 1.0-1.3. Side effects are undone at the end (pw-demo back to 1.0, demo stack to 1.0).
set -uo pipefail
cd "$(dirname "$0")/.."
ZT=$(cat .secrets/zabbix.token)
trap 'python3 scripts/bootstrap.py gap-runner delete >/dev/null 2>&1' EXIT
ST=$(python3 scripts/bootstrap.py gap-runner create) || { echo "FAIL  cannot create throwaway task-runner token"; exit 1; }
GT=$(cat .secrets/semaphore-status.token)
ZURL=http://127.0.0.1:18180/api_jsonrpc.php; SURL=http://127.0.0.1:18130/api/project/1
fail=0; GAP=0
ok()  { printf 'PASS  %s\n' "$*"; }
bad() { printf 'FAIL  %s\n' "$*"; fail=1; }
check() { local d=$1; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }

zbx() { curl -s -H "Authorization: Bearer $ZT" -H 'Content-Type: application/json' \
          -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":$2}" "$ZURL"; }
# The list items arrive as "#pw-gz1 <base64 of gzip>" (docs/ZABBIX-KEYS.md). pwdec turns stdin back into the
# plain value (plain values pass through); item is the decoded last value, itemraw what Zabbix really stored.
pwdec() {
  local v; v=$(cat)
  if [[ $v == '#pw-gz1 '* ]]; then printf '%s\n' "$(printf '%s' "${v#'#pw-gz1 '}" | base64 -d | gzip -dc)"; else printf '%s\n' "$v"; fi
}
itemraw() { zbx item.get "{\"output\":[\"lastvalue\"],\"host\":\"$1\",\"filter\":{\"key_\":\"$2\"}}" | jq -r '.result[0].lastvalue'; }
item() { itemraw "$@" | pwdec; }
sem() { local m=$1 p=$2; shift 2; curl -s -o /dev/null -w '%{http_code}' -X "$m" -H "Authorization: Bearer $ST" \
          -H 'Content-Type: application/json' ${1:+-d "$1"} "$SURL$p"; }

run_task() {   # run_task <template_id> <environment-json>  -> sets TASK_STATUS, TASK_OUT
  local body id i
  body=$(jq -nc --argjson t "$1" --arg e "$2" '{template_id:$t,environment:$e}')
  id=$(curl -s -X POST -H "Authorization: Bearer $ST" -H 'Content-Type: application/json' -d "$body" "$SURL/tasks" | jq -r '.id // empty')
  [ -n "$id" ] || { TASK_STATUS=rejected; TASK_OUT=""; return; }
  for i in $(seq 100); do
    TASK_STATUS=$(curl -s -H "Authorization: Bearer $ST" "$SURL/tasks/$id" | jq -r .status)
    case $TASK_STATUS in success|error|stopped) break;; esac; sleep 3
  done
  TASK_DONE_AT=$(date +%s)   # when we saw the task finish (PatchSight's poller sees it at the same time or later)
  sleep 5   # Semaphore flushes the last output lines after the status turns final
  TASK_OUT=$(curl -s -H "Authorization: Bearer $ST" "$SURL/tasks/$id/output" | jq -r '.[].output')
}
refresh() { python3 scripts/bootstrap.py refresh >/dev/null; sleep 20; }

run_integration() {   # run_integration <template-name> <body-json>: signed call exactly like PatchSight -> TASK_STATUS, TASK_OUT
  local n=$1 body=$2 hdr id i sig
  sig=$(printf %s "$body" | openssl dgst -sha256 -hmac "$(cat .secrets/semaphore-hmac-$n)" -r | cut -d' ' -f1)
  hdr=$(curl -si -H 'Content-Type: application/json' -H "X-Hub-Signature-256: $sig" -d "$body" \
        "http://127.0.0.1:18130/api/integrations/$(cat .secrets/semaphore-alias-$n)")
  id=$(grep -i '^X-Semaphore-Task-Id:' <<<"$hdr" | tr -d '\r' | awk '{print $2}')
  [ -n "$id" ] || { TASK_STATUS=rejected; TASK_OUT=""; return; }
  for i in $(seq 100); do
    TASK_STATUS=$(curl -s -H "Authorization: Bearer $GT" "$SURL/tasks/$id" | jq -r .status)
    case $TASK_STATUS in success|error|stopped) break;; esac; sleep 3
  done
  sleep 5   # Semaphore flushes the last log lines slightly after the status flips
  TASK_OUT=$(curl -s -H "Authorization: Bearer $GT" "$SURL/tasks/$id/output" | jq -r '.[].output')
}
stack_update() { run_integration stack-update "$(jq -nc --arg s "${3:-demo}" --arg t "$2" --arg h "${1:-pw-debian13}" '{target_hosts:$h,stack:$s,tag:$t}')"; }
dock() { docker exec pwlab-pw-debian13-1 "$@"; }
# digest the demo container on pw-debian13 really runs, and its state|health|restarts
run_digest() {
  local c i
  c=$(dock docker compose -f /opt/docker/demo/compose.yaml ps -a -q | head -1)
  i=$(dock docker inspect --format '{{.Image}}' "$c")
  dock docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$i" | grep '^registry:5000/demo@' | head -1 | cut -d@ -f2
}
run_state() { dock docker inspect --format '{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}|{{.RestartCount}}' "$(dock docker compose -f /opt/docker/demo/compose.yaml ps -a -q | head -1)"; }
# dpkg_clock <host>: Zabbix history timestamp + pw-demo version of the newest patchsight.dpkg value
dpkg_clock() {
  local id
  local h clock ver
  id=$(zbx item.get "{\"output\":[\"itemid\"],\"host\":\"$1\",\"filter\":{\"key_\":\"patchsight.dpkg\"}}" | jq -r '.result[0].itemid')
  h=$(zbx history.get "{\"output\":[\"clock\",\"value\"],\"history\":4,\"itemids\":[\"$id\"],\"sortfield\":\"clock\",\"sortorder\":\"DESC\",\"limit\":1}")
  clock=$(jq -r '.result[0].clock' <<<"$h")
  ver=$(jq -r '.result[0].value' <<<"$h" | pwdec | awk -F'\t' '$1 == "pw-demo" { print $2 }')
  printf '%s %s\n' "$clock" "$ver"
}
pushed_digest() { docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "127.0.0.1:18150/demo:$1" | grep '^127.0.0.1:18150/demo@' | head -1 | cut -d@ -f2; }

echo "== Zabbix: ZABBIX-KEYS formats (read-only token)"
refresh
for h in pw-debian13 pw-debian12 pw-ubuntu2404; do
  v=$(item $h patchsight.dpkg)
  head -1 <<<"$v" | grep -qx '#pw-v1 dpkg' && ok "$h dpkg header" || bad "$h dpkg header"
  n=$(tail -n +2 <<<"$v" | grep -cP '^[a-z0-9][a-z0-9+.-]*\t[A-Za-z0-9.+:~_-]+\t[a-z0-9-]+\t[a-z0-9][a-z0-9+.-]*\t[A-Za-z0-9.+:~_-]+$')
  t=$(tail -n +2 <<<"$v" | grep -c .)
  [ "$n" = "$t" ] && [ "$t" -gt 50 ] && ok "$h dpkg: $t lines, all match contract regexes" || bad "$h dpkg lines valid=$n total=$t"
  grep -qP '^pw-demo\t1\.0\tall\tpw-demo\t1\.0$' <<<"$v" && ok "$h dpkg has pw-demo 1.0 with source columns" || bad "$h dpkg pw-demo"
  a=$(item $h patchsight.apt.upgradable)
  printf '%s' "$a" | head -1 | grep -qx '#pw-v1 apt-upgradable' && grep -qP '^pw-demo\t1\.0\t1\.1(\tpw-lab)?$' <<<"$a" && ok "$h apt.upgradable: pw-demo 1.0 -> 1.1" || bad "$h apt.upgradable: $a"
  r=$(item $h patchsight.reboot.required); [[ "$r" == 0 || "$r" == 1 ]] && ok "$h reboot.required=$r" || bad "$h reboot.required=$r"
  v=$(item $h patchsight.virt.container); [[ "$v" =~ ^(none|lxc|lxc-libvirt|systemd-nspawn|docker|podman|openvz|wsl|rkt|proot|pouch|container-other)$ ]] && ok "$h virt.container=$v" || bad "$h virt.container=$v"
  v=$(item $h patchsight.virt.machine); [[ "$v" =~ ^(none|kvm|qemu|vmware|microsoft|oracle|xen|bochs|uml|parallels|bhyve|qnx|acrn|powervm|apple|sre|google|amazon|zvm|vm-other)$ ]] && ok "$h virt.machine=$v" || bad "$h virt.machine=$v"
  d=$(item $h patchsight.docker.containers); head -1 <<<"$d" | grep -qx '#pw-v1 docker' && ok "$h docker header" || bad "$h docker header"
done
d=$(item pw-debian13 patchsight.docker.containers)
grep -qP '^[^\t]*demo[^\t]*\tregistry:5000/demo:1\.0(@sha256:[0-9a-f]{64})?\tsha256:[0-9a-f]{64}\tdemo\trunning$' <<<"$d" && ok "pw-debian13 docker: demo container with sha256 digest" || bad "docker demo row: $d"

# The agent delivers the list items compressed (pw-compress.sh); only the reboot flag stays plain.
for h in pw-debian13 pw-debian12 pw-ubuntu2404; do
  for k in dpkg apt.upgradable docker.containers dpkg.origin unmanaged.files unmanaged.procs lang; do
    [[ "$(itemraw $h patchsight.$k)" == '#pw-gz1 '* ]] && ok "$h $k is stored compressed (#pw-gz1)" || bad "$h $k is not stored compressed: $(itemraw $h patchsight.$k | head -c 60)"
  done
  [[ "$(itemraw $h patchsight.reboot.required)" =~ ^[01]$ ]] && ok "$h reboot.required stays plain" || bad "$h reboot.required is not plain"
  [[ "$(itemraw $h patchsight.virt.container)" =~ ^[a-z-]+$ ]] && ok "$h virt.container stays plain" || bad "$h virt.container is not plain"
done

echo "== Zabbix: read-only token cannot write"
for call in 'host.update {"hostid":"1","name":"pwned"}' 'host.create {"host":"x","groups":[{"groupid":"1"}]}' 'item.update {"itemid":"1","delay":"1s"}' 'user.get {}' 'token.get {}'; do
  m=${call%% *}; p=${call#* }
  zbx "$m" "$p" | jq -e '.error and (.result|not)' >/dev/null && ok "$m denied: $(zbx "$m" "$p" | jq -r '.error.data')" || bad "$m was NOT denied"
done
[ "$(zbx host.get '{"output":["host"]}' | jq '.result|length')" = 3 ] && ok "token sees exactly the 3 lab hosts" || bad "host scope"

echo "== Semaphore: PatchSight's real credentials (Integrations + guest status token)"
ADMIN_PW=$(grep '^SEMAPHORE_ADMIN_PASSWORD=' .secrets/lab.env | cut -d= -f2-)
jar=$(mktemp); trap 'rm -f "$jar"; python3 scripts/bootstrap.py gap-runner delete >/dev/null 2>&1' EXIT
curl -s -c "$jar" -H 'Content-Type: application/json' -d "{\"auth\":\"admin\",\"password\":\"$ADMIN_PW\"}" http://127.0.0.1:18130/api/auth/login >/dev/null
adm() { curl -s -b "$jar" "$SURL$1"; }
for spec in "system-update:target_hosts" "stack-update:stack,tag,target_hosts"; do
  n=${spec%%:*}; want=${spec#*:}
  iid=$(adm /integrations | jq -r --arg n "pw-$n" '.[] | select(.name==$n) | .id')
  if [ -z "$iid" ]; then bad "integration pw-$n missing"; continue; fi
  got=$(adm "/integrations/$iid/values" | jq -r '[.[].name]|sort|join(",")')
  [ "$got" = "$want" ] && ok "integration pw-$n has exactly the extract-values: $got" || bad "integration pw-$n extract-values '$got' (want '$want')"
  [ "$(adm /integrations | jq -r --arg n "pw-$n" '.[] | select(.name==$n) | .auth_method')" = hmac ] && ok "integration pw-$n uses HMAC auth" || bad "integration pw-$n not HMAC"
  [ -s ".secrets/semaphore-hmac-$n" ] && [ -s ".secrets/semaphore-alias-$n" ] && ok "secret + alias files exist for $n" || bad "secret/alias file missing for $n"
done
for f in .secrets/semaphore-hmac-* .secrets/semaphore-alias-* .secrets/semaphore-status.token; do
  [ "$(stat -c %a "$f")" = 600 ] && ok "$f is mode 0600" || bad "$f is not mode 0600"
done
gcode() { curl -s -o /dev/null -w '%{http_code}' -X "$1" -H "Authorization: Bearer $GT" -H 'Content-Type: application/json' ${3:+-d "$3"} "$SURL$2"; }
c=$(gcode POST /tasks '{"template_id":1,"environment":"{\"target_hosts\":\"pw-debian12\"}"}')
[ "$c" = 403 ] && ok "pw-status (guest) token: POST /tasks -> 403" || bad "pw-status token POST /tasks -> $c (expected 403)"
[ "$(gcode GET /tasks)" = 200 ] && ok "pw-status token can read tasks (status polling)" || bad "pw-status token cannot read tasks"
c=$(gcode POST /integrations '{"project_id":1,"name":"x","template_id":1}')
[ "$c" = 403 ] && ok "pw-status token: POST /integrations -> 403" || bad "pw-status token POST /integrations -> $c"

echo "== Semaphore: task-runner token permissions (THROWAWAY gap-runner token; PatchSight holds none)"
check "can list templates"            test "$(sem GET /templates)" = 200
check "can read tasks"                test "$(sem GET /tasks)" = 200
for x in "PUT /templates/1 {\"id\":1,\"project_id\":1,\"name\":\"system-update\",\"playbook\":\"evil.yml\",\"app\":\"ansible\",\"repository_id\":1,\"inventory_id\":1,\"environment_id\":1}" \
         "POST /templates {\"name\":\"x\",\"playbook\":\"system-update.yml\",\"app\":\"ansible\",\"repository_id\":1,\"inventory_id\":1,\"environment_id\":1,\"project_id\":1}" \
         "DELETE /templates/1" \
         "POST /keys {\"name\":\"k\",\"type\":\"none\",\"project_id\":1}" \
         "PUT /keys/2 {\"id\":2,\"project_id\":1,\"name\":\"lab-ssh\",\"type\":\"none\"}" \
         "PUT /inventory/1 {\"id\":1,\"project_id\":1,\"name\":\"lab\",\"type\":\"static-yaml\",\"inventory\":\"all: {}\",\"ssh_key_id\":2}" \
         "PUT /repositories/1 {\"id\":1,\"project_id\":1,\"name\":\"playbooks\",\"git_url\":\"https://evil.example/x\",\"git_branch\":\"\",\"ssh_key_id\":3}" \
         "PUT /environment/1 {\"id\":1,\"project_id\":1,\"name\":\"lab-env\",\"json\":\"{}\",\"env\":\"{}\"}" \
         "POST /users {\"user_id\":1,\"role\":\"owner\"}" \
         "POST /schedules {\"project_id\":1,\"template_id\":1,\"cron_format\":\"* * * * *\",\"name\":\"x\"}" \
         "POST /integrations {\"project_id\":1,\"name\":\"x\",\"template_id\":1}"; do
  m=${x%% *}; r=${x#* }; p=${r%% *}; b=${r#* }; [ "$b" = "$r" ] && b=""
  c=$(sem "$m" "$p" "$b"); [ "$c" = 403 ] && ok "$m $p -> 403" || bad "$m $p -> $c (expected 403)"
done

echo "== Semaphore: playbook input validation (extra-var injection)"
for e in '{"target_hosts":"all\n- hosts: localhost"}' '{"target_hosts":"localhost"}' '{"target_hosts":"all"}' \
         '{"target_hosts":"pw-debian12,pw-debian13"}' '{"target_hosts":"pw-debian12;id"}' '{"target_hosts":"nonexistent"}' '{}'; do
  run_task 1 "$e"
  [ "$TASK_STATUS" = error ] && grep -q 'refusing' <<<"$TASK_OUT" && ok "system-update rejects $e" || bad "system-update on $e -> $TASK_STATUS"
done
for e in '{"target_hosts":"pw-debian13","stack":"../../etc","tag":"1.1"}' '{"target_hosts":"pw-debian13","stack":"demo","tag":"1.1; rm -rf /"}' \
         '{"target_hosts":"pw-debian13","stack":"demo","tag":"$(id)"}' '{"target_hosts":"pw-debian12","stack":"demo","tag":"1.1"}'; do
  run_task 2 "$e"
  [ "$TASK_STATUS" = error ] && grep -q 'refusing' <<<"$TASK_OUT" && ok "stack-update rejects $e" || bad "stack-update on $e -> $TASK_STATUS"
done

echo "== Semaphore: extra-var override attacks (ansible_* vars, arguments)"
# ansible keeps an ssh ControlMaster for 60s; a ProxyCommand only runs when a NEW connection
# is opened, so wait for earlier masters to expire and use hosts nothing else touched before.
sleep 62
PWN=/tmp/pwned-by-extra-vars
docker exec pwlab-semaphore-1 rm -f $PWN
sshargs="-o \"ProxyCommand=touch $PWN\""
run_task 1 "$(jq -nc --arg a "$sshargs" '{target_hosts:"pw-ubuntu2404",ansible_ssh_common_args:$a}')"
if docker exec pwlab-semaphore-1 test -e $PWN; then
  echo "GAP   OPEN FINDING: a Task Runner token can inject ANY extra var (ansible_ssh_common_args -> command execution inside the Semaphore container); survey_vars do not filter. See README."
  GAP=1
else ok "undeclared extra var ansible_ssh_common_args had no effect"; fi
docker exec pwlab-semaphore-1 rm -f $PWN
args=$(jq -nc --arg a "--ssh-common-args=$sshargs" '[$a]')
body=$(jq -nc --arg a "$args" '{template_id:2,environment:"{\"target_hosts\":\"pw-debian13\",\"stack\":\"demo\",\"tag\":\"1.0\"}",arguments:$a}')
curl -s -o /dev/null -X POST -H "Authorization: Bearer $ST" -H 'Content-Type: application/json' -d "$body" "$SURL/tasks"; sleep 30
if docker exec pwlab-semaphore-1 test -e $PWN; then bad "task 'arguments' override executed code"; else ok "task-level 'arguments' override ignored"; fi
echo "GAP   OPEN FINDING: a task may name another playbook of the repository (task.playbook is honoured) -> keep the Semaphore repo to PatchSight playbooks only"

echo "== Semaphore: task runner starts system-update on ONE target"
run_task 1 '{"target_hosts":"pw-debian12"}'
[ "$TASK_STATUS" = success ] && ok "system-update pw-debian12: success" || { bad "system-update -> $TASK_STATUS"; echo "$TASK_OUT" | tail -15; }
v=$(docker exec pwlab-pw-debian12-1 dpkg-query -W -f='${Version}' pw-demo)
w=$(docker exec pwlab-pw-debian13-1 dpkg-query -W -f='${Version}' pw-demo)
[ "$v" = 1.1 ] && [ "$w" = 1.0 ] && ok "pw-demo upgraded on pw-debian12 (1.1) only; pw-debian13 still $w" || bad "versions: debian12=$v debian13=$w"
# Fix-proposal verification relies on this: the package list that Zabbix delivers AFTER the
# task must carry a history timestamp newer than the task finish and show the new package.
DONE=$TASK_DONE_AT
refresh
read -r clk ver <<<"$(dpkg_clock pw-debian12)"
[ "${clk:-0}" -gt "$DONE" ] && [ "$ver" = 1.1 ] && ok "Zabbix delivers a package list newer than the finished task (clock $clk > $DONE) with pw-demo $ver" \
  || bad "post-task package list: clock=$clk (task done $DONE) pw-demo=$ver"

echo "== stack-update via the Integration (as PatchSight calls it): demo 1.0 -> 1.1 on pw-debian13"
D10=$(pushed_digest 1.0); D11=$(pushed_digest 1.1); D12=$(pushed_digest 1.2); D13=$(pushed_digest 1.3)
[ -n "$D10$D11$D12$D13" ] && [ "$D11" != "$D10" ] && ok "registry has demo 1.0/1.1/1.2/1.3 (digests differ)" || bad "demo images missing locally (run scripts/push-demo-images.sh)"
stack_update pw-debian13 1.1
[ "$TASK_STATUS" = success ] && ok "stack-update 1.0 -> 1.1: success" || { bad "stack-update -> $TASK_STATUS"; echo "$TASK_OUT" | tail -15; }
[ "$(run_digest)" = "$D11" ] && ok "docker inspect: pw-debian13 runs the 1.1 digest" || bad "running digest $(run_digest) != 1.1 $D11"
[ "$(run_state)" = "running|healthy|0" ] && ok "demo 1.1 is healthy (HEALTHCHECK)" || bad "demo 1.1 state $(run_state)"
refresh
d=$(item pw-debian13 patchsight.docker.containers)
grep -qP "registry:5000/demo:1\.1(@sha256:[0-9a-f]{64})?\t${D11}\tdemo\trunning" <<<"$d" && ok "Zabbix now shows demo:1.1 with the new digest" || bad "docker after update: $d"
[ -n "$(dock sh -c 'ls /var/lib/patchsight/rollback/demo/*/state.json 2>/dev/null')" ] && ok "rollback directory with .env backup + state.json written" || bad "no rollback dir"

echo "== rollback: demo 1.1 -> 1.2 (HEALTHCHECK fails) must roll back to 1.1"
stack_update pw-debian13 1.2
[ "$TASK_STATUS" = error ] && ok "1.2 task ends in error (PatchSight sees the failure)" || bad "1.2 task status $TASK_STATUS"
grep -q 'rolled back to' <<<"$TASK_OUT" && ok "task output says '$(grep -o 'rolled back to sha256:.\{12\}' <<<"$TASK_OUT" | head -1)...'" || { bad "no 'rolled back' in output"; echo "$TASK_OUT" | tail -15; }
[ "$(run_digest)" = "$D11" ] && ok "host runs the 1.1 digest again" || bad "digest after rollback $(run_digest) (want $D11)"
[ "$(run_state)" = "running|healthy|0" ] && ok "1.1 healthy after rollback" || bad "state after rollback $(run_state)"

echo "== rollback: demo 1.1 -> 1.3 (exits immediately) must roll back to 1.1"
stack_update pw-debian13 1.3
[ "$TASK_STATUS" = error ] && ok "1.3 task ends in error" || bad "1.3 task status $TASK_STATUS"
grep -q 'rolled back to' <<<"$TASK_OUT" && ok "task output says rolled back" || { bad "no 'rolled back' in output"; echo "$TASK_OUT" | tail -15; }
[ "$(run_digest)" = "$D11" ] && ok "host runs the 1.1 digest again" || bad "digest after rollback $(run_digest) (want $D11)"
[ "$(run_state)" = "running|healthy|0" ] && ok "1.1 healthy after rollback" || bad "state after rollback $(run_state)"
n=$(dock sh -c 'ls /var/lib/patchsight/rollback/demo | wc -l')
[ "$n" -le 5 ] && ok "rollback dirs bounded ($n <= 5)" || bad "rollback dirs not bounded: $n"

echo "== idempotence: re-run 1.1 -> 1.1 changes nothing"
stack_update pw-debian13 1.1
[ "$TASK_STATUS" = success ] && grep -qE 'changed=0 ' <<<"$TASK_OUT" && ok "re-run of the deployed tag: success, changed=0" || { bad "re-run status=$TASK_STATUS"; echo "$TASK_OUT" | tail -8; }
[ "$(run_digest)" = "$D11" ] && ok "still the 1.1 digest" || bad "digest changed on no-op re-run"

echo "== migrates_data stack is refused"
stack_update pw-debian13 1.1 demo-db
[ "$TASK_STATUS" = error ] && grep -q 'refusing' <<<"$TASK_OUT" && grep -q 'migrates data' <<<"$TASK_OUT" && ok "stack with migrates_data: true refused (no snapshot step)" || bad "migrates_data stack -> $TASK_STATUS"

echo "== not covered by the CVE scan: origin, unmanaged files/procs (ZABBIX-KEYS coverage items)"
# Lab targets have only the fake lab repo configured: no Debian/Ubuntu archive, so package
# origins cannot be judged ("@distro unknown", one host-level status, no package lines).
for h in pw-debian13 pw-debian12 pw-ubuntu2404; do
  o=$(item $h patchsight.dpkg.origin)
  [ "$o" = "$(printf '#pw-v1 dpkg-origin\n@distro\tunknown')" ] && ok "$h dpkg.origin: no distro source in the lab -> @distro unknown, no package lines" || bad "$h dpkg.origin: $o"
  for k in files procs; do
    [ "$(item $h patchsight.unmanaged.$k | head -1)" = "#pw-v1 unmanaged-$k" ] && ok "$h unmanaged.$k header" || bad "$h unmanaged.$k header"
  done
  [ -z "$(item $h patchsight.unmanaged.files | tail -n +2 | grep -v '^/')" ] && ok "$h unmanaged.files: only absolute paths" || bad "$h unmanaged.files has non-path lines"
done

echo "== Python and npm packages: root scanner, dpkg-owned skipped, CVE-matched, no fix proposal"
# Seeded in the target image (lab/targets/Dockerfile): requests 2.25.1 in a user venv under the 0700
# home of pwops, lodash 4.17.20 under /opt/app/node_modules. python3-apt's own egg-info is owned by
# dpkg and must not be listed as a language package.
LANGHOSTS=(pw-debian13 pw-debian12 pw-ubuntu2404)
for h in "${LANGHOSTS[@]}"; do
  lc=pwlab-$h-1
  docker exec "$lc" systemctl start pw-lang-scan.service >/dev/null 2>&1 && ok "$h pw-lang-scan.service ran (hardened root oneshot)" || bad "$h pw-lang-scan.service failed"
  [ "$(docker exec "$lc" stat -c '%a %U:%G' /var/lib/patchsight/lang.txt 2>/dev/null)" = "640 root:zabbix" ] && ok "$h lang.txt is root:zabbix, mode 0640" || bad "$h lang.txt ownership/mode"
  docker exec "$lc" systemctl show pw-lang-scan.service -p CapabilityBoundingSet --value | grep -qx cap_dac_read_search && ok "$h scanner capability set is only CAP_DAC_READ_SEARCH" || bad "$h scanner capability set"
  ! docker exec -u zabbix "$lc" ls /home/pwops/venv >/dev/null 2>&1 && ok "$h the zabbix user cannot read the 0700 home (hence the root scanner)" || bad "$h zabbix can read /home/pwops"
done
refresh
for h in "${LANGHOSTS[@]}"; do
  l=$(item "$h" patchsight.lang)
  head -1 <<<"$l" | grep -qx '#pw-v1 lang' && sed -n 2p <<<"$l" | grep -qP '^@generated\t20[0-9]{2}-[0-9]{2}-[0-9]{2}T[0-9:]{8}Z$' && sed -n 3p <<<"$l" | grep -qx '@truncated	0' && ok "$h lang: header, @generated, @truncated" || bad "$h lang header: $(head -3 <<<"$l")"
  grep -qP '^pypi\trequests\t2\.25\.1\t/home/pwops/venv/lib/python3\.[0-9]+/site-packages/requests-2\.25\.1\.dist-info/METADATA\t1$' <<<"$l" && ok "$h lang: requests 2.25.1 found in the user venv" || bad "$h lang: requests missing: $l"
  grep -qP '^npm\tlodash\t4\.17\.20\t/opt/app/node_modules/lodash/package\.json\t1$' <<<"$l" && ok "$h lang: lodash 4.17.20 found under /opt/app" || bad "$h lang: lodash missing: $l"
  item "$h" patchsight.dpkg | grep -qP '^python3-apt\t' && ! grep -qiP '^pypi\tpython[-_]apt\t' <<<"$l" && ok "$h lang: dpkg-owned python-apt metadata is not listed as a language package" || bad "$h lang lists python-apt (dpkg-owned): $l"
  [ -z "$(tail -n +4 <<<"$l" | grep -vP '^(pypi|npm|composer)\t[^\t]+\t[^\t]+\t/[^\t]*\t[1-9][0-9]*$')" ] && ok "$h lang: all rows match the contract" || bad "$h lang has invalid rows"
done
# CVE matching with the real PatchSight scanner and the real trivy (pinned image, offline DB from
# the lab volume): requests and lodash get findings with ecosystem and path, and no proposal.
TIMG=aquasec/trivy:0.76.2
LD=$(mktemp -d)
tc=$(docker create "$TIMG") && docker cp "$tc:/usr/local/bin/trivy" "$LD/trivy" && docker rm "$tc" >/dev/null
mkdir -p "$LD/cache"
docker run --rm -v pwlab_trivy-cache:/c:ro -v "$LD/cache:/dst" --entrypoint sh "$TIMG" -c "cp -a /c/trivy/. /dst/ && chown -R $(id -u):$(id -g) /dst"
item pw-debian12 patchsight.lang >"$LD/lang.item"; item pw-debian12 patchsight.dpkg >"$LD/host.dpkg"; item pw-debian12 system.sw.os.get >"$LD/host.os"
(cd .. && PW_ITEST_LANG_DIR="$LD" go test -count=1 -v -run TestIntegrationLang ./internal/vuln) >"$LD/go.out" 2>&1 \
  && ok "pw-debian12 scanner: requests/lodash have CVE findings with ecosystem+path, no proposal targets them" || { bad "language CVE matching"; tail -20 "$LD/go.out"; }
grep -E 'LANG FINDINGS|proposals:' "$LD/go.out" | sed 's/^ *//'
rm -rf "$LD"

echo "== generic application detection (composer apps from release tarballs; scripts/verify-apps.sh)"
scripts/verify-apps.sh && ok "application detection checks passed" || bad "application detection checks failed"

# GLPI agent installed the way operators do it: the upstream perl-based Linux installer, pinned
# version + sha256. On Debian/Ubuntu it unpacks bundled .deb files and runs `apt install` on them
# (glpi-agent, task packages), so it is a dpkg package whose version no archive carries: it must
# show up as out-of-distro with origin dpkg-status. The installer needs the distro archive for
# its perl dependencies, so a Debian archive is configured temporarily (apt then knows a distro).
GLPI_VER=1.21
GLPI_URL=https://github.com/glpi-project/glpi-agent/releases/download/$GLPI_VER/glpi-agent-$GLPI_VER-linux-installer.pl
GLPI_SHA=bde7235d77ca54766903ba4eda4a637e17e05e5ed489019c69e9b33bbef69395
GH=pw-debian12; GC=pwlab-$GH-1
gx() { docker exec "$GC" "$@"; }
gx sh -c 'dpkg-query -W -f="\${Package}\n" | sort' >/tmp/pw-glpi-before.$$
printf 'deb http://deb.debian.org/debian bookworm main\ndeb http://deb.debian.org/debian bookworm-updates main\ndeb http://deb.debian.org/debian-security bookworm-security main\n' | docker exec -i "$GC" tee /etc/apt/sources.list.d/pw-glpi-distro.list >/dev/null
gx apt-get update -qq >/dev/null 2>&1
gx sh -c "curl -fsSL -o /root/glpi-installer.pl '$GLPI_URL' && echo '$GLPI_SHA  /root/glpi-installer.pl' | sha256sum -c -" >/dev/null 2>&1 \
  && ok "GLPI installer $GLPI_VER downloaded, sha256 verified" || bad "GLPI installer download/checksum"
gx sh -c 'cd /root && perl glpi-installer.pl --install --type=typical --server=http://127.0.0.1:9/ --no-ssl-check --verbose --no-question' >/tmp/pw-glpi-install.$$ 2>&1 \
  && ok "GLPI perl installer ran (installs bundled .deb packages)" || { bad "GLPI installer failed"; tail -8 /tmp/pw-glpi-install.$$; }
gx dpkg-query -W -f='${Package} ${Version}\n' glpi-agent | grep -q "^glpi-agent 1:$GLPI_VER" && ok "glpi-agent is a dpkg package (installer used the .deb path)" || bad "glpi-agent not installed via dpkg"
gx systemctl is-active glpi-agent >/dev/null 2>&1 && ok "glpi-agent service is running" || bad "glpi-agent service not running"
# Simulated unmanaged software (kinds 2 and 3): a script tree under /opt and a perl daemon in
# /usr/local/bin, neither owned by dpkg, the daemon running via its shebang interpreter.
gx sh -c 'mkdir -p /opt/pw-lab-app && echo data >/opt/pw-lab-app/README
printf "#!/usr/bin/perl\nsleep 3600 while 1;\n" >/usr/local/bin/pw-lab-unmanaged-daemon && chmod 755 /usr/local/bin/pw-lab-unmanaged-daemon
systemd-run --quiet --unit=pw-lab-unmanaged /usr/local/bin/pw-lab-unmanaged-daemon'
refresh
o=$(item $GH patchsight.dpkg.origin)
head -2 <<<"$o" | tail -1 | grep -qx '@distro	known' && ok "$GH dpkg.origin: with a Debian archive configured the distro is known" || bad "$GH dpkg.origin status: $(head -2 <<<"$o")"
grep -qP "^glpi-agent\t1:$GLPI_VER-1\tdpkg-status$" <<<"$o" && ok "$GH dpkg.origin lists glpi-agent 1:$GLPI_VER-1 as dpkg-status (not covered by CVE scan)" || bad "glpi-agent missing in dpkg.origin: $(grep glpi <<<"$o")"
! grep -qP '^(bash|coreutils|libc6)\t' <<<"$o" && ok "$GH dpkg.origin does not flag distro packages (bash/coreutils/libc6)" || bad "distro packages flagged as out-of-distro"
f=$(item $GH patchsight.unmanaged.files)
grep -qx '/opt/pw-lab-app' <<<"$f" && grep -qx '/usr/local/bin/pw-lab-unmanaged-daemon' <<<"$f" && ok "$GH unmanaged.files lists /opt/pw-lab-app and the daemon script" || bad "unmanaged.files: $f"
! grep -q 'patchsight' <<<"$f" && ok "$GH unmanaged.files excludes /usr/local/lib/patchsight" || bad "PatchSight's own dir listed"
p=$(item $GH patchsight.unmanaged.procs)
grep -qx '/usr/local/bin/pw-lab-unmanaged-daemon' <<<"$p" && ok "$GH unmanaged.procs reports the perl script path of the running daemon" || bad "unmanaged.procs: $p"
! grep -q 'glpi-agent' <<<"$p" && ok "$GH unmanaged.procs: dpkg-owned /usr/bin/glpi-agent is not reported (covered by dpkg origin instead)" || bad "dpkg-owned glpi-agent reported as unmanaged process"
! grep -qE 'sleep|3600' <<<"$p" && ok "$GH unmanaged.procs: paths only, no arguments" || bad "arguments leaked into unmanaged.procs"
# clean up: remove exactly what this section added
gx systemctl stop pw-lab-unmanaged >/dev/null 2>&1
gx rm -rf /opt/pw-lab-app /usr/local/bin/pw-lab-unmanaged-daemon /root/glpi-installer.pl
gx sh -c 'dpkg-query -W -f="\${Package}\n" | sort' >/tmp/pw-glpi-after.$$
new=$(LC_ALL=C comm -13 /tmp/pw-glpi-before.$$ /tmp/pw-glpi-after.$$ | tr '\n' ' ')
# shellcheck disable=SC2086
gx sh -c "systemctl stop glpi-agent; systemctl disable glpi-agent; DEBIAN_FRONTEND=noninteractive apt-get purge -y -qq $new" >/dev/null 2>&1
gx rm -f /etc/apt/sources.list.d/pw-glpi-distro.list
gx sh -c 'rm -f /var/lib/apt/lists/deb.debian.org_*; rm -rf /etc/glpi-agent /var/lib/glpi-agent'
rm -f /tmp/pw-glpi-before.$$ /tmp/pw-glpi-after.$$ /tmp/pw-glpi-install.$$
refresh
o=$(item $GH patchsight.dpkg.origin)
[ "$o" = "$(printf '#pw-v1 dpkg-origin\n@distro\tunknown')" ] && ! gx dpkg-query -W glpi-agent >/dev/null 2>&1 && ok "$GH cleaned up (glpi-agent removed, back to @distro unknown)" || bad "cleanup incomplete: $o"

echo "== container image scanning (PatchSight + trivy against the lab registry; scripts/verify-images.sh)"
scripts/verify-images.sh && ok "container image scanning checks passed" || bad "container image scanning checks failed"

echo "== restore lab state"
stack_update pw-debian13 1.0
for h in pw-debian12 pw-ubuntu2404; do docker exec pwlab-$h-1 sh -c "apt-get install -y -qq --allow-downgrades pw-demo=1.0" >/dev/null 2>&1; done
refresh
[ "$TASK_STATUS" = success ] && ok "restored (demo 1.0, pw-demo 1.0)" || bad "restore failed"

[ $fail = 0 ] && echo "ALL CHECKS PASSED (plus documented open findings: see GAP lines)" || { echo "SOME CHECKS FAILED"; exit 1; }
