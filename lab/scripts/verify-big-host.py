#!/usr/bin/env python3
"""Real-path check for big hosts and the compressed list items (stdlib only):

  extra Zabbix Agent 2 (Hostname pw-probe-big, inside the pw-debian13 container, as user zabbix, with the real
  lab/agent/patchsight.conf and pw-compress.sh) -> Zabbix server -> DB -> PatchSight collector -> status API

Three cases, one after the other, on a throwaway Zabbix host that is deleted at the end:
  1. the wrapped dpkg script FAILS      -> no valid list reaches Zabbix. Agent 2 does not turn the exit status into
                                           an unsupported item but stores the printed error text; PatchSight marks
                                           the item not covered (no header)
  2. 5500 realistic packages            -> arrives complete (compressed value well under the 65530 byte limit),
                                           PatchSight stores all 5500 packages, truncated_items is empty
  3. a list that stays above the limit even compressed (random names, ~20000 rows)
                                        -> not covered: coverage_state unknown, the item named in truncated_items

Needs `make -C lab up` and `make -C lab/auth up` (PatchSight polls every 30 s). Secrets are only sent to Zabbix and
Traefik, never printed. Run: python3 -I lab/scripts/verify-big-host.py
"""
import base64, gzip, json, os, subprocess, sys, time, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
LAB = os.path.dirname(HERE)
ZBX = os.environ.get("PW_ZBX_URL", "http://127.0.0.1:18180/api_jsonrpc.php")
STATUS = "http://127.0.0.1:18105/api/v1/status"
CTR = "pwlab-pw-debian13-1"
PROBE = "pw-probe-big"
D = "/tmp/pwprobe"
N_BIG = 5500
STORE_IMAGE = "python:3.13-alpine"      # only used to read the SQLite store out of the pw-data volume
fails = []


def check(ok, what, extra=""):
    print("%s  %s%s" % ("PASS" if ok else "FAIL", what, "" if ok or not extra else " (%s)" % extra), flush=True)
    if not ok:
        fails.append(what)
    return ok


def secret(path):
    return open(path).read().strip()


class Z:
    def __init__(self):
        self.n, self.tok = 0, None

    def call(self, method, params=None):
        self.n += 1
        h = {"Content-Type": "application/json"}
        if self.tok:
            h["Authorization"] = "Bearer " + self.tok
        req = urllib.request.Request(ZBX, json.dumps({"jsonrpc": "2.0", "method": method, "params": params if params is not None else {}, "id": self.n}).encode(), h)
        with urllib.request.urlopen(req, timeout=120) as r:
            d = json.load(r)
        if "error" in d:
            raise RuntimeError("%s: %s" % (method, d["error"].get("data") or d["error"]))
        return d["result"]


def dock(*a, inp=None, check_rc=True):
    r = subprocess.run(["docker", "exec", "-i", CTR, *a], input=inp, capture_output=True)
    if check_rc and r.returncode != 0:
        raise RuntimeError("docker exec %s: %s" % (a[:3], r.stderr.decode()[:300]))
    return r.stdout


def put(path, text, mode="644"):
    dock("sh", "-c", "cat > %s && chmod %s %s" % (path, mode, path), inp=text.encode())


# Fake agent scripts: the same names as lab/agent, valid contract output, the dpkg list depends on the mode file.
DPKG = r"""#!/bin/bash
set -euo pipefail
mode=$(cat /tmp/pwprobe/mode)
case "$mode" in
  fail) echo "simulated failure of pw-dpkg.sh" >&2; printf '#pw-v1 dpkg\npartial\tline\n'; exit 1 ;;
  silent) exit 3 ;;
  big)  n=5500; rnd=0 ;;
  huge) n=20000; rnd=1 ;;
esac
printf '#pw-v1 dpkg\n'
# big: binary packages in families (a source with its -dev/-doc/... packages sharing one version), 60 distinct versions,
# the way a large server looks. huge: 28 random characters per name, nothing to compress.
awk -v n="$n" -v rnd="$rnd" 'BEGIN {
  srand(42); split("lib net py gtk qt ssl xml json http crypt audio video font gl x11 boost perl ruby node curl zip", w, " ");
  split("-dev -doc -bin -data", sfx, " ");
  for (v = 1; v <= 60; v++) vers[v] = int(rand() * 9) "." int(rand() * 40) "." int(rand() * 20) "-" int(rand() * 5) "+deb12u" int(rand() * 9);
  if (rnd) {
    for (i = 1; i <= n; i++) {
      name = ""; for (k = 0; k < 28; k++) name = name substr("abcdefghijklmnopqrstuvwxyz0123456789", int(rand() * 36) + 1, 1)
      ver = int(rand() * 9) "." int(rand() * 40) "." int(rand() * 20) "-" int(rand() * 5) "+deb12u" int(rand() * 9)
      printf "%s\t%s\tamd64\t%s\t%s\n", name, ver, name, ver
    }
  } else {
    for (i = 0; i < n / 2; i++) {
      src = w[int(rand() * 21) + 1] w[int(rand() * 21) + 1] int(rand() * 100)
      ver = vers[int(rand() * 60) + 1]
      printf "%s\t%s\tamd64\t%s\t%s\n", src, ver, src, ver
      printf "%s%s\t%s\tamd64\t%s\t%s\n", src, sfx[int(rand() * 4) + 1], ver, src, ver
    }
  }
}'
"""
OTHERS = {
    "pw-apt-upgradable.sh": "printf '#pw-v1 apt-upgradable\\n'",
    "pw-docker-containers.sh": "printf '#pw-v1 docker\\n'",
    "pw-dpkg-origin.sh": "printf '#pw-v1 dpkg-origin\\n@distro\\tunknown\\n'",
    "pw-unmanaged-files.sh": "printf '#pw-v1 unmanaged-files\\n'",
    "pw-unmanaged-procs.sh": "printf '#pw-v1 unmanaged-procs\\n'",
    "pw-lang.sh": "printf '#pw-v1 lang\\n@generated\\t%s\\n@truncated\\t0\\n' \"$(date -u +%Y-%m-%dT%H:%M:%SZ)\"",
    "pw-reboot-required.sh": "printf '0\\n'",
    "pw-virt-container.sh": "printf 'none\\n'",
}
AGENT_CONF = """Hostname=%s
ServerActive=zabbix-server
LogType=file
LogFile=%s/agent.log
PidFile=%s/agent.pid
ControlSocket=%s/agent.sock
PluginSocket=%s/plugin.sock
Include=%s/patchsight.conf
""" % (PROBE, D, D, D, D, D)


def setup():
    dock("rm", "-rf", D)
    dock("mkdir", "-p", D + "/lib")
    # the REAL wrapper and the REAL UserParameter lines, only the script directory differs
    dock("cp", "/usr/local/lib/patchsight/pw-compress.sh", D + "/lib/pw-compress.sh")
    conf = open(os.path.join(LAB, "agent", "patchsight.conf")).read().replace("/usr/local/lib/patchsight/", D + "/lib/") + "Timeout=30\nForceActiveChecksOnStart=1\n"
    put(D + "/patchsight.conf", conf)
    put(D + "/agent.conf", AGENT_CONF)
    put(D + "/lib/pw-dpkg.sh", DPKG, "755")
    for n, body in OTHERS.items():
        put(D + "/lib/" + n, "#!/bin/bash\nset -euo pipefail\n" + body + "\n", "755")
    dock("chmod", "755", D + "/lib/pw-compress.sh")
    dock("chown", "-R", "zabbix:zabbix", D)


def stop_agent():
    dock("sh", "-c", "pkill -f 'zabbix_agent2 -f -c %s/agent.conf' || true" % D, check_rc=False)
    time.sleep(2)


def start_agent(mode):
    stop_agent()
    put(D + "/mode", mode + "\n")
    dock("chown", "zabbix:zabbix", D + "/mode")
    subprocess.run(["docker", "exec", "-d", "-u", "zabbix", CTR, "/usr/sbin/zabbix_agent2", "-f", "-c", D + "/agent.conf"], check=True)


def items(z, hostid):
    return {i["key_"]: i for i in z.call("item.get", {"hostids": hostid, "output": ["itemid", "key_", "state", "error", "value_type"]})}


def last(z, it):
    h = z.call("history.get", {"history": int(it["value_type"]), "itemids": it["itemid"], "sortfield": "clock", "sortorder": "DESC", "limit": 1})
    return (h[0]["value"], int(h[0]["clock"])) if h else (None, 0)


def wait(fn, what, timeout=240, every=5):
    t0 = time.time()
    while time.time() - t0 < timeout:
        v = fn()
        if v:
            return v
        time.sleep(every)
    print("timeout waiting for " + what, flush=True)
    return None


def status_host():
    auth = "Basic " + base64.b64encode(b"pw-status:" + secret(os.path.join(LAB, "auth", ".secrets", "password-pw-status")).encode()).decode()
    req = urllib.request.Request(STATUS, headers={"Authorization": auth})
    with urllib.request.urlopen(req, timeout=30) as r:
        doc = json.load(r)
    return next((h for h in doc["hosts"] if h["name"] == PROBE), None)


def stored_packages():
    code = ("import sqlite3\nc=sqlite3.connect('file:/data/patchsight.db?mode=ro',uri=True)\n"
            "print(c.execute('select count(*) from packages where host=?',('%s',)).fetchone()[0])\n" % PROBE)
    r = subprocess.run(["docker", "run", "--rm", "-v", "pwauth_pw-data:/data:ro", STORE_IMAGE, "python", "-I", "-c", code], capture_output=True, text=True, timeout=180)
    return int(r.stdout.strip()) if r.returncode == 0 and r.stdout.strip().isdigit() else None


def pwdec(v):
    return gzip.decompress(base64.b64decode(v[len("#pw-gz1 "):].strip(), validate=True)).decode()


def main():
    env = dict(l.rstrip("\n").split("=", 1) for l in open(os.path.join(LAB, ".secrets", "lab.env")) if "=" in l)
    z = Z()
    z.tok = z.call("user.login", {"username": "Admin", "password": env["ZBX_ADMIN_PASSWORD"]})
    gid = z.call("hostgroup.get", {"filter": {"name": "patchsight-lab"}})[0]["groupid"]
    tid = z.call("template.get", {"filter": {"host": "PatchSight"}})[0]["templateid"]
    for h in z.call("host.get", {"filter": {"host": PROBE}}):
        z.call("host.delete", [h["hostid"]])        # left over from an interrupted run
    hostid = None
    try:
        setup()
        hostid = z.call("host.create", {"host": PROBE, "groups": [{"groupid": gid}], "templates": [{"templateid": tid}]})["hostids"][0]

        # An agent that starts before the server's configuration sync knows the new host gets "host not found" and
        # then only checks the items after their 1h delay: wait for the sync (CacheUpdateFrequency 60 s).
        print("waiting 75 s for the Zabbix configuration sync of the new host", flush=True)
        time.sleep(75)

        # ---- 1. the wrapped script fails (with output, and silently)
        for mode in ("fail", "silent"):
            t0 = time.time()
            start_agent(mode)

            def outcome():
                it = items(z, hostid).get("patchsight.dpkg")
                if it and it["state"] == "1":
                    return ("unsupported", it["error"])
                if it:
                    v, c = last(z, it)
                    if c >= t0 - 1:
                        return ("value", v)
                return None
            o = wait(outcome, "outcome of the failing script (%s)" % mode, 200)
            print("     %s: Zabbix got: %s" % (mode, repr(o)[:200]), flush=True)
            if check(o is not None, "1. failing wrapped script (%s): the agent reports something for patchsight.dpkg (%d s)" % (mode, time.time() - t0)):
                # Whatever Agent 2 does with the exit status, a failure must never look like a valid list.
                valid = o[0] == "value" and (o[1].startswith("#pw-gz1 ") or o[1].startswith("#pw-v1 "))
                check(not valid, "1. failing wrapped script (%s): no valid list reaches Zabbix" % mode)
                if o[0] == "value":
                    h = wait(lambda: (status_host() or {}).get("truncated_items") and status_host(), "patchsight to flag the failed item", 150, 10)
                    check(h is not None and "patchsight.dpkg" in h["truncated_items"] and h["coverage_state"] == "unknown",
                          "1. failing wrapped script (%s): patchsight marks the host not covered (truncated_items names patchsight.dpkg)" % mode,
                          json.dumps(status_host()))

        # ---- 2. a big host, compressed, below the wire limit
        t0 = time.time()
        start_agent("big")

        def big_value():
            it = items(z, hostid).get("patchsight.dpkg")
            if it and it["state"] == "0":
                v, c = last(z, it)
                return v if c >= t0 - 1 else None
            return None
        v = wait(big_value, "big dpkg value", 300)
        if check(v is not None, "2. big list: the item has a value (%d s)" % (time.time() - t0)):
            plain = pwdec(v).split("\n")
            n = len([l for l in plain[1:] if l])
            check(v.startswith("#pw-gz1 ") and len(v) < 65530, "2. stored value is compressed and below the limit: %d wire bytes for %d plain bytes (%d packages)" % (len(v), len(pwdec(v)), n))
            check(n == N_BIG, "2. the full list arrived: %d packages" % n)

            def covered():
                h = status_host()
                return h if h and not h["truncated_items"] and stored_packages() == N_BIG else None
            h = wait(covered, "patchsight to ingest the big host", 240, 10)
            check(h is not None, "2. patchsight stored all %d packages and truncated_items is empty" % N_BIG,
                  json.dumps(status_host()) + " packages=%s" % stored_packages())
            if h:
                print("     status entry: truncated_items=%s coverage_state=%s" % (h["truncated_items"], h["coverage_state"]))

        # ---- 3. a list that is too big even compressed
        t0 = time.time()
        start_agent("huge")

        def huge_value():
            it = items(z, hostid).get("patchsight.dpkg")
            if it and it["state"] == "0":
                v, c = last(z, it)
                return v if c >= t0 - 1 else None
            return None
        v = wait(huge_value, "huge dpkg value", 300)
        if check(v is not None, "3. oversize list: the item has a value (%d s)" % (time.time() - t0)):
            check(len(v) >= 65530, "3. the stored value is %d bytes: at the limit Zabbix keeps (65535), cut or not" % len(v))

            def flagged():
                h = status_host()
                return h if h and "patchsight.dpkg" in h["truncated_items"] else None
            h = wait(flagged, "patchsight to flag the oversize host", 240, 10)
            check(h is not None, "3. oversize compressed list: patchsight.dpkg is named in truncated_items", json.dumps(status_host()))
            if h:
                check(h["coverage_state"] == "unknown", "3. coverage_state is unknown (not covered)", h["coverage_state"])
                check(stored_packages() == 0, "3. no package list was stored from the cut value", str(stored_packages()))
    finally:
        try:
            stop_agent()
            dock("rm", "-rf", D, check_rc=False)
        finally:
            if hostid:
                z.call("host.delete", [hostid])
        print("cleanup: probe agent stopped, %s removed, Zabbix host %s deleted" % (D, PROBE))
    print("BIG HOST CHECKS %s" % ("FAILED: " + "; ".join(fails) if fails else "PASSED"))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
