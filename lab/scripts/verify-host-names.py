#!/usr/bin/env python3
"""Real-path check that Zabbix hosts with an invalid technical name are collected (stdlib only):

  Zabbix API history.push (trapper items) -> Zabbix server -> DB -> PatchSight collector -> status API

Two throwaway Zabbix hosts get technical names that are not valid PatchSight host names and whose derived names
collide ("pw probe name" and "pw probe-name" both derive "pw-probe-name"). Each has trapper items with the
patchsight item keys and a minimal valid inventory (OS + dpkg list), pushed with history.push. Checked:

  1. both hosts are collected: status hosts with zabbix_name == the technical name, skipped_hosts == 0
  2. the names are the ones the SafeHostName/assignNames rules give (computed here from those rules): a colliding
     derived name gets "-z<zabbix hostid>" on both hosts, so the result does not depend on the order
  3. both hosts get a successful scan (scan_state ok, last_scan_ok set)
  4. valid lab hosts keep zabbix_name null
  5. after the hosts are deleted in Zabbix, the next refresh drops them from the status API; skipped_hosts stays 0

Needs `make -C lab up` and `make -C lab/auth up` (PatchSight polls every 30 s; host_groups empty = all hosts).
Secrets are only sent to Zabbix and Traefik, never printed. Run: python3 -I lab/scripts/verify-host-names.py
"""
import base64, json, os, re, sys, time, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
LAB = os.path.dirname(HERE)
ZBX = os.environ.get("PW_ZBX_URL", "http://127.0.0.1:18180/api_jsonrpc.php")
STATUS = "http://127.0.0.1:18105/api/v1/status"
PROBES = ["pw probe name", "pw probe-name"]  # Zabbix allows only [A-Za-z0-9 ._-] in technical names
fails = []

HOST_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
MAX_HOST_NAME = 128

OS_JSON = '{"os_type":"linux","product_name":"Debian GNU/Linux 12 (bookworm)"}'
DPKG = "#pw-v1 dpkg\nbash\t5.2\tamd64\tbash\t5.2\nlibssl3\t1.0.0-1\tamd64\topenssl\t1.0.0-1\n"
VALUES = {
    "system.sw.os.get": OS_JSON,  # first: a scan must never see the packages before the OS
    "patchsight.dpkg": DPKG,
    "patchsight.apt.upgradable": "#pw-v1 apt-upgradable\n",
    "patchsight.dpkg.origin": "#pw-v1 dpkg-origin\n@distro\tknown\n",
    "patchsight.unmanaged.files": "#pw-v1 unmanaged-files\n",
    "patchsight.unmanaged.procs": "#pw-v1 unmanaged-procs\n",
    "patchsight.docker.containers": "#pw-v1 docker\n",
    "patchsight.lang": None,  # needs the current time
}


def safe_host_name(zname, hid):
    """Mirror of collector.SafeHostName (internal/collector/collector.go)."""
    if HOST_NAME_RE.match(zname):
        return zname
    out = ""
    for ch in zname:
        if ch.isascii() and (ch.isalnum() or ch in "._"):
            out += ch
        elif not out.endswith("-"):
            out += "-"
    out = out.lstrip("-._")[:MAX_HOST_NAME]
    return out or "zabbix-" + hid


def with_suffix(name, suffix):
    if len(name) + len(suffix) > MAX_HOST_NAME:
        name = name[:MAX_HOST_NAME - len(suffix)]
    return name + suffix


def expected_names(hosts):
    """hosts: {technical name: zabbix id}. Mirror of collector.assignNames for hosts with an invalid name."""
    derived = {}
    for n, i in hosts.items():
        d = safe_host_name(n, i)
        derived[d] = derived.get(d, 0) + 1
    out = {}
    for n, i in hosts.items():
        d = safe_host_name(n, i)
        out[n] = with_suffix(d, "-z" + i) if derived[d] > 1 else d
    return out


def check(ok, what, extra=""):
    print("%s  %s%s" % ("PASS" if ok else "FAIL", what, "" if ok or not extra else " (%s)" % extra), flush=True)
    if not ok:
        fails.append(what)
    return ok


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


def push(z, itemids, key):
    # A new item is unknown to the server until its configuration sync (60 s): retry.
    value = "#pw-v1 lang\n@generated\t%s\n@truncated\t0\n" % time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()) if key == "patchsight.lang" else VALUES[key]
    t0 = time.time()
    while True:
        try:
            r = z.call("history.push", [{"itemid": itemids[key], "value": value, "clock": int(time.time())}])
            bad = [x for x in (r.get("data") if isinstance(r, dict) else r or []) if isinstance(x, dict) and x.get("error")]
            if not bad:
                return
            err = bad[0]["error"]
        except RuntimeError as e:
            err = str(e)
        if time.time() - t0 > 120:
            raise RuntimeError("history.push %s: %s" % (key, err))
        time.sleep(5)


def status():
    pw = open(os.path.join(LAB, "auth", ".secrets", "password-pw-status")).read().strip()
    req = urllib.request.Request(STATUS, headers={"Authorization": "Basic " + base64.b64encode(b"pw-status:" + pw.encode()).decode()})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)


def probe_hosts(doc):
    return [h for h in doc["hosts"] if h.get("zabbix_name") in PROBES]


def wait(fn, what, timeout=240, every=5):
    t0 = time.time()
    while time.time() - t0 < timeout:
        v = fn()
        if v:
            return v
        time.sleep(every)
    print("timeout waiting for " + what, flush=True)
    return None


def main():
    env = dict(l.rstrip("\n").split("=", 1) for l in open(os.path.join(LAB, ".secrets", "lab.env")) if "=" in l)
    z = Z()
    z.tok = z.call("user.login", {"username": "Admin", "password": env["ZBX_ADMIN_PASSWORD"]})
    gid = z.call("hostgroup.get", {"filter": {"name": "patchsight-lab"}})[0]["groupid"]
    for h in z.call("host.get", {"filter": {"host": PROBES}}):
        z.call("host.delete", [h["hostid"]])        # left over from an interrupted run
    ids = {}
    try:
        for name in PROBES:
            hostid = z.call("host.create", {"host": name, "groups": [{"groupid": gid}]})["hostids"][0]
            ids[name] = hostid
            itemids = {}
            for key in VALUES:
                r = z.call("item.create", {"hostid": hostid, "name": key, "key_": key, "type": 2, "value_type": 4, "history": "7d", "trapper_hosts": "0.0.0.0/0"})
                itemids[key] = r["itemids"][0]
            for key in VALUES:
                push(z, itemids, key)
        want = expected_names(ids)
        print("zabbix ids %s; expected names %s" % (ids, want), flush=True)
        check(len(set(want.values())) == 2 and all(v.endswith("-z" + ids[k]) for k, v in want.items()),
              "the two technical names derive colliding names, both get -z<zabbixid>")

        def ready():
            d = status()
            hs = {h["zabbix_name"]: h for h in probe_hosts(d)}
            if len(hs) == 2 and all(h["scan_state"] == "ok" and h["last_scan_ok"] for h in hs.values()):
                return d, hs
            return None
        r = wait(ready, "both probe hosts collected and scanned")
        d = status()
        hs = {h["zabbix_name"]: h for h in probe_hosts(d)}
        if r:
            d, hs = r
        check(len(hs) == 2, "1. both hosts are in the status API with zabbix_name == technical name", json.dumps([h["name"] for h in d["hosts"]]))
        inv = d["health"]["inventory"]
        check(inv["skipped_hosts"] == 0 and inv["skipped_host_ids"] == [], "1. skipped_hosts == 0", json.dumps(inv))
        for n in PROBES:
            h = hs.get(n)
            check(h is not None and h["name"] == want[n], "2. %r is host %r" % (n, want[n]), h["name"] if h else "missing")
            check(h is not None and h["scan_state"] == "ok" and bool(h["last_scan_ok"]), "3. %r has a successful scan" % want[n], json.dumps(h))
            check(h is not None and h["findings"] is not None and sum(h["findings"].values()) > 0, "3. %r has findings from its packages" % want[n], json.dumps(h and h["findings"]))
        lab = [h for h in d["hosts"] if h["name"].startswith(("pw-debian", "pw-ubuntu"))]
        check(len(lab) >= 3 and all(h["zabbix_name"] is None for h in lab), "4. valid lab hosts keep zabbix_name null", json.dumps([(h["name"], h["zabbix_name"]) for h in lab]))
    finally:
        for name, hid in ids.items():
            try:
                z.call("host.delete", [hid])
            except RuntimeError as e:
                print("cleanup: host.delete %s failed: %s" % (hid, e))
        left = z.call("host.get", {"filter": {"host": PROBES}})
        check(left == [], "cleanup: both Zabbix hosts deleted", json.dumps(left))
    if ids:
        gone = wait(lambda: not probe_hosts(status()), "probe hosts gone from the status API after the next refresh")
        d = status()
        check(bool(gone), "5. deleted hosts disappear after the next refresh", json.dumps([h["name"] for h in probe_hosts(d)]))
        check(d["health"]["inventory"]["skipped_hosts"] == 0, "5. skipped_hosts still 0", json.dumps(d["health"]["inventory"]))
    print("HOST NAME CHECKS %s" % ("FAILED: " + "; ".join(fails) if fails else "PASSED"))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
