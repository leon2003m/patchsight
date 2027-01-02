#!/usr/bin/env python3
"""Real-path check for outdated inventory values (stdlib only):

  Zabbix API history.push (trapper items) -> Zabbix server -> DB -> PatchSight collector -> status API

A throwaway Zabbix host "pw-probe-stale" gets trapper items with the patchsight item keys. Values are pushed with
a chosen `clock`, so no agent has to be stopped and nothing waits 24 hours. The host is deleted at the end.

  1. all checked items fresh                     -> stale_items is empty, coverage_state ok
  2. patchsight.dpkg.origin newest value 25 h old -> stale_items == [that key], coverage_state unknown, not_covered null
  3. patchsight.dpkg newest value 25 h old       -> both keys listed, coverage_state unknown
  4. fresh values pushed again                   -> stale_items empty again, coverage_state ok
  5. patchsight.apt.upgradable item with no value at all (other items fine) -> listed (already-unknown coverage
     items are not listed twice)

and the scan limits (a scan that succeeded but could not judge), with the REAL trivy in the lab's patchsight:
  6. OS Debian 15 (newer than the Trivy DB), ancient openssl -> scan_limits == [os-unknown], coverage_state unknown
  7. OS Debian 10 (end of life)                              -> scan_limits == [os-eol], coverage_state unknown
  8. OS Debian 12                                            -> scan_limits empty, coverage_state ok
  9. dpkg value with a line that cannot be parsed            -> truncated_items == [dpkg], coverage_state unknown
 10. dpkg value with a header and no rows                    -> truncated_items == [dpkg], coverage_state unknown
 11. language list cut at its cap (@truncated 1)             -> scan_limits == [lang-truncated], coverage_state unknown
 12. the real lab hosts (healthy Debian 12/13, Ubuntu 24.04) -> scan_limits empty

Needs `make -C lab up` and `make -C lab/auth up` (PatchSight polls every 30 s). Secrets are only sent to Zabbix and
Traefik, never printed. Run: python3 -I lab/scripts/verify-stale.py
"""
import base64, json, os, sys, time, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
LAB = os.path.dirname(HERE)
ZBX = os.environ.get("PW_ZBX_URL", "http://127.0.0.1:18180/api_jsonrpc.php")
STATUS = "http://127.0.0.1:18105/api/v1/status"
PROBE = "pw-probe-stale"
OLD = 25 * 3600
fails = []

now_iso = lambda: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
OS_JSON = '{"os_type":"linux","product_name":"%s"}'
DEBIAN12 = OS_JSON % "Debian GNU/Linux 12 (bookworm)"
DPKG = "#pw-v1 dpkg\nbash\t5.2\tamd64\tbash\t5.2\nlibssl3\t1.0.0-1\tamd64\topenssl\t1.0.0-1\n"
VALUES = {
    "system.sw.os.get": DEBIAN12,  # first: a scan must never see the packages before the OS
    "patchsight.dpkg": DPKG,
    "patchsight.apt.upgradable": "#pw-v1 apt-upgradable\n",
    "patchsight.dpkg.origin": "#pw-v1 dpkg-origin\n@distro\tknown\n",
    "patchsight.unmanaged.files": "#pw-v1 unmanaged-files\n",
    "patchsight.unmanaged.procs": "#pw-v1 unmanaged-procs\n",
    "patchsight.docker.containers": "#pw-v1 docker\n",
    "patchsight.lang": None,  # needs the current time, built when pushed
}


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


def value_for(key):
    if key == "patchsight.lang":
        return "#pw-v1 lang\n@generated\t%s\n@truncated\t0\n" % now_iso()
    return VALUES[key]


def push(z, itemids, key, age=0, value=None):
    # A new item is unknown to the server until its configuration sync (60 s): retry.
    t0 = time.time()
    while True:
        try:
            r = z.call("history.push", [{"itemid": itemids[key], "value": value if value is not None else value_for(key), "clock": int(time.time()) - age}])
            bad = [x for x in (r.get("data") if isinstance(r, dict) else r or []) if isinstance(x, dict) and x.get("error")]
            if not bad:
                return
            err = bad[0]["error"]
        except RuntimeError as e:
            err = str(e)
        if time.time() - t0 > 120:
            raise RuntimeError("history.push %s: %s" % (key, err))
        time.sleep(5)


def status_host():
    auth = "Basic " + base64.b64encode(b"pw-status:" + secret(os.path.join(LAB, "auth", ".secrets", "password-pw-status")).encode()).decode()
    req = urllib.request.Request(STATUS, headers={"Authorization": auth})
    with urllib.request.urlopen(req, timeout=30) as r:
        doc = json.load(r)
    return next((h for h in doc["hosts"] if h["name"] == PROBE), None)


def wait(fn, what, timeout=150, every=5):
    t0 = time.time()
    while time.time() - t0 < timeout:
        v = fn()
        if v:
            return v
        time.sleep(every)
    print("timeout waiting for " + what, flush=True)
    return None


def expect(what, stale, state, timeout=150):
    h = wait(lambda: (lambda x: x if x and sorted(x["stale_items"]) == sorted(stale) and x["coverage_state"] == state else None)(status_host()), what, timeout)
    check(h is not None, what, json.dumps(status_host()))
    return h


def expect_host(what, pred, timeout=240):
    h = wait(lambda: (lambda x: x if x and pred(x) else None)(status_host()), what, timeout)
    check(h is not None, what, json.dumps(status_host()))
    return h


def lab_hosts():
    auth = "Basic " + base64.b64encode(b"pw-status:" + secret(os.path.join(LAB, "auth", ".secrets", "password-pw-status")).encode()).decode()
    req = urllib.request.Request(STATUS, headers={"Authorization": auth})
    with urllib.request.urlopen(req, timeout=30) as r:
        return [h for h in json.load(r)["hosts"] if h["name"].startswith("pw-debian") or h["name"].startswith("pw-ubuntu")]


def main():
    env = dict(l.rstrip("\n").split("=", 1) for l in open(os.path.join(LAB, ".secrets", "lab.env")) if "=" in l)
    z = Z()
    z.tok = z.call("user.login", {"username": "Admin", "password": env["ZBX_ADMIN_PASSWORD"]})
    gid = z.call("hostgroup.get", {"filter": {"name": "patchsight-lab"}})[0]["groupid"]
    for h in z.call("host.get", {"filter": {"host": PROBE}}):
        z.call("host.delete", [h["hostid"]])        # left over from an interrupted run
    hostid = None
    try:
        hostid = z.call("host.create", {"host": PROBE, "groups": [{"groupid": gid}]})["hostids"][0]
        itemids = {}
        for key in VALUES:
            r = z.call("item.create", {"hostid": hostid, "name": key, "key_": key, "type": 2, "value_type": 4, "history": "7d", "trapper_hosts": "0.0.0.0/0"})
            itemids[key] = r["itemids"][0]

        # 1. everything fresh
        for key in VALUES:
            push(z, itemids, key)
        expect("1. all checked items fresh: stale_items empty, coverage_state ok", [], "ok", 120)

        # 2. one coverage item with an old newest value
        # The newest value decides: the item is recreated (new itemid, no history) and gets only an old value.
        z.call("item.delete", [itemids["patchsight.dpkg.origin"]])
        itemids["patchsight.dpkg.origin"] = z.call("item.create", {"hostid": hostid, "name": "origin", "key_": "patchsight.dpkg.origin", "type": 2, "value_type": 4, "history": "7d", "trapper_hosts": "0.0.0.0/0"})["itemids"][0]
        push(z, itemids, "patchsight.dpkg.origin", OLD)
        h = expect("2. origin item newest value 25 h old: stale_items names it, coverage_state unknown", ["patchsight.dpkg.origin"], "unknown")
        if h:
            check(h["not_covered"] is None, "2. not_covered is null", str(h["not_covered"]))

        # 3. the package list too (stays applied, coverage unknown)
        z.call("item.delete", [itemids["patchsight.dpkg"]])
        itemids["patchsight.dpkg"] = z.call("item.create", {"hostid": hostid, "name": "dpkg", "key_": "patchsight.dpkg", "type": 2, "value_type": 4, "history": "7d", "trapper_hosts": "0.0.0.0/0"})["itemids"][0]
        push(z, itemids, "patchsight.dpkg", OLD)
        expect("3. dpkg item newest value 25 h old too: both keys listed, coverage_state unknown", ["patchsight.dpkg", "patchsight.dpkg.origin"], "unknown")

        # 4. fresh values clear it
        push(z, itemids, "patchsight.dpkg")
        push(z, itemids, "patchsight.dpkg.origin")
        expect("4. fresh values pushed: stale_items empty again, coverage_state ok", [], "ok")

        # 5. an item without any value, other items fine
        z.call("item.delete", [itemids["patchsight.apt.upgradable"]])
        itemids["patchsight.apt.upgradable"] = z.call("item.create", {"hostid": hostid, "name": "upgradable", "key_": "patchsight.apt.upgradable", "type": 2, "value_type": 4, "history": "7d", "trapper_hosts": "0.0.0.0/0"})["itemids"][0]
        expect("5. apt.upgradable without any value: listed, coverage_state unknown", ["patchsight.apt.upgradable"], "unknown")
        push(z, itemids, "patchsight.apt.upgradable")
        expect("5. apt.upgradable fresh again: coverage_state ok", [], "ok")

        # 6-8. scan limits of a successful scan (real trivy in the lab's PatchSight)
        push(z, itemids, "system.sw.os.get", value=OS_JSON % "Debian GNU/Linux 15 (forky)")
        h = expect_host("6. Debian 15: scan_limits == [os-unknown], coverage_state unknown, scan ok",
                        lambda x: x["scan_limits"] == ["os-unknown"] and x["coverage_state"] == "unknown" and x["scan_state"] == "ok")
        if h:
            check(h["not_covered"] is None, "6. not_covered is null", str(h["not_covered"]))
        push(z, itemids, "system.sw.os.get", value=OS_JSON % "Debian GNU/Linux 10 (buster)")
        h = expect_host("7. Debian 10: scan_limits == [os-eol], coverage_state unknown, findings kept",
                        lambda x: x["scan_limits"] == ["os-eol"] and x["coverage_state"] == "unknown" and x["scan_state"] == "ok")
        if h:
            check(h["findings"] is not None and sum(h["findings"].values()) > 0, "7. the findings that were found are reported", json.dumps(h["findings"]))
        push(z, itemids, "system.sw.os.get", value=DEBIAN12)
        expect_host("8. Debian 12: scan_limits empty, coverage_state ok",
                    lambda x: x["scan_limits"] == [] and x["coverage_state"] == "ok" and x["scan_state"] == "ok" and x["findings"] is not None and sum(x["findings"].values()) > 0)

        # 9-10. package list problems
        push(z, itemids, "patchsight.dpkg", value=DPKG + "this line is not a package\n")
        expect_host("9. dpkg with an unparsable line: truncated_items == [dpkg], coverage_state unknown",
                    lambda x: x["truncated_items"] == ["patchsight.dpkg"] and x["coverage_state"] == "unknown")
        push(z, itemids, "patchsight.dpkg", value="#pw-v1 dpkg\n")
        expect_host("10. dpkg with a header and no rows: truncated_items == [dpkg], coverage_state unknown",
                    lambda x: x["truncated_items"] == ["patchsight.dpkg"] and x["coverage_state"] == "unknown")
        push(z, itemids, "patchsight.dpkg")
        expect_host("10. dpkg complete again: truncated_items empty, coverage_state ok",
                    lambda x: x["truncated_items"] == [] and x["coverage_state"] == "ok" and x["scan_limits"] == [])

        # 11. language list cut at the host's cap
        push(z, itemids, "patchsight.lang", value="#pw-v1 lang\n@generated\t%s\n@truncated\t1\n" % now_iso())
        expect_host("11. lang list cut at its cap: scan_limits == [lang-truncated], coverage_state unknown",
                    lambda x: x["scan_limits"] == ["lang-truncated"] and x["coverage_state"] == "unknown")
        push(z, itemids, "patchsight.lang")
        expect_host("11. lang list complete again: scan_limits empty, coverage_state ok",
                    lambda x: x["scan_limits"] == [] and x["coverage_state"] == "ok")

        # 12. the real, healthy lab hosts must not carry any limit
        hs = lab_hosts()
        check(len(hs) >= 3, "12. the lab hosts are in the status API", str([h["name"] for h in hs]))
        for h in hs:
            check(h["scan_limits"] == [], "12. %s has no scan limit" % h["name"], json.dumps(h["scan_limits"]))
    finally:
        if hostid:
            z.call("host.delete", [hostid])
        print("cleanup: Zabbix host %s deleted" % PROBE)
    print("STALE CHECKS %s" % ("FAILED: " + "; ".join(fails) if fails else "PASSED"))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
