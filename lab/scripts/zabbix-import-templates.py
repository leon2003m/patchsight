#!/usr/bin/env python3
"""Imports the two patchsight Zabbix templates through the real Zabbix API, the way an admin would
(`configuration.import`, then link, then macros), starting from a state where they are NOT present, and
proves that items receive data (stdlib only; run through zabbix-import-templates.sh as `python3 -I`).

  1. reset: delete the status host and both templates (so the import is a first import), assert absent
  2. import lab/zabbix/patchsight-template.yaml + patchsight-status-template.yaml (configuration.import)
  3. link `patchsight` to the three lab hosts; create host `patchsight-app` (group patchsight-status,
     no agent interface) with the status template and its macros: URL http://pw-status:8080/api/v1/status
     (Traefik in lab/auth), user pw-status, secret macro with the Basic Auth password
  4. prove data: every key of the main template has history on every lab host; the status template's raw
     HTTP-agent item received the JSON through Traefik, the LLD created per-host items, and their values
     equal what the status API says when read directly
  5. prove who checks the password: with a wrong password the item turns unsupported with HTTP 401
     (the reverse proxy, not PatchSight), and the right one is restored

Secrets (.secrets/lab.env admin password, lab/auth .secrets/password-pw-status) are only sent to Zabbix and
Traefik, never printed. Needs `make -C lab up` and `make -C lab/auth up`. Repeatable: run it again any time.
"""
import base64, gzip, json, os, subprocess, sys, time, urllib.error, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
LAB = os.path.dirname(HERE)
ZBX = os.environ.get("PW_ZBX_URL", "http://127.0.0.1:18180/api_jsonrpc.php")
STATUS_PORT_URL = "http://127.0.0.1:18105/api/v1/status"       # Traefik, from the host (direct read for comparison)
STATUS_URL_IN_LAB = "http://pw-status:8080/api/v1/status"      # what the Zabbix server uses (Traefik alias in pwlab)
LAB_HOSTS = ["pw-debian13", "pw-debian12", "pw-ubuntu2404"]
STATUS_HOST = "patchsight-app"
MAIN, STATUS = "PatchSight", "PatchSight status"
MAIN_KEYS = ["patchsight.dpkg", "patchsight.apt.upgradable", "patchsight.reboot.required", "patchsight.virt.container", "patchsight.virt.machine", "system.sw.os.get",
             "patchsight.docker.containers", "patchsight.dpkg.origin", "patchsight.unmanaged.files",
             "patchsight.unmanaged.procs", "patchsight.lang"]
fail = 0


def ok(m):
    print("PASS  " + m, flush=True)


def bad(m):
    global fail
    fail = 1
    print("FAIL  " + m, flush=True)


def check(c, m, detail=""):
    (ok if c else bad)(m + ("" if c or not detail else "  [" + detail + "]"))
    return bool(c)


def read_kv(path):
    d = {}
    for line in open(path):
        if "=" in line:
            k, v = line.rstrip("\n").split("=", 1)
            d[k] = v
    return d


class Zabbix:
    def __init__(self):
        self.token, self.n = None, 0

    def call(self, method, params=None, auth=True):
        self.n += 1
        h = {"Content-Type": "application/json"}
        if auth and self.token:
            h["Authorization"] = "Bearer " + self.token
        req = urllib.request.Request(ZBX, json.dumps({"jsonrpc": "2.0", "method": method, "params": params if params is not None else {},
                                                      "id": self.n}).encode(), h)
        with urllib.request.urlopen(req, timeout=120) as r:
            d = json.load(r)
        if "error" in d:
            raise RuntimeError("%s: %s" % (method, d["error"].get("data") or d["error"]))
        return d["result"]


def last_value(z, itemid, vtype):
    h = z.call("history.get", {"history": vtype, "itemids": itemid, "sortfield": "clock", "sortorder": "DESC", "limit": 1})
    return h[0]["value"] if h else None


def pwdec(v):
    """Plain value of an item: the agent delivers list items as `#pw-gz1 <base64 of gzip>` (docs/ZABBIX-KEYS.md)."""
    v = v or ""
    if v.startswith("#pw-gz1 "):
        return gzip.decompress(base64.b64decode(v[len("#pw-gz1 "):].strip(), validate=True)).decode()
    return v


def wait_for(fn, what, timeout=240, every=5):
    t0 = time.time()
    while time.time() - t0 < timeout:
        v = fn()
        if v:
            return v
        time.sleep(every)
    return None


def main():
    lab_env = read_kv(os.path.join(LAB, ".secrets", "lab.env"))
    pw = open(os.path.join(LAB, "auth", ".secrets", "password-pw-status")).read().strip()
    z = Zabbix()
    print("== zabbix template import (real API) + data proof; Zabbix %s" % z.call("apiinfo.version", auth=False))
    z.token = z.call("user.login", {"username": "Admin", "password": lab_env["ZBX_ADMIN_PASSWORD"]}, auth=False)

    # 1. reset to "not present"
    for h in z.call("host.get", {"filter": {"host": [STATUS_HOST]}, "output": ["hostid"]}):
        z.call("host.delete", [h["hostid"]])
    tids = [t["templateid"] for t in z.call("template.get", {"filter": {"host": [STATUS, MAIN]}, "output": ["templateid"]})]
    if tids:
        z.call("template.delete", tids)       # unlinks and clears them from the lab hosts
    left = z.call("template.get", {"filter": {"host": [STATUS, MAIN]}, "output": ["host"]})
    check(left == [] and z.call("host.get", {"filter": {"host": [STATUS_HOST]}}) == [],
          "start state: templates `%s`, `%s` and host %s are not present (deleted %d template(s))" % (MAIN, STATUS, STATUS_HOST, len(tids)))
    check(all(not z.call("item.get", {"filter": {"host": h, "key_": "patchsight.dpkg"}}) for h in LAB_HOSTS),
          "start state: the lab hosts have no patchsight items")

    # 2. import both files through configuration.import
    rules = {"template_groups": {"createMissing": True, "updateExisting": True},
             "templates": {"createMissing": True, "updateExisting": True},
             "items": {"createMissing": True, "updateExisting": True, "deleteMissing": True},
             "discoveryRules": {"createMissing": True, "updateExisting": True, "deleteMissing": True},
             "triggers": {"createMissing": True, "updateExisting": True, "deleteMissing": True},
             "valueMaps": {"createMissing": True, "updateExisting": True}}
    for f in ("patchsight-template.yaml", "patchsight-status-template.yaml"):
        res = z.call("configuration.import", {"format": "yaml", "source": open(os.path.join(LAB, "zabbix", f)).read(), "rules": rules})
        check(res is True, "configuration.import %s" % f, str(res))
    main_t = z.call("template.get", {"filter": {"host": [MAIN]}, "output": ["templateid"], "selectItems": ["key_"]})
    stat_t = z.call("template.get", {"filter": {"host": [STATUS]}, "output": ["templateid"], "selectItems": ["key_"],
                                     "selectDiscoveryRules": ["key_"]})
    if not check(len(main_t) == 1 and len(stat_t) == 1, "both templates exist after the import"):
        return
    keys = sorted(i["key_"] for i in main_t[0]["items"])
    check(keys == sorted(MAIN_KEYS), "template `PatchSight` carries the %d inventory items" % len(keys), str(keys))
    skeys = sorted(i["key_"] for i in stat_t[0]["items"])
    check("patchsight.status.raw" in skeys and [d["key_"] for d in stat_t[0]["discoveryRules"]] == ["patchsight.status.hosts"]
          and [k for k in skeys if k != "patchsight.status.raw"] == sorted(k for k in skeys if k.startswith("patchsight.health[")),
          "template `PatchSight status` carries the raw HTTP item, the health items and the host discovery rule", str(skeys))

    # 3. link and configure
    mid, sid = main_t[0]["templateid"], stat_t[0]["templateid"]
    for h in LAB_HOSTS:
        hid = z.call("host.get", {"filter": {"host": [h]}, "output": ["hostid"]})[0]["hostid"]
        z.call("host.update", {"hostid": hid, "templates": [{"templateid": mid}]})
    g = z.call("hostgroup.get", {"filter": {"name": "patchsight-status"}})
    gid = g[0]["groupid"] if g else z.call("hostgroup.create", {"name": "patchsight-status"})["groupids"][0]
    macros = [{"macro": "{$PW.STATUS.URL}", "value": STATUS_URL_IN_LAB},
              {"macro": "{$PW.STATUS.USER}", "value": "pw-status"},
              {"macro": "{$PW.STATUS.PASSWORD}", "value": pw, "type": 1}]
    hostid = z.call("host.create", {"host": STATUS_HOST, "groups": [{"groupid": gid}], "templates": [{"templateid": sid}],
                                    "macros": macros, "tags": [{"tag": "env", "value": "lab"}]})["hostids"][0]
    ok("linked `%s` to %s; created host %s (no agent interface) with `%s` and the status macros" % (MAIN, ", ".join(LAB_HOSTS), STATUS_HOST, STATUS))

    # 4a. main template: data on every item of every host
    def queue_main():
        # the items are active: "execute now" does not exist for them, an agent restart makes the agent
        # fetch its list and run every item once
        for h in LAB_HOSTS:
            subprocess.run(["docker", "exec", "pwlab-%s-1" % h, "systemctl", "restart", "zabbix-agent2"], check=True)
        return len(LAB_HOSTS)

    def main_state():
        got = {}
        for it in z.call("item.get", {"output": ["itemid", "key_", "state", "error", "value_type"], "filter": {"host": LAB_HOSTS, "key_": MAIN_KEYS},
                                      "selectHosts": ["host"]}):
            v = last_value(z, it["itemid"], int(it["value_type"]))
            got[(it["hosts"][0]["host"], it["key_"])] = (v, it["state"], it["error"])
        return got
    tries, got = 0, {}
    t0 = time.time()
    while time.time() - t0 < 300:
        if tries % 6 == 0:
            n = queue_main()
        tries += 1
        got = main_state()
        if len(got) == len(LAB_HOSTS) * len(MAIN_KEYS) and all(v[0] is not None for v in got.values()):
            break
        time.sleep(5)
    check(len(got) == len(LAB_HOSTS) * len(MAIN_KEYS) and all(v[0] is not None for v in got.values()),
          "all %d items (%d keys x %d hosts) of `patchsight` received a value (%d s)" % (len(LAB_HOSTS) * len(MAIN_KEYS), len(MAIN_KEYS), len(LAB_HOSTS), time.time() - t0),
          "; ".join("%s %s: %s" % (h, k, (e or "no value")[:60]) for (h, k), (v, s, e) in sorted(got.items()) if v is None))
    for h in LAB_HOSTS:
        raw = {k: (got.get((h, "patchsight." + k)) or (None,))[0] or "" for k in
               ("dpkg", "apt.upgradable", "reboot.required", "docker.containers", "dpkg.origin", "unmanaged.files", "unmanaged.procs", "lang")}
        dpkg = pwdec(raw["dpkg"])
        check(all(raw[k].startswith("#pw-gz1 ") for k in raw if k != "reboot.required") and raw["reboot.required"].strip() in ("0", "1"),
              "%s: the list items are stored compressed (#pw-gz1), reboot.required stays plain" % h)
        n = max(len(dpkg.split("\n")) - 1, 0)
        osv = (got.get((h, "system.sw.os.get")) or (None,))[0] or ""
        check(dpkg.startswith("#pw-v1 dpkg\n") and n >= 50 and '"os_type"' in osv and
              pwdec(raw["apt.upgradable"]).startswith("#pw-v1 apt-upgradable") and
              pwdec(raw["docker.containers"]).startswith("#pw-v1 docker"),
              "%s: dpkg inventory (%d packages), apt upgradable, os and docker items carry contract-shaped data" % (h, n))

    # 4b. status template through Traefik with Basic Auth
    def raw_item():
        return z.call("item.get", {"output": ["itemid", "state", "error", "lastvalue"], "hostids": hostid,
                                   "filter": {"key_": "patchsight.status.raw"}})
    ri = wait_for(raw_item, "raw item", 60)[0]

    def queue_raw():
        z.call("task.create", [{"type": 6, "request": {"itemid": ri["itemid"]}}])

    def raw_doc():
        v = last_value(z, ri["itemid"], 4)
        try:
            return json.loads(v) if v else None
        except ValueError:
            return None
    t0, doc = time.time(), None
    while time.time() - t0 < 180 and not doc:
        queue_raw()
        doc = wait_for(raw_doc, "status json", 25, 3)
    if not check(isinstance(doc, dict) and doc.get("version") == 1 and len(doc.get("hosts", [])) >= 3,
                 "status raw item (HTTP agent -> %s, Basic Auth from macros) received the status JSON (%d s)" % (STATUS_URL_IN_LAB, time.time() - t0)):
        e = z.call("item.get", {"output": ["error"], "itemids": ri["itemid"]})
        print("      item error: %s" % e[0]["error"][:200])
        return

    # LLD: discovered items per host; dependent items only get values from the next master update
    def disc_items():
        its = z.call("item.get", {"output": ["itemid", "key_", "state", "error", "value_type"], "hostids": hostid,
                                  "search": {"key_": "patchsight.status["}})
        return its if len([i for i in its if i["key_"].startswith("patchsight.status[scan_state,")]) >= len(LAB_HOSTS) else None
    t0, its = time.time(), None
    while time.time() - t0 < 240 and not its:
        queue_raw()
        its = wait_for(disc_items, "discovered items", 25, 3)
    if not check(its is not None, "LLD discovered per-host items from the status JSON (%d items, %d s)" % (len(its or []), time.time() - t0)):
        return
    want = {h["name"]: h for h in doc["hosts"]}
    vals = {}

    def have_values():
        queue_raw()
        time.sleep(8)
        for it in z.call("item.get", {"output": ["itemid", "key_", "value_type", "state", "error"], "hostids": hostid,
                                      "search": {"key_": "patchsight.status["}}):
            v = last_value(z, it["itemid"], int(it["value_type"]))
            vals[it["key_"]] = (v, it["state"], it["error"])
        return all(vals.get("patchsight.status[scan_state,%s]" % h, (None,))[0] is not None for h in LAB_HOSTS)
    check(wait_for(have_values, "item values", 150, 1) is True, "the discovered scan_state items of all lab hosts received values")
    # compare with a direct read of the status API through Traefik (Basic Auth), numbers must be identical
    req = urllib.request.Request(STATUS_PORT_URL, headers={"Authorization": "Basic " + base64.b64encode(("pw-status:" + pw).encode()).decode()})
    with urllib.request.urlopen(req, timeout=30) as r:
        direct = {h["name"]: h for h in json.load(r)["hosts"]}
    n_cmp = 0
    for h in LAB_HOSTS:
        d = direct.get(h)
        if not check(d is not None, "%s is in the status API" % h):
            continue
        v = vals.get("patchsight.status[scan_state,%s]" % h, (None,))[0]
        check(v == d["scan_state"], "%s: Zabbix scan_state item = status API (%r)" % (h, d["scan_state"]), str(v))
        for sev in ("critical", "high", "medium", "low"):
            api = (d.get("findings") or {}).get(sev)
            zv = vals.get("patchsight.status[findings_%s,%s]" % (sev, h), (None, None, None))
            if api is None:
                continue          # null = unknown: the template makes such an item unsupported on purpose
            n_cmp += 1
            check(zv[0] is not None and int(float(zv[0])) == api, "%s: Zabbix findings_%s = status API (%d)" % (h, sev, api), str(zv)[:80])
    check(n_cmp >= 4, "compared %d findings counters between Zabbix and the status API" % n_cmp)

    # 5. the reverse proxy checks the password: wrong one -> 401 in the item, then restore
    def set_pw(value):
        z.call("host.update", {"hostid": hostid, "macros": [dict(m, value=value) if m["macro"] == "{$PW.STATUS.PASSWORD}" else m for m in macros]})

    def err401():
        z.call("task.create", [{"type": 6, "request": {"itemid": ri["itemid"]}}])
        time.sleep(10)
        e = z.call("item.get", {"output": ["state", "error"], "itemids": ri["itemid"]})[0]
        return e if (e["state"] == "1" and "401" in e["error"]) else None
    set_pw("definitely-wrong-password")
    e = wait_for(err401, "401", 120, 1)
    check(e is not None, "wrong password: the item turns unsupported with an HTTP 401 from the reverse proxy", "no 401 seen")
    set_pw(pw)

    def good_again():
        z.call("task.create", [{"type": 6, "request": {"itemid": ri["itemid"]}}])
        time.sleep(10)
        e = z.call("item.get", {"output": ["state"], "itemids": ri["itemid"]})[0]
        return e["state"] == "0"
    check(wait_for(good_again, "recovery", 120, 1) is True, "right password restored: the item is supported again")


if __name__ == "__main__":
    try:
        main()
    except Exception as e:          # a crash is a failure, never a pass
        bad("zabbix-import-templates crashed: %r" % e)
    print("ZABBIX TEMPLATE CHECKS " + ("FAILED" if fail else "PASSED"))
    sys.exit(fail)
