#!/usr/bin/env python3
"""Real-path check for PatchSight's own health signals (stdlib only):

  Zabbix (host.get) -> PatchSight collector -> status API health object -> Traefik -> Zabbix HTTP agent item
  -> dependent health items -> Zabbix triggers

What it changes in the lab, and what it restores (always, in `finally`; the original value is also written to
lab/.secrets/verify-health.rights.json first, so an interrupted run is repaired by the next run):

  * imports lab/zabbix/patchsight-status-template.yaml with configuration.import (same call as
    zabbix-import-templates.py; an update in place, the host patchsight-app stays linked)
  * removes ALL host group rights of the Zabbix user group `patchsight-ro` (the read-only API user whose token
    PatchSight uses). That is the real incident "the token lost its permissions": host.get returns no hosts.
    The rights are put back afterwards (same groups, same permission levels). Refuses to run unless the Zabbix URL is loopback, aborts before touching
    the rights if the healthy pre-checks fail, and restores the rights only if the saved group ids still have the
    saved names.
  * "Execute now" (task.create) on the raw status item of host patchsight-app, to avoid waiting for the 5 m poll.

Steps:
  1. the six health triggers exist on the host patchsight-app (after the template import), with their priorities
  2. healthy: status API health says the inventory refresh is fine, and no inventory / no-data / host-count
     trigger is in problem state (the Trivy trigger must equal what the API says about the DB: a stale lab DB
     is a real alarm, not a failure of this script)
  3. rights removed: within a few polls the API reports inventory.failed with reason zero_hosts, host_count and
     the host list are NOT wiped, the Zabbix item inventory_reason reads zero_hosts, and the trigger
     "inventory refresh failing or too old" is in problem state
  4. rights restored: failed is false again and the trigger is resolved

Needs `make -C lab up`, `make -C lab/auth up` and a previous zabbix-import-templates.sh (host patchsight-app).
Secrets are only sent to Zabbix and Traefik, never printed. Run: python3 -I lab/scripts/verify-health.py
"""
import base64, ipaddress, json, os, sys, time, urllib.parse, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
LAB = os.path.dirname(HERE)
ZBX = os.environ.get("PW_ZBX_URL", "http://127.0.0.1:18180/api_jsonrpc.php")
LOOPBACK_HOSTS = ("localhost", "127.0.0.1", "::1")
STATUS = "http://127.0.0.1:18105/api/v1/status"
STATUS_HOST = "patchsight-app"
TEMPLATE = "PatchSight status"
USERGROUP = "patchsight-ro"
RIGHTS_FILE = os.path.join(LAB, ".secrets", "verify-health.rights.json")
T_DB = "PatchSight: Trivy DB stale or missing"
T_INV = "PatchSight: inventory refresh failing or too old"
T_NODATA = "PatchSight: no data from the status endpoint"
T_DROP = "PatchSight: host count dropped"
T_DROP_HALF = "PatchSight: host count dropped by more than half"
T_ZERO = "PatchSight: no hosts in the inventory"
PRIO = {T_DB: "4", T_INV: "4", T_NODATA: "4", T_DROP_HALF: "4", T_ZERO: "4", T_DROP: "2"}   # HIGH x5, WARNING
fails = []


def require_loopback(url):
    """This script removes the host group rights of the API user: never run it against anything but the lab."""
    host = (urllib.parse.urlsplit(url).hostname or "").lower()
    ok = host in LOOPBACK_HOSTS
    if not ok:
        try:
            ok = ipaddress.ip_address(host).is_loopback
        except ValueError:
            pass
    if not ok:
        sys.exit("refusing to run: the Zabbix URL host %r is not loopback (localhost, 127.0.0.1, ::1). This script changes "
                 "user group rights and is for the lab only." % host)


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

    def call(self, method, params=None, auth=True):
        self.n += 1
        h = {"Content-Type": "application/json"}
        if auth and self.tok:
            h["Authorization"] = "Bearer " + self.tok
        req = urllib.request.Request(ZBX, json.dumps({"jsonrpc": "2.0", "method": method, "params": params if params is not None else {}, "id": self.n}).encode(), h)
        with urllib.request.urlopen(req, timeout=120) as r:
            d = json.load(r)
        if "error" in d:
            raise RuntimeError("%s: %s" % (method, d["error"].get("data") or d["error"]))
        return d["result"]


def status_doc():
    auth = "Basic " + base64.b64encode(b"pw-status:" + secret(os.path.join(LAB, "auth", ".secrets", "password-pw-status")).encode()).decode()
    req = urllib.request.Request(STATUS, headers={"Authorization": auth})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)


def wait(fn, what, timeout=150, every=3):
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            v = fn()
        except Exception as e:          # the API may be briefly unreachable
            v = None
            print("  (waiting for %s: %r)" % (what, e), flush=True)
        if v:
            return v
        time.sleep(every)
    print("timeout waiting for " + what, flush=True)
    return None


def usergroup(z):
    ug = z.call("usergroup.get", {"filter": {"name": USERGROUP}, "output": ["usrgrpid"], "selectHostGroupRights": "extend"})
    if not ug:
        raise RuntimeError("user group %s not found (make -C lab up)" % USERGROUP)
    return ug[0]


def group_names(z, ids):
    return {g["groupid"]: g["name"] for g in z.call("hostgroup.get", {"groupids": list(ids), "output": ["groupid", "name"]})} if ids else {}


def set_rights(z, ugid, rights):
    z.call("usergroup.update", {"usrgrpid": ugid, "hostgroup_rights": [{"id": r["id"], "permission": r["permission"]} for r in rights]})


def rights_with_names(z, rights):
    names = group_names(z, [r["id"] for r in rights])
    return [{"id": r["id"], "name": names.get(r["id"], ""), "permission": r["permission"]} for r in rights]


def restore_rights(z, ugid, saved):
    """Put saved rights back, but only if every saved group id still exists with the name it had when saved.
    Returns True when applied; on any mismatch it applies nothing and says why."""
    if not isinstance(saved, list) or any(not isinstance(r, dict) or not r.get("name") for r in saved):
        print("NOT restoring host group rights: the saved rights have no group names (old format) and cannot be verified. "
              "Check the rights of user group %s by hand, then delete %s" % (USERGROUP, RIGHTS_FILE), flush=True)
        return False
    now = group_names(z, [r["id"] for r in saved])
    bad = [r for r in saved if now.get(r["id"]) != r["name"]]
    if bad:
        print("NOT restoring host group rights: group id(s) %s no longer exist with the saved name(s) %s (now: %s). "
              "Applying them would give the wrong groups to %s. Fix the rights by hand, then delete %s" % (
                  [r["id"] for r in bad], [r["name"] for r in bad], [now.get(r["id"]) for r in bad], USERGROUP, RIGHTS_FILE), flush=True)
        return False
    set_rights(z, ugid, saved)
    return True


def restore_leftover(z):
    """Returns False when a leftover rights file could not be restored safely: the run must stop."""
    if not os.path.exists(RIGHTS_FILE):
        return True
    saved = json.load(open(RIGHTS_FILE))
    ug = usergroup(z)
    if ug["hostgroup_rights"]:
        print("NOT restoring host group rights left over from an interrupted run: user group %s has rights again (%d). "
              "Check them by hand, then delete %s" % (USERGROUP, len(ug["hostgroup_rights"]), RIGHTS_FILE), flush=True)
        return False
    if not restore_rights(z, ug["usrgrpid"], saved):
        return False
    os.remove(RIGHTS_FILE)
    print("restored host group rights left over from an interrupted run", flush=True)
    return True


def main():
    env = dict(l.rstrip("\n").split("=", 1) for l in open(os.path.join(LAB, ".secrets", "lab.env")) if "=" in l)
    require_loopback(ZBX)
    z = Z()
    z.tok = z.call("user.login", {"username": "Admin", "password": env["ZBX_ADMIN_PASSWORD"]}, auth=False)
    if not check(restore_leftover(z), "no unrestorable leftover rights file from an earlier run"):
        return

    # 1. template import and triggers
    rules = {"template_groups": {"createMissing": True, "updateExisting": True},
             "templates": {"createMissing": True, "updateExisting": True},
             "items": {"createMissing": True, "updateExisting": True, "deleteMissing": True},
             "discoveryRules": {"createMissing": True, "updateExisting": True, "deleteMissing": True},
             "triggers": {"createMissing": True, "updateExisting": True, "deleteMissing": True},
             "valueMaps": {"createMissing": True, "updateExisting": True}}
    res = z.call("configuration.import", {"format": "yaml", "source": open(os.path.join(LAB, "zabbix", "patchsight-status-template.yaml")).read(), "rules": rules})
    check(res is True, "configuration.import of the status template (with the health items and triggers)", str(res))
    host = z.call("host.get", {"filter": {"host": [STATUS_HOST]}, "output": ["hostid"]})
    if not check(len(host) == 1, "host %s exists (run zabbix-import-templates.sh first)" % STATUS_HOST):
        return
    hostid = host[0]["hostid"]

    def triggers(only_true=False):
        p = {"hostids": hostid, "output": ["description", "priority", "value", "state", "error", "expression"], "expandExpression": True,
             "filter": {"status": "0"}, "search": {"description": "patchsight:"}}
        ts = z.call("trigger.get", p)
        # trigger.get's only_true also returns triggers that were in problem state in the last 30 min; we need "firing now".
        return [t for t in ts if t["value"] == "1"] if only_true else ts

    # the triggers need a moment to be created from the template on the host
    have = wait(lambda: {t["description"]: t for t in triggers()} if all(d in {t["description"] for t in triggers()} for d in PRIO) else None, "triggers on the host", 90)
    check(have is not None, "the six health triggers exist on %s" % STATUS_HOST)
    if have:
        for d, p in PRIO.items():
            check(have[d]["priority"] == p, "trigger priority of '%s' is %s" % (d, p), have[d]["priority"])
        print("  expression no data: " + have[T_NODATA]["expression"], flush=True)

    raw = z.call("item.get", {"hostids": hostid, "filter": {"key_": "patchsight.status.raw"}, "output": ["itemid"]})[0]["itemid"]

    def poll():
        z.call("task.create", [{"type": 6, "request": {"itemid": raw}}])

    def item_value(key):
        it = z.call("item.get", {"hostids": hostid, "filter": {"key_": key}, "output": ["itemid", "value_type"]})
        if not it:
            return None
        h = z.call("history.get", {"history": int(it[0]["value_type"]), "itemids": it[0]["itemid"], "sortfield": "clock", "sortorder": "DESC", "limit": 1})
        return h[0]["value"] if h else None

    # 2. healthy
    doc = status_doc()
    hl = doc.get("health") or {}
    inv, db = hl.get("inventory", {}), hl.get("trivy_db", {})
    check(doc.get("version") == 1 and inv.get("failed") is False and inv.get("age_seconds") is not None and hl.get("host_count", 0) > 0,
          "healthy: status API health says refresh ok, age %s s, %s hosts" % (inv.get("age_seconds"), hl.get("host_count")), json.dumps(hl))
    print("  trivy_db: %s" % json.dumps(db), flush=True)
    poll()

    def quiet():
        poll()
        time.sleep(8)
        v = item_value("patchsight.health[inventory_failed]")
        return v == "0"
    check(wait(quiet, "health items to receive values", 120, 2) is True, "healthy: the Zabbix item inventory_failed reads 0")
    time.sleep(10)
    # Only the six health triggers count here; the per-host triggers (critical findings, coverage) fire in the lab by design.
    health = {T_DB, T_INV, T_NODATA, T_DROP, T_DROP_HALF, T_ZERO}
    firing = {t["description"] for t in triggers(only_true=True)} & health
    # verify-stale.py adds and deletes a probe host, so the small-drop WARNING may fire rightly here; the HIGH ones may not.
    if T_DROP in firing:
        print("  note: '%s' fires (lab probe host came and went); allowed in the baseline" % T_DROP)
        firing.discard(T_DROP)
    want_db = T_DB if (db.get("stale") or not db.get("present")) else None
    check(firing == ({want_db} if want_db else set()), "healthy: no health trigger fires" + (" except the Trivy DB one, which the API confirms (stale or missing lab DB)" if want_db else ""), str(sorted(firing)))
    n_hosts = hl.get("host_count")
    names = sorted(h["name"] for h in doc["hosts"])

    # 3. the token loses its permissions. Only from a healthy system with rights to take away: otherwise stop
    # before anything is changed.
    ug = usergroup(z)
    rights = rights_with_names(z, ug["hostgroup_rights"])
    if not check(len(rights) > 0, "user group %s has host group rights to take away" % USERGROUP) or fails:
        print("ABORT: the healthy pre-checks failed or there are no rights to remove; host group rights were NOT touched", flush=True)
        return
    if not check(all(r["name"] for r in rights), "every right's host group can be named (needed to restore safely)"):
        print("ABORT: host group rights were NOT touched", flush=True)
        return
    os.makedirs(os.path.dirname(RIGHTS_FILE), exist_ok=True)
    with open(os.open(RIGHTS_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        json.dump(rights, f)
    try:
        set_rights(z, ug["usrgrpid"], [])
        print("host group rights of %s removed (restored in finally)" % USERGROUP, flush=True)

        def zero():
            d = status_doc()
            i = d["health"]["inventory"]
            return d if i["failed"] and i["reason"] == "zero_hosts" else None
        d = wait(zero, "inventory.failed with reason zero_hosts", 180)
        check(d is not None, "rights removed: status API reports inventory failed, reason zero_hosts", json.dumps(status_doc().get("health")))
        if d:
            check(d["health"]["host_count"] == n_hosts and sorted(h["name"] for h in d["hosts"]) == names,
                  "the inventory was NOT wiped: host_count %s and the host list are unchanged" % d["health"]["host_count"])
            check(d["health"]["inventory"]["last_ok_at"] is not None and d["health"]["inventory"]["stale"] is True, "last_ok_at is kept, stale is true")

        def zabbix_sees():
            poll()
            time.sleep(8)
            if item_value("patchsight.health[inventory_reason]") != "zero_hosts":
                return None
            return T_INV in {t["description"] for t in triggers(only_true=True)}
        check(wait(zabbix_sees, "Zabbix item and trigger", 150, 2) is True,
              "Zabbix: item inventory_reason reads zero_hosts and the trigger '%s' is in problem state" % T_INV)
    finally:
        if restore_rights(z, ug["usrgrpid"], rights):
            os.remove(RIGHTS_FILE)
            print("host group rights of %s restored" % USERGROUP, flush=True)
        else:
            fails.append("rights NOT restored, fix %s by hand" % USERGROUP)

    # 4. recovery
    # verify-stale.py's throwaway pw-probe-* host may still be in the list at the start and drop out with the
    # first good refresh after it was deleted from Zabbix: compare without probe hosts.
    real = [n for n in names if not n.startswith("pw-probe-")]

    def recovered():
        d = status_doc()
        now = sorted(h["name"] for h in d["hosts"] if not h["name"].startswith("pw-probe-"))
        return d if not d["health"]["inventory"]["failed"] and now == real else None
    check(wait(recovered, "refresh to recover", 180) is not None, "rights restored: the refresh succeeds again, failed is false, the %d lab hosts are back" % len(real))

    def resolved():
        poll()
        time.sleep(8)
        return T_INV not in {t["description"] for t in triggers(only_true=True)}
    check(wait(resolved, "trigger to resolve", 180, 2) is True, "the inventory trigger is resolved")


if __name__ == "__main__":
    try:
        main()
    except Exception as e:          # a crash is a failure, never a pass; the rights were restored in finally
        fails.append("crashed: %r" % e)
        print("FAIL  crashed: %r" % e, flush=True)
    print("HEALTH CHECKS %s" % ("FAILED: " + "; ".join(fails) if fails else "PASSED"))
    sys.exit(1 if fails else 0)
