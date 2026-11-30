#!/usr/bin/env python3
"""End-to-end proof of the whole chain, inventory to filled proposals (stdlib only; run through
verify-proposals.sh, as `python3 -I`). Nothing is seeded: it only READS what the running lab produced.

  lab host (zabbix agent 2 + UserParameter) -> Zabbix item history (real API, read-only token)
  -> PatchSight inventory -> real trivy -> proposals in the SQLite store
  -> an authenticated user (Keycloak login through oauth2-proxy) sees them.

Fails (exit 1) on: no proposal at all, a proposal without content (no CVE rows, no package, no
current/target version, no CVE id or reference link, no title), a proposal whose installed version is not
the one Zabbix delivered for that host, a proposal for a host Zabbix does not know, or a store that
disagrees with what the UI shows. Needs `make -C lab up` and `make -C lab/auth up`.
"""
import base64, gzip, html.parser, importlib.util, json, os, re, subprocess, sys, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
LAB = os.path.dirname(HERE)
ZBX = os.environ.get("PW_ZBX_URL", "http://127.0.0.1:18180/api_jsonrpc.php")
SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"}
STORE_IMAGE = "python:3.13-alpine"      # only used to read the SQLite store out of the pw-data volume

spec = importlib.util.spec_from_file_location("e2e", os.path.join(LAB, "auth", "e2e.py"))
e2e = importlib.util.module_from_spec(spec)
spec.loader.exec_module(e2e)            # login helpers (e2e.py only runs its checks under __main__)

fail = 0


def ok(msg):
    print("PASS  " + msg, flush=True)


def bad(msg):
    global fail
    fail = 1
    print("FAIL  " + msg, flush=True)


def check(cond, msg, detail=""):
    (ok if cond else bad)(msg + ("" if cond or not detail else "  [" + detail + "]"))
    return bool(cond)


class Tables(html.parser.HTMLParser):
    """Collects every <table> as rows of cells: (text, [hrefs])."""

    def __init__(self):
        super().__init__()
        self.tables, self.row, self.cell, self.hrefs = [], None, None, []

    def handle_starttag(self, tag, attrs):
        if tag == "table":
            self.tables.append([])
        elif tag == "tr" and self.tables:
            self.row = []
        elif tag in ("td", "th") and self.row is not None:
            self.cell, self.hrefs = [], []
        elif tag == "a" and self.cell is not None:
            self.hrefs.append(dict(attrs).get("href", ""))

    def handle_endtag(self, tag):
        if tag in ("td", "th") and self.cell is not None and self.row is not None:
            self.row.append((" ".join("".join(self.cell).split()), self.hrefs))
            self.cell = None
        elif tag == "tr" and self.row is not None:
            if self.row:
                self.tables[-1].append(self.row)
            self.row = None

    def handle_data(self, data):
        if self.cell is not None:
            self.cell.append(data)


def by_header(tabs, *names):
    """The first table whose header row has all names, as dicts keyed by header text
    (cells: (text, [hrefs])). Column order and extra columns do not matter."""
    for t in tabs:
        if not t:
            continue
        head = [c[0].strip() for c in t[0]]
        if all(n in head for n in names):
            return [dict(zip(head, r)) for r in t[1:] if len(r) == len(head)]
    return []


def tables(body):
    p = Tables()
    p.feed(body)
    return p.tables


# ---------------------------------------------------------------- Zabbix ----
def zbx(token, method, params):
    req = urllib.request.Request(ZBX, json.dumps({"jsonrpc": "2.0", "method": method, "params": params, "id": 1}).encode(),
                                 {"Content-Type": "application/json", "Authorization": "Bearer " + token})
    with urllib.request.urlopen(req, timeout=30) as r:
        d = json.load(r)
    if "error" in d:
        raise RuntimeError("%s: %s" % (method, d["error"].get("data") or d["error"]))
    return d["result"]


def pwdec(v):
    """Plain value: list items arrive as `#pw-gz1 <base64 of gzip>` (docs/ZABBIX-KEYS.md)."""
    if v.startswith("#pw-gz1 "):
        return gzip.decompress(base64.b64decode(v[len("#pw-gz1 "):].strip(), validate=True)).decode()
    return v


def zabbix_inventory(token):
    """host -> {'bin': {(name, version)}, 'src': {(source_name, source_version)}} from the dpkg item history."""
    inv = {}
    items = zbx(token, "item.get", {"output": ["itemid", "hostid"], "filter": {"key_": "patchsight.dpkg"},
                                    "selectHosts": ["host"]})
    for it in items:
        h = it["hosts"][0]["host"]
        hist = zbx(token, "history.get", {"history": 4, "itemids": it["itemid"], "sortfield": "clock",
                                          "sortorder": "DESC", "limit": 1})
        if not hist:
            continue
        lines = pwdec(hist[0]["value"]).split("\n")
        if lines[0].strip() != "#pw-v1 dpkg":
            continue
        b, s = set(), set()
        for ln in lines[1:]:
            f = ln.split("\t")
            if len(f) >= 2:
                b.add((f[0], f[1]))
            if len(f) >= 5:
                s.add((f[3], f[4]))
        inv[h] = {"bin": b, "src": s}
    return inv


# ----------------------------------------------------------------- store ----
def store_proposals():
    code = ("import sqlite3,json,sys\n"
            "c=sqlite3.connect('file:/data/patchsight.db?mode=ro',uri=True)\n"
            "out=[]\n"
            "for i,h,s,t in c.execute('select id,host,state,targets from proposals order by id'):\n"
            "    ev=c.execute('select actor,from_state,to_state from proposal_events where proposal_id=? order by id',(i,)).fetchall()\n"
            "    out.append({'id':i,'host':h,'state':s,'targets':json.loads(t),'events':ev})\n"
            "print(json.dumps(out))\n")
    r = subprocess.run(["docker", "run", "--rm", "-v", "pwauth_pw-data:/data", STORE_IMAGE, "python", "-I", "-c", code],
                       capture_output=True, text=True, timeout=120)
    if r.returncode != 0:
        raise RuntimeError("store read failed: " + r.stderr.strip()[:200])
    return json.loads(r.stdout)


def main():
    print("== proposals end to end: Zabbix inventory -> PatchSight -> trivy -> proposals -> UI")
    token = open(os.path.join(LAB, ".secrets", "zabbix.token")).read().strip()

    # 1. what the lab hosts really reported through Zabbix
    inv = zabbix_inventory(token)
    for h in e2e.LAB_HOSTS:
        n = len(inv.get(h, {}).get("bin", ()))
        check(n >= 50, "Zabbix delivered a dpkg inventory for %s (%d packages)" % (h, n))

    # 2. an authenticated user (password login against Keycloak, through oauth2-proxy)
    b, r, otp = e2e.login("pw-viewer")
    if not check(r.status == 200 and e2e.APP_MARK in r.body and not otp, "pw-viewer logged in through Keycloak and oauth2-proxy", str(r.status)):
        return
    lst = b.get(e2e.APP + "/proposals")
    if not check(lst.status == 200 and e2e.APP_MARK in lst.body, "GET /proposals as pw-viewer -> 200", str(lst.status)):
        return
    check("No fix proposals yet" not in lst.body, "the proposal list is not the empty-state page")
    rows = by_header(tables(lst.body), "ID", "Host", "State", "CVEs")
    if not check(len(rows) >= 1, "at least one proposal is listed (%d)" % len(rows)):
        return

    # 3. every proposal has real content that matches the Zabbix inventory
    ui = {}
    for row in rows:
        pid, host, state, ncve = row["ID"][0], row["Host"][0], row["State"][0], row["CVEs"][0]
        ctx = "proposal %s (%s)" % (pid, host)
        if not check(pid.isdigit() and row["ID"][1] == ["/proposals/" + pid], ctx + ": list row links to its page"):
            continue
        if host.startswith("pw-probe-") and host not in inv and state == "dismissed":
            # verify-stale.py's throwaway host from an earlier run: deleted from Zabbix, its proposal kept as history.
            print("SKIP  %s: dismissed proposal of a deleted lab probe host" % ctx)
            continue
        check(host in inv, ctx + ": host is one Zabbix reported an inventory for")
        check(state in ("open", "approved", "started", "awaiting_rescan", "rescan_stale", "verified_fixed", "still_vulnerable"),
              ctx + ": state is %s" % state)
        d = b.get(e2e.APP + "/proposals/" + pid)
        check(d.status == 200 and ("Host <a href=\"/hosts/%s\"" % host) in d.body, ctx + ": detail page shows the host")
        check("<h2>Proposed fix</h2>" in d.body and "apt-get install --only-upgrade" in d.body,
              ctx + ": detail page names the fix with an apt command")
        cols = ("Severity", "ID", "Package", "Installed", "Fixed in", "Title")
        targets = [tuple(r[c] for c in cols) for r in by_header(tables(d.body), *cols)]
        check(len(targets) >= 1 and str(len(targets)) == ncve, ctx + ": %s CVE rows on the page match the list count" % len(targets), ncve)
        pkgs, nbad = set(), 0
        for sev, vid, pkg, cur, fix, title in targets:
            tag = "%s %s %s" % (ctx, vid[0], pkg[0])
            good = (sev[0] in SEVERITIES and re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", vid[0]) is not None
                    and len(vid[1]) == 1 and vid[0].lower() in vid[1][0].lower() and vid[1][0].startswith("https://")
                    and re.fullmatch(r"[a-z0-9][a-z0-9+.-]+", pkg[0]) is not None
                    and cur[0] != "" and fix[0] != "" and cur[0] != fix[0] and len(title[0]) >= 10)
            if not good:
                bad(tag + ": incomplete row %r" % ([c[0] for c in (sev, vid, pkg, cur, fix, title)],))
                nbad += 1
                continue
            pkgs.add(pkg[0])
            have = inv.get(host, {})
            if (pkg[0], cur[0]) in have.get("bin", ()) or (pkg[0], cur[0]) in have.get("src", ()):
                continue
            bad(tag + ": installed version %s is not what Zabbix reported for this host" % cur[0])
            nbad += 1
        if nbad == 0:
            ok(ctx + ": %d CVE rows over %d package(s) %s with installed, fixed version, CVE link and title, installed versions match Zabbix"
               % (len(targets), len(pkgs), sorted(pkgs)))
        ui[int(pid)] = (host, state, len(targets))

    # 4. the store agrees, and the proposals were made by the scanner (system actor), not inserted
    try:
        st = {p["id"]: p for p in store_proposals()}
    except Exception as e:
        bad("cannot read the store: %s" % e)
        return
    for pid, (host, state, n) in ui.items():
        p = st.get(pid)
        if not check(p is not None, "store: proposal %d exists" % pid):
            continue
        check(p["host"] == host and p["state"] == state and len(p["targets"]) == n,
              "store: proposal %d matches the UI (host, state, %d CVE/package pairs)" % (pid, n))
        check(len(p["events"]) >= 1 and p["events"][0][0] == "system" and p["events"][0][1] == "" and p["events"][0][2] == "open",
              "store: proposal %d history starts with system '' -> open (created by the scanner)" % pid)
        check(all(t["vuln_id"] and t["pkg"] and t["installed"] and t["fixed_version"] for t in p["targets"]),
              "store: every target of proposal %d has CVE id, package, installed and fixed version" % pid)

    # 5. a viewer sees a host that has a proposal, with its CVE data
    host = next(iter(ui.values()))[0]
    hp = b.get(e2e.APP + "/hosts/" + host)
    check(hp.status == 200 and "Installed packages" in hp.body and re.search(r"[0-9]+ (CVE|finding)", hp.body) is not None,
          "host page of %s shows inventory and CVE findings" % host)


if __name__ == "__main__":
    try:
        main()
    except Exception as e:          # a crash is a failure, never a pass
        bad("verify-proposals crashed: %r" % e)
    print("PROPOSAL CHECKS " + ("FAILED" if fail else "PASSED"))
    sys.exit(fail)
