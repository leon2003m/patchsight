#!/usr/bin/env python3
"""Lab check of /vulns with the data the running lab produced (stdlib only, run as `python3 -I`).
Read-only. An authenticated viewer (Keycloak through oauth2-proxy) must see host package AND container
findings with location, priority, attack vector and impact, and the filters must narrow the rows:
location, priority, attack vector (unknown stays included), text search, subnet (bad CIDR -> 400).
Needs `make -C lab up` and `make -C lab/auth up` with at least one scanned container image with CVEs.
"""
import html.parser, importlib.util, os, sys, urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
LAB = os.path.dirname(HERE)
spec = importlib.util.spec_from_file_location("e2e", os.path.join(LAB, "auth", "e2e.py"))
e2e = importlib.util.module_from_spec(spec)
spec.loader.exec_module(e2e)

TIERS = ("Sofort / Immediate", "Bald / Soon", "Planen / Plan")
fail = 0


def check(cond, msg, detail=""):
    global fail
    if not cond:
        fail = 1
    print(("PASS  " if cond else "FAIL  ") + msg + ("" if cond or not detail else "  [" + detail + "]"), flush=True)


class Tables(html.parser.HTMLParser):
    def __init__(self):
        super().__init__()
        self.tables, self.row, self.cell = [], None, None

    def handle_starttag(self, tag, attrs):
        if tag == "table":
            self.tables.append([])
        elif tag == "tr" and self.tables:
            self.row = []
        elif tag in ("td", "th") and self.row is not None:
            self.cell = []

    def handle_endtag(self, tag):
        if tag in ("td", "th") and self.cell is not None:
            self.row.append(" ".join("".join(self.cell).split()))
            self.cell = None
        elif tag == "tr" and self.row is not None:
            self.tables[-1].append(self.row)
            self.row = None

    def handle_data(self, data):
        if self.cell is not None:
            self.cell.append(data)


def rows(body):
    p = Tables()
    p.feed(body)
    for t in p.tables:
        if t and "Location" in t[0] and "Priority" in t[0]:
            return [dict(zip(t[0], r)) for r in t[1:] if len(r) == len(t[0])]
    return []


def main():
    print("== /vulns: host and container findings, location, priority and filters")
    b, r, otp = e2e.login("pw-viewer")
    if not (r.status == 200 and not otp):
        check(False, "pw-viewer logged in", str(r.status))
        return

    def get(**q):
        return b.get(e2e.APP + "/vulns" + ("?" + urllib.parse.urlencode(q) if q else ""))

    d = get()
    check(d.status == 200, "GET /vulns -> 200", str(d.status))
    all_rows = rows(d.body)
    host_rows = [x for x in all_rows if x["Location"] == "host package"]
    cont_rows = [x for x in all_rows if x["Location"].startswith("container ")]
    check(len(host_rows) > 0, "host package findings are listed (%d)" % len(host_rows))
    # The default lab has no [images] registries: container rows are then checked by verify-images.sh.
    scanning = "container scanning is not configured" not in b.get(e2e.APP + "/hosts/pw-debian13").body
    if scanning:
        check(len(cont_rows) > 0, "container findings are listed with their container (%d), e.g. %r" % (len(cont_rows), cont_rows[0]["Location"] if cont_rows else ""))
    else:
        print("SKIP  container rows: image scanning is not configured in this lab (verify-images.sh checks them)")
    check(all(any(x["Priority"].startswith(t) for t in TIERS) for x in all_rows), "every row has a priority tier")
    check(all(x["Attack vector"] and x["Impact"] for x in all_rows), "every row shows attack vector and impact (or unknown)")
    order = [next(i for i, t in enumerate(TIERS) if x["Priority"].startswith(t)) for x in all_rows]
    check(order == sorted(order), "default order: Sofort before Bald before Planen")
    check("not scanned" in d.body or "All containers on the selected hosts are scanned" in d.body,
          "the page says whether containers are not scanned")

    c = rows(get(location="container").body)
    check((len(c) > 0 or not scanning) and all(x["Location"].startswith("container ") for x in c), "location=container shows only container rows (%d)" % len(c))
    h = rows(get(location="host").body)
    check(len(h) > 0 and all(x["Location"] == "host package" for x in h), "location=host shows only host package rows (%d)" % len(h))

    for tier, label in zip(("now", "soon", "plan"), TIERS):
        t = rows(get(priority=tier).body)
        check(all(x["Priority"].startswith(label) for x in t), "priority=%s shows only %s rows (%d)" % (tier, label, len(t)))

    v = rows(get(vector="local").body)
    check(all(x["Attack vector"].startswith(("local", "unknown")) for x in v), "vector=local shows local or unknown rows (%d)" % len(v))
    v = rows(get(vector="local", hide_unknown="1").body)
    check(all(x["Attack vector"].startswith("local") for x in v), "vector=local + hide unknown shows only local rows (%d)" % len(v))

    if all_rows:
        cve = all_rows[0]["ID"]
        s = rows(get(q=cve).body)
        check(len(s) > 0 and all(cve in (x["ID"] + x["Package"] + x["Title"]) for x in s), "search %s finds only matching rows (%d)" % (cve, len(s)))
    s = rows(get(q="%_no_such_thing_%").body)
    check(len(s) == 0, "search with SQL wildcards matches literally (no rows)")

    check(get(subnet="10.0.0.0/8").status == 200, "subnet=10.0.0.0/8 -> 200")
    bad = get(subnet="not-a-cidr")
    check(bad.status == 400 and "Subnet filter not applied" in bad.body, "subnet=not-a-cidr -> 400 with a message", str(bad.status))


if __name__ == "__main__":
    main()
    print("VULNS CHECKS " + ("FAILED" if fail else "PASSED"))
    sys.exit(fail)
