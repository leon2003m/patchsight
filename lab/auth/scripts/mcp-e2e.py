#!/usr/bin/env python3
"""End-to-end test of the MCP agent API (docs/MCP.md; stdlib only; run as `python3 -I scripts/mcp-e2e.py`).

Real chain: Keycloak client-credentials token -> bearer-only oauth2-proxy-mcp (127.0.0.1:18115) -> PatchSight's
mcp.sock. Needs `make -C lab/auth mcp-e2e` (which converges the Keycloak clients, starts the proxy and the app
with the [mcp] overlay); calling this script alone works when that stack is already up. Prints PASS/FAIL per
check, exits 1 if any failed.
"""
import base64, html, json, os, sys, time, urllib.error, urllib.parse, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
AUTH = os.path.dirname(HERE)
sys.path.insert(0, AUTH)
import e2e  # noqa: E402  (the web-login helpers of the main e2e; importing runs nothing)

SEC = os.path.join(AUTH, ".secrets")
KC = "http://keycloak.localhost:18110"
MCP = "http://127.0.0.1:18115"
APP = e2e.APP
RUN = "%d" % int(time.time())
check = e2e.check


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


OPENER = urllib.request.build_opener(NoRedirect)


def secret(name):
    return open(os.path.join(SEC, name)).read().strip()


def token(client):
    d = urllib.parse.urlencode({"grant_type": "client_credentials", "client_id": client,
                                "client_secret": secret("mcp-secret-" + client)}).encode()
    with urllib.request.urlopen(urllib.request.Request(KC + "/realms/patchsight/protocol/openid-connect/token", d), timeout=30) as r:
        return json.load(r)["access_token"]


def raw(method, path, body=None, headers=None, bearer=None):
    """One request to the MCP proxy; returns (status, headers, text). Never follows redirects."""
    h = {"Accept": "application/json, text/event-stream"}
    if body is not None:
        h["Content-Type"] = "application/json"
    if bearer:
        h["Authorization"] = "Bearer " + bearer
    h.update(headers or {})
    req = urllib.request.Request(MCP + path, data=body, headers=h, method=method)
    try:
        r = OPENER.open(req, timeout=30)
    except urllib.error.HTTPError as e:
        r = e
    return r.status if hasattr(r, "status") else r.code, r.headers, r.read().decode("utf-8", "replace")


_id = [0]


def rpc(bearer, method, params=None, headers=None):
    _id[0] += 1
    body = json.dumps({"jsonrpc": "2.0", "id": _id[0], "method": method, "params": params or {}}).encode()
    st, hd, text = raw("POST", "/mcp", body, headers, bearer)
    try:
        return st, hd, json.loads(text)
    except ValueError:
        return st, hd, {"_text": text}


def call(bearer, tool, args=None):
    """tools/call: (http status, is_error, structured content or error text)."""
    st, _, j = rpc(bearer, "tools/call", {"name": tool, "arguments": args or {}})
    res = j.get("result") or {}
    if res.get("isError"):
        return st, True, (res.get("content") or [{}])[0].get("text", "")
    if "error" in j:
        return st, True, j["error"].get("message", "")
    return st, False, res.get("structuredContent")


def b64d(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def b64e(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def main():
    infra, acme, beta = token("pw-mcp-infra"), token("pw-mcp-acme"), token("pw-mcp-beta")

    # --- refused: no token, bad tokens (always an API-style 401, never a login redirect) ---
    for name, kw in [("no token", {}), ("garbage token", {"bearer": "not-a-jwt"}), ("empty bearer", {"headers": {"Authorization": "Bearer "}})]:
        st, hd, _ = rpc(kw.get("bearer"), "tools/list", headers=kw.get("headers"))
        check("%s -> 401, no redirect" % name, st == 401 and not hd.get("Location"), "status %s location %s" % (st, hd.get("Location")))
    st, hd, _ = raw("GET", "/")
    check("GET / without token -> 401, no redirect", st == 401 and not hd.get("Location"), "status %s" % st)
    h, p, sig = infra.split(".")
    flipped = sig[:10] + ("A" if sig[10] != "A" else "B") + sig[11:]
    st, _, _ = rpc(".".join([h, p, flipped]), "tools/list")
    check("tampered signature -> 401", st == 401, "status %s" % st)
    claims = json.loads(b64d(p))
    claims["groups"] = ["patchsight-admin"]
    st, _, _ = rpc(".".join([h, b64e(json.dumps(claims).encode()), sig]), "tools/list")
    check("tampered payload (groups swapped) -> 401", st == 401, "status %s" % st)
    st, _, _ = rpc(".".join([b64e(json.dumps({"alg": "none", "typ": "JWT"}).encode()), p, ""]), "tools/list")
    check("alg=none token -> 401", st == 401, "status %s" % st)
    st, _, _ = rpc(token("pw-mcp-noaud"), "tools/list")
    check("valid realm token for another audience -> 401", st == 401, "status %s" % st)
    st, _, _ = rpc(token("pw-mcp-nogroup"), "tools/list")
    check("valid token, service account in no group -> 403", st == 403, "status %s" % st)
    # forged identity headers never count: the proxy sets its own and strips ours
    forged = {"X-Forwarded-User": "evil", "X-Forwarded-Email": "evil@x", "X-Forwarded-Groups": "patchsight-admin"}
    st, _, _ = rpc(None, "tools/list", headers=forged)
    check("forged X-Forwarded-* without token -> 401", st == 401, "status %s" % st)
    st, _, j = rpc(token("pw-mcp-nogroup"), "tools/list", headers=forged)
    check("forged X-Forwarded-* with a no-group token -> still 403", st == 403, "status %s" % st)
    # --- OAuth discovery (RFC 9728): the metadata is public, only on the two exact paths, GET and HEAD ---
    wk = "/.well-known/oauth-protected-resource"
    for path in (wk, wk + "/mcp"):
        st, hd, body = raw("GET", path, headers=forged)
        try:
            meta = json.loads(body)
        except ValueError:
            meta = {}
        check("GET %s without token -> 200 metadata (forged headers ignored)" % path,
              st == 200 and hd.get("Content-Type") == "application/json" and meta.get("resource") == "https://patchsight-mcp.localhost/mcp"
              and meta.get("authorization_servers") == ["https://keycloak.localhost/realms/patchsight"]
              and meta.get("bearer_methods_supported") == ["header"], "status %s body %s" % (st, body[:200]))
        st, _, _ = raw("HEAD", path)
        check("HEAD %s without token -> 200" % path, st == 200, "status %s" % st)
        st, _, _ = raw("POST", path, body=b"{}")
        check("POST %s without token -> 401 (the skip route is GET/HEAD only)" % path, st == 401, "status %s" % st)
    for path in (wk + "/", wk + "/x", wk + "/mcp/x", "/x" + wk):
        st, _, _ = raw("GET", path)
        check("GET %s without token -> 401 (anchored route)" % path, st == 401, "status %s" % st)
    short = token("pw-mcp-short")
    st, _, _ = rpc(short, "tools/list")
    check("short-lived token is valid at first", st == 200, "status %s" % st)
    # bearer-only: nobody can start a browser login on this proxy
    st, hd, _ = raw("GET", "/oauth2/start?rd=/", headers={"Accept": "text/html"})
    loc = hd.get("Location", "")
    login_form = False
    if st in (301, 302, 303, 307) and loc:
        try:
            r = OPENER.open(urllib.request.Request(loc), timeout=30)
            login_form = "kc-form-login" in r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            login_form = "kc-form-login" in e.read().decode("utf-8", "replace")
    check("no browser login can start on the MCP proxy (Keycloak client has no browser flow)", not login_form)

    # --- the infra agent (global viewer): initialize, tools/list, the tools ---
    st, _, j = rpc(infra, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "e2e", "version": "1"}})
    info = (j.get("result") or {}).get("serverInfo", {})
    check("initialize", st == 200 and info.get("name") == "patchsight", json.dumps(j)[:200])
    st, _, j = rpc(infra, "tools/list")
    tools = {t["name"]: t for t in (j.get("result") or {}).get("tools", [])}
    check("tools/list: the six tools, strict input schemas",
          set(tools) == {"list_proposals", "get_proposal", "list_hosts", "list_vulns", "submit_feedback", "list_feedback"}
          and all(t["inputSchema"].get("additionalProperties") is False for t in tools.values()), sorted(tools))
    st, err, lp = call(infra, "list_proposals", {"state": "all", "limit": 100})
    props = (lp or {}).get("proposals", []) if not err else []
    ids = [p["id"] for p in props]
    # state=all: the open proposals first in priority order (rank 1..k, rank_keys, "rank N of k" reason), then the others newest first with rank 0
    ranked = [p for p in props if p["state"] == "open"]
    rest = props[len(ranked):]
    rest_ids = [p["id"] for p in rest]
    check("list_proposals: global viewer, ranked open first, then the rest newest first, with rank_reason and rank_keys",
          st == 200 and not err and len(props) > 1 and all(p["state"] != "open" for p in rest)
          and [p["rank"] for p in ranked] == list(range(1, len(ranked) + 1)) and all(p["rank"] == 0 for p in rest) and rest_ids == sorted(rest_ids, reverse=True)
          and all(p["rank_reason"].startswith("rank %d of %d: %s, tier " % (p["rank"], len(ranked), p["rank_keys"]["priority_bucket"])) and p["rank_keys"]["priority_bucket"] in ("exposed+KEV", "exposed+now", "internal+KEV", "other") and p["rank_keys"]["worst_tier"] in ("now", "soon", "plan")
                  and p["rank_keys"]["exposure"] in ("internet", "dmz", "lan", "mgmt", "unknown") and p["rank_keys"]["kev_feed"] in ("off", "ok", "stale", "unavailable") for p in ranked)
          and all("NOT used for the order" not in p["rank_reason"] and p["playbook_check"]["verdict"] for p in props), str(lp)[:300])
    st, err, hs = call(infra, "list_hosts", {"limit": 100})
    all_hosts = {h["name"] for h in (hs or {}).get("hosts", [])} if not err else set()
    check("list_hosts: global viewer sees the tenant hosts and the unassigned one",
          set(e2e.ACME_HOSTS + e2e.BETA_HOSTS + e2e.UNASSIGNED_HOSTS) <= all_hosts, str(sorted(all_hosts))[:300])
    by_host = {}
    for p in props:
        by_host.setdefault(p["host"], p)
    acme_p = next((by_host[h] for h in e2e.ACME_HOSTS if h in by_host), None)
    beta_p = next((by_host[h] for h in e2e.BETA_HOSTS if h in by_host), None)
    # any proposal outside acme (the lab's unassigned and probe hosts belong to no tenant: global viewers only)
    other_p = next((p for h, p in by_host.items() if h not in e2e.ACME_HOSTS and h not in e2e.BETA_HOSTS), None)
    check("the lab has a proposal for an acme host and one for a host outside every tenant", all([acme_p, other_p]), str(sorted(by_host))[:300])
    if not all([acme_p, other_p]):
        return
    st, err, gp = call(infra, "get_proposal", {"id": acme_p["id"]})
    check("get_proposal: targets, fix, playbook verdict, host context, history",
          st == 200 and not err and gp["host"] == e2e.ACME_HOSTS[0] and gp["targets"] and gp["fix"]["upgrades"]
          and "assessed_not_affected" in gp["host_context"] and gp["history"] and gp["playbook_check"]["verdict"] and (gp["rank"] >= 1 if gp["state"] == "open" else gp["rank"] == 0), str(gp)[:300])
    check("get_proposal: targets total/returned/KEV counts, per-target kev, upgrade action",
          not err and gp["targets_total"] == gp["target_count"] and gp["targets_returned"] == len(gp["targets"]) <= gp["targets_total"]
          and 0 <= gp["kev_targets_returned"] <= gp["kev_targets_total"] and all("kev" in t for t in gp["targets"])
          and all(u["action"] in ("upgrade", "kernel", "remove") and "fix_clear" in u for u in gp["fix"]["upgrades"]), str(gp)[:300])
    st, err, lv = call(infra, "list_vulns", {"host": e2e.ACME_HOSTS[0], "limit": 5})
    check("list_vulns: bounded, per host", st == 200 and not err and 0 < len(lv["vulns"]) <= 5 and all(v["host"] == e2e.ACME_HOSTS[0] for v in lv["vulns"]), str(lv)[:200])
    st, err, _ = call(infra, "submit_feedback", {"proposal_id": acme_p["id"], "verdict": "great", "reason": "x"})
    check("submit_feedback with an invalid verdict is refused", err)
    st, err, _ = call(infra, "submit_feedback", {"proposal_id": acme_p["id"], "verdict": "ok", "reason": "line one\nline two"})
    check("submit_feedback with a newline in the reason is refused", err)
    reason = "e2e %s <b>marker</b> & rank looks wrong" % RUN
    st, err, fb = call(infra, "submit_feedback", {"proposal_id": acme_p["id"], "verdict": "wrong_rank", "reason": reason})
    actor = (fb or {}).get("feedback", {}).get("actor") if not err else None
    check("submit_feedback: stored with the identity from the token", st == 200 and not err and actor == "pw-mcp-infra@lab.invalid" and fb["feedback"]["verdict"] == "wrong_rank", str(fb)[:300])
    st, err, lf = call(infra, "list_feedback", {"proposal_id": acme_p["id"]})
    check("list_feedback: the new entry reads back", st == 200 and not err and any(f["reason"] == reason for f in lf["feedback"]), str(lf)[:300])
    st, err, gp2 = call(infra, "get_proposal", {"id": acme_p["id"]})
    check("feedback changed nothing else on the proposal", not err and gp2["state"] == gp["state"] and gp2["updated_at"] == gp["updated_at"] and gp2["feedback_count"] >= 1)
    st, err, lp2 = call(infra, "list_proposals", {"state": "all", "limit": 100})
    check("feedback changed no order", not err and [p["id"] for p in lp2["proposals"]] == ids)

    # --- tenant-scoped clients ---
    st, err, ah = call(acme, "list_hosts", {"limit": 100})
    names = [h["name"] for h in (ah or {}).get("hosts", [])] if not err else None
    check("acme client sees only its hosts", names is not None and sorted(names) == sorted(e2e.ACME_HOSTS), str(names))
    st, err, bh = call(beta, "list_hosts", {"limit": 100})
    names = [h["name"] for h in (bh or {}).get("hosts", [])] if not err else None
    check("beta client sees only its hosts", names is not None and sorted(names) == sorted(e2e.BETA_HOSTS), str(names))
    st, err, ap = call(acme, "list_proposals", {"state": "all", "limit": 100})
    acme_open = [p for p in (ap or {}).get("proposals", []) if p["state"] == "open"] if not err else []
    check("acme list_proposals: only acme hosts, ranks of the open ones restart at 1",
          not err and ap["proposals"] and {p["host"] for p in ap["proposals"]} <= set(e2e.ACME_HOSTS)
          and [p["rank"] for p in acme_open] == list(range(1, len(acme_open) + 1)), str(ap)[:300])
    st, err, av = call(acme, "list_vulns", {"limit": 100})
    check("acme list_vulns: only acme hosts", not err and {v["host"] for v in av["vulns"]} <= set(e2e.ACME_HOSTS) and av["total"] > 0, str(av)[:200])
    st, err, bv = call(acme, "list_vulns", {"host": e2e.BETA_HOSTS[0]})
    check("acme list_vulns for a beta host: nothing", not err and bv["total"] == 0 and not bv["vulns"], str(bv)[:200])
    _, e_missing, t_missing = call(acme, "get_proposal", {"id": 999999})
    for label, p in [("beta", beta_p), ("unassigned", other_p)]:
        if p is None:
            continue
        _, e_other, t_other = call(acme, "get_proposal", {"id": p["id"]})
        check("acme get_proposal of a %s proposal: same 'not found' as a missing id" % label, e_other and e_missing and t_other == t_missing, "%r vs %r" % (t_other, t_missing))
        _, e_f, t_f = call(acme, "submit_feedback", {"proposal_id": p["id"], "verdict": "ok"})
        check("acme submit_feedback on a %s proposal: same 'not found'" % label, e_f and t_f == t_missing, "%r vs %r" % (t_f, t_missing))
    st, err, lfa = call(acme, "list_feedback", {"limit": 100})
    check("acme list_feedback: its own proposals only", not err and {f["proposal_id"] for f in lfa["feedback"]} <= {p["id"] for p in ap["proposals"]}, str(lfa)[:200])
    st, err, _ = call(acme, "submit_feedback", {"proposal_id": acme_p["id"], "verdict": "not_applicable", "reason": "e2e %s tenant feedback" % RUN})
    check("acme submit_feedback on its own proposal works", st == 200 and not err)
    st, err, gb = call(beta, "get_proposal", {"id": acme_p["id"]})
    check("beta get_proposal of an acme proposal: not found", err and gb == t_missing, repr(gb))

    # --- the feedback shows on the proposal page (escaped, with actor and time) ---
    path = "/proposals/%d" % acme_p["id"]
    b, r, _ = e2e.login("pw-viewer")
    page = b.get(APP + path)
    body = page.body
    check("proposal page shows the feedback with actor and verdict",
          page.status == 200 and "Feedback (" in body and "pw-mcp-infra@lab.invalid" in body and "wrong_rank" in body, "status %s" % page.status)
    check("the feedback reason is escaped on the page",
          "e2e %s &lt;b&gt;marker&lt;/b&gt; &amp; rank looks wrong" % RUN in body and "<b>marker</b>" not in body)
    b, r, _ = e2e.login("acme-viewer")
    check("tenant user of the proposal's tenant sees the feedback", "wrong_rank" in b.get(APP + path).body)
    b, r, _ = e2e.login("beta-viewer")
    pg = b.get(APP + path)
    check("tenant user of another tenant gets 404 and no feedback", pg.status == 404 and "wrong_rank" not in pg.body, "status %s" % pg.status)
    # the web listener does not serve the MCP endpoint
    b, r, _ = e2e.login("pw-viewer")
    pg = b.get(APP + "/mcp")
    check("the web UI does not serve /mcp", pg.status == 404, "status %s" % pg.status)

    # --- an expired token (the short-lived client's token is 5 s old by now: wait for it to run out) ---
    time.sleep(max(0, 8 - 1))
    st, hd, _ = rpc(short, "tools/list")
    check("expired token -> 401", st == 401 and not hd.get("Location"), "status %s" % st)


if __name__ == "__main__":
    try:
        main()
    except Exception as e:  # a crash is a failure, not a pass
        e2e.check("e2e script ran to the end", False, "%s: %s" % (type(e).__name__, e))
    n_fail = e2e.results.count(False)
    print("\n%d checks, %d failed" % (len(e2e.results), n_fail))
    sys.exit(1 if n_fail else 0)
