#!/usr/bin/env python3
"""End-to-end test of the pwauth stack (stdlib only; run as `python3 -I e2e.py`).

Drives the real Keycloak login form through oauth2-proxy and checks what the
PatchSight app does with the identity it receives. The lab config is the V1
default (analysis only, semaphore.enabled = false): the e2e proves there is no
approve or start path. Needs `make -C lab up` and
`make -C lab/auth up`. Prints PASS/FAIL per check, exits 1 if any failed.
"""
import base64, hashlib, hmac, html.parser, http.cookiejar, json, os, re, struct, sys
import time, urllib.error, urllib.parse, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
SEC = os.path.join(HERE, ".secrets")
APP = "http://127.0.0.1:18100"
STATUS = "http://127.0.0.1:18105"             # Traefik (Basic Auth) in front of PatchSight's status_listen
APP_MARK = "- PatchSight</title>"            # present in every page the app renders
LAB_HOSTS = ["pw-debian13", "pw-debian12", "pw-ubuntu2404"]
# Tenant lab (docs/TENANTS.md, lab/auth/patchsight-tenants.toml; Zabbix groups from `bootstrap.py tenants`):
ACME_HOSTS = ["pw-debian13"]
BETA_HOSTS = ["pw-debian12"]
UNASSIGNED_HOSTS = ["pw-ubuntu2404"]
AMBIGUOUS_HOSTS = ["pw-tenant-both"]
# The access-filter checks need build-order step 2 (Scope + scoped reads) AND the app running with the
# [[tenant]] blocks (`make -C lab/auth tenants-on`). Flip them on with PW_E2E_TENANT_SCOPE=1.
TENANT_SCOPE = os.environ.get("PW_E2E_TENANT_SCOPE") == "1"

results = []
skipped = []


def check(name, ok, detail=""):
    results.append(bool(ok))
    print("%s  %s%s" % ("PASS" if ok else "FAIL", name, ("  [" + detail + "]") if (detail and not ok) else ""), flush=True)
    return bool(ok)


def skip(name, reason):
    skipped.append(name)
    print("SKIP  %s  [%s]" % (name, reason), flush=True)


def secret(name):
    return open(os.path.join(SEC, name)).read().strip()


# ------------------------------------------------------------------ http ----
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class Resp:
    def __init__(self, status, headers, body, url):
        self.status, self.headers, self.body, self.url = status, headers, body, url

    @property
    def location(self):
        return self.headers.get("Location", "")


class LocalhostJar(http.cookiejar.CookieJar):
    """Keycloak marks its cookies Secure even over plain http. Browsers still send
    them to *.localhost (a trustworthy origin); emulate that, urllib would not."""

    def set_cookie(self, cookie):
        if cookie.domain.endswith("localhost"):
            cookie.secure = False
        super().set_cookie(cookie)


class Browser:
    """A cookie jar plus manual redirect handling (so every hop can be inspected)."""

    def __init__(self):
        self.jar = LocalhostJar()
        self.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar), NoRedirect)

    def fetch(self, url, data=None, headers=None):
        body = urllib.parse.urlencode(data).encode() if data is not None else None
        rq = urllib.request.Request(url, data=body, headers=headers or {}, method="POST" if data is not None else "GET")
        try:
            r = self.op.open(rq, timeout=30)
        except urllib.error.HTTPError as e:
            r = e
        raw = r.read().decode("utf-8", "replace")
        return Resp(r.status if hasattr(r, "status") else r.code, r.headers, raw, url)

    def follow(self, resp, limit=20):
        """Follow redirects until a non-redirect response."""
        for _ in range(limit):
            if resp.status not in (301, 302, 303, 307, 308):
                return resp
            resp = self.fetch(urllib.parse.urljoin(resp.url, resp.location))
        raise RuntimeError("too many redirects")

    def get(self, url, headers=None):
        return self.follow(self.fetch(url, headers=headers))

    def cookie(self, name):
        return next((c.value for c in self.jar if c.name == name), None)


class FormParser(html.parser.HTMLParser):
    def __init__(self):
        super().__init__()
        self.forms, self.cur = [], None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self.cur = {"id": a.get("id", ""), "action": a.get("action", ""), "inputs": {}}
            self.forms.append(self.cur)
        elif tag == "input" and self.cur is not None and a.get("name"):
            self.cur["inputs"][a["name"]] = a.get("value", "") or ""

    def handle_endtag(self, tag):
        if tag == "form":
            self.cur = None


def forms(resp):
    p = FormParser()
    p.feed(resp.body)
    return p.forms


def is_keycloak(resp):
    return urllib.parse.urlsplit(resp.url).hostname == "keycloak.localhost"


def totp(b32, step):
    key = base64.b32decode(b32)
    h = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    o = h[-1] & 15
    return "%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000)


def next_totp(user="pw-admin"):
    """A valid code for a 30s step not used before (Keycloak refuses replays); persists the last step."""
    path = os.path.join(SEC, "otp-last-step")
    try:
        last = int(open(path).read())
    except (OSError, ValueError):
        last = 0
    while True:
        now = time.time()
        step = int(now // 30)
        if step > last and now % 30 < 27:
            break
        time.sleep(1)
    open(path, "w").write(str(step))
    return totp(secret("otp-%s.b32" % user), step)


def login(user, otp="none"):
    """Drive Keycloak's login form. otp: 'none' (stop at the OTP page), 'bad', 'good', 'unexpected-none'.
    Returns (browser, response, saw_otp_page)."""
    b = Browser()
    r = b.get(APP + "/hosts")
    f = next((x for x in forms(r) if x["id"] == "kc-form-login"), None)
    if not (is_keycloak(r) and f):
        return b, r, False
    data = dict(f["inputs"], username=user, password=secret("password-" + user))
    r = b.follow(b.fetch(urllib.parse.urljoin(r.url, html.unescape(f["action"])), data))
    f = next((x for x in forms(r) if x["id"] == "kc-otp-login-form"), None)
    if not f:
        return b, r, False
    if otp == "none":
        return b, r, True
    code = next_totp(user) if otp == "good" else "000000"
    r = b.follow(b.fetch(urllib.parse.urljoin(r.url, html.unescape(f["action"])), dict(f["inputs"], otp=code)))
    return b, r, True


def post_approve(b, path, csrf, origin=APP):
    data = {"template": "os_update"}
    if csrf is not None:
        data["csrf_token"] = csrf
    hdr = {"Origin": origin} if origin else {}
    return b.fetch(APP + path, data, hdr)


def csrf_of(resp):
    m = re.search(r'name="csrf_token" value="([0-9a-f]{64})"', resp.body)
    return m.group(1) if m else None


# ----------------------------------------------------------- status API ----
def status_checks():
    """Zabbix status API: auth is enforced by Traefik (Basic Auth), PatchSight has no auth code there."""
    def basic(user, pw):
        return {"Authorization": "Basic " + base64.b64encode((user + ":" + pw).encode()).decode()}
    good = basic("pw-status", secret("password-pw-status"))
    url = STATUS + "/api/v1/status"
    br = Browser()
    t0 = time.time()
    while time.time() - t0 < 60:       # traefik + bridge may still be starting
        try:
            if br.fetch(url).status in (200, 401):
                break
        except Exception:
            pass
        time.sleep(2)
    r = br.fetch(url)
    check("status API: no credentials -> 401 with a Basic challenge",
          r.status == 401 and r.headers.get("WWW-Authenticate", "").startswith("Basic") and '"version"' not in r.body, str(r.status))
    r = br.fetch(url, headers=basic("pw-status", "definitely-wrong"))
    check("status API: wrong password -> 401", r.status == 401 and '"version"' not in r.body, str(r.status))
    r = br.fetch(url, headers=basic("nobody", secret("password-pw-status")))
    check("status API: right password, wrong user -> 401", r.status == 401, str(r.status))
    r = br.fetch(url, headers=good)
    try:
        doc = json.loads(r.body)
    except ValueError:
        doc = None
    check("status API: right credentials -> 200 JSON", r.status == 200 and isinstance(doc, dict), str(r.status))
    check("status API: version == 1 and hosts is a list",
          isinstance(doc, dict) and doc.get("version") == 1 and isinstance(doc.get("hosts"), list), str(doc)[:100])
    check("status API: Cache-Control: no-store", "no-store" in r.headers.get("Cache-Control", ""))
    r = br.fetch(url, {"x": "y"}, good)
    check("status API: POST with right credentials is not served (not 200)", r.status != 200 and '"version"' not in r.body, str(r.status))
    for path in ("/", "/hosts", "/hosts/pw-debian13", "/approvals", "/static/style.css", "/api/v1/status/", "/api/v1/other", "/ping"):
        r = br.fetch(STATUS + path, headers=good)
        check("status port: %s with right credentials serves no UI content" % path,
              r.status in (401, 404) and APP_MARK not in r.body, str(r.status))
    r = br.fetch(APP + "/api/v1/status")
    check("status API is not exposed on the oauth2-proxy port (unauthenticated -> login redirect)",
          r.status in (301, 302, 401, 403) and '"version"' not in r.body, str(r.status))


def tenant_status_checks():
    """Per-tenant status endpoints: one Traefik router + users file per tenant path (docs/TENANTS.md)."""
    def basic(user, pw):
        return {"Authorization": "Basic " + base64.b64encode((user + ":" + pw).encode()).decode()}
    cred = {t: basic("pw-status-" + t, secret("password-pw-status-" + t)) for t in ("acme", "beta")}
    glob = basic("pw-status", secret("password-pw-status"))
    every = ACME_HOSTS + BETA_HOSTS + UNASSIGNED_HOSTS + AMBIGUOUS_HOSTS
    br = Browser()
    P = lambda t: STATUS + "/api/v1/status/tenant/" + t

    def hosts_of(r):
        try:
            return sorted(h.get("name") for h in json.loads(r.body).get("hosts", []))
        except (ValueError, AttributeError):
            return None
    for t, own, other in (("acme", ACME_HOSTS, "beta"), ("beta", BETA_HOSTS, "acme")):
        r = br.fetch(P(t), headers=cred[t])
        check("tenant status: %s credentials -> 200 on /tenant/%s" % (t, t), r.status == 200, str(r.status))
        check("tenant status: /tenant/%s lists only %s" % (t, own), hosts_of(r) == sorted(own), str(hosts_of(r)))
        try:
            doc = json.loads(r.body)
        except ValueError:
            doc = {}
        inv = (doc.get("health") or {}).get("inventory") or {}
        check("tenant status: /tenant/%s health has no unassigned/ambiguous counters" % t,
              "unassigned_hosts" not in inv and "ambiguous_hosts" not in inv and "no-store" in r.headers.get("Cache-Control", ""))
        r = br.fetch(P(other), headers=cred[t])
        check("tenant status: %s credentials on /tenant/%s -> 401" % (t, other), r.status == 401 and '"hosts"' not in r.body, str(r.status))
        r = br.fetch(STATUS + "/api/v1/status", headers=cred[t])
        check("tenant status: %s credentials on the global /api/v1/status -> 401" % t, r.status == 401 and '"hosts"' not in r.body, str(r.status))
        r = br.fetch(P(t), headers=glob)
        check("tenant status: global credentials on /tenant/%s -> 401" % t, r.status == 401 and '"hosts"' not in r.body, str(r.status))
        r = br.fetch(P(t))
        check("tenant status: no credentials on /tenant/%s -> 401 with a Basic challenge" % t,
              r.status == 401 and r.headers.get("WWW-Authenticate", "").startswith("Basic"), str(r.status))
        r = br.fetch(P(t), headers=basic("pw-status-" + t, "definitely-wrong"))
        check("tenant status: wrong password on /tenant/%s -> 401" % t, r.status == 401, str(r.status))
        r = br.fetch(P(t), {"x": "y"}, cred[t])
        check("tenant status: POST on /tenant/%s is not served" % t, r.status != 200 and '"hosts"' not in r.body, str(r.status))
    r = br.fetch(STATUS + "/api/v1/status", headers=glob)
    check("tenant status: global credentials still work on /api/v1/status and list every host",
          r.status == 200 and hosts_of(r) is not None and all(h in hosts_of(r) for h in ACME_HOSTS + BETA_HOSTS + UNASSIGNED_HOSTS), str(hosts_of(r)))
    for path in ("/api/v1/status/tenant/nope", "/api/v1/status/tenant/", "/api/v1/status/tenant/acme/", "/api/v1/status/tenant/acme/x",
                 "/api/v1/status/tenant/default"):
        for name, h in (("acme creds", cred["acme"]), ("global creds", glob), ("no creds", None)):
            r = br.fetch(STATUS + path, headers=h)
            check("tenant status: %s on %s -> 401/404, no data" % (name, path), r.status in (401, 404) and '"hosts"' not in r.body, str(r.status))
    # Traefik normalises %61cme to acme before routing, so this is the acme endpoint: acme data for acme only
    for name, h, want in (("acme creds", cred["acme"], ACME_HOSTS), ("beta creds", cred["beta"], None), ("global creds", glob, None), ("no creds", None, None)):
        r = br.fetch(STATUS + "/api/v1/status/tenant/%61cme", headers=h)
        ok = (r.status == 200 and hosts_of(r) == sorted(want)) if want else (r.status in (401, 404) and '"hosts"' not in r.body)
        check("tenant status: %s on the encoded path /tenant/%%61cme: acme data for acme only" % name, ok, str(r.status))


# ------------------------------------------------------------- tenants ----
def seen_hosts(b, names):
    r = b.get(APP + "/hosts")
    return r, [h for h in names if ('href="/hosts/%s"' % h) in r.body]


def userinfo(b):
    """oauth2-proxy's own /oauth2/userinfo: what the proxy will pass to the app as X-Forwarded-*."""
    r = b.get(APP + "/oauth2/userinfo")
    try:
        return json.loads(r.body)
    except ValueError:
        return {}


def tenant_checks():
    """Multi-tenancy lab users. Identity/login checks always run; access-filter checks need step 2."""
    every = LAB_HOSTS + AMBIGUOUS_HOSTS
    want = {"acme-viewer": ["patchsight-acme-viewer"], "acme-admin": ["patchsight-acme-admin"],
            "beta-viewer": ["patchsight-beta-viewer"], "nogroup": []}
    sess = {}
    for user, groups in want.items():
        admin = user == "acme-admin"
        b, r, otp = login(user, "none")
        if admin:
            check("tenant: %s must pass an OTP step after the password (admin group carries pw-mfa)" % user, otp and is_keycloak(r))
            b, r, otp = login(user, "good")
            check("tenant: %s logs in with the correct TOTP code" % user, otp and not is_keycloak(r), "%s %s" % (r.status, r.url[:60]))
        else:
            check("tenant: %s logs in without an OTP prompt" % user, not otp and not is_keycloak(r))
        sess[user] = b
        info = userinfo(b)
        check("tenant: %s identity reaches the proxy (email %s@lab.invalid, groups %s)" % (user, user, groups or "none"),
              info.get("email") == user + "@lab.invalid" and sorted(info.get("groups") or []) == sorted(groups), str(info)[:120])
    r = sess["nogroup"].get(APP + "/hosts")
    check("tenant: nogroup (no patchsight group) reaches the app and gets 403 (the proxy does not filter by group)",
          r.status == 403 and APP_MARK not in r.body, str(r.status))
    r = Browser().fetch(APP + "/hosts")
    check("tenant: nobody gets in without a session", r.status == 302 and APP_MARK not in r.body)

    why = "needs build-order step 2 (Scope) and `make -C lab/auth tenants-on`; run with PW_E2E_TENANT_SCOPE=1"
    gate = lambda name: (TENANT_SCOPE or skip(name, why)) and TENANT_SCOPE
    if gate("tenant: acme-viewer sees only acme hosts on /hosts"):
        r, seen = seen_hosts(sess["acme-viewer"], every)
        check("tenant: acme-viewer sees only acme hosts on /hosts", r.status == 200 and sorted(seen) == sorted(ACME_HOSTS), "%s seen: %s" % (r.status, seen))
    if gate("tenant: acme-viewer: a beta host (/hosts/pw-debian12) -> 404"):
        for h in BETA_HOSTS + UNASSIGNED_HOSTS + AMBIGUOUS_HOSTS:
            r = sess["acme-viewer"].get(APP + "/hosts/" + h)
            check("tenant: acme-viewer: /hosts/%s -> 404" % h, r.status == 404, str(r.status))
    if gate("tenant: acme-admin sees only acme hosts, admin role for them"):
        r, seen = seen_hosts(sess["acme-admin"], every)
        check("tenant: acme-admin sees only acme hosts, labelled admin", r.status == 200 and sorted(seen) == sorted(ACME_HOSTS) and "(admin)" in r.body, "%s seen: %s" % (r.status, seen))
    if gate("tenant: beta-viewer sees only beta hosts; an acme host -> 404"):
        r, seen = seen_hosts(sess["beta-viewer"], every)
        check("tenant: beta-viewer sees only beta hosts", r.status == 200 and sorted(seen) == sorted(BETA_HOSTS), "%s seen: %s" % (r.status, seen))
        for h in ACME_HOSTS:
            r = sess["beta-viewer"].get(APP + "/hosts/" + h)
            check("tenant: beta-viewer: /hosts/%s -> 404" % h, r.status == 404, str(r.status))
    if gate("tenant: nogroup gets 403 on every page, also with a tenant host URL"):
        for path in ("/hosts", "/hosts/" + ACME_HOSTS[0], "/proposals"):
            r = sess["nogroup"].get(APP + path)
            check("tenant: nogroup %s -> 403" % path, r.status == 403 and not any(h in r.body for h in every), str(r.status))
    if gate("tenant: global admin (pw-admin) sees all tenants plus unassigned and ambiguous hosts"):
        b, r, otp = login("pw-admin", "good")
        r, seen = seen_hosts(b, every)
        check("tenant: pw-admin sees all hosts incl. unassigned and ambiguous", r.status == 200 and sorted(seen) == sorted(every), "%s seen: %s" % (r.status, seen))


# ------------------------------------------------------------------ main ----
def main():
    # 0. stack is up
    try:
        r = Browser().fetch(APP + "/ping")
        check("oauth2-proxy reachable on 127.0.0.1:18100", r.status == 200)
    except Exception as e:
        check("oauth2-proxy reachable on 127.0.0.1:18100", False, repr(e))
        return

    status_checks()
    if TENANT_SCOPE:
        tenant_status_checks()
    else:
        skip("tenant status: per-tenant status endpoints", "needs `make -C lab/auth tenants-on`; run with PW_E2E_TENANT_SCOPE=1")

    # 1. unauthenticated
    b = Browser()
    r = b.fetch(APP + "/hosts")
    check("unauthenticated GET /hosts -> redirect to Keycloak login",
          r.status == 302 and "keycloak.localhost:18110/realms/patchsight/" in r.location and APP_MARK not in r.body, "%s %s" % (r.status, r.location[:80]))
    r2 = b.follow(r)
    check("unauthenticated flow ends at the Keycloak login form, never app content",
          r2.status == 200 and is_keycloak(r2) and APP_MARK not in r2.body and any(x["id"] == "kc-form-login" for x in forms(r2)))
    r = Browser().fetch(APP + "/hosts/pw-debian13/approve", {"template": "os_update"}, {"Origin": APP})
    check("unauthenticated POST approve is not served by the app", r.status in (301, 302, 401, 403) and APP_MARK not in r.body, str(r.status))
    r = Browser().fetch(APP + "/static/style.css")
    check("unauthenticated static file is not served", r.status in (301, 302, 401, 403), str(r.status))

    # 2. forged identity headers without a session
    spoof = {"X-Forwarded-User": "pw-admin", "X-Forwarded-Email": "pw-admin@lab.invalid", "X-Forwarded-Groups": "patchsight-admin",
             "X-Forwarded-Preferred-Username": "pw-admin", "X-Auth-Request-User": "pw-admin", "X-Auth-Request-Groups": "patchsight-admin"}
    r = Browser().fetch(APP + "/hosts", headers=spoof)
    check("forged X-Forwarded-* headers without session: redirect to login, no app content",
          r.status == 302 and "keycloak.localhost" in r.location and APP_MARK not in r.body, str(r.status))
    r = Browser().fetch(APP + "/hosts/pw-debian13/approve", {"template": "os_update"}, dict(spoof, Origin=APP))
    check("forged headers + POST without session: not served by the app", r.status in (301, 302, 401, 403) and APP_MARK not in r.body, str(r.status))

    # 3. pw-nobody
    b, r, otp = login("pw-nobody")
    check("pw-nobody logs in without an OTP prompt", not otp and not is_keycloak(r))
    check("pw-nobody (no group) -> 403 from the app", r.status == 403 and APP_MARK not in r.body, str(r.status))
    r = b.fetch(APP + "/hosts", headers=spoof)
    check("pw-nobody sending forged admin headers is still 403 (proxy overwrites them)", r.status == 403, str(r.status))

    # 4. pw-viewer
    b, r, otp = login("pw-viewer")
    check("pw-viewer logs in without an OTP prompt (OTP is admin-only)", not otp)
    check("pw-viewer reaches the app (/hosts 200)", r.status == 200 and APP_MARK in r.body and "pw-viewer@lab.invalid" in r.body, str(r.status))
    t0, hosts = time.time(), []
    while time.time() - t0 < 360:
        r = b.get(APP + "/hosts")
        hosts = [h for h in LAB_HOSTS if ('href="/hosts/%s"' % h) in r.body]
        if len(hosts) == len(LAB_HOSTS):
            break
        time.sleep(5)
    check("pw-viewer sees all lab hosts from Zabbix on /hosts (%d s)" % (time.time() - t0), len(hosts) == len(LAB_HOSTS), "seen: %s" % hosts)
    page = b.get(APP + "/hosts/pw-debian13")
    check("pw-viewer host page has no approve form", page.status == 200 and "Approve" not in page.body and csrf_of(page) is None)
    r = post_approve(b, "/hosts/pw-debian13/approve", "0" * 64)
    check("pw-viewer POST approve -> 404 (the route does not exist)", r.status == 404, str(r.status))
    r = b.fetch(APP + "/hosts/pw-debian13/approve", {"template": "os_update"}, dict(spoof, Origin=APP))
    check("pw-viewer POST approve with forged admin headers -> 404", r.status == 404, str(r.status))

    # 5. pw-admin
    b, r, otp = login("pw-admin", "none")
    check("pw-admin must pass an OTP step after the password", otp and is_keycloak(r))
    r = b.get(APP + "/hosts")
    check("pw-admin with password only (OTP skipped) is not let in", is_keycloak(r) and APP_MARK not in r.body, "%s %s" % (r.status, r.url[:60]))
    b, r, otp = login("pw-admin", "bad")
    check("pw-admin with a wrong TOTP code is rejected", otp and is_keycloak(r) and APP_MARK not in r.body)
    r = b.get(APP + "/hosts")
    check("pw-admin after the wrong code still has no session", is_keycloak(r) and APP_MARK not in r.body)
    b, r, otp = login("pw-admin", "good")
    check("pw-admin with the correct TOTP code gets in as admin", otp and r.status == 200 and APP_MARK in r.body and "(admin)" in r.body, "%s %s" % (r.status, r.url[:60]))
    page = b.get(APP + "/hosts/pw-debian13")
    # since the contextual assessment the admin's host page carries the fact forms (POST .../facts, with a CSRF token)
    acts = [f["action"] for f in forms(page) if f["action"]]
    check("pw-admin host page has no approve UI (no approve form or path; its only forms are the assessment fact forms)",
          page.status == 200 and "Approve" not in page.body and "/approve" not in page.body
          and all(a.endswith("/facts") for a in acts), str(acts))
    nav = b.get(APP + "/proposals")
    check("pw-admin proposals page renders, without approvals navigation, kill switch banner or forms",
          nav.status == 200 and APP_MARK in nav.body and "Fix proposals" in nav.body and "Approvals" not in nav.body
          and "Kill switch" not in nav.body and "csrf_token" not in nav.body, str(nav.status))
    r = b.get(APP + "/approvals")
    check("pw-admin GET /approvals -> 404", r.status == 404 and APP_MARK not in r.body, str(r.status))
    # With a route that existed, a bad CSRF token would be answered 403 by the guard; 404 proves no route.
    # (A valid token cannot be obtained at all: no page contains one. The Go tests post a valid token.)
    for path in ("/hosts/pw-debian13/approve", "/proposals/1/approve"):
        for label, tok in (("without CSRF token", None), ("with a CSRF-shaped token", "f" * 64)):
            r = post_approve(b, path, tok)
            check("pw-admin POST %s %s -> 404" % (path, label), r.status == 404 and APP_MARK not in r.body, str(r.status))
    r = post_approve(b, "/hosts/pw-debian13/approve", "f" * 64, origin="http://evil.example")
    check("pw-admin POST approve with a foreign Origin -> 404", r.status == 404, str(r.status))
    page = b.get(APP + "/hosts/pw-debian13")
    check("host page still shows inventory and CVE data", page.status == 200 and "Upgradable" in page.body and "Installed packages" in page.body)

    # 6. multi-tenancy users
    tenant_checks()


if __name__ == "__main__":
    try:
        main()
    except Exception as e:       # an unexpected crash is a failure, not a pass
        check("e2e ran to completion", False, repr(e))
    bad = results.count(False)
    print("\n%d checks, %d passed, %d failed, %d skipped" % (len(results), len(results) - bad, bad, len(skipped)))
    sys.exit(1 if bad else 0)
