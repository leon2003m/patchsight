#!/usr/bin/env python3
"""Tenant variant of verify-notify-e2e (docs/TENANTS.md, "Notifications"). Run through verify-notify-tenants.sh
as `python3 -I`. Stdlib only. Secrets are read from lab/.secrets and never printed.

  setup  creates (idempotently) per tenant a private Rocket.Chat channel pw-tenant-<id> with an incoming webhook
         and a private Matrix room pw-tenant-<id>; writes .secrets/rocketchat.tenant-<id>.webhook.lab and
         .secrets/matrix.tenant-<id>.room (all 0600)
  check  waits for "Fix proposal" messages of the throwaway app and asserts where each lab host's proposals
         arrived: tenant rooms get only their own hosts, the global room gets all of them
"""
import datetime, json, os, re, sys, time, urllib.error, urllib.parse, urllib.request

LAB = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SEC = os.path.join(LAB, ".secrets")
MX = "http://127.0.0.1:18448"
RC = "http://127.0.0.1:18449"
GLOBAL_CHANNEL = "patchsight-lab"
TENANTS = {"acme": "pw-debian13", "beta": "pw-debian12"}     # tenant -> its lab host (bootstrap.py tenants)
OTHER_HOSTS = ["pw-ubuntu2404"]                               # unassigned: global targets only
# The lab produces a proposal for pw-debian13 (acme) and pw-ubuntu2404 (unassigned) but none for pw-debian12 (beta):
# its packages have no fixable upgrade. So only acme can be checked positively; beta is checked negatively (its rooms
# must stay free of acme's and the unassigned host's proposals). If pw-debian12 ever gets a proposal, it must go to
# beta's rooms and the global ones, and that is checked too.
REQUIRED = {"acme": "pw-debian13"}
fail = 0


def secret(name):
    return open(os.path.join(SEC, name)).read().strip()


def write_secret(name, value):
    p = os.path.join(SEC, name)
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(value)


def call(method, url, headers, body=None):
    h = dict(headers)
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        h["Content-Type"] = "application/json"
    try:
        with urllib.request.urlopen(urllib.request.Request(url, data=data, headers=h, method=method), timeout=20) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        return {"_http": e.code}


def rc_hdr():
    return {"X-Auth-Token": secret("rocketchat.token"), "X-User-Id": secret("rocketchat.userid")}


def mx_hdr():
    return {"Authorization": "Bearer " + secret("matrix.token")}


def setup():
    for t in TENANTS:
        ch = "pw-tenant-" + t
        if not call("GET", "%s/api/v1/groups.info?roomName=%s" % (RC, ch), rc_hdr()).get("success"):
            d = call("POST", RC + "/api/v1/groups.create", rc_hdr(), {"name": ch, "members": ["pwbot"]})
            assert d.get("success"), "groups.create failed"
        call("POST", RC + "/api/v1/groups.invite", rc_hdr(), {"roomName": ch, "username": "pwbot"})
        f = "rocketchat.tenant-%s.webhook.lab" % t
        good = False
        if os.path.exists(os.path.join(SEC, f)):
            m = re.search(r"/hooks/([^/]+)/", secret(f))
            good = bool(m) and bool(call("GET", RC + "/api/v1/integrations.get?integrationId=" + m.group(1), rc_hdr()).get("success"))
        if not good:
            d = call("POST", RC + "/api/v1/integrations.create", rc_hdr(), {
                "type": "webhook-incoming", "name": ch, "enabled": True, "username": "pwbot", "channel": "#" + ch,
                "scriptEnabled": False, "overrideDestinationChannelEnabled": False})
            i = d.get("integration") or {}
            assert i.get("_id") and i.get("token"), "integrations.create failed"
            write_secret(f, "http://rocketchat:3000/hooks/%s/%s\n" % (i["_id"], i["token"]))
        # Matrix: a room per tenant, created by the bot (reuse the stored one while the bot still is in it)
        rf = "matrix.tenant-%s.room" % t
        room = secret(rf) if os.path.exists(os.path.join(SEC, rf)) else ""
        if not room or "_http" in call("GET", "%s/_matrix/client/v3/rooms/%s/members" % (MX, urllib.parse.quote(room, safe="")), mx_hdr()):
            d = call("POST", MX + "/_matrix/client/v3/createRoom", mx_hdr(), {"name": ch, "preset": "private_chat", "visibility": "private"})
            assert d.get("room_id"), "createRoom failed"
            write_secret(rf, d["room_id"] + "\n")
    print("tenant rooms ready:", ", ".join(TENANTS))


def to_ms(ts):
    if isinstance(ts, str):
        ts = int(datetime.datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp() * 1000)
    return ts or 0


def rc_msgs(channel, start):
    d = call("GET", "%s/api/v1/groups.history?roomName=%s&count=100" % (RC, channel), rc_hdr())
    return [m.get("msg", "") for m in d.get("messages", []) if to_ms(m.get("ts")) >= start]


def mx_msgs(room, start):
    d = call("GET", "%s/_matrix/client/v3/rooms/%s/messages?dir=b&limit=100" % (MX, urllib.parse.quote(room, safe="")), mx_hdr())
    return [e["content"].get("body", "") for e in d.get("chunk", [])
            if e.get("type") == "m.room.message" and e.get("origin_server_ts", 0) >= start]


def hosts_in(texts):
    """hosts that have a "Fix proposal #N for <host>:" message among texts"""
    out = set()
    for t in texts:
        m = re.search(r"Fix proposal #\d+ for ([A-Za-z0-9._-]+):", t.replace("​", ""))
        if m:
            out.add(m.group(1))
    return out


def snapshot(start):
    s = {("rocketchat", "global"): hosts_in(rc_msgs(GLOBAL_CHANNEL, start)),
         ("matrix", "global"): hosts_in(mx_msgs(secret("matrix.room"), start))}
    for t in TENANTS:
        s[("rocketchat", t)] = hosts_in(rc_msgs("pw-tenant-" + t, start))
        s[("matrix", t)] = hosts_in(mx_msgs(secret("matrix.tenant-%s.room" % t), start))
    return s


def ok(msg):
    print("PASS  " + msg, flush=True)


def bad(msg):
    global fail
    fail = 1
    print("FAIL  " + msg, flush=True)


def check():
    start = int(os.environ["PW_E2E_START_MS"])
    timeout = int(os.environ.get("PW_E2E_TIMEOUT", "900"))
    settle = int(os.environ.get("PW_E2E_SETTLE", "90"))
    chats = ("rocketchat", "matrix")
    done = lambda s: all(h in s[(c, t)] and h in s[(c, "global")] for c in chats for t, h in REQUIRED.items()) and \
        all(h in s[(c, "global")] for c in chats for h in OTHER_HOSTS)
    deadline = time.time() + timeout
    print("waiting up to %ds for proposals in the tenant and global rooms ..." % timeout, flush=True)
    while time.time() < deadline:
        try:
            if done(snapshot(start)):
                break
        except Exception as e:
            print("  (read error: %s)" % type(e).__name__, flush=True)
        time.sleep(10)
    # everything arrived: keep watching a while so a wrong delivery (to the other tenant) has time to show up
    print("settling %ds so misrouted messages would show up ..." % settle, flush=True)
    time.sleep(settle)
    snap = snapshot(start)
    for k in sorted(snap):
        print("  %-10s %-7s hosts with a proposal: %s" % (k[0], k[1], sorted(snap[k]) or "-"))
    for c in chats:
        for t, h in TENANTS.items():
            if t in REQUIRED:
                (ok if h in snap[(c, t)] else bad)("%s: tenant %s room got its own host %s" % (c, t, h))
                (ok if h in snap[(c, "global")] else bad)("%s: the global room got tenant %s host %s too" % (c, t, h))
            elif h in snap[(c, "global")] or h in snap[(c, t)]:
                (ok if h in snap[(c, t)] and h in snap[(c, "global")] else bad)("%s: tenant %s host %s reached its room and the global room" % (c, t, h))
            else:
                print("note: %s: no proposal exists for tenant %s host %s in the lab; only the negative checks apply" % (c, t, h))
            foreign = snap[(c, t)] - {h}
            (ok if not foreign else bad)("%s: tenant %s room got nothing about other hosts (found %s)" % (c, t, sorted(foreign) or "none"))
        for h in OTHER_HOSTS:
            (ok if h in snap[(c, "global")] else bad)("%s: the unassigned host %s reached the global room only (not in a tenant room)" % (c, h))
    sys.exit(fail)


if __name__ == "__main__":
    {"setup": setup, "check": check}[sys.argv[1]]()
