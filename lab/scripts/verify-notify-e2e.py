#!/usr/bin/env python3
"""Reads both lab chats (Matrix room, Rocket.Chat channel) until the throwaway app's proposal notification
for a lab host is there, then checks it. Run through verify-notify-e2e.sh (as `python3 -I`). Stdlib only.
Secrets are read from lab/.secrets and never printed."""
import json, os, re, sys, time, urllib.parse, urllib.request

LAB = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SEC = os.path.join(LAB, ".secrets")
PUBLIC = os.environ["PW_PUBLIC_URL"].rstrip("/")
LAB_HOSTS = ["pw-debian13", "pw-debian12", "pw-ubuntu2404"]
MX = "http://127.0.0.1:18448"
RC = "http://127.0.0.1:18449"
CHANNEL = "patchsight-lab"
START = int(os.environ["PW_E2E_START_MS"])   # messages of earlier runs stay in the rooms: only newer ones count
TIMEOUT = int(os.environ.get("PW_E2E_TIMEOUT", "900"))
fail = 0


def secret(name):
    return open(os.path.join(SEC, name)).read().strip()


def get(url, headers):
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=15) as r:
        return json.load(r)


def matrix_msgs():
    room = urllib.parse.quote(secret("matrix.room"), safe="")
    d = get("%s/_matrix/client/v3/rooms/%s/messages?dir=b&limit=50" % (MX, room),
            {"Authorization": "Bearer " + secret("matrix.token")})
    evs = [e for e in d.get("chunk", []) if e.get("type") == "m.room.message" and e.get("origin_server_ts", 0) >= START]
    return [e["content"].get("body", "") for e in evs], [e["content"].get("formatted_body", "") for e in evs]


def rc_msgs():
    d = get("%s/api/v1/groups.history?roomName=%s&count=50" % (RC, CHANNEL),
            {"X-Auth-Token": secret("rocketchat.token"), "X-User-Id": secret("rocketchat.userid")})
    out = []
    for m in d.get("messages", []):
        ts = m.get("ts")
        if isinstance(ts, str):  # ISO 8601, e.g. 2026-11-11T15:18:17.041Z
            import datetime
            ts = int(datetime.datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp() * 1000)
        if (ts or 0) >= START:
            out.append(m.get("msg", ""))
    return out


def ok(msg):
    print("PASS  " + msg, flush=True)


def bad(msg):
    global fail
    fail = 1
    print("FAIL  " + msg, flush=True)


def is_proposal(text):
    text = text.replace("\u200b", "")
    return "Fix proposal #" in text and any((" for %s:" % h) in text for h in LAB_HOSTS)


def find(fn):
    for t in fn():
        if is_proposal(t if isinstance(t, str) else t[0]):
            return t
    return None


deadline = time.time() + TIMEOUT
found = {}
print("waiting up to %ds for the proposal notification in both rooms ..." % TIMEOUT, flush=True)
while time.time() < deadline and len(found) < 2:
    try:
        if "matrix" not in found:
            bodies, formatted = matrix_msgs()
            for b, f in zip(bodies, formatted):
                if is_proposal(b):
                    found["matrix"] = (b, f)
                    break
        if "rocketchat" not in found:
            for m in rc_msgs():
                if is_proposal(m):
                    found["rocketchat"] = m
                    break
    except Exception as e:  # server still starting or a transient error
        print("  (read error: %s)" % type(e).__name__, flush=True)
    if len(found) < 2:
        time.sleep(10)

for name in ("matrix", "rocketchat"):
    if name not in found:
        bad("%s: no proposal notification for a lab host within %ds" % (name, TIMEOUT))
if fail:
    sys.exit(1)

mx_body, mx_html = found["matrix"]
rc_text = found["rocketchat"]
# the notifier puts a zero-width space after # and @ (defeats channel links and mentions); drop it to read the text
mx_body, rc_text = mx_body.replace("\u200b", ""), rc_text.replace("\u200b", "")
print("\n--- Matrix room (plain body) ---\n" + mx_body + "\n--- Rocket.Chat channel (msg) ---\n" + rc_text + "\n---", flush=True)

for name, text in (("matrix", mx_body), ("rocketchat", rc_text)):
    host = next(h for h in LAB_HOSTS if (" for %s:" % h) in text)
    ok("%s: message is about the real lab host %s" % (name, host))
    cves = re.findall(r"CVE-\d{4}-\d{4,}", text)
    (ok if cves else bad)("%s: message names real CVE ids (%s)" % (name, ", ".join(sorted(set(cves))[:3])))
    m = re.search(r"Fix proposal #(\d+) ", text)
    pid = m.group(1) if m else ""
    urls = re.findall(r"https?://\S+", text)
    want = "%s/proposals/%s" % (PUBLIC, pid)
    (ok if urls == [want] else bad)("%s: exactly one URL and it is %s (found %s)" % (name, want, urls))
    (ok if "Open in PatchSight (login required)" in text else bad)("%s: link text says login required" % name)
    (ok if not re.search(r"@(room|all|here)\b", text) else bad)("%s: no live mention" % name)

hrefs = re.findall(r'href="([^"]*)"', mx_html)
(ok if hrefs == [re.search(r"https?://\S+", mx_body).group(0)] else bad)("matrix: the only link in formatted_body is the PatchSight link (%s)" % hrefs)

# same proposal in both rooms
ids = {re.search(r"Fix proposal #(\d+) ", t).group(1) for t in (mx_body, rc_text)}
print("note: proposal ids seen: %s" % sorted(ids))
sys.exit(fail)
