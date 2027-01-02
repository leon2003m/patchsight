#!/usr/bin/env python3
"""Apply the multi-tenancy test groups and users to the RUNNING lab Keycloak (stdlib only, idempotent).

A fresh Keycloak imports them from the rendered realm (scripts/init.py). An already running one
does not re-import, so this converges it through the admin REST API: groups
patchsight-acme-viewer / patchsight-acme-admin / patchsight-beta-viewer (the admin group
carries realm role pw-mfa, so TOTP is required), users acme-viewer, acme-admin, beta-viewer and
nogroup. Needs `scripts/init.py` run first (it generates the passwords and the TOTP secret).
Run again at any time: a second run changes nothing. Never prints a secret.
"""
import json, os, sys, urllib.error, urllib.parse, urllib.request

AUTH = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SEC = os.path.join(AUTH, ".secrets")
KC = "http://keycloak.localhost:18110"
REALM = "patchsight"
changed = []


def call(method, path, body=None, token=None, form=None):
    data = urllib.parse.urlencode(form).encode() if form else (json.dumps(body).encode() if body is not None else None)
    h = {"Content-Type": "application/x-www-form-urlencoded" if form else "application/json"}
    if token:
        h["Authorization"] = "Bearer " + token
    try:
        with urllib.request.urlopen(urllib.request.Request(KC + path, data=data, headers=h, method=method), timeout=30) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if raw.strip() else None), r.headers
    except urllib.error.HTTPError as e:
        raw = e.read()
        sys.exit("keycloak %s %s -> %d %s" % (method, path, e.code, raw[:200].decode(errors="replace")))


def main():
    realm = json.load(open(os.path.join(SEC, "patchsight-realm.json")))
    base = {g["name"] for g in realm["groups"]}
    wanted_groups = [g for g in realm["groups"] if g["name"].startswith("patchsight-") and g["name"] not in ("patchsight-admin", "patchsight-viewer")]
    wanted_users = [u for u in realm["users"] if u["username"] in ("acme-viewer", "acme-admin", "beta-viewer", "nogroup")]
    if not wanted_groups or len(wanted_users) != 4:
        sys.exit("rendered realm has no tenant groups/users: run scripts/init.py first")
    pw = open(os.path.join(SEC, "kc-admin-password")).read().strip()
    token = call("POST", "/realms/master/protocol/openid-connect/token", form={
        "grant_type": "password", "client_id": "admin-cli", "username": "admin", "password": pw})[1]["access_token"]
    R = "/admin/realms/" + REALM

    # groups (+ realm role pw-mfa on the admin group)
    have = {g["name"]: g["id"] for g in call("GET", R + "/groups?max=200", token=token)[1]}
    for g in wanted_groups:
        if g["name"] not in have:
            hdr = call("POST", R + "/groups", {"name": g["name"]}, token)[2]
            have[g["name"]] = hdr["Location"].rsplit("/", 1)[-1]
            changed.append("group " + g["name"])
        for rn in g.get("realmRoles", []):
            role = call("GET", R + "/roles/" + rn, token=token)[1]
            cur = call("GET", R + "/groups/%s/role-mappings/realm" % have[g["name"]], token=token)[1]
            if not any(x["name"] == rn for x in cur):
                call("POST", R + "/groups/%s/role-mappings/realm" % have[g["name"]], [role], token)
                changed.append("role %s on %s" % (rn, g["name"]))

    # users
    for u in wanted_users:
        name = u["username"]
        found = call("GET", R + "/users?exact=true&username=" + name, token=token)[1]
        needs_otp = any(c["type"] == "otp" for c in u["credentials"])
        if found:
            uid = found[0]["id"]
            if needs_otp and not any(c["type"] == "otp" for c in call("GET", R + "/users/%s/credentials" % uid, token=token)[1]):
                call("DELETE", R + "/users/" + uid, token=token)      # the TOTP credential can only be set at creation
                found = []
                changed.append("user %s recreated (no TOTP)" % name)
        if not found:
            body = {k: v for k, v in u.items() if k != "groups"}
            hdr = call("POST", R + "/users", body, token)[2]
            uid = hdr["Location"].rsplit("/", 1)[-1]
            changed.append("user " + name)
        want = {have[g] for g in u["groups"]}
        cur = {g["id"] for g in call("GET", R + "/users/%s/groups" % uid, token=token)[1]}
        for gid in want - cur:
            call("PUT", R + "/users/%s/groups/%s" % (uid, gid), token=token)
            changed.append("%s -> group" % name)
        for gid in cur - want:
            call("DELETE", R + "/users/%s/groups/%s" % (uid, gid), token=token)
            changed.append("%s removed from a group" % name)
    print("tenants (keycloak): " + ("; ".join(changed) if changed else "no change"))


if __name__ == "__main__":
    main()
