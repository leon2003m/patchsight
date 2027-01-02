#!/usr/bin/env python3
"""Apply the MCP service clients to the RUNNING lab Keycloak (stdlib only, idempotent).

A fresh Keycloak imports them from the rendered realm (scripts/init.py). An already running one does
not re-import, so this converges it through the admin REST API: the resource client patchsight-mcp (the
audience, and the bearer-only oauth2-proxy's own client) and the confidential service-account clients
pw-mcp-* (client credentials) with their group mapper, audience mapper, the secret from .secrets/ and
their service account's group membership and email. Run again at any time: a second run changes
nothing. Needs `scripts/init.py` run first. Never prints a secret.
"""
import importlib.util, json, os, sys, urllib.error, urllib.parse, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
AUTH = os.path.dirname(HERE)
SEC = os.path.join(AUTH, ".secrets")
KC = "http://keycloak.localhost:18110"
REALM = "patchsight"
changed = []

spec = importlib.util.spec_from_file_location("pwinit", os.path.join(HERE, "init.py"))
pwinit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pwinit)


def secret(name):
    return open(os.path.join(SEC, name)).read().strip()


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
        sys.exit("keycloak %s %s -> %d %s" % (method, path, e.code, e.read()[:200].decode(errors="replace")))


def main():
    token = call("POST", "/realms/master/protocol/openid-connect/token", form={
        "grant_type": "password", "client_id": "admin-cli", "username": "admin", "password": secret("kc-admin-password")})[1]["access_token"]
    R = "/admin/realms/" + REALM
    groups = {g["name"]: g["id"] for g in call("GET", R + "/groups?max=200", token=token)[1]}

    secrets_by_client = {c: secret("mcp-secret-" + c) for c in pwinit.MCP_CLIENTS}
    for rep in pwinit.mcp_clients(secret("oauth2-mcp-client-secret"), secrets_by_client):
        found = call("GET", R + "/clients?clientId=" + urllib.parse.quote(rep["clientId"]), token=token)[1]
        if not found:
            call("POST", R + "/clients", rep, token)
            changed.append("client " + rep["clientId"])
            found = call("GET", R + "/clients?clientId=" + urllib.parse.quote(rep["clientId"]), token=token)[1]
        else:
            cur = found[0]
            # compare what we manage; PUT only on a difference (the secret is write-only: set it when the client is new)
            same = all(cur.get(k) == rep[k] for k in ("enabled", "publicClient", "standardFlowEnabled", "directAccessGrantsEnabled",
                                                       "serviceAccountsEnabled", "fullScopeAllowed"))
            same = same and cur.get("attributes", {}).get("access.token.lifespan") == rep.get("attributes", {}).get("access.token.lifespan")
            have = {m["name"] for m in cur.get("protocolMappers", [])}
            same = same and have >= {m["name"] for m in rep.get("protocolMappers", [])}
            # a mapper that must NOT exist (audience mapper removed from a client)
            same = same and {m["name"] for m in rep.get("protocolMappers", [])} >= {n for n in have if n.startswith("aud-")}
            if not same:
                body = dict(cur, **{k: v for k, v in rep.items() if k not in ("protocolMappers",)})
                call("PUT", R + "/clients/" + cur["id"], body, token)
                for m in cur.get("protocolMappers", []):
                    if m["name"].startswith("aud-") and m["name"] not in {x["name"] for x in rep.get("protocolMappers", [])}:
                        call("DELETE", R + "/clients/%s/protocol-mappers/models/%s" % (cur["id"], m["id"]), token=token)
                for m in rep.get("protocolMappers", []):
                    if m["name"] not in have:
                        call("POST", R + "/clients/%s/protocol-mappers/models" % cur["id"], m, token)
                changed.append("client " + rep["clientId"] + " updated")
        cid = found[0]["id"]
        if not rep.get("serviceAccountsEnabled"):
            continue
        # the service account user: email (the proxy needs an email claim), group membership
        su = call("GET", R + "/clients/%s/service-account-user" % cid, token=token)[1]
        email = rep["clientId"] + "@lab.invalid"
        if su.get("email") != email or not su.get("emailVerified"):
            call("PUT", R + "/users/" + su["id"], dict(su, email=email, emailVerified=True), token)
            changed.append("service account %s email" % rep["clientId"])
        group = pwinit.MCP_CLIENTS[rep["clientId"]][0]
        want = {groups[group]} if group else set()
        if group and group not in groups:
            sys.exit("group %s missing: run make -C lab/auth tenants first" % group)
        cur_groups = {g["id"] for g in call("GET", R + "/users/%s/groups" % su["id"], token=token)[1]}
        for gid in want - cur_groups:
            call("PUT", R + "/users/%s/groups/%s" % (su["id"], gid), token=token)
            changed.append("%s -> group" % rep["clientId"])
        for gid in cur_groups - want:
            call("DELETE", R + "/users/%s/groups/%s" % (su["id"], gid), token=token)
            changed.append("%s removed from a group" % rep["clientId"])
    print("mcp (keycloak): " + ("; ".join(changed) if changed else "no change"))


if __name__ == "__main__":
    main()
