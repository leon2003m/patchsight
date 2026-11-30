#!/usr/bin/env python3
"""Generate lab/auth secrets and render the Keycloak realm import (stdlib only).

Idempotent: existing secret files are kept (so `make up` after `make down`
still matches the Keycloak volume); `make reset` deletes them first.
Writes only below lab/auth/.secrets/ (gitignored, dir mode 0700).
Never prints a secret.
"""
import base64, base64 as b64, json, os, re, secrets, string, subprocess, sys, urllib.request

AUTH = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SEC = os.path.join(AUTH, ".secrets")
LABSEC = os.path.join(os.path.dirname(AUTH), ".secrets")
KC_PORT = 18110
PROXY_PORT = 18100
KC_HOST = "keycloak.localhost"     # same name+port for the browser and for oauth2-proxy
PUBLIC = "http://127.0.0.1:%d" % PROXY_PORT
HTTPD = "httpd:2.4.66-alpine"      # only for its htpasswd binary
# multi-tenancy test users (docs/TENANTS.md); user -> group. nogroup has no patchsight group at all.
TENANT_GROUPS = ["patchsight-acme-viewer", "patchsight-acme-admin", "patchsight-beta-viewer"]
TENANT_ADMIN_GROUPS = {"patchsight-acme-admin"}      # these groups grant realm role pw-mfa (TOTP)
TENANT_USERS = {"acme-viewer": "patchsight-acme-viewer", "acme-admin": "patchsight-acme-admin",
                "beta-viewer": "patchsight-beta-viewer", "nogroup": None}
STATUS_TENANTS = ["acme", "beta"]      # tenant ids of patchsight-tenants.toml with a status endpoint user
# MCP agent API (docs/MCP.md): confidential service-account clients (client credentials) whose access tokens
# a bearer-only oauth2-proxy accepts. MCP_RESOURCE is the audience (the proxy's own client id); every client
# below gets an audience mapper for it, except pw-mcp-noaud (a valid token of the realm that is NOT for this
# API: must be refused). The service account of each client is a member of the group named here.
MCP_RESOURCE = "patchsight-mcp"
MCP_CLIENTS = {   # client id -> (group of its service account, access token lifespan in s or None, audience mapper)
    "pw-mcp-infra": ("patchsight-viewer", None, True),          # the infra agent: global viewer
    "pw-mcp-acme": ("patchsight-acme-viewer", None, True),      # tenant-scoped, for the tests
    "pw-mcp-beta": ("patchsight-beta-viewer", None, True),      # the other tenant
    "pw-mcp-nogroup": (None, None, True),                        # valid token, no group: refused (403)
    "pw-mcp-noaud": ("patchsight-viewer", None, False),         # valid token, wrong audience: refused (401)
    "pw-mcp-short": ("patchsight-viewer", 5, True),             # lives 5 s, to test an expired token
}
ALNUM = string.ascii_letters + string.digits


def rnd(n=32):
    return "".join(secrets.choice(ALNUM) for _ in range(n))


def keep(name, make, mode=0o600):
    p = os.path.join(SEC, name)
    if not os.path.exists(p):
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
        with os.fdopen(fd, "w") as f:
            f.write(make())
    return open(p).read().strip()


def htpasswd(user, password):
    """bcrypt htpasswd line via Apache's htpasswd in a throw-away container (python has no bcrypt).
    The password goes in on stdin (-i), never on a command line."""
    r = subprocess.run(["docker", "run", "--rm", "-i", "--network", "none", "--entrypoint", "htpasswd",
                        HTTPD, "-niB", user], input=password.encode(), capture_output=True, check=True)
    line = r.stdout.decode().strip()
    if not line.startswith(user + ":$2y$"):
        sys.exit("htpasswd did not produce a bcrypt entry")
    return line + "\n"


def mcp_client(cid, secret, group, lifespan, audience):
    """Keycloak client representation of one MCP service client (also used by scripts/mcp.py)."""
    pm = [{"name": "groups", "protocol": "openid-connect", "protocolMapper": "oidc-group-membership-mapper",
           "config": {"claim.name": "groups", "full.path": "false", "id.token.claim": "false",
                      "access.token.claim": "true", "userinfo.token.claim": "false"}}]
    if audience:
        pm.append({"name": "aud-" + MCP_RESOURCE, "protocol": "openid-connect", "protocolMapper": "oidc-audience-mapper",
                   "config": {"included.client.audience": MCP_RESOURCE, "id.token.claim": "false", "access.token.claim": "true"}})
    attrs = {"access.token.lifespan": str(lifespan)} if lifespan else {}
    return {"clientId": cid, "name": cid, "enabled": True, "protocol": "openid-connect", "publicClient": False,
            "secret": secret, "clientAuthenticatorType": "client-secret", "standardFlowEnabled": False,
            "implicitFlowEnabled": False, "directAccessGrantsEnabled": False, "serviceAccountsEnabled": True,
            "fullScopeAllowed": False, "attributes": attrs, "protocolMappers": pm}


def mcp_clients(resource_secret, secrets_by_client):
    """The resource client (audience; the bearer-only proxy's own client) plus every service client."""
    res = {"clientId": MCP_RESOURCE, "name": MCP_RESOURCE, "enabled": True, "protocol": "openid-connect",
           "publicClient": False, "secret": resource_secret, "clientAuthenticatorType": "client-secret",
           "standardFlowEnabled": False, "implicitFlowEnabled": False, "directAccessGrantsEnabled": False,
           "serviceAccountsEnabled": False, "fullScopeAllowed": False}
    return [res] + [mcp_client(c, secrets_by_client[c], g, life, aud) for c, (g, life, aud) in MCP_CLIENTS.items()]


def mcp_service_users():
    return [{"username": "service-account-" + c, "enabled": True, "serviceAccountClientId": c,
             "email": c + "@lab.invalid", "emailVerified": True, "groups": [g] if g else []}
            for c, (g, _, _) in MCP_CLIENTS.items()]


def main():
    os.makedirs(SEC, mode=0o700, exist_ok=True)
    os.chmod(SEC, 0o700)
    # --- lab prerequisites (read only) ---
    for f in ("zabbix.token",):
        if not os.path.exists(os.path.join(LABSEC, f)):
            sys.exit("missing lab/.secrets/%s: run `make -C lab up` first" % f)

    kc_admin = keep("kc-admin-password", lambda: rnd())
    client_secret = keep("oauth2-client-secret", lambda: rnd(), 0o644)   # read by uid of the proxy container
    keep("oauth2-cookie-secret", lambda: rnd(32), 0o644)
    users = {u: keep("password-" + u, lambda: rnd(24)) for u in ("pw-admin", "pw-viewer", "pw-nobody", *TENANT_USERS)}
    otp = keep("otp-pw-admin.b32", lambda: base64.b32encode(secrets.token_bytes(20)).decode())
    otps = {"pw-admin": otp, "acme-admin": keep("otp-acme-admin.b32", lambda: base64.b32encode(secrets.token_bytes(20)).decode())}
    # --- status API: bcrypt htpasswd entry for Traefik's basicAuth (user pw-status) ---
    status_pw = keep("password-pw-status", lambda: rnd(32))
    keep("status-htpasswd", lambda: htpasswd("pw-status", status_pw))
    # per-tenant status endpoints: one user + one users file per tenant (Traefik router per path)
    for t in STATUS_TENANTS:
        tpw = keep("password-pw-status-" + t, lambda: rnd(32))
        keep("status-htpasswd-" + t, lambda: htpasswd("pw-status-" + t, tpw))
    with open(os.path.join(SEC, "auth.env"), "w") as f:
        os.fchmod(f.fileno(), 0o600)
        f.write("PW_UID=%d\nPW_GID=%d\nKC_BOOTSTRAP_ADMIN_PASSWORD=%s\n" % (os.getuid(), os.getgid(), kc_admin))

    # --- MCP: secret of the resource client (the bearer-only proxy's own client) and of every service client ---
    mcp_resource_secret = keep("oauth2-mcp-client-secret", lambda: rnd(), 0o644)   # read by uid of the MCP proxy container
    keep("oauth2-mcp-cookie-secret", lambda: rnd(32), 0o644)   # the MCP proxy never sets a cookie; it still needs one configured
    mcp_secrets = {c: keep("mcp-secret-" + c, lambda: rnd()) for c in MCP_CLIENTS}

    # --- realm import ---
    def user(name, first, group):
        u = {"username": name, "enabled": True, "emailVerified": True, "email": name + "@lab.invalid",
             "firstName": first, "lastName": "Lab", "groups": [group] if group else [],
             "credentials": [{"type": "password", "value": users[name], "temporary": False}]}
        if name in otps:
            u["credentials"].append({
                "type": "otp", "userLabel": "e2e",
                "secretData": json.dumps({"value": otps[name]}),
                "credentialData": json.dumps({"subType": "totp", "digits": 6, "period": 30, "algorithm": "HmacSHA1",
                                              "secretEncoding": "BASE32", "counter": 0})})
        return u

    realm = {
        "realm": "patchsight", "enabled": True, "sslRequired": "none", "registrationAllowed": False,
        "loginWithEmailAllowed": False, "bruteForceProtected": True, "failureFactor": 30,
        "browserFlow": "browser-pw",
        "roles": {"realm": [{"name": "pw-mfa", "description": "members must pass TOTP (granted via group patchsight-admin)"}]},
        "groups": [
            {"name": "patchsight-admin", "realmRoles": ["pw-mfa"]},
            {"name": "patchsight-viewer"}]
        + [{"name": g, "realmRoles": ["pw-mfa"]} if g in TENANT_ADMIN_GROUPS else {"name": g} for g in TENANT_GROUPS],
        "users": mcp_service_users() + [user("pw-admin", "Admin", "patchsight-admin"),
                  user("pw-viewer", "Viewer", "patchsight-viewer"),
                  user("pw-nobody", "Nobody", None)]
        + [user(n, n.split("-")[-1].capitalize(), g) for n, g in TENANT_USERS.items()],
        "clients": mcp_clients(mcp_resource_secret, mcp_secrets) + [{
            "clientId": "patchsight", "name": "patchsight", "enabled": True, "protocol": "openid-connect",
            "publicClient": False, "secret": client_secret, "clientAuthenticatorType": "client-secret",
            "standardFlowEnabled": True, "implicitFlowEnabled": False, "directAccessGrantsEnabled": False,
            "serviceAccountsEnabled": False, "fullScopeAllowed": False,
            "redirectUris": [PUBLIC + "/oauth2/callback"], "webOrigins": [], "rootUrl": PUBLIC,
            "attributes": {"pkce.code.challenge.method": "S256", "post.logout.redirect.uris": PUBLIC + "/*"},
            "protocolMappers": [{
                "name": "groups", "protocol": "openid-connect", "protocolMapper": "oidc-group-membership-mapper",
                "config": {"claim.name": "groups", "full.path": "false", "id.token.claim": "true",
                           "access.token.claim": "true", "userinfo.token.claim": "true"}}],
        }],
        # Browser flow: password for everybody, TOTP only if the user holds realm
        # role pw-mfa (= member of group patchsight-admin).
        "authenticatorConfig": [{"alias": "pw-mfa-cond", "config": {"condUserRole": "pw-mfa", "negate": "false"}}],
        "authenticationFlows": [
            {"alias": "browser-pw", "providerId": "basic-flow", "topLevel": True, "builtIn": False,
             "description": "cookie, or password + conditional TOTP",
             "authenticationExecutions": [
                 {"authenticator": "auth-cookie", "requirement": "ALTERNATIVE", "priority": 10, "userSetupAllowed": False, "authenticatorFlow": False},
                 {"flowAlias": "browser-pw forms", "requirement": "ALTERNATIVE", "priority": 20, "userSetupAllowed": False, "authenticatorFlow": True}]},
            {"alias": "browser-pw forms", "providerId": "basic-flow", "topLevel": False, "builtIn": False,
             "authenticationExecutions": [
                 {"authenticator": "auth-username-password-form", "requirement": "REQUIRED", "priority": 10, "userSetupAllowed": False, "authenticatorFlow": False},
                 {"flowAlias": "browser-pw admin-otp", "requirement": "CONDITIONAL", "priority": 20, "userSetupAllowed": False, "authenticatorFlow": True}]},
            {"alias": "browser-pw admin-otp", "providerId": "basic-flow", "topLevel": False, "builtIn": False,
             "authenticationExecutions": [
                 {"authenticator": "conditional-user-role", "authenticatorConfig": "pw-mfa-cond", "requirement": "REQUIRED", "priority": 10, "userSetupAllowed": False, "authenticatorFlow": False},
                 {"authenticator": "auth-otp-form", "requirement": "REQUIRED", "priority": 20, "userSetupAllowed": False, "authenticatorFlow": False}]},
        ],
    }
    p = os.path.join(SEC, "patchsight-realm.json")
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)   # 0644: read by keycloak's uid inside the 0700 dir
    with os.fdopen(fd, "w") as f:
        json.dump(realm, f, indent=1)

    print("init ok: secrets in lab/auth/.secrets/, realm rendered")


if __name__ == "__main__":
    main()
