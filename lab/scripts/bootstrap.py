#!/usr/bin/env python3
"""Idempotent bootstrap of the PatchSight lab (python3 stdlib only).

Zabbix:    host group, template (imported from zabbix/patchsight-template.yaml),
           three hosts, a read-only API role/user-group/user + API token.
Semaphore: project, ssh key, repository, inventory, environment, two templates,
           per-template HMAC Integrations (exactly the declared extract-values) and a
           guest-role user pw-status with an API token. NO Task Runner token: see
           SECURITY.md.
Writes to lab/.secrets/ (0600): zabbix.token, semaphore-status.token,
semaphore-hmac-<template>, semaphore-alias-<template>.
Run again at any time; it converges.
"""
import json, os, subprocess, sys, time, urllib.request, urllib.error, http.cookiejar

LAB = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SEC = os.path.join(LAB, ".secrets")
ZBX = "http://127.0.0.1:18180/api_jsonrpc.php"
SEM = "http://127.0.0.1:18130/api"
HOSTS = ["pw-debian13", "pw-debian12", "pw-ubuntu2404"]
DOCKER_HOSTS = ["pw-debian13"]
# Multi-tenancy lab (docs/TENANTS.md): Zabbix host groups per tenant and which lab host sits where.
# pw-debian13 -> acme only, pw-debian12 -> beta only, pw-ubuntu2404 -> neither (unassigned),
# pw-tenant-both -> agentless Zabbix host in both (ambiguous; it has no data, it only tests assignment).
TENANT_GROUPS = ["ACME/Linux", "Beta/Linux"]
TENANT_HOSTS = {"pw-debian13": ["ACME/Linux"], "pw-debian12": ["Beta/Linux"], "pw-ubuntu2404": [],
                "pw-tenant-both": ["ACME/Linux", "Beta/Linux"]}
INTEG_HEADER = "X-Hub-Signature-256"     # value: bare hex HMAC-SHA256 of the raw body (a "sha256=" prefix is NOT accepted by v2.19.17)


def env():
    d = {}
    for line in open(os.path.join(SEC, "lab.env")):
        if "=" in line:
            k, v = line.rstrip("\n").split("=", 1)
            d[k] = v
    return d


def write_secret(name, value):
    p = os.path.join(SEC, name)
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(value + "\n")


def read_secret(name):
    try:
        return open(os.path.join(SEC, name)).read().strip()
    except OSError:
        return None


def http(method, url, body=None, headers=None, timeout=60):
    data = json.dumps(body).encode() if body is not None else None
    h = {"Content-Type": "application/json"}
    h.update(headers or {})
    req = urllib.request.Request(url, data=data, headers=h, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if raw.strip().startswith((b"{", b"[")) else raw.decode())
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except ValueError:
            return e.code, raw.decode(errors="replace")


def wait(fn, what, tries=90, delay=2):
    for _ in range(tries):
        try:
            if fn():
                return
        except Exception:
            pass
        time.sleep(delay)
    sys.exit("timeout waiting for " + what)


# ------------------------------------------------------------------ Zabbix ----
class Zabbix:
    def __init__(self, token=None):
        self.token = token
        self.n = 0

    def call(self, method, params=None, auth=True):
        self.n += 1
        hdr = {"Authorization": "Bearer " + self.token} if (auth and self.token) else {}
        _, r = http("POST", ZBX, {"jsonrpc": "2.0", "method": method, "params": params if params is not None else {}, "id": self.n}, hdr)
        if "error" in r:
            raise RuntimeError("%s: %s" % (method, r["error"].get("data") or r["error"]))
        return r["result"]


def tenant_groups(z):
    """Ensure the tenant host groups exist; returns {name: groupid}."""
    out = {}
    for n in TENANT_GROUPS:
        g = z.call("hostgroup.get", {"filter": {"name": n}})
        out[n] = g[0]["groupid"] if g else z.call("hostgroup.create", {"name": n})["groupids"][0]
    return out


def tenant_hosts(z, gid, tgids):
    """Agentless host that sits in both tenant groups (the ambiguous case). Also in patchsight-lab."""
    h = "pw-tenant-both"
    want = {"host": h, "groups": [{"groupid": gid}] + [{"groupid": tgids[n]} for n in TENANT_HOSTS[h]],
            "tags": [{"tag": "env", "value": "lab"}]}
    ex = z.call("host.get", {"filter": {"host": h}})
    if ex:
        z.call("host.update", dict(want, hostid=ex[0]["hostid"]))
    else:
        z.call("host.create", want)
        print("zabbix: host %s created (groups: %s)" % (h, ", ".join(TENANT_HOSTS[h])))


def zabbix(e):
    z = Zabbix()
    wait(lambda: z.call("apiinfo.version", auth=False), "zabbix api")
    # admin login; rotate the well-known default password on first run
    try:
        z.token = z.call("user.login", {"username": "Admin", "password": e["ZBX_ADMIN_PASSWORD"]}, auth=False)
    except RuntimeError:
        z.token = z.call("user.login", {"username": "Admin", "password": "zabbix"}, auth=False)
        uid = z.call("user.get", {"filter": {"username": "Admin"}})[0]["userid"]
        z.call("user.update", {"userid": uid, "passwd": e["ZBX_ADMIN_PASSWORD"], "current_passwd": "zabbix"})
        z.token = z.call("user.login", {"username": "Admin", "password": e["ZBX_ADMIN_PASSWORD"]}, auth=False)
        print("zabbix: default Admin password rotated")

    # template (source of truth: zabbix/patchsight-template.yaml)
    z.call("configuration.import", {
        "format": "yaml",
        "source": open(os.path.join(LAB, "zabbix", "patchsight-template.yaml")).read(),
        "rules": {"template_groups": {"createMissing": True, "updateExisting": True},
                  "templates": {"createMissing": True, "updateExisting": True},
                  "items": {"createMissing": True, "updateExisting": True, "deleteMissing": True}}})
    tplid = z.call("template.get", {"filter": {"host": "PatchSight"}})[0]["templateid"]

    g = z.call("hostgroup.get", {"filter": {"name": "patchsight-lab"}})
    gid = g[0]["groupid"] if g else z.call("hostgroup.create", {"name": "patchsight-lab"})["groupids"][0]

    tgids = tenant_groups(z)     # the read-only user must see the tenant groups too (host.get returns only readable groups)
    for h in HOSTS:
        want = {"host": h, "groups": [{"groupid": gid}] + [{"groupid": tgids[n]} for n in TENANT_HOSTS.get(h, [])],
                "templates": [{"templateid": tplid}], "tags": [{"tag": "env", "value": "lab"}]}
        ex = z.call("host.get", {"filter": {"host": h}})
        if ex:
            z.call("host.update", dict(want, hostid=ex[0]["hostid"], interfaces=[]))
        else:
            z.call("host.create", want)      # active checks only: no agent interface, the server never connects to the agent
    tenant_hosts(z, gid, tgids)

    # read-only role: UI off, API allow-list of read methods only
    methods = ["host.get", "hostgroup.get", "item.get", "history.get", "template.get", "problem.get", "trigger.get"]
    rules = {"ui.default_access": 0, "api.access": 1, "api.mode": 1, "api": methods,
             "actions.default_access": 0, "modules.default_access": 0}
    r = z.call("role.get", {"filter": {"name": "patchsight-readonly"}})
    if r:
        z.call("role.update", {"roleid": r[0]["roleid"], "rules": rules}); roleid = r[0]["roleid"]
    else:
        roleid = z.call("role.create", {"name": "patchsight-readonly", "type": 1, "rules": rules})["roleids"][0]

    ug = z.call("usergroup.get", {"filter": {"name": "patchsight-ro"}})
    rights = {"hostgroup_rights": [{"id": x, "permission": 2} for x in [gid] + list(tgids.values())]}   # 2 = read-only, these groups only
    if ug:
        z.call("usergroup.update", dict(rights, usrgrpid=ug[0]["usrgrpid"])); ugid = ug[0]["usrgrpid"]
    else:
        ugid = z.call("usergroup.create", dict(rights, name="patchsight-ro"))["usrgrpids"][0]

    u = z.call("user.get", {"filter": {"username": "patchsight-ro"}})
    if u:
        uid = u[0]["userid"]
        z.call("user.update", {"userid": uid, "roleid": roleid, "usrgrps": [{"usrgrpid": ugid}]})
    else:
        import secrets
        uid = z.call("user.create", {"username": "patchsight-ro", "passwd": secrets.token_hex(24), "roleid": roleid,
                                     "usrgrps": [{"usrgrpid": ugid}]})["userids"][0]

    # API token (only the token is ever used; the password is random and discarded)
    tok = read_secret("zabbix.token")
    ok = False
    if tok:
        try:
            ok = Zabbix(tok).call("apiinfo.version", auth=False) and bool(Zabbix(tok).call("host.get", {"limit": 1}))
        except RuntimeError:
            ok = False
    if not ok:
        for t in z.call("token.get", {"userids": [uid]}):
            z.call("token.delete", [t["tokenid"]])
        tid = z.call("token.create", {"name": "patchsight-ro", "userid": uid})["tokenids"][0]
        write_secret("zabbix.token", z.call("token.generate", [tid])[0]["token"])
        print("zabbix: read-only API token written to .secrets/zabbix.token")
    return z


def refresh(z=None):
    """Make the active agents send all items now instead of waiting 10m/1h. Zabbix's 'execute now'
    does not work for active items, so the agents are restarted: an agent fetches its item list and
    runs every item once right after the start."""
    for h in HOSTS:
        subprocess.run(["docker", "exec", "pwlab-%s-1" % h, "systemctl", "restart", "zabbix-agent2"], check=True)
    print("zabbix: %d agents restarted (all items are sent again within seconds)" % len(HOSTS))


# --------------------------------------------------------------- Semaphore ----
class Sem:
    def __init__(self, token=None):
        self.token = token

    def req(self, method, path, body=None, ok=(200, 201, 204)):
        hdr = {"Authorization": "Bearer " + self.token} if self.token else {}
        st, r = http(method, SEM + path, body, hdr)
        if st not in ok:
            raise RuntimeError("%s %s -> %s %s" % (method, path, st, r))
        return r


def sem_token(user, pw):
    """Login (session cookie) and mint a fresh API token for that user."""
    import http.cookiejar as cj
    jar = cj.CookieJar()
    op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    def do(method, path, body=None):
        req = urllib.request.Request(SEM + path, data=json.dumps(body).encode() if body is not None else None,
                                     method=method, headers={"Content-Type": "application/json"})
        with op.open(req, timeout=30) as r:
            raw = r.read()
            return json.loads(raw) if raw.strip() else None
    do("POST", "/auth/login", {"auth": user, "password": pw})
    return do("POST", "/user/tokens")["id"]


def by_name(lst, name):
    return next((x for x in lst if x["name"] == name), None)


def semaphore(e):
    wait(lambda: http("GET", SEM + "/ping")[0] == 200, "semaphore api")
    admin = Sem(sem_token("admin", e["SEMAPHORE_ADMIN_PASSWORD"]))

    p = by_name(admin.req("GET", "/projects"), "patchsight-lab")
    if not p:
        p = admin.req("POST", "/projects", {"name": "patchsight-lab", "alert": False, "max_parallel_tasks": 2})
    pid = p["id"]
    P = "/project/%d" % pid

    def ensure(coll, name, body, update=True):
        cur = by_name(admin.req("GET", P + "/" + coll), name)
        body = dict(body, name=name, project_id=pid)
        if cur:
            if update:
                admin.req("PUT", "%s/%s/%d" % (P, coll, cur["id"]), dict(body, id=cur["id"]))
            return cur["id"]
        return admin.req("POST", P + "/" + coll, body)["id"]

    ssh_key = open(os.path.join(SEC, "lab_ed25519")).read()
    k_ssh = ensure("keys", "lab-ssh", {"type": "ssh", "ssh": {"login": "pwops", "passphrase": "", "private_key": ssh_key}})
    k_none = ensure("keys", "none", {"type": "none"})
    repo = ensure("repositories", "playbooks", {"git_url": "/playbooks", "git_type": "file", "git_branch": "", "ssh_key_id": k_none})
    inv_yaml = ("all:\n  hosts:\n" + "".join("    %s:\n" % h for h in HOSTS) +
                "  children:\n    docker:\n      hosts:\n" + "".join("        %s:\n" % h for h in DOCKER_HOSTS))
    inv = ensure("inventory", "lab", {"type": "static-yaml", "inventory": inv_yaml, "ssh_key_id": k_ssh})
    envid = ensure("environment", "lab-env", {"json": "{}", "env": json.dumps({"ANSIBLE_HOST_KEY_CHECKING": "False"})})

    common = {"app": "ansible", "repository_id": repo, "inventory_id": inv, "environment_id": envid,
              "allow_override_args_in_task": False, "arguments": "[]", "description": ""}

    # NOTE (measured, see SECURITY.md): a Task Runner task's "environment" becomes ansible
    # --extra-vars and Semaphore does NOT restrict its keys, survey_vars or not. The survey
    # below only drives the UI; the real validation is the assert in the playbooks.
    def enum(name, title, values):
        return {"name": name, "title": title, "type": "enum", "required": True,
                "values": [{"name": v, "value": v} for v in values]}
    def text(name, title):
        return {"name": name, "title": title, "type": "", "required": True}
    t_sys = ensure("templates", "system-update",
                   dict(common, playbook="system-update.yml", survey_vars=[enum("target_hosts", "Host", HOSTS)]))
    t_stk = ensure("templates", "stack-update",
                   dict(common, playbook="stack-update.yml",
                        survey_vars=[enum("target_hosts", "Docker host", DOCKER_HOSTS), enum("stack", "Stack", ["demo"]),
                                     text("tag", "Image tag (^[A-Za-z0-9._-]{1,128}$)")]))

    # ---- Integrations: how PatchSight starts tasks (no Task Runner token at all) ----
    # One HMAC integration per template. Its ONLY extract-values are the declared
    # variables, so a stolen secret can start that one template with those variables
    # and nothing else (probe-integrations.py). Semaphore quirk: single extract-values
    # cannot be deleted, so an integration with the wrong set is deleted and recreated.
    secret_ids = {}
    wanted = {"system-update": (t_sys, ["target_hosts"]),
              "stack-update": (t_stk, ["target_hosts", "stack", "tag"])}
    for tname, (tid, extract) in wanted.items():
        sec = read_secret("semaphore-hmac-" + tname)
        if not sec:
            sec = os.urandom(32).hex()
            write_secret("semaphore-hmac-" + tname, sec)
        kid = ensure("keys", "pw-hmac-" + tname,
                     {"type": "login_password", "login_password": {"login": "hmac", "password": sec}})
        iname = "pw-" + tname
        integ = by_name(admin.req("GET", P + "/integrations"), iname)
        if integ:
            vals = admin.req("GET", "%s/integrations/%d/values" % (P, integ["id"])) or []
            good = (sorted(v["name"] for v in vals) == sorted(extract) and integ["template_id"] == tid
                    and integ["auth_method"] == "hmac" and integ["auth_header"] == INTEG_HEADER
                    and integ["auth_secret_id"] == kid)
            if not good:
                admin.req("DELETE", "%s/integrations/%d" % (P, integ["id"]))
                integ = None
        if not integ:
            integ = admin.req("POST", P + "/integrations",
                              {"name": iname, "project_id": pid, "template_id": tid, "auth_method": "hmac",
                               "auth_header": INTEG_HEADER, "auth_secret_id": kid})
            for v in extract:
                admin.req("POST", "%s/integrations/%d/values" % (P, integ["id"]),
                          {"extractor_id": 0, "integration_id": integ["id"], "name": v, "variable": v,
                           "value_source": "body", "body_data_type": "json", "key": v})
            write_secret("semaphore-alias-" + tname, "")     # force a new alias below
            print("semaphore: integration %s created (extract-values: %s)" % (iname, ", ".join(extract)))
        alias = read_secret("semaphore-alias-" + tname)
        known = [a.get("alias") or a.get("url", "").rsplit("/", 1)[-1]
                 for a in (admin.req("GET", "%s/integrations/%d/aliases" % (P, integ["id"])) or [])]
        if not alias or alias not in known:
            a = admin.req("POST", "%s/integrations/%d/aliases" % (P, integ["id"]), {})
            write_secret("semaphore-alias-" + tname, a["url"].rsplit("/", 1)[-1])

    # ---- read-only status user (project role guest: can read tasks, cannot create any) ----
    users = admin.req("GET", "/users")
    su = next((x for x in users if x["username"] == "pw-status"), None)
    if not su:
        su = admin.req("POST", "/users", {"name": "PatchSight status", "username": "pw-status", "email": "pw-status@localhost",
                                          "password": os.urandom(24).hex(), "admin": False, "external": False, "alert": False})
    members = admin.req("GET", P + "/users")
    if not any(m["id"] == su["id"] for m in members):
        admin.req("POST", P + "/users", {"user_id": su["id"], "role": "guest"})
    else:
        admin.req("PUT", "%s/users/%d" % (P, su["id"]), {"user_id": su["id"], "role": "guest"})
    tok = read_secret("semaphore-status.token")
    ok = False
    if tok:
        try:
            Sem(tok).req("GET", P + "/tasks"); ok = True
        except Exception:
            ok = False
    if not ok:
        pw = os.urandom(24).hex()           # throwaway: only the API token is kept
        admin.req("POST", "/users/%d/password" % su["id"], {"password": pw})
        write_secret("semaphore-status.token", sem_token("pw-status", pw))
        print("semaphore: guest-role status token written to .secrets/semaphore-status.token")
    write_secret("semaphore-project.id", str(pid))
    print("semaphore: ok (project %d, templates system-update=%d stack-update=%d)" % (pid, t_sys, t_stk))


def gap_runner(action):
    """Throwaway Task Runner user + token, ONLY for verify.sh's GAP demonstration.
    'create' prints the token on stdout (the caller captures it); 'delete' removes the user."""
    e = env()
    admin = Sem(sem_token("admin", e["SEMAPHORE_ADMIN_PASSWORD"]))
    pid = int(read_secret("semaphore-project.id"))
    users = admin.req("GET", "/users")
    u = next((x for x in users if x["username"] == "gap-runner"), None)
    if action == "delete":
        if u:
            admin.req("DELETE", "/project/%d/users/%d" % (pid, u["id"]), ok=(200, 204, 404))
            admin.req("DELETE", "/users/%d" % u["id"])
        return
    pw = os.urandom(24).hex()
    if not u:
        u = admin.req("POST", "/users", {"name": "gap runner", "username": "gap-runner", "email": "gap-runner@localhost",
                                         "password": pw, "admin": False, "external": False, "alert": False})
    else:
        admin.req("POST", "/users/%d/password" % u["id"], {"password": pw})
    admin.req("POST", "/project/%d/users" % pid, {"user_id": u["id"], "role": "task_runner"}, ok=(200, 201, 204, 400, 409))
    print(sem_token("gap-runner", pw))


def admin_zabbix(e):
    z = Zabbix()
    z.token = z.call("user.login", {"username": "Admin", "password": e["ZBX_ADMIN_PASSWORD"]}, auth=False)
    return z


if __name__ == "__main__":
    e = env()
    if sys.argv[1:2] == ["gap-runner"]:
        gap_runner(sys.argv[2])
        sys.exit(0)
    if sys.argv[1:] == ["refresh"]:
        refresh(admin_zabbix(e))
        sys.exit(0)
    if sys.argv[1:] == ["tenants"]:        # only the tenant host groups and hosts, on a running lab
        z = admin_zabbix(e)
        g = z.call("hostgroup.get", {"filter": {"name": "patchsight-lab"}})
        tg = tenant_groups(z)
        for h, names in TENANT_HOSTS.items():
            if h in HOSTS:
                ex = z.call("host.get", {"filter": {"host": h}, "selectHostGroups": ["groupid", "name"]})[0]
                keep = [x for x in ex["hostgroups"] if x["name"] not in TENANT_GROUPS]
                z.call("host.update", {"hostid": ex["hostid"], "groups": [{"groupid": x["groupid"]} for x in keep] + [{"groupid": tg[n]} for n in names]})
        tenant_hosts(z, g[0]["groupid"], tg)
        ug = z.call("usergroup.get", {"filter": {"name": "patchsight-ro"}})
        z.call("usergroup.update", {"usrgrpid": ug[0]["usrgrpid"], "hostgroup_rights":
               [{"id": x, "permission": 2} for x in [g[0]["groupid"]] + list(tg.values())]})
        print("zabbix: tenant groups, hosts and read rights ok")
        sys.exit(0)
    z = zabbix(e)
    semaphore(e)
    time.sleep(5)          # let the agents settle (apt lists, stacks), then collect
    refresh(z)
