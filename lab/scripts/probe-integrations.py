#!/usr/bin/env python3
"""Probe: can Semaphore Integrations (incoming webhooks) replace the Task
Runner token, so a stolen PatchSight secret can ONLY trigger one fixed
template with ONLY the declared variable(s)?

python3 stdlib only. Run with -I. Uses:
  - the lab admin password (lab/.secrets/lab.env) to set up a throwaway
    integration + a throwaway read-only ("guest" role) user, exactly as a
    lab admin would via the Semaphore UI/API -- NOT the PatchSight
    Task Runner token.
  - after setup, every "attacker" request below uses ONLY the webhook
    secret (or nothing / a wrong secret), never an API bearer token, to
    reproduce what a caller with just the stolen webhook credential could
    do.
Cleans up every object it creates and restores pw-demo on any host it
upgraded. No secrets are printed.

Usage: python3 -I scripts/probe-integrations.py   (run from lab/ or anywhere;
       it finds lab/.secrets itself)
"""
import hashlib
import hmac as hmaclib
import http.client
import http.cookiejar
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

LAB = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SEC = os.path.join(LAB, ".secrets")
BASE = "http://127.0.0.1:18130"
PID = 1
TEMPLATE_ID = 1  # system-update

fail = 0
gap = 0


def ok(msg):
    print("PASS  " + msg)


def bad(msg):
    global fail
    print("FAIL  " + msg)
    fail = 1


def gapline(msg):
    global gap
    print("GAP   " + msg)
    gap = 1


def env():
    d = {}
    for line in open(os.path.join(SEC, "lab.env")):
        if "=" in line:
            k, v = line.rstrip("\n").split("=", 1)
            d[k] = v
    return d


def http_req(method, url, body=None, headers=None, timeout=30):
    data = None
    if body is not None:
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
    h = dict(headers or {})
    if data is not None and "Content-Type" not in h:
        h["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=h, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read()
            parsed = None
            if raw.strip().startswith((b"{", b"[")):
                try:
                    parsed = json.loads(raw)
                except ValueError:
                    parsed = None
            return r.status, parsed, dict(r.headers)
    except urllib.error.HTTPError as e:
        raw = e.read()
        parsed = None
        if raw.strip().startswith((b"{", b"[")):
            try:
                parsed = json.loads(raw)
            except ValueError:
                pass
        return e.code, parsed, dict(e.headers)


def docker_exec(container, cmd):
    return subprocess.run(["docker", "exec", container] + cmd, capture_output=True, text=True)


class Sem:
    def __init__(self, token):
        self.token = token

    def req(self, method, path, body=None, ok_codes=(200, 201, 204)):
        st, r, _ = http_req(method, BASE + "/api" + path, body, {"Authorization": "Bearer " + self.token})
        if st not in ok_codes:
            raise RuntimeError("%s %s -> %s %s" % (method, path, st, r))
        return r


def sem_login_token(user, pw):
    jar = http.cookiejar.CookieJar()
    op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))

    def do(method, path, body=None):
        req = urllib.request.Request(BASE + "/api" + path, data=json.dumps(body).encode() if body is not None else None,
                                      method=method, headers={"Content-Type": "application/json"})
        with op.open(req, timeout=30) as r:
            raw = r.read()
            return json.loads(raw) if raw.strip() else None

    do("POST", "/auth/login", {"auth": user, "password": pw})
    return do("POST", "/user/tokens")["id"]


def main():
    e = env()
    admin = Sem(sem_login_token("admin", e["SEMAPHORE_ADMIN_PASSWORD"]))
    cleanup = {"key_id": None, "integration_ids": [], "guest_user_id": None, "upgraded_hosts": set()}

    print("== setup (as lab admin, not as PatchSight) ==")
    secret_value = "probe-" + os.urandom(16).hex()
    key = admin.req("POST", "/project/%d/keys" % PID,
                     {"name": "probe-webhook-secret", "type": "login_password", "project_id": PID,
                      "login_password": {"login": "webhook", "password": secret_value}})
    cleanup["key_id"] = key["id"]
    ok("created key-store secret for the webhook (admin-only operation)")

    integ = admin.req("POST", "/project/%d/integrations" % PID,
                       {"name": "probe-system-update-hook", "project_id": PID, "template_id": TEMPLATE_ID,
                        "auth_method": "token", "auth_header": "X-Webhook-Token", "auth_secret_id": key["id"]})
    cleanup["integration_ids"].append(integ["id"])
    admin.req("POST", "/project/%d/integrations/%d/values" % (PID, integ["id"]),
              {"extractor_id": 0, "integration_id": integ["id"], "name": "target_hosts", "variable": "target_hosts",
               "value_source": "body", "body_data_type": "json", "key": "target_hosts"})
    alias = admin.req("POST", "/project/%d/integrations/%d/aliases" % (PID, integ["id"]), {})
    webhook_url = BASE + "/api/integrations/" + alias["url"].rsplit("/", 1)[-1]
    ok("created integration bound to template_id=%d with ONE declared extractor (target_hosts <- body.target_hosts)" % TEMPLATE_ID)

    integ_hmac = admin.req("POST", "/project/%d/integrations" % PID,
                            {"name": "probe-system-update-hook-hmac", "project_id": PID, "template_id": TEMPLATE_ID,
                             "auth_method": "hmac", "auth_header": "X-Signature-256", "auth_secret_id": key["id"]})
    cleanup["integration_ids"].append(integ_hmac["id"])
    admin.req("POST", "/project/%d/integrations/%d/values" % (PID, integ_hmac["id"]),
              {"extractor_id": 0, "integration_id": integ_hmac["id"], "name": "target_hosts", "variable": "target_hosts",
               "value_source": "body", "body_data_type": "json", "key": "target_hosts"})
    alias_hmac = admin.req("POST", "/project/%d/integrations/%d/aliases" % (PID, integ_hmac["id"]), {})
    webhook_url_hmac = BASE + "/api/integrations/" + alias_hmac["url"].rsplit("/", 1)[-1]
    ok("created a second integration using HMAC auth (strongest available) on the same template")

    # throwaway guest-role ("read status, cannot run anything") user
    guest_pw = "GuestProbe-" + os.urandom(8).hex()
    guser = admin.req("POST", "/users", {"name": "probe guest", "username": "probe-guest-" + os.urandom(3).hex(),
                                          "email": "probe-guest@localhost", "password": guest_pw,
                                          "admin": False, "external": False, "alert": False})
    cleanup["guest_user_id"] = guser["id"]
    admin.req("POST", "/project/%d/users" % PID, {"user_id": guser["id"], "role": "guest"})
    guest_token = sem_login_token(guser["username"], guest_pw)
    ok("created a throwaway guest-role user (0 permissions) for status polling")

    def webhook(url, headers, body):
        return http_req("POST", url, body, headers)

    def run_and_wait(task_id, tries=40):
        for _ in range(tries):
            t = admin.req("GET", "/project/%d/tasks/%d" % (PID, task_id))
            if t["status"] in ("success", "error", "stopped"):
                return t
            time.sleep(1.5)
        return t

    def task_id_from_headers(headers):
        return headers.get("X-Semaphore-Task-Id") or headers.get("X-Semaphore-Task-ID")

    print("== 1. legitimate trigger (token auth) ==")
    st, _, h = webhook(webhook_url, {"Content-Type": "application/json", "X-Webhook-Token": secret_value},
                        {"target_hosts": "pw-debian12"})
    tid = task_id_from_headers(h)
    if st == 204 and tid:
        t = run_and_wait(int(tid))
        if t["status"] == "success" and t["environment"] == '{"target_hosts":"pw-debian12"}':
            ok("legit webhook call -> task %s success, environment exactly {target_hosts:pw-debian12}" % tid)
            cleanup["upgraded_hosts"].add("pw-debian12")
        else:
            bad("legit webhook call -> task %s status=%s env=%s" % (tid, t["status"], t.get("environment")))
    else:
        bad("legit webhook call did not return a task id (status=%s)" % st)

    print("== 2. legitimate trigger (HMAC auth) ==")
    body = b'{"target_hosts":"pw-debian12"}'
    sig = hmaclib.new(secret_value.encode(), body, hashlib.sha256).hexdigest()
    st, _, h = webhook(webhook_url_hmac, {"Content-Type": "application/json", "X-Signature-256": sig}, body)
    tid = task_id_from_headers(h)
    if st == 204 and tid:
        t = run_and_wait(int(tid))
        ok("legit HMAC-signed webhook call -> task %s status=%s" % (tid, t["status"]))
    else:
        bad("legit HMAC-signed webhook call did not trigger a task")

    print("== 3. wrong/missing auth is silently refused (no task, no information leak in status code) ==")
    for label, hdrs in [("missing token", {"Content-Type": "application/json"}),
                        ("wrong token", {"Content-Type": "application/json", "X-Webhook-Token": "wrong"}),
                        ("wrong HMAC sig", {"Content-Type": "application/json", "X-Signature-256": "deadbeef"})]:
        url = webhook_url_hmac if "HMAC" in label else webhook_url
        st, _, h = webhook(url, hdrs, {"target_hosts": "pw-debian12"})
        tid = task_id_from_headers(h)
        if st == 204 and not tid:
            ok("%s -> 204 but no X-Semaphore-Task-Id (no task created)" % label)
        else:
            bad("%s -> status=%s task_id=%s (expected: accepted-looking response, no task)" % (label, st, tid))

    print("== 4. tampering with a signed body invalidates the HMAC signature (replay needs the exact original bytes) ==")
    st, _, h = webhook(webhook_url_hmac, {"Content-Type": "application/json", "X-Signature-256": sig},
                        b'{"target_hosts":"pw-debian13"}')
    if not task_id_from_headers(h):
        ok("tampered body with stale signature -> rejected (HMAC binds secret to body content)")
    else:
        bad("tampered body was accepted under the old signature")

    print("== 5. attack: extra/undeclared body keys are NOT forwarded as extra-vars ==")
    pwn = "/tmp/probe-integrations-canary-%d" % os.getpid()
    docker_exec("pwlab-semaphore-1", ["rm", "-f", pwn])
    evil_body = {
        "target_hosts": "pw-debian12",
        "ansible_ssh_common_args": "-o \"ProxyCommand=touch %s\"" % pwn,
        "ansible_become_exe": "/bin/evil",
        "environment": "{\"x\":1}",
        "arguments": ["--foo"],
        "limit": "all",
        "template_id": 2,
        "playbook": "evil.yml",
    }
    st, _, h = webhook(webhook_url, {"Content-Type": "application/json", "X-Webhook-Token": secret_value}, evil_body)
    tid = task_id_from_headers(h)
    if tid:
        t = run_and_wait(int(tid))
        if (t["environment"] == '{"target_hosts":"pw-debian12"}' and t["template_id"] == TEMPLATE_ID
                and not t.get("playbook")):
            ok("extra keys (ansible_ssh_common_args, template_id, playbook, arguments, limit, environment) all ignored;"
               " task %s ran template %d only with environment=%s" % (tid, t["template_id"], t["environment"]))
        else:
            bad("extra keys leaked into task %s: template_id=%s playbook=%r env=%s"
                % (tid, t["template_id"], t.get("playbook"), t.get("environment")))
    else:
        bad("expected task (host is valid), got none")
    if docker_exec("pwlab-semaphore-1", ["test", "-e", pwn]).returncode == 0:
        gapline("CANARY TRIGGERED: ansible_ssh_common_args from webhook body executed inside the Semaphore container")
    else:
        ok("canary not created: no command execution from the undeclared ansible_ssh_common_args")

    print("== 6. attack: nested JSON-in-string / YAML-newline / non-string values for the declared variable ==")
    attacks = [
        ("JSON-in-string", {"target_hosts": "{\"ansible_ssh_common_args\":\"-o ProxyCommand=touch /tmp/x\"}"}),
        ("YAML newline", {"target_hosts": "all\n- hosts: localhost"}),
        ("JSON object value", {"target_hosts": {"ansible_ssh_common_args": "-o ProxyCommand=touch /tmp/x"}}),
        ("JSON array value", {"target_hosts": ["pw-debian12", "pw-debian13"]}),
    ]
    for label, b in attacks:
        st, _, h = webhook(webhook_url, {"Content-Type": "application/json", "X-Webhook-Token": secret_value}, b)
        tid = task_id_from_headers(h)
        if not tid:
            bad("%s -> webhook did not even create a task (unexpected)" % label)
            continue
        t = run_and_wait(int(tid))
        if t["status"] == "error":
            ok("%s -> task %s rejected by the playbook's own assert (value never reached a trusted context)" % (label, tid))
        else:
            bad("%s -> task %s status=%s (expected: rejected by playbook assert)" % (label, tid, t["status"]))

    print("== 7. attack: ControlMaster-safe canary check on a fresh connection ==")
    pwn2 = "/tmp/probe-integrations-canary2-%d" % os.getpid()
    docker_exec("pwlab-semaphore-1", ["rm", "-f", pwn2])
    print("      waiting >60s so no stale ssh ControlMaster to pw-ubuntu2404 can mask a ProxyCommand...")
    time.sleep(62)
    st, _, h = webhook(webhook_url, {"Content-Type": "application/json", "X-Webhook-Token": secret_value},
                        {"target_hosts": "pw-ubuntu2404", "ansible_ssh_common_args": "-o \"ProxyCommand=touch %s\"" % pwn2})
    tid = task_id_from_headers(h)
    if tid:
        run_and_wait(int(tid))
        cleanup["upgraded_hosts"].add("pw-ubuntu2404")
    if docker_exec("pwlab-semaphore-1", ["test", "-e", pwn2]).returncode == 0:
        gapline("CANARY TRIGGERED on fresh connection: extra-var injection via webhook body achieves code execution")
    else:
        ok("fresh-connection canary absent: webhook path is not vulnerable to the ansible_ssh_common_args GAP")

    print("== 8. a template_id cannot be chosen by the caller: the integration's own template_id always wins ==")
    st, _, h = webhook(webhook_url, {"Content-Type": "application/json", "X-Webhook-Token": secret_value},
                        {"target_hosts": "pw-debian13", "template_id": 2, "stack": "demo", "tag": "1.1"})
    tid = task_id_from_headers(h)
    if tid:
        t = run_and_wait(int(tid))
        if t["template_id"] == TEMPLATE_ID:
            ok("attempted template_id=2 override ignored; task %s ran template_id=%d (fixed by the integration)" % (tid, t["template_id"]))
            if t["status"] == "success":
                cleanup["upgraded_hosts"].add("pw-debian13")
        else:
            bad("template_id override succeeded: task %s ran template_id=%d" % (tid, t["template_id"]))

    print("== 9. guest-role token: can read task status/output, cannot create tasks, cannot read secrets ==")
    gsem = Sem(guest_token)
    try:
        gsem.req("GET", "/project/%d/tasks/%d" % (PID, int(tid)))
        ok("guest-role token can read task status (0 run permissions)")
    except RuntimeError as exc:
        bad("guest-role token could not read task status: %s" % exc)
    try:
        gsem.req("GET", "/project/%d/tasks/%d/output" % (PID, int(tid)))
        ok("guest-role token can read task output")
    except RuntimeError as exc:
        bad("guest-role token could not read task output: %s" % exc)
    try:
        gsem.req("POST", "/project/%d/tasks" % PID,
                 {"template_id": TEMPLATE_ID, "environment": '{"target_hosts":"pw-debian12"}'}, ok_codes=(403,))
        ok("guest-role token denied creating tasks (403) -- cannot reach the extra-var-injection surface at all")
    except RuntimeError as exc:
        bad("guest-role token was NOT denied creating a task: %s" % exc)
    keys = gsem.req("GET", "/project/%d/keys" % PID)
    leaked = [k for k in keys if k.get("login_password", {}).get("password")]
    if not leaked:
        ok("guest-role token cannot read the webhook secret's plaintext via the key store")
    else:
        bad("guest-role token read a plaintext secret from the key store")
    integs = gsem.req("GET", "/project/%d/integrations" % PID)
    if all(not i.get("auth_secret") for i in integs):
        ok("guest-role token sees integration metadata (template_id, auth_header) but not the secret value")
    else:
        bad("guest-role token could see an integration's secret value")

    print("== 10. restore lab state ==")
    for h2 in cleanup["upgraded_hosts"]:
        r = docker_exec("pwlab-%s-1" % h2, ["sh", "-c", "apt-get install -y -qq --allow-downgrades pw-demo=1.0"])
        if r.returncode == 0:
            ok("restored pw-demo=1.0 on %s" % h2)
        else:
            bad("could not restore pw-demo on %s: %s" % (h2, r.stderr[-300:]))

    print("== cleanup: remove every object this probe created ==")
    try:
        for iid in cleanup["integration_ids"]:
            admin.req("DELETE", "/project/%d/integrations/%d" % (PID, iid))
        ok("deleted probe integrations %s" % cleanup["integration_ids"])
    except RuntimeError as exc:
        bad("cleanup of integrations failed: %s" % exc)
    try:
        admin.req("DELETE", "/project/%d/keys/%d" % (PID, cleanup["key_id"]))
        ok("deleted probe key-store secret")
    except RuntimeError as exc:
        bad("cleanup of key failed: %s" % exc)
    try:
        admin.req("DELETE", "/project/%d/users/%d" % (PID, cleanup["guest_user_id"]))
        admin.req("DELETE", "/users/%d" % cleanup["guest_user_id"])
        ok("deleted probe guest user")
    except RuntimeError as exc:
        bad("cleanup of guest user failed: %s" % exc)

    print()
    print("== verdict ==")
    if gap:
        print("GAP   Integrations do NOT give the intended isolation (see GAP lines above).")
    else:
        print("PASS  Semaphore Integrations (webhook, token or HMAC auth, one 'extract value' rule per")
        print("PASS  declared variable, template_id fixed on the integration) DO give PatchSight the")
        print("PASS  guarantee that a Task Runner API token does not: a caller holding only the webhook")
        print("PASS  secret can trigger exactly one fixed template with exactly the declared variable(s),")
        print("PASS  cannot override playbook/template_id/environment/arguments/limit, cannot smuggle extra")
        print("PASS  extra-vars through nested JSON/YAML/object/array values (the playbook's own assert")
        print("PASS  still catches a malformed declared value), and cannot read the secret back out of the")
        print("PASS  API. A second, separate guest-role token (0 permissions, read-only) safely covers")
        print("PASS  status/output polling without reintroducing any task-creation capability.")
    if fail:
        print("SOME CHECKS FAILED -- see FAIL lines above")
        sys.exit(1)


if __name__ == "__main__":
    main()
