#!/usr/bin/env python3
"""Pushes synthetic dpkg lists of growing size through the real Zabbix path (agent -> server -> DB ->
history.get) and reports, per size, whether the value arrived complete (bytes, sha256, package count)
or what happened instead (item unsupported + error, silently cut). Stdlib only. Needs `make -C lab up`.

  python3 -I lab/scripts/large-values.py [--type active|passive] [--gz] [KiB ...]     (default sizes: 100 500 1024 4096)

With --gz the value is delivered the way the real agent does (`#pw-gz1 <base64 of gzip>`, N = plain KiB):
the hash compares the stored wire value, the package count is read from the decoded value.

For each size it temporarily puts a UserParameter `pwtest.big[N]` on pw-debian13 that prints a valid
`#pw-v1 dpkg` document of about N bytes, creates one item per size on that host, compares what
history.get returns with what the agent printed, then deletes the items, the script and the config and
restarts the agent. Nothing stays behind. --type passive only works while the agent still answers on 10050.
"""
import argparse, base64, gzip, hashlib, json, os, signal, subprocess, sys, time, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
LAB = os.path.dirname(HERE)
ZBX = os.environ.get("PW_ZBX_URL", "http://127.0.0.1:18180/api_jsonrpc.php")
HOST, CTR = "pw-debian13", "pwlab-pw-debian13-1"
GEN = "/tmp/pwtest-big.sh"
CONF = "/etc/zabbix/zabbix_agent2.d/zz-pwtest.conf"
GEN_SH = r"""#!/bin/sh
# synthetic dpkg list: header + whole lines until at least $1 bytes
# $2 = gz: print it as the real agent does (#pw-gz1 + base64 of the gzip), N is then the PLAIN size
gen() {
  printf '#pw-v1 dpkg\n'
  awk -v n="$1" 'BEGIN { b = 12; i = 0; while (b < n) { i++; l = sprintf("pwtest-pkg%07d\t1.0-%d\tamd64\tpwtest-pkg%07d\t1.0-%d\n", i, i, i, i); printf "%s", l; b += length(l) } }'
}
if [ "$2" = gz ]; then printf '#pw-gz1 %s\n' "$(gen "$1" | gzip -n -9 | base64 -w0)"; else gen "$1"; fi
"""


def call(tok, method, params):
    req = urllib.request.Request(ZBX, json.dumps({"jsonrpc": "2.0", "method": method, "params": params, "id": 1}).encode(),
                                 {"Content-Type": "application/json", **({"Authorization": "Bearer " + tok} if tok else {})})
    with urllib.request.urlopen(req, timeout=300) as r:
        d = json.load(r)
    if "error" in d:
        raise RuntimeError("%s: %s" % (method, d["error"].get("data") or d["error"]))
    return d["result"]


def dec(b):
    """Plain bytes of a stored value; a #pw-gz1 value that does not decode counts as empty (so it shows as DIFFERENT)."""
    if b.startswith(b"#pw-gz1 "):
        try:
            return gzip.decompress(base64.b64decode(b[8:].strip(), validate=True))
        except Exception:
            return b""
    return b


def dock(*a, inp=None):
    return subprocess.run(["docker", "exec", "-i", CTR, *a], input=inp, capture_output=True, check=True).stdout


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--type", choices=["active", "passive"], default="active")
    ap.add_argument("--gz", action="store_true", help="deliver the list gzip+base64 encoded (#pw-gz1)")
    ap.add_argument("kib", nargs="*", type=int, default=[100, 500, 1024, 4096])
    a = ap.parse_args()
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))      # still run the cleanup
    env = dict(l.rstrip("\n").split("=", 1) for l in open(os.path.join(LAB, ".secrets", "lab.env")) if "=" in l)
    tok = call(None, "user.login", {"username": "Admin", "password": env["ZBX_ADMIN_PASSWORD"]})
    hostid = call(tok, "host.get", {"filter": {"host": [HOST]}, "output": ["hostid"]})[0]["hostid"]
    stale = [i["itemid"] for i in call(tok, "item.get", {"hostids": hostid, "search": {"key_": "pwtest.big"}, "output": ["itemid"]})]
    if stale:
        call(tok, "item.delete", stale)         # left over from an interrupted run
    itype = 7 if a.type == "active" else 0
    ifid = "0" if itype == 7 else call(tok, "hostinterface.get", {"hostids": hostid})[0]["interfaceid"]
    sizes = [k * 1024 for k in a.kib]
    ids = []
    try:
        dock("sh", "-c", "cat > %s && chmod 755 %s && printf 'UserParameter=pwtest.big[*],%s $1 $2\\n' > %s" % (GEN, GEN, GEN, CONF), inp=GEN_SH.encode())
        dock("systemctl", "restart", "zabbix-agent2")
        sent = {}
        for n in sizes:
            out = dock("sh", "-c", "%s %d %s" % (GEN, n, "gz" if a.gz else "")).rstrip(b"\n")      # the agent strips the trailing newline
            sent[n] = (len(out), hashlib.sha256(out).hexdigest(), dec(out).count(b"\n"))
            ids.append(call(tok, "item.create", {"hostid": hostid, "name": "pwtest big %d" % n, "key_": "pwtest.big[%d%s]" % (n, ",gz" if a.gz else ""),
                                                 "type": itype, "value_type": 4, "delay": "1m", "history": "1d", "trends": "0", "timeout": "30s",
                                                 "interfaceid": ifid})["itemids"][0])
        print("mode=%s  (agent printed: bytes / packages / sha256)" % a.type)
        print("%-9s %-10s %-9s %-9s %s" % ("target", "sent B", "got B", "pkgs", "result"))
        deadline = time.time() + 240
        pending = dict(zip(sizes, ids))
        res = {}
        while pending and time.time() < deadline:
            if itype == 0:
                call(tok, "task.create", [{"type": 6, "request": {"itemid": i}} for i in pending.values()])
            time.sleep(10)
            for n, i in list(pending.items()):
                it = call(tok, "item.get", {"itemids": i, "output": ["state", "error"]})[0]
                h = call(tok, "history.get", {"history": 4, "itemids": i, "sortfield": "clock", "sortorder": "DESC", "limit": 1, "output": ["value"]})
                if h:
                    v = h[0]["value"].encode()
                    res[n] = (len(v), hashlib.sha256(v).hexdigest(), dec(v).count(b"\n"), "", dec(v).rsplit(b"\n", 1)[-1].decode())
                    del pending[n]
                elif it["state"] == "1":
                    res[n] = (0, "", 0, "UNSUPPORTED: " + it["error"][:200], "")
                    del pending[n]
        for n in sizes:
            s = sent[n]
            g = res.get(n, (0, "", 0, "NO VALUE and not unsupported after 240 s", ""))
            if g[3]:
                verdict = g[3]
            elif g[1] == s[1]:
                verdict = "complete (hash equal)"
            else:
                verdict = "DIFFERENT: %d of %d bytes, %d of %d packages, last line %r (%s)" % (
                    g[0], s[0], g[2], s[2], g[4], "still 5 fields, parses" if g[4].count("\t") == 4 else "cut, wrong field count")
            print("%-9s %-10d %-9d %-9d %s" % ("%dKiB" % (n // 1024), s[0], g[0], g[2], verdict))
    finally:
        if ids:
            call(tok, "item.delete", ids)
        dock("sh", "-c", "rm -f %s %s; systemctl restart zabbix-agent2" % (GEN, CONF))
        print("cleanup: items deleted, test script/config removed, agent restarted")


if __name__ == "__main__":
    sys.exit(main())
