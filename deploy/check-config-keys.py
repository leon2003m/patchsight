#!/usr/bin/env python3
"""Check that every PatchSight config key named in docs/RUNBOOK.md and deploy/ exists in
internal/config/*.go, and that every PW_* variable is declared in deploy/.env.example.

    python3 -I deploy/check-config-keys.py          # exit 0 = all names are real, 1 = at least one is not
    python3 -I deploy/check-config-keys.py FILE...  # also check generated files: *.toml = config keys,
                                                    # anything else (.env) = PW_* names against deploy/.env.example

What it reads (stdlib only, nothing is executed or contacted):
  * valid key paths: the `toml:"..."` struct tags of internal/config/*.go (not the tests), resolved from `Config`
    (a map such as semaphore.templates.<name> accepts any name);
  * deploy/patchsight.toml.template: parsed as TOML, every key (also nested) must be valid;
  * docs/RUNBOOK.md: every fenced ```toml block is parsed the same way; in addition every inline
    `code span` of the form <section>.<key> whose <section> is a config table must be a valid path.
Not checked: values (the binary does that, see the runbook), keys in prose that are not in a toml
block or a <section>.<key> code span.
"""
import os, re, sys, tomllib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FILE_NAMES = {"trivy.db", "history.get"}      # names in prose that look like <section>.<key> (trivy, history are config tables)
read = lambda p: open(os.path.join(ROOT, p), encoding="utf-8").read()


def parse_structs(src):
    """-> {type: {key: ('leaf'|'map:T'|'T'|{nested})}} from the toml struct tags."""
    types, stack = {}, []          # stack of (name, fields) for the struct being read
    for line in src.splitlines():
        m = re.match(r"^type (\w+) struct \{", line)
        if m and not stack:
            stack.append((m.group(1), {})); continue
        if not stack:
            continue
        if re.match(r"^\s*\w+\s+struct \{\s*$", line):          # anonymous nested struct
            stack.append((None, {})); continue
        m = re.match(r"^\s*\}\s*(`toml:\"(\w+)\"`)?\s*$", line)
        if m:
            name, fields = stack.pop()
            if name:
                types[name] = fields
            elif stack:
                stack[-1][1][m.group(2)] = fields
            continue
        m = re.match(r"^\s*\w+\s+(\S+)\s+`toml:\"(\w+)\"`", line)
        if m:
            t, key = m.groups()
            if t.startswith("map[string]"):
                stack[-1][1][key] = "map:" + t[len("map[string]"):]
            else:
                bare = t[2:] if t.startswith("[]") else t     # a list of tables ([[tenant]]) has the keys of its element type
                stack[-1][1][key] = bare if bare in ("Zabbix", "Semaphore", "Trivy", "Images", "LLM", "Notify", "Template", "Diagnostics", "Tenant", "Chatbot", "Crypto", "CryptoRule", "History", "Exploit", "Vendor", "Firmware", "Sandboxed", "Arch") else "leaf"
    return types


def valid_paths(types):
    out = set()
    def walk(fields, prefix):
        for k, v in fields.items():
            p = prefix + [k]
            out.add(".".join(p))
            if isinstance(v, dict):
                walk(v, p)
            elif v.startswith("map:"):
                if v[4:] in types:                       # map of structs; a map of scalars (map[string]string) has no sub-keys
                    walk(types[v[4:]], p + ["*"])
            elif v in types:
                walk(types[v], p)
    walk(types["Config"], [])
    return out


def is_valid(path, valid):
    parts = path.split(".")
    return any(len(c) == len(parts) and all(a == b or b == "*" for a, b in zip(parts, c))
               for c in (v.split(".") for v in valid))


def flatten(d, prefix=()):
    for k, v in d.items():
        yield ".".join(prefix + (k,))
        if isinstance(v, dict):
            yield from flatten(v, prefix + (k,))
        elif isinstance(v, list):                      # array of tables
            for e in v:
                if isinstance(e, dict):
                    yield from flatten(e, prefix + (k,))


def main():
    cfgdir = os.path.join(ROOT, "internal", "config")      # types may live in any non-test file (history.go, firmware.go)
    cfgsrc = "\n".join(read("internal/config/" + n) for n in sorted(os.listdir(cfgdir)) if n.endswith(".go") and not n.endswith("_test.go"))
    valid = valid_paths(parse_structs(cfgsrc))
    sections = {p.split(".")[0] for p in valid if "." in p}      # config tables: zabbix, semaphore, ...
    bad, seen = [], 0

    def check(where, path):
        nonlocal seen
        seen += 1
        if not is_valid(path, valid):
            bad.append("%s: %s" % (where, path))

    for k in flatten(tomllib.loads(read("deploy/patchsight.toml.template"))):
        check("deploy/patchsight.toml.template", k)

    env = set(re.findall(r"^([A-Z_]+)=", read("deploy/.env.example"), re.M))
    for f in sys.argv[1:]:                                       # generated files, e.g. made by deploy/init.sh
        txt = open(f, encoding="utf-8").read()
        if f.endswith(".toml"):
            try:
                for k in flatten(tomllib.loads(txt)):
                    check(f, k)
            except tomllib.TOMLDecodeError as e:
                bad.append("%s: does not parse: %s" % (f, e))
        else:
            for v in sorted(set(re.findall(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=", txt, re.M))):
                if v.startswith("PW_") and v not in env:
                    bad.append("%s: %s is not in deploy/.env.example" % (f, v))

    rb = read("docs/RUNBOOK.md")
    for i, blk in enumerate(re.findall(r"```toml\n(.*?)```", rb, re.S), 1):
        try:
            data = tomllib.loads(blk)
        except tomllib.TOMLDecodeError as e:
            bad.append("docs/RUNBOOK.md: toml block %d does not parse: %s" % (i, e)); continue
        for k in flatten(data):
            check("docs/RUNBOOK.md toml block %d" % i, k)
    for span in sorted(set(re.findall(r"`([a-z_]+(?:\.[a-z_<>]+)+)`", rb))):
        if span in FILE_NAMES:
            continue
        if span.split(".")[0] in sections:
            check("docs/RUNBOOK.md inline", re.sub(r"<[a-z_]+>", "*", span))

    # environment variables of deploy/: compose and the runbook may only use names from .env.example
    for f in ("deploy/compose.yaml", "deploy/compose.notify.yaml", "deploy/traefik-dynamic.yaml", "docs/RUNBOOK.md"):
        for v in set(re.findall(r"\bPW_[A-Z_]+\b", read(f))):
            if v not in env:
                bad.append("%s: %s is not in deploy/.env.example" % (f, v))

    print("config.go paths known: %d; names checked: %d; env vars declared: %d" % (len(valid), seen, len(env)))
    for b in bad:
        print("BAD", b)
    print("RESULT:", "FAIL (%d)" % len(bad) if bad else "OK")
    return 1 if bad else 0


sys.exit(main())
