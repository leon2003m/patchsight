#!/usr/bin/env python3
"""Policy gate for the Ansible playbooks (stdlib only; run as `python3 -I policy.py`).

The playbooks run as root on every server, so this rejects dangerous patterns that style
linters do not treat as errors:
  - shell / raw modules
  - command without argv (cmd: or free-form string)
  - image references ending in :latest
  - ignore_errors: true
  - extra-vars (EXTRA_VARS below) used by a play without a matching `assert` among its first
    tasks (or pre_tasks) that mentions the variable

Usage:
  policy.py FILE_OR_DIR...        check files; exit 1 on findings
  policy.py --selftest DIR        every *.yml in DIR must be REJECTED; exit 1 if one is accepted

Needs no YAML library: the playbooks use a small YAML subset, parsed by a minimal indentation
parser below. Anything it cannot parse is reported as a finding (fail closed).
"""
import hashlib
import re
import sys
from pathlib import Path

EXTRA_VARS = ("target_hosts", "stack", "tag", "security_only", "force_reboot", "reboot_timeout",
              "test_skip_reboot", "remove_packages", "reboot_after")
ASSERT_WINDOW = 2  # assert must be among the first N tasks of the play
SHELL_MODS = {"shell", "raw", "ansible.builtin.shell", "ansible.builtin.raw",
              "ansible.legacy.shell", "ansible.legacy.raw"}
COMMAND_MODS = {"command", "ansible.builtin.command", "ansible.legacy.command"}
# Windows modules that run free-form commands or scripts. The module base name is matched, so every
# namespace (ansible.windows., community.windows., ansible.legacy., none) is covered.
WIN_EXEC_MODS = {"win_shell", "win_command", "win_powershell", "win_psexec"}
# The ONLY allowed use of win_powershell: a fixed literal script, pinned by sha256 of the parsed script
# text, in one named task file, with no argument other than `script`. To change the script a reviewer
# must change this pin. Everything else with these modules is a finding.
PINNED_POWERSHELL = {
    "896efe6588422949038e1b683f4f5dfbbdd7d2eda5ca9a45619559621d178c43": "tasks/windows/package-list.yml",
}
ASSERT_MODS = {"assert", "ansible.builtin.assert"}
TASK_LISTS = ("pre_tasks", "tasks", "post_tasks", "block", "rescue", "always", "handlers")


class ParseError(Exception):
    pass


# ---------------- minimal YAML subset parser ----------------
def _strip_comment(s):
    out, q = [], None
    for i, ch in enumerate(s):
        if q:
            if ch == q:
                q = None
        elif ch in "\"'":
            q = ch
        elif ch == "#" and (i == 0 or s[i - 1] in " \t"):
            break
        out.append(ch)
    return "".join(out).rstrip()


def _scalar(s):
    s = s.strip()
    if s.startswith("!unsafe "):
        s = s[8:].strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in "\"'":
        return s[1:-1]
    if s[:1] == "[" and s[-1:] == "]":
        return _flow_list(s)
    if s in ("true", "True", "yes", "Yes", "on", "On"):
        return True
    if s in ("false", "False", "no", "No", "off", "Off"):
        return False
    return s


def _flow_list(s):
    inner = s[1:-1]
    items, cur, q, depth = [], [], None, 0
    for ch in inner:
        if q:
            cur.append(ch)
            if ch == q:
                q = None
        elif ch in "\"'":
            q = ch
            cur.append(ch)
        elif ch in "[{":
            depth += 1
            cur.append(ch)
        elif ch in "]}":
            depth -= 1
            cur.append(ch)
        elif ch == "," and depth == 0:
            items.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    if "".join(cur).strip():
        items.append("".join(cur))
    return [_scalar(i) for i in items]


def parse(text):
    lines = []
    for raw in text.splitlines():
        if raw.strip() in ("", "---") or raw.lstrip().startswith("#"):
            continue
        s = _strip_comment(raw)
        if not s.strip():
            continue
        lines.append((len(s) - len(s.lstrip(" ")), s.strip()))
    pos = [0]

    def block_scalar(parent_indent):
        parts = []
        while pos[0] < len(lines) and lines[pos[0]][0] > parent_indent:
            parts.append(lines[pos[0]][1])
            pos[0] += 1
        return " ".join(parts)

    def value(rest, indent):
        if rest in (">", ">-", "|", "|-", ">+", "|+"):
            return block_scalar(indent)
        if rest == "":
            if pos[0] < len(lines) and lines[pos[0]][0] > indent:
                return node(lines[pos[0]][0])
            if pos[0] < len(lines) and lines[pos[0]][0] == indent and lines[pos[0]][1].startswith("- "):
                return node(indent)
            return None
        if rest[:1] == "[" and "]" not in rest:
            raise ParseError("multi-line flow sequence not supported: " + rest[:40])
        return _scalar(rest)

    def kv(text):
        m = re.match(r"""^("[^"]*"|'[^']*'|[^\s:'"][^:]*?)\s*:(?:\s+(.*))?$""", text)
        if not m:
            return None
        return m.group(1).strip("\"'"), (m.group(2) or "").strip()

    def node(indent):
        if lines[pos[0]][1].startswith("- ") or lines[pos[0]][1] == "-":
            seq = []
            while pos[0] < len(lines) and lines[pos[0]][0] == indent and \
                    (lines[pos[0]][1].startswith("- ") or lines[pos[0]][1] == "-"):
                body = lines[pos[0]][1][2:].strip()
                if body and kv(body) and not body.startswith(("[", "{", "\"", "'")):
                    # mapping item: treat the text after "- " as a line at indent+2
                    lines[pos[0]] = (indent + 2, body)
                    seq.append(node(indent + 2))
                else:
                    pos[0] += 1
                    if body == "":
                        seq.append(node(lines[pos[0]][0]) if pos[0] < len(lines) and lines[pos[0]][0] > indent else None)
                    else:
                        seq.append(_scalar(body))
            return seq
        d = {}
        while pos[0] < len(lines) and lines[pos[0]][0] == indent:
            text = lines[pos[0]][1]
            if text.startswith("- "):
                break
            p = kv(text)
            if not p:
                raise ParseError("cannot parse line: " + text[:60])
            key, rest = p
            pos[0] += 1
            d[key] = value(rest, indent)
        if pos[0] < len(lines) and lines[pos[0]][0] > indent:
            raise ParseError("unexpected indentation near: " + lines[pos[0]][1][:60])
        return d

    if not lines:
        return []
    result = node(lines[0][0])
    if pos[0] != len(lines):
        raise ParseError("trailing content: " + lines[pos[0]][1][:60])
    return result


# ---------------- checks ----------------
def walk_tasks(tasks, path):
    """Yield (task dict, location) for every task, descending into blocks."""
    for i, t in enumerate(tasks or []):
        if not isinstance(t, dict):
            continue
        loc = f"{path}[{i}] ({t.get('name', 'unnamed')})"
        yield t, loc
        for k in ("block", "rescue", "always"):
            if isinstance(t.get(k), list):
                yield from walk_tasks(t[k], f"{loc}.{k}")


def module_of(task):
    for k in task:
        if k in SHELL_MODS or k in COMMAND_MODS or k in ASSERT_MODS:
            return k
    return None


def strings(obj):
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from strings(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from strings(v)


def check_win_exec(t, loc, out):
    for k in t:
        base = k.split(".")[-1]
        if base not in WIN_EXEC_MODS:
            continue
        arg = t[k]
        ok = False
        if base == "win_powershell" and isinstance(arg, dict) and list(arg) == ["script"] and isinstance(arg["script"], str):
            script = arg["script"]
            digest = hashlib.sha256(script.encode()).hexdigest()
            where = loc.split("[")[0]
            if "{{" not in script and "{%" not in script and "{#" not in script and \
                    PINNED_POWERSHELL.get(digest) and where.endswith(PINNED_POWERSHELL[digest]):
                ok = True
        if not ok:
            out.append(f"{loc}: module '{k}' is forbidden (only the pinned fixed script of PINNED_POWERSHELL is allowed)")


def check_task(t, loc, out):
    check_win_exec(t, loc, out)
    m = module_of(t)
    if m in SHELL_MODS:
        out.append(f"{loc}: module '{m}' is forbidden (use command with argv or a dedicated module)")
    if m in COMMAND_MODS:
        arg = t[m]
        if not isinstance(arg, dict) or "argv" not in arg or "cmd" in arg:
            out.append(f"{loc}: '{m}' must use argv: (no cmd:, no free-form string)")
        elif isinstance(arg.get("argv"), str) and not arg["argv"].lstrip().startswith("{{"):
            out.append(f"{loc}: argv must be a list or a template that renders a list")
    ie = t.get("ignore_errors")
    if ie is True or (isinstance(ie, str) and ie.strip().lower() not in ("false", "no", "")):
        out.append(f"{loc}: ignore_errors is forbidden")
    for s in strings(t):
        for ref in re.findall(r"[\w./-]+:latest\b", s):
            out.append(f"{loc}: image reference '{ref}' uses :latest")


def mentions(var, obj):
    return any(re.search(r"\b" + var + r"\b", s) for s in strings(obj))


def check_play(play, idx, fname, out):
    base = f"{fname}: play[{idx}]"
    play_tasks = list(play.get("pre_tasks") or []) + list(play.get("tasks") or [])
    for key in ("pre_tasks", "tasks", "post_tasks", "handlers"):
        for t, loc in walk_tasks(play.get(key), f"{base}.{key}"):
            check_task(t, loc, out)
    # extra-var usage anywhere in the play (hosts, vars, tasks) needs an early assert on it
    head = [t for t in play_tasks[:ASSERT_WINDOW] if isinstance(t, dict)]
    asserted = set()
    for t in head:
        m = module_of(t)
        if m in ASSERT_MODS:
            for var in EXTRA_VARS:
                if mentions(var, t[m]):
                    asserted.add(var)
    for var in EXTRA_VARS:
        if mentions(var, play) and var not in asserted:
            out.append(f"{base}: extra var '{var}' is used but not checked by an assert in the "
                       f"first {ASSERT_WINDOW} tasks of the play")


def check_file(path):
    out = []
    try:
        data = parse(Path(path).read_text())
    except (ParseError, OSError, UnicodeDecodeError) as e:
        return [f"{path}: unparseable, refusing ({e})"]
    name = str(path)
    if isinstance(data, list) and data and isinstance(data[0], dict) and \
            any(k in data[0] for k in ("hosts", "import_playbook")):
        for i, play in enumerate(data):
            check_play(play, i, name, out)
    elif isinstance(data, list):  # task file included by a playbook
        for t, loc in walk_tasks(data, name):
            check_task(t, loc, out)
    # plain mapping files (e.g. stacks.yml) hold data only; still scan for :latest
    elif isinstance(data, dict):
        for s in strings(data):
            for ref in re.findall(r"[\w./-]+:latest\b", s):
                out.append(f"{name}: image reference '{ref}' uses :latest")
    return out


def files_in(args):
    for a in args:
        p = Path(a)
        if p.is_dir():
            yield from sorted(list(p.rglob("*.yml")) + list(p.rglob("*.yaml")))
        else:
            yield p


def main(argv):
    if argv[:1] == ["--selftest"]:
        fixtures = list(files_in(argv[1:]))
        if not fixtures:
            print("selftest: no fixtures found", file=sys.stderr)
            return 1
        bad = 0
        for f in fixtures:
            found = check_file(f)
            if found:
                print(f"selftest ok: {f} rejected ({len(found)} finding(s))")
            else:
                print(f"selftest FAILED: bad fixture {f} was accepted", file=sys.stderr)
                bad += 1
        return 1 if bad else 0
    files = list(files_in(argv))
    if not files:
        print("policy: no files given", file=sys.stderr)
        return 1
    findings = [f for p in files for f in check_file(p)]
    for f in findings:
        print("POLICY VIOLATION: " + f, file=sys.stderr)
    print(f"policy: {len(files)} file(s) checked, {len(findings)} finding(s)")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
