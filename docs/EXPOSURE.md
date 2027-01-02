# Host exposure: how a host gets its level

This page explains how PatchSight learns how exposed each host is, and how you set it.
You need it if you run PatchSight and want it to put the most urgent fixes first.

Why it matters: a [host](GLOSSARY.md#host) is one computer or server. A security hole on a host that faces the internet is more dangerous
than the same hole on a host in a management network. PatchSight ranks its [fix proposals](GLOSSARY.md#proposal)
partly by this "exposure". To rank means to put the most urgent proposal first in the list.

## The levels

Why: five fixed words describe how far a host can be reached from outside.

| Level | Meaning | Rank in the list |
|---|---|---|
| `internet` | Anyone on the internet can reach the host. | First |
| `dmz` | The host is in a [DMZ](GLOSSARY.md#dmz): a zone that outside users can reach, but only through filters. | Second (same as `unknown`) |
| `unknown` | The host is not in the exposure file, or there is no file. | Second (same as `dmz`) |
| `lan` | The host is in the internal network only (LAN, local area network). | Third |
| `mgmt` | The host is in the management network only. This is a network that only admins use. | Last |

- Anything that is not one of these words counts as `unknown`.
- The rank order says: a hole on a more exposed host is fixed sooner.
- The priority buckets are the groups in the ranking list. In them, a host is "exposed" if it is `internet`, `dmz` or `unknown`.

## Where the level comes from

Why: PatchSight cannot see your network. A person must tell it.

PatchSight never works out exposure itself. It runs no port scan (a test of which doors of a host are open).
It reads no firewall data (a firewall is the program that allows or blocks network traffic).
**A person assigns the level.** PatchSight only reads one small file. You set the path of this file in `config.toml`.

To turn the feature on:

1. Open `config.toml`. This is the PatchSight config file. See [CONFIG.md](CONFIG.md).
2. Add this section. An empty `file` means the feature is off and PatchSight reads no file.

```toml
[exposure]
file = "/etc/patchsight/exposure.toml"   # empty = off
```

3. Make the exposure file visible to PatchSight, read-only.
   PatchSight runs in a container (an isolated box for a program). "Mount" means to share a file from the host into the container.
   "Read-only" means the container cannot change the file.
   With Docker Compose, add a line like this under `volumes:` of the PatchSight service:

```yaml
    volumes:
      - /etc/patchsight/exposure.toml:/etc/patchsight/exposure.toml:ro
```

4. Restart PatchSight once, so that it reads the new `config.toml`. Later changes to the exposure file need no restart.

### File format

Why: the file has a fixed shape. PatchSight rejects a file with a wrong shape.

The file is a [TOML](GLOSSARY.md#toml) file. TOML is a plain text format with `key = value` lines.
Normally a program writes this file for you (see "Recommended setup" below). The comment line on top says "do not edit",
because the next run of the program overwrites your edits. The levels still come from the person who sorts the hosts into groups.

```toml
# generated from inventory groups exposure_*; do not edit
version = 1
generated = "2026-11-12T10:00:00Z"
[hosts]
"web01" = "dmz"
"db01" = "lan"
```

- Write levels exactly as `internet`, `dmz`, `lan` or `mgmt`, in lower case. Do not write `unknown`.
- `generated` must be a time in RFC 3339 format. This is the format `YYYY-MM-DDTHH:MM:SSZ`, as in the example.
  Write the time when the file was made.
- Host names must be the PatchSight host names. PatchSight takes its hosts from [Zabbix](GLOSSARY.md#zabbix), a monitoring program.
  So the names are the Zabbix host names.
  In Zabbix, open the host settings and read the field "Host name". Do not use the "Visible name".
  PatchSight ignores upper and lower case when it matches names.

### Old file

Why: an old file may name levels that no longer match.

A file whose `generated` time is older than 30 days is **stale**. A time more than one day in the future counts as stale too.
PatchSight still uses the levels, but marks them:

- `exposure_source` is `stale` (not `file`),
- each `rank_reason` ends the exposure part with `[exposure file stale]`,
- the `diag.exposure` record has `stale=true` and a warning.

Run your deployment again to write a new file.

### Missing hosts and missing file

Why: a forgotten host must never look safe.

- A host that is not in the file is `unknown`. PatchSight ranks it like `dmz`.
- A missing or unreadable file means every host is `unknown`.

### Validation and reload

Why: a broken file must not break the ranking.

PatchSight rejects the whole file if it has one of these faults:

- bad TOML
- an unknown key
- a `version` other than 1
- a missing or invalid `generated`
- an unknown level
- an empty host name
- two names that differ only in case
- more than 50,000 hosts
- a size over 1 MiB (one mebibyte, about one million bytes)

PatchSight does not apply a rejected file. The last good file stays in use.
PatchSight writes a warning to its log. The warning also shows in the diagnostics. See "How to check it" below.

PatchSight sees a change when the modification time or the size of the file changes.
It checks when it ranks proposals, and at most every 15 seconds. You do not need a restart.

## Recommended setup: Ansible inventory groups

Why: you keep the level of each host in one place. A program then writes the exposure file from it.

[Ansible](GLOSSARY.md#ansible) is a program that sets up many hosts from a text description.
An Ansible inventory is the list of your hosts. In the inventory you can put hosts into named groups.
This page uses groups with names that start with `exposure_`.

1. Open your Ansible inventory file.
2. Put each host in exactly one of the groups below. Use the same host names as in Zabbix.

```ini
[exposure_internet]
web01

[exposure_dmz]
proxy01

[exposure_lan]
db01
app01

[exposure_mgmt]
backup01
```

3. If a host has another name in Ansible than in Zabbix, set `inventory_hostname` (or a variable) to the Zabbix host name.
4. Add a task to your deploy playbook. A playbook is an Ansible file with a list of steps.
   Your playbook is not part of the PatchSight repository.
   The task and the template below are an **example for you to adapt**.
   The task "renders" the template. That means Ansible fills the template with your data and writes the result as a file.

```yaml
- name: Write PatchSight exposure file
  ansible.builtin.template:
    src: exposure.toml.j2
    dest: /etc/patchsight/exposure.toml
    owner: root
    group: root
    mode: "0644"
```

5. Save the template as `exposure.toml.j2`, next to your playbook. You do not need to change it. It is a Jinja template.
   Jinja is the template language of Ansible. The `{% for %}` lines repeat a block for each host.

```jinja
# generated by Ansible from inventory groups exposure_*; do not edit
version = 1
generated = "{{ ansible_date_time.iso8601 }}"
[hosts]
{% for level in ['internet', 'dmz', 'lan', 'mgmt'] %}
{% for h in groups.get('exposure_' ~ level, []) | sort %}
"{{ h }}" = "{{ level }}"
{% endfor %}
{% endfor %}
```

6. Run the playbook.

Two points to know:

- `ansible_date_time` needs fact gathering. Fact gathering is a step where Ansible reads data from each host.
  It is on by default. Do not turn it off for this playbook.
- A host in two groups gets two lines with the same name. PatchSight rejects that file. Keep each host in one group.

## Limits

Why: the level is a label that you keep. PatchSight cannot check it.

- The level is per host, not per service. A service is one program that runs on a host.
  Every package on an `internet` host counts as internet-exposed.
  This is also true for a database that only listens on localhost (it accepts only calls from the same host).
- Nothing checks that the label matches reality. Example: a `lan` host has a port forward on the firewall.
  A port forward sends traffic from the internet to the host. PatchSight still ranks the host as `lan`.
  Keep the groups up to date.

### Not the same as "REMOTE, NO LOGIN"

Why: two different badges look similar. Do not mix them up.

The list of vulnerabilities shows a badge "REMOTE, NO LOGIN" for some [CVEs](GLOSSARY.md#cve).
A CVE is the public ID of one known security hole.

- The badge comes from the [CVSS](GLOSSARY.md#cvss) data in the security advisories.
  CVSS is a standard score for how bad a hole is. The badge means: attack vector Network and privileges None.
- The badge describes the hole: can an attacker use it over the network without an account?
- The badge says nothing about the host.
- Exposure describes the host: who can reach it.
- The ranking uses both.

## How to check it

Why: you want to see that PatchSight read your file.

- Diagnostics snapshot: set `log_snapshot = true` in the `[diagnostics]` section of `config.toml`. See [CONFIG.md](CONFIG.md).
  PatchSight then writes a record called `diag.exposure` into its log.
  Read the log of the PatchSight container, for example with `docker logs`. The record shows:
  - the file path,
  - whether the file loaded,
  - the `generated` time,
  - the host count,
  - how many hosts with findings are `unknown`,
  - the last warning.
- MCP: [MCP](GLOSSARY.md#mcp) is the interface for AI agents. See [MCP.md](MCP.md).
  In its answer, `rank_keys` has `exposure` for each proposal. It also has `exposure_source` (`file`, `stale` or `off`) and `exposure_generated`.
- Each proposal row has a field `rank_reason`. It says, for example, `exposure dmz` or `exposure unknown (ranked as dmz)`.

## For developers

- The order of the levels is in `internal/proprank/proprank.go` (`exposureRank`).
- The loader, the validation and the reload check are in `internal/exploit/exposure.go`.
- The "REMOTE, NO LOGIN" badge comes from `internal/vuln/classify.go` and `internal/store/attack.go`.
