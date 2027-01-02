# Configuration reference

This page lists every setting of PatchSight. You need it when you install PatchSight or change how it works.
PatchSight reads all settings from one file. Each section below says what a group of settings is for.

Words in this page that are new to you are explained where they first appear.
Longer explanations are in the [glossary](GLOSSARY.md).

## How the config file works

Why: you must know the file rules first, or PatchSight will not start.

- The file is a [TOML](GLOSSARY.md#toml) file. TOML is a plain text format. Each line is `key = value`. A `[name]` line starts a section.
- The Docker image reads `/etc/patchsight/config.toml` by default. Use `-config <path>` to read another file.
- An unknown key is an error. The program does not start.
- A secret (a password or token) is never written in the config.
  A key that ends in `_file` holds the path of a separate file. That file holds the secret.
- Give each secret file the mode `0600` or `0640`. The mode says who may read the file. Let only the owner and one tight group read it.
- Secrets are never read from the environment. The environment is the set of variables of the running program.
- A duration is a string like `"15s"`, `"5m"`, `"6h"` or `"2160h"`.
- A key that is not listed in a section keeps its default value.
- A section that is not in the file is off, if that section can be off. The top level and `[semaphore]` have required keys (see below).
- A key marked "lab only" is for a test setup. Examples are `allow_http`. A test setup is called a lab here.
  `allow_http` permits plain `http://` URLs. For registries it also skips the TLS check. TLS is the lock that protects a web connection.
  Never set a lab-only key in production.
- A section marked **EXPERIMENTAL** is off by default. It can change in a minor release.

Start with these two files:

- [config.example.toml](../config.example.toml): every key, with comments.
- [assets.example.toml](../assets.example.toml): an example list of external assets.

The values in the tables below are the defaults of the code.
You do not need to change a default unless you have a reason.

Old installs used the name patchwarden. PatchSight does not fall back to the old names.
See [RUNBOOK.md](RUNBOOK.md), section 18.

## Minimum for a first install

Why: the file has more than 20 sections. You need only a few keys to start.

1. Create the file `/etc/patchsight/config.toml`.
2. Set `kill_switch_path` at the top level. This key is always required.
3. Add a `[zabbix]` section with `url` and `token_file`. PatchSight reads your hosts from [Zabbix](GLOSSARY.md#zabbix).
4. Add a `[trivy]` section with `enabled = true`. PatchSight then looks for known security holes.

Copy this example and change the values:

```toml
kill_switch_path = "/data/kill-switch"

[zabbix]
url = "https://zabbix.example.org/api_jsonrpc.php"
token_file = "/run/secrets/zabbix-token"

[trivy]
enabled = true
```

Every other section is optional.

## Top level

Why: these keys decide where the web page listens, who may log in and where data is kept.

Some words in the table:

- A [loopback](GLOSSARY.md#loopback) address (`127.0.0.1`) can be reached only from the same host.
- A [unix socket](GLOSSARY.md#unix-socket) is a file that two programs on the same host use to talk. It is not on the network.
- [oauth2-proxy](GLOSSARY.md#oauth2-proxy) is the login program that sits in front of the PatchSight web page.
- A [reverse proxy](GLOSSARY.md#proxy-reverse-proxy) is a program in front of PatchSight. It receives all requests first. In this setup it is [Traefik](GLOSSARY.md#traefik).

| Key | Type | Default | Meaning |
|---|---|---|---|
| `listen` | string | `unix:/run/patchsight/web.sock` | Address of the web UI. Write `unix:/path/web.sock` (recommended) or `host:port`. The UI trusts the identity headers of oauth2-proxy. Any local user can connect to a TCP port (loopback too) and set these headers. For this reason PatchSight refuses a TCP address at startup unless `allow_tcp_listen = true`. A TCP address that is not loopback also needs `allow_nonloopback = true`. A unix socket only admits oauth2-proxy. |
| `allow_tcp_listen` | bool | `false` | Allow a TCP `listen` address. Use it for a lab or for development only. PatchSight logs a warning at every start when the option is in use. |
| `allow_nonloopback` | bool | `false` | Allow a TCP `listen` address that is not loopback (together with `allow_tcp_listen`). Set it only behind a firewall that admits nothing but the proxy. |
| `status_listen` | string | empty (off) | A second listener. It serves only `GET /api/v1/status` for [Zabbix](GLOSSARY.md#zabbix). It must differ from `listen`. It has no login. The reverse proxy must require Basic Auth (a user name and password) and must be the only client. |
| `status_allow_nonloopback` | bool | `false` | Same as `allow_nonloopback`, but for `status_listen`. |
| `public_url` | string | empty | The `https://` URL that users type in the browser. PatchSight uses it for the Origin check on POST requests and for links in notifications. The Origin check makes sure a form comes from your own page. If `public_url` is empty, PatchSight compares the Host header of the request. Required with `[notify]`. |
| `cookie_secure` | bool | `true` | Mark cookies `Secure`. Set `false` only for a plain-http lab. |
| `logout_url` | string | `/oauth2/sign_out` | Target of the "Log out" link in the page header. Use a path that starts with `/`, or an `https://` URL. The default is right for most installs. See the note after this table. |
| `admin_group` | string | `patchsight-admin` | The login group with the admin role. The group name comes from the `X-Forwarded-Groups` header. oauth2-proxy sets this header from your login system. |
| `viewer_group` | string | `patchsight-viewer` | The login group with the read-only role. |
| `db_path` | string | `data/patchsight.db` | The [SQLite](GLOSSARY.md#sqlite) database file. |
| `kill_switch_path` | string | none, **required** | If this file exists, PatchSight starts no task. A task is one run of an update job in [Semaphore](GLOSSARY.md#semaphore). The file is an emergency stop. The key is only used with `[semaphore] enabled = true`, but you must always set it. |
| `audit_key_file` | string | empty | File with a random key of at least 32 bytes. PatchSight uses it for the HMAC chain of the audit log. The audit log is the list of all actions. Without the key the chain is plain SHA-256, and the UI shows a banner. See the note after this table. |
| `max_tasks_per_hour` | int | `5` | Task starts per hour. This applies only with Semaphore enabled. Use `0` or more. |
| `max_tasks_per_hour_per_tenant` | int | `0` (auto) | Task starts per hour for one [tenant](GLOSSARY.md#tenant), on top of `max_tasks_per_hour`. Hosts without a tenant share one bucket. See the note after this table. |
| `assets_file` | string | empty (off) | A TOML file with `[[asset]]` blocks. See [External assets](#external-assets-assets_file). |

Notes for the table:

- `logout_url`: the default ends only the oauth2-proxy session. The next visit signs in again without a question while your login-system session lives.
  The login system is called the IdP (identity provider). For a full logout, use `/oauth2/sign_out?rd=<url-encoded IdP end-session URL>`.
  For [Keycloak](GLOSSARY.md#keycloak) the end-session URL looks like `.../protocol/openid-connect/logout?client_id=...&post_logout_redirect_uri=...`.
  Also allow the IdP host in the oauth2-proxy option `--whitelist-domain`.
- `audit_key_file`: if the database already has audit rows, start once with `-adopt-audit-key` after you set the key. A fresh database needs nothing.
  See [REFERENCE.md](REFERENCE.md). After you set the key, you cannot remove or change it. Keep it as safe as the database backup.
- `max_tasks_per_hour_per_tenant`: `0` means half of `max_tasks_per_hour`, but at least 1, when `[[tenant]]` blocks exist.
  With no tenants, `0` means no extra cap. After a restart only the global count is restored.

## `[zabbix]`: inventory source

`deploy/init.sh` changes the address you give it to `https://host/api_jsonrpc.php` and makes a test call
(`apiinfo.version`) before it writes the file (docs/INSTALL.md, section 3). In the compose stack the app container
trusts your own CA: the file `PW_CA_ROOT_FILE` is added to the system roots through `SSL_CERT_DIR`.

Why: PatchSight must know your hosts and their packages. It reads them from Zabbix.

[Zabbix](GLOSSARY.md#zabbix) is a separate monitoring program. A [host](GLOSSARY.md#host) is one computer or server that Zabbix watches.
The "inventory" is the list of hosts and the software packages on each host.
A [host group](GLOSSARY.md#host-group) is a named group of hosts in Zabbix.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `url` | string | empty (no polling) | Zabbix API address: `https://.../api_jsonrpc.php`. Do not put a user name or password in the URL. PatchSight does not follow redirects. |
| `token_file` | string | none | File with the Zabbix API token. A token is a long secret string that acts as a password. Create it in the Zabbix user settings. **Required** when `url` is set. PatchSight sends it in the `Authorization: Bearer` header. |
| `timeout` | duration | `15s` | Time limit per request. |
| `poll_interval` | duration | `5m` | Time between two inventory refreshes. |
| `host_groups` | list of strings | `[]` | Collect only hosts in these Zabbix host groups. An empty list means every host the token can read. |
| `exclude_host_groups` | list of strings | `[]` | PatchSight skips hosts in these groups completely. See the note after this table. |
| `allow_http` | bool | `false` | Lab only: permit `http://`. The token then travels in clear text. |

Note for `exclude_host_groups`:

- The skip applies even when the host is also in `host_groups`.
- A skipped host has no inventory. It is not in the list "Zabbix hosts without PatchSight items". It is not counted.
- Use this key for groups that hold no machines.
- A host that only lacks the PatchSight template is not excluded. It shows up in that list.

## `[trivy]`: CVE matching

Why: this section finds known security holes in the packages of your hosts.

A [CVE](GLOSSARY.md#cve) is the public ID of one known security hole. [Trivy](GLOSSARY.md#trivy) is a scanner program. It matches packages against a database of CVEs.
A [package](GLOSSARY.md#package) is one piece of software that is installed on a host.

Trivy needs its vulnerability database in `cache_dir`. PatchSight never downloads this database.
To refresh it, run `patchsight trivy-db-refresh` in a shell on the host or in the container that runs PatchSight.
See [INSTALL.md](INSTALL.md).

| Key | Type | Default | Meaning |
|---|---|---|---|
| `enabled` | bool | `false` | Scan host packages. With `[images]` it also scans container images. |
| `binary` | string | `trivy` | Path of the Trivy program, or a name found in `PATH`. The image ships one. |
| `cache_dir` | string | `/data/trivy-cache` | The Trivy cache. It must contain `db/trivy.db`. PatchSight must be able to write to it. |
| `scan_interval` | duration | `6h` | PatchSight scans every host again at least this often. It also scans when the packages or the database changed. At least `1m` when enabled. |
| `scan_start_delay` | duration | `3m` | The first scan pass waits this long after a start. This keeps it away from the startup work. `0s` starts at once. Maximum `1h`. |
| `timeout` | duration | `2m` | Time limit per Trivy run. At least `1s` and at most `scan_interval`. |
| `park_no_fix_days` | int | `30` | See the note after this table. `0` turns parking off. Maximum `3650`. |

Note for `park_no_fix_days`:

- A [finding](GLOSSARY.md#finding) is one CVE on one host.
- A finding with no fix, first seen more than this many days ago, is "parked".
- Why park: a hole without a fix cannot be repaired. It would fill the list for months.
- A parked finding leaves the default list and the open counts.
- You can still see it at the web path `/vulns?fix=parked`. Open that path on your PatchSight address.

## `[images]`: container image scanning

Why: your hosts run containers. This section also scans the images those containers come from.

A [container image](GLOSSARY.md#container-image) is the packed software that a container starts from.
A [registry](GLOSSARY.md#registry) is a server that stores container images.

This section needs `[trivy] enabled`. It shows findings only. It makes no fix proposals for containers.
A [fix proposal](GLOSSARY.md#proposal) is a suggested action that PatchSight shows for a finding.
An empty `registries` list means the section is off.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `registries` | list of strings | `[]` | Allowlist of registries, as `host` or `host:port`, in lower case. PatchSight contacts only these. |
| `username` | string | empty | A registry account that may only pull images. Use it together with `password_file`. |
| `password_file` | string | empty | File with the password. Required with `username`. |
| `credential_registry` | string | first of `registries` | The one registry the account belongs to. It must be listed in `registries`. See the note after this table. |
| `allow_http` | bool | `false` | Lab only: a plain-http registry. It also skips the TLS check. |

Note for `credential_registry`: PatchSight sends the account only to this registry.
This applies to Trivy and to the Harbor fallback. [Harbor](GLOSSARY.md#harbor) is one kind of registry.
The fallback is used when Trivy cannot pull an image. PatchSight then takes the vulnerability report of the registry itself.
PatchSight scans all other registries without an account.

### `[[images.credentials]]`: one account per registry

Use this list when you have more than one private registry. Each entry belongs to one registry.
PatchSight sends the account only to that registry. It never sends it to another host.
This includes redirects and the token server of a Bearer login. PatchSight refuses a token server on another host.
For an image that PatchSight scans through `[images.proxies]`, the account of the proxy registry applies.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `registry` | string | none | Required. Host or `host:port`. It must be listed in `registries`. Each registry may appear once. The match ignores case. |
| `username` | string | none | Required. A pull-only account. It must not be empty or contain control characters. |
| `password_file` | string | none | Required. File with the password. PatchSight reads it at startup. A missing or unreadable file stops the start. |
| `ca_file` | string | empty | Optional. A PEM file with an extra certificate authority (CA) for this registry. See the note below. |

Example:

    [images]
    registries = ["harbor.example:443", "ghcr.io", "registry.internal:5000"]

    [[images.credentials]]
    registry = "harbor.example:443"
    username = "robot$patchsight"
    password_file = "secrets/harbor_password"

    [[images.credentials]]
    registry = "registry.internal:5000"
    username = "pull"
    password_file = "secrets/internal_password"
    ca_file = "secrets/internal-ca.pem"

In this example `ghcr.io` has no entry. PatchSight scans it anonymously.

The keys `username` and `password_file` in `[images]` stay valid. They are a shorthand for one entry.
It is a config error to give the same registry in both forms.

Note for `ca_file`: use it for a registry with an internal CA that the system trust store does not hold.
Trivy reads the trust store from the variable `SSL_CERT_FILE`.
For a scan of that registry, PatchSight writes a temporary file. It holds the system CA bundle and the extra CA.
PatchSight gives only that scan the path of the file and deletes the file afterwards.
The system trust store does not change. The Harbor report client adds the same CA to its TLS settings for that registry only.

## `[vex]`: maintainer VEX

Why: the maker of a package can state that a hole does not affect the package. This section reads such statements.

A [VEX](GLOSSARY.md#vex) statement is a short note from a maker. It says if a CVE affects a product.
This section needs `[trivy] enabled` and `[images] registries`. See [MAINTAINER-VEX.md](MAINTAINER-VEX.md).

Words in the table:

- `not_affected`: the maker says the product is not affected.
- `fixed`: the maker says the hole is repaired.
- A tier is one level of the ranking list. The lowest tier is the bottom of the list.
- An attestation is a signed statement that is stored in the registry next to the image.
- VEX Hub is a public collection of VEX statements.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `enabled` | bool | `false` | Apply the VEX statements `not_affected` and `fixed` to image findings. Such findings move to the lowest tier. PatchSight never hides them. |
| `sources` | list of strings | `["oci", "repo"]` | `oci` reads attestations in the registry of the image. `repo` reads VEX repositories that PatchSight downloads into the Trivy cache. |
| `repo_urls` | list of strings | VEX Hub (`https://github.com/aquasecurity/vexhub`) | The VEX repositories. |
| `refresh` | duration | `24h` | Time between repository downloads, `1h` to `168h`. |
| `epss_floor` | float | `0.10` | An [EPSS](GLOSSARY.md#epss) score above 0 and at most 1. See the note after this table. |
| `allow_http` | bool | `false` | Lab only. |

Note for `epss_floor`: EPSS is a score from 0 to 1. It says how likely it is that attackers use a hole soon.
A finding with an EPSS score at or above `epss_floor` is never lowered by VEX. Example: with `0.10`, a CVE with score `0.35` stays high.

## `[exploit]`: KEV and EPSS feeds

Why: PatchSight ranks proposals. It ranks higher the holes that attackers really use.

A feed is a list that PatchSight downloads again and again. Two feeds exist:

- [KEV](GLOSSARY.md#kev) is the list of holes that attackers are known to use. The US agency CISA publishes it.
- [EPSS](GLOSSARY.md#epss) gives a daily score for how likely an attack is.

The downloads are optional outbound HTTPS requests. Ranking means that PatchSight puts the most urgent proposals first.
An empty URL switches that feed off.
The code default is off. The shipped deploy config (`deploy/patchsight.toml.template`) sets both URLs. To turn a feed off, delete its URL.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `kev_url` | string | empty (off) | CISA known-exploited-vulnerabilities list (JSON). |
| `epss_url` | string | empty (off) | EPSS daily scores (`csv.gz`). |
| `refresh` | duration | `24h` | `1h` to `168h`. A feed is stale (too old to trust) after three times this time. |
| `allow_http` | bool | `false` | Lab only. |

## `[arch]`: Arch Linux Security Tracker

Why: [Trivy](GLOSSARY.md#trivy) has no vulnerability data for Arch Linux. For Arch Linux hosts PatchSight downloads the
advisory groups of the [Arch Linux Security Tracker](https://security.archlinux.org) and matches them with the package
versions of each host (with the version rules of pacman). The findings go to the same pages, ranking and SLA as all other
findings. See [ZABBIX-KEYS.md](ZABBIX-KEYS.md), section "Arch Linux hosts".

The download is an optional outbound HTTPS request (about 1 MB). It is size capped and checked. A download that fails
a check keeps the last good data. An empty URL switches the feed off. Without the feed an Arch Linux host is **not
covered**: its scan fails with a clear text, and it never looks clean. A host that is not an Arch Linux host is not
affected by this section.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `url` | string | empty (off) | The tracker JSON: `https://security.archlinux.org/issues/all.json`. Must be https and have no user name or password. |
| `refresh` | duration | `24h` | `1h` to `168h`. After three times this time without a good download, the Arch Linux hosts get the scan limit `feed-stale`. |
| `allow_http` | bool | `false` | Lab only. |

The shipped template `deploy/patchsight.toml.template` has the feed on.

## `[known_repos]`: known third-party repositories

PatchSight has a built-in list of well-known third-party repositories (Docker, Grafana, PostgreSQL PGDG, Zabbix). The list is always on. It only adds the label "known source: NAME, tracked". The label never makes a package covered (see `[inventory] third_party_match` for the matching). The optional file adds, replaces or removes entries without a new release. See [REFERENCE.md](REFERENCE.md#known-third-party-repositories-known_repos).

| Key | Type | Default | Meaning |
|---|---|---|---|
| `file` | string | empty | Path of a TOML file with `[[source]]` blocks. An entry with the same `id` replaces the built-in entry. `disabled = true` removes it. |

## `[vendor]`: vendor verdicts

Why: the maker of your operating system often knows more about a hole than the public lists.

A vendor here is the maker of your operating system: Debian, Red Hat or Ubuntu.
PatchSight shows their opinion as "Vendor says" next to findings. It is for display only. It changes no ranking.
An empty URL switches that source off. See [VENDOR-VERDICTS.md](VENDOR-VERDICTS.md).
The code default is off. The shipped deploy config (`deploy/patchsight.toml.template`) sets `debian_url`, `ubuntu_url` and `redhat_url`. To turn a source off, delete its URL.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `debian_url` | string | empty (off) | Debian security tracker data (JSON). |
| `debian_releases` | list of strings | `[]` | Extra release names to keep. PatchSight always keeps the releases of your hosts. |
| `redhat_url` | string | empty (off) | Base address of the Red Hat Security Data CVE service. PatchSight adds `<CVE>.json` to it. |
| `redhat_per_minute` | int | `20` | Queries per minute, `1` to `120`. The limit keeps PatchSight polite to the vendor server. |
| `ubuntu_url` | string | empty (off) | Base address of the Ubuntu Security CVE service. PatchSight adds `<CVE>.json` to it. |
| `ubuntu_per_minute` | int | `20` | Queries per minute, `1` to `120`. |
| `refresh` | duration | `24h` | `1h` to `168h`. |
| `allow_http` | bool | `false` | Lab only. |

## `[inventory]`

Why: some packages come from outside your operating system. PatchSight can treat their holes as less urgent.

An apt repository is a server that gives packages to Debian-type systems. A third-party repository is one that your system maker does not run.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `third_party_repos` | bool | `false` | When `true`, see the note after this table. When `false`, PatchSight only adds a label and a filter. |
| `third_party_match` | bool | `false` | When `true`, packages of known third-party repositories that have a CPE mapping are matched to NVD. It needs `[nvd] url`. See [THIRD-PARTY-MATCH.md](THIRD-PARTY-MATCH.md). |

Note for `third_party_repos`: a finding with no fix, in a package from a third-party apt repository, moves to the plan tier.
The plan tier is a lower tier for items that need planning, not quick action.
These findings stay in the higher tiers: a CVE on [KEV](GLOSSARY.md#kev), an [EPSS](GLOSSARY.md#epss) score above `[vex] epss_floor`, and a finding that a human has assessed.

## Agent switch: root helper

The root helper is not a key of `config.toml`. It is a switch on each agent host: the file `/etc/patchsight/root-helper.enabled`.
It is off by default (no file). With the file, the script `pw-unmanaged-files.sh` uses the result of the root job
`pw-root-read.timer` (`/var/lib/patchsight/root-read.txt`, from the last run, at most 1 hour old) for folders that the user `zabbix`
cannot read. The list of folders is `/etc/patchsight/root-read.paths`. Without a usable result, PatchSight shows these
paths as "not scanned (no read permission)", and `patchsight doctor` shows the reason. See docs/INSTALL.md, "Root
helper" for the security trade-off.

## `[exposure]`

Why: a host that faces the internet is more at risk than a host in a closed network. PatchSight needs to know which is which.

Exposure is how far a host can be reached from outside. See [EXPOSURE.md](EXPOSURE.md) for how to set the levels.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `file` | string | empty (off) | Path of a generated `exposure.toml` file with the exposure level of each host. Mount the file read-only. See the note after this table. |

Note: "mount" means to make a file from the host visible inside the container. "Read-only" means the container cannot change it.
Without the file, every host is `unknown`. PatchSight ranks `unknown` like `dmz` (a zone that outside users can reach through filters).

## `[assessment]`

Why: a person can decide that a finding does not affect you. That decision should end after some time.

An assessment is such a decision by an admin. A "not affected" assessment holds until it expires.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `default_expiry` | duration | `2160h` (90 days) | How long a "not affected" assessment holds when the admin gives no expiry. Between `24h` and `8760h`. |

## `[advisories]`: GitHub repository advisories

Why: Trivy does not know some programs. Examples are web applications that you install from a repository, like GLPI.
GLPI is a PHP web application for IT asset management. Trivy has no data for it, so PatchSight reads the security notices of its GitHub repository.

This section is off by default. A GitHub repository is a place where the code of a program lives.

The list `[[advisories.app]]` is your confirmation. It says: this repository belongs to this application.
The detection keys in the table need `enabled = true`.

With `enabled = true` and `[mainsoftware] git_checkouts = true`, PatchSight also reads the advisories of git checkouts. It sends a
repository name to `api.github.com` only when the origin of the checkout is `https://github.com/<owner>/<repo>` without a user
name or password. It never sends internal host names or other remotes. See [SOFTWARE-MODULES.md](SOFTWARE-MODULES.md), "Git checkouts".

| Key | Type | Default | Meaning |
|---|---|---|---|
| `enabled` | bool | `false` | Read published security advisories of the mapped repositories. |
| `interval` | duration | `6h` | PatchSight fetches each mapped repository at most this often, `1h` to `168h`. The data is stale (too old) after twice this time. |
| `token_file` | string | empty | Optional GitHub token to raise the rate limit. It needs read access only and no scopes. Empty means anonymous. |
| `detect_repos` | bool | `false` | Suggest and check the repository of applications that have no mapping. A suggestion counts for nothing until a global admin confirms it. |
| `packagist` | bool | `false` | Also ask repo.packagist.org (a public list of PHP packages) for the source URL. The composer names then leave your network. Needs `detect_repos`. |
| `update_check` | bool | `false` | Read the latest release of mapped repositories. Show or announce "update available". This is not a security finding. |
| `repo_interval` | duration | `24h` | Time between two detection runs per application, and between two release checks per repository. `1h` to `720h`. |
| `detect_batch` | int | `3` | Applications that PatchSight examines per minute round, `1` to `20`. |

Keys of an `[[advisories.app]]` entry:

| Key | Type | Default | Meaning |
|---|---|---|---|
| `name` | string | none | The composer root package as PatchSight detected it, in lower case `vendor/name`. Composer is the package tool of PHP. |
| `repo` | string | none | The GitHub `owner/name`. |

## `[update_coverage]`: does the update job reach each host

Why: a fix only helps when your update job reaches the host. This section checks that.

This section is off by default.
It has exactly one source for the update job. Set one of these two:

- **Semaphore source** (`template_id`): PatchSight reads an update template and its host list from [Semaphore](GLOSSARY.md#semaphore) with the read-only status token.
  Semaphore is a program that runs update jobs. A template in Semaphore is one saved job. The status token is a secret that can only read.
  This source needs `[semaphore] url`, `project_id` and `status_token_file`. It needs them even when `semaphore.enabled = false`,
  because PatchSight reads from Semaphore in both cases. `enabled = false` only stops PatchSight from starting tasks.
- **Git source** (`git_inventories`): PatchSight reads the host list files from the Git repository that the update job uses.
  It does not connect to Semaphore at all. Use this source when Semaphore runs in a management network that PatchSight cannot reach.
  PatchSight needs only a read token for the repository. This source reads the repository of `[playbook_repo]`
  (`api_url`, `repo`, `branch`, `token_file`), so `playbook_repo.enabled` must be `true`. No new secret is needed.
  You tell PatchSight which files to read and which host pattern the update playbook uses.

If you set `template_id` and `git_inventories` together, PatchSight refuses to start. If you set neither, it also refuses to start.
In both sources the answer is the same: covered, NOT COVERED, unknown or ignored. A file that is missing or cannot be parsed gives "unknown", never "covered".

| Key | Type | Default | Meaning |
|---|---|---|---|
| `enabled` | bool | `false` | Run the check. |
| `template_id` | int | none | Semaphore source: the Id of the Semaphore template that runs the OS update. Must be above 0. Not together with `git_inventories`. |
| `git_inventories` | list of strings | `[]` | Git source: paths of the host list files in the `[playbook_repo]` repository, from the repository root (for example `inventories/prod.ini`). A name that ends in `.yml` or `.yaml` is read as YAML, other names as INI. Up to 20 files. PatchSight reads them as one list. |
| `git_limit` | string | empty | Git source: the host pattern that the update playbook runs with (what `--limit` gives to `ansible-playbook`). Empty means every host of the files. Needs `git_inventories`. |
| `file_url` | string | empty | Semaphore source only: a URL template for host lists that are kept in a repository. It must contain `{path}`. https only. |
| `file_token_file` | string | empty | Semaphore source only: optional read token for `file_url`. Needs `file_url`. |
| `allow_http` | bool | `false` | Lab only. |
| `refresh` | duration | `1h` | `5m` to `24h`. |
| `ignore` | list of strings | `[]` | Host names that the check leaves out. |

Example of the Git source:

```toml
[playbook_repo]
enabled = true
api_url = "https://git.example.org"
repo    = "ops/ansible"
token_file = "secrets/repo_read_token"   # a read token is enough

[update_coverage]
enabled = true
git_inventories = ["inventories/prod.ini"]
git_limit = "linux:!legacy"
```

## `[playbook_repo]`: suggested playbooks

Why: PatchSight can suggest the right update playbook for a finding.

A playbook is a file that lists the steps of an update job. A repository is a place where files are stored with their history.
Forgejo and Gitea are two programs that host such repositories.

This section is off by default. It reads the repository read-only. See [PLAYBOOK-CHECK.md](PLAYBOOK-CHECK.md).
Other features can use the same read access: `[update_coverage] git_inventories` reads inventory files from this repository,
and the playbook check can use the playbook files of this repository when Semaphore is not configured.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `enabled` | bool | `false` | Read the repository and suggest playbooks. |
| `api_url` | string | none | The Forgejo or Gitea base URL. Required when enabled. https only. No query or fragment. |
| `repo` | string | none | `owner/name`. |
| `branch` | string | `main` | The branch to read. |
| `dir` | string | `playbooks` | The directory with the `*.yml` or `*.yaml` files. |
| `token_file` | string | empty | Optional read token. |
| `allow_http` | bool | `false` | Lab only. |
| `refresh` | duration | `1h` | `5m` to `24h`. |

## `[project_repos]`: own projects in private repositories

Why: Own software has no public advisory feed. Its dependencies do. PatchSight reads the lock files of your private Forgejo
or Gitea repositories and matches the dependencies for the hosts that run the project. A lock file lists the exact versions
that a program uses.

This section is off by default. PatchSight only reads (HTTP GET) and never connects to a host. It uses the same vulnerability
scan (Trivy) as for the language packages of a host, so `[trivy]` must be on.

**Which hosts run a project**

- Only repositories with a `[[project_repos.project]]` entry are read, and only for the hosts of the entry: the `hosts`
  list, or the hosts where `path` or `module` is detected.
- A git checkout on such a host whose origin is that repository on the server of `api_url` gives the version that runs.
  This needs `[mainsoftware] git_checkouts = true`. A checkout of any other repository is never read.

**What is read**

- A checkout: its HEAD commit. If the repository does not have it, PatchSight reads the tag that the checkout sits on,
  else the default branch, shows the findings and keeps the project "not covered". At the same host and path a checkout
  wins over an entry without `ref`.
- A project without a checkout: `ref`, else the default branch. It is covered only when `ref` is a tag or a commit.
  Without `ref`, or with a branch, PatchSight cannot tell which version runs: it shows the findings and keeps the
  project "not covered".
- Lock files in every directory, except below `vendor`, `node_modules` and `testdata`: `go.mod` or `go.sum`, `composer.lock`,
  `package-lock.json` or `npm-shrinkwrap.json`, `requirements.txt` or `poetry.lock`, `Cargo.lock`, `Gemfile.lock`.
  Development dependencies are included. An empty or cut-off `Cargo.lock`, `poetry.lock` or `Gemfile.lock` (no
  package, no `[metadata]` table, no `DEPENDENCIES` section) is a gap: the project is not covered.

**When a project is "not covered"**

The reason is shown on [Software modules](SOFTWARE-MODULES.md). Examples: the repository cannot be read, there is no lock
file, a manifest has no lock file, a file type is not supported (for example `yarn.lock` or `pom.xml`), a dependency has no
exact version, the last read is older than 26 hours, the language inventory of the host is not current (`patchsight.lang`), or the host runs Alpine or Arch Linux.
"Not covered" never means clean. If a later read fails, or a lock file cannot be parsed, PatchSight keeps the last
known dependencies and their findings.

**Rights of the token**

Give the token read access only to the repositories of your own projects. The repository name of a checkout comes from
the host, so PatchSight reads only repositories that the config names for that host. Anyone who can see a host in
PatchSight also sees the dependency findings of the repositories configured for it.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `enabled` | bool | `false` | Read the lock files. |
| `api_url` | string | from `[playbook_repo]` | The Forgejo or Gitea base URL. https only. Without it, `api_url`, `token_file` and `allow_http` of `[playbook_repo]` are used. |
| `token_file` | string | empty | Read token. Needs `api_url`. |
| `allow_http` | bool | `false` | Lab only. Needs `api_url`. |
| `refresh` | duration | `1h` | Time between two reads of one project, `5m` to `24h`. A new or changed checkout is read within a minute. |
| `origin_hosts` | list of strings | `[]` | Other host names of the server in checkout origins, for example a separate SSH name. |

Keys of a `[[project_repos.project]]` entry:

| Key | Type | Default | Meaning |
|---|---|---|---|
| `repo` | string | none | `owner/name`. |
| `path` | string | none | Install directory on the hosts. Set `path` or `module`, not both. |
| `module` | string | none | Identity of a software module (for example a Go module path). |
| `hosts` | list of strings | `[]` | Host names. Empty means every host where `path` or `module` is detected. |
| `ref` | string | empty | Tag, branch or commit to read. |

```toml
[project_repos]
enabled = true
api_url = "https://git.example.org"
token_file = "secrets/project_read_token"

[[project_repos.project]]
repo = "org/billing"
path = "/opt/billing"
hosts = ["app1", "app2"]
```

## `[llm]`: optional local AI

Why: an AI model can write short summaries and hints. PatchSight works fully without it. You can skip this section.

The AI is a language model that runs on your own network. The endpoint must speak the OpenAI-compatible protocol.
It adds display text and hints only. Every error means "no summary".

| Key | Type | Default | Meaning |
|---|---|---|---|
| `enabled` | bool | `false` | Use the AI. It also starts the background worker that extracts CVE preconditions. A precondition is a condition that must be true before a hole can be used. |
| `url` | string | `http://127.0.0.1:8086` | Base URL. PatchSight adds `/v1/chat/completions`. Use http or https. No credentials in the URL. |
| `model` | string | none | Model name. **Required** when enabled. |
| `api_key_file` | string | empty | Optional file with the API key. |
| `timeout` | duration | `60s` | Time limit per request, `1s` to `10m`. |
| `max_requests_per_hour` | int | `30` | Hard budget for all requests of one process, counted over a sliding hour (the last 60 minutes). `1` to `3600`. |
| `quiet_hours` | string | empty | `HH:MM-HH:MM`. It may wrap midnight. PatchSight sends no background requests then. |
| `time_zone` | string | `UTC` | An IANA time zone name, for example `Europe/Berlin`. It applies to `quiet_hours`. |

## `[notify]`: chat notifications

Why: your team sees new proposals in chat without opening PatchSight.

A notification is a short message plus a link into the UI. A notification never approves anything.
Approving means that an admin allows a proposal to run. It needs `public_url`.
When enabled, you need at least one of Rocket.Chat, Matrix or email. Rocket.Chat and Matrix are chat programs.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `enabled` | bool | `false` | Send notifications. |
| `allow_http` | bool | `false` | Lab only: `http://` for `public_url`, the webhook and the homeserver. It has no effect on email. Email is always encrypted. |
| `timeout` | duration | `10s` | Time limit per request, `1s` to `1m`. For email it is the limit for the whole SMTP session. PatchSight retries once on an HTTP 429 or 5xx error. It follows no redirects. |

### `[notify.rocketchat]` (EXPERIMENTAL)

A webhook is a URL that accepts chat messages from a program.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `webhook_file` | string | empty (off) | File with the incoming webhook URL. The URL contains a token. |

### `[notify.matrix]`

The homeserver is the Matrix server that holds your account.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `homeserver` | string | empty (off) | `https://matrix.example.org`. |
| `room_id` | string | none | The internal room id, like `!abc:matrix.example.org`. Do not use the alias. The bot must have joined the room. |
| `token_file` | string | none | File with the bot access token. You need all three keys together. |

### `[notify.email]`

Email is a third target. It sends the same events and the same text as the chat targets.
It is off until you set `host`, `from` and `to`.

The connection is always encrypted. PatchSight checks the server certificate against the system root certificates and, if you set `ca_file`, against that CA too.
You cannot turn the check off. With `tls = "starttls"`, PatchSight refuses to send when the server does not offer STARTTLS.
SMTP authentication (PLAIN) is used only inside the encrypted connection.
The sender and the recipients are fixed in this file. A message text cannot change them.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `host` | string | empty (off) | The SMTP server name, for example `mail.example.org`. It must match the certificate. |
| `port` | int | `587`, or `465` with `tls = "implicit"` | The SMTP port. |
| `tls` | string | `starttls` | `starttls` starts with a plain connection and then switches to TLS. `implicit` uses TLS from the first byte (port 465). |
| `ca_file` | string | empty | Optional file with extra CA certificates (PEM), for example your internal CA. |
| `username` | string | empty | Optional. The SMTP user name. Leave it empty for a relay that needs no login. |
| `password_file` | string | empty | File with the SMTP password. You need `username` and `password_file` together. The password is never a config value. |
| `from` | string | none | The sender address, for example `patchsight@example.org`. |
| `to` | list of strings | none | The recipient addresses. At least one. |

The mail is plain text in UTF-8. The subject is `[SEVERITY] title`. The body has the title, the text and the link into the UI.

### `[notify.digest]`

The weekly digest is one summary. It is off by default.
It needs `[notify] enabled = true`. It has two channels:

- **Mail.** The digest goes to the `to` addresses of `[notify.email]`. It uses the same encrypted connection. There is no second mail path. This channel is on while `[notify.email]` is set.
- **Matrix.** With `matrix = true` the digest also goes to the room of `[notify.matrix]`. It uses the same homeserver, room and token as the other messages. The Matrix digest is short. It has the counts, the top 5 act-now CVEs and one link to the web UI. The mail has the full lists.

You can use Matrix without `[notify.email]`. You can also set `email = false` to keep the digest out of the mailbox while `[notify.email]` stays on for alerts. PatchSight refuses to start when the digest has no channel, or when `matrix = true` and `[notify.matrix]` is not complete.
The links use `public_url`.

PatchSight sends at most one digest per week. Weeks run from Monday to Sunday in UTC. The time is in UTC, not in a local zone.
The last sent week is saved in the database. A restart does not send the same week again.
After a long downtime PatchSight sends one digest, not one for every missed week.
When you switch the digest on after its time in the week, the first digest goes out at once.
Each channel has its own saved week. If one channel fails, the other channel is still sent. A channel that was sent is not sent again.
If a channel fails, PatchSight tries that channel again with a growing wait until the week ends. The wait is 10, 20, 40, 80 and 160 minutes, then 320 minutes, then 6 hours between tries. A mail or Matrix outage of many hours does not cost the digest of the week. The failed tries are saved in the database. A restart does not start the tries again from zero and does not cause an immediate burst of tries.
If the week ends and the digest was never sent to a channel, PatchSight stops, writes an ERROR line (`digest: gave up, the digest of the week was never sent`) and saves the lost week. The `digest` line of `patchsight doctor` is a WARN while tries fail and for 2 weeks after a lost week. The next week starts with no failed tries.
If the send works but the database cannot save the sent week, PatchSight does not send again. It repeats the save at each tick until it works. A restart before the save worked can send the same week once more. PatchSight accepts this rare duplicate, because a lost digest is worse than a second copy.
The errors are in the log (WARN or ERROR level, without secrets).

| Key | Type | Default | Meaning |
|---|---|---|---|
| `enabled` | bool | `false` | Turns the digest on. |
| `matrix` | bool | `false` | Also sends a short digest to the `[notify.matrix]` room. |
| `email` | bool | `true` | Set `false` to not send the mail while `[notify.email]` is set. |
| `weekday` | string | `monday` | The day to send: `monday` to `sunday`. |
| `hour` | int | `8` | The hour to send, 0 to 23, in UTC. |
| `top` | int | `10` | The length of the top lists, 1 to 50. |

The subject is `[PatchSight] Weekly digest <first day> to <last day>`. The mail is plain text. It covers the last 7 days:

- how many CVEs ask for action now, and the change since the last digest;
- the top act-now CVEs, each with a link;
- new critical or KEV CVEs of the week;
- findings fixed in the week (needs `[history]`; without it the mail says it does not know);
- hosts with no scan, a failed scan or no good scan for 3 days;
- proposals that wait for approval.

When `[sla]` is on, the mail has one more part, "OVERDUE". It has two sub-parts: host findings and container image findings. Each gives the number of overdue findings, the number in each SLA tier and the most overdue findings, each with a link to `/cves/{id}`. A "more findings" line links to `/fix/overdue`. See [`[sla]`](#sla-sla-clock). When `[sla]` is off, the mail has no such part.

### `[[notify.target]]` (EXPERIMENTAL, tenants only)

These are named extra targets. A `[[tenant]] notify` list refers to them. A target belongs to exactly one tenant.

Each target must have its own channel. PatchSight refuses to load the configuration when a `room_id` is the room of `[notify.matrix]` or of another target, or when a `webhook_file` is the file of `[notify.rocketchat]` or of another target. At start, PatchSight also reads the webhook files and stops when two of them contain the same URL. Reason: the findings of one tenant must not go to all tenants or to another tenant.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `name` | string | none | Unique. It matches `[a-z0-9:-]{1,64}`: lower-case letters, digits, `:` and `-`, 1 to 64 characters. It must not be `rocketchat`, `matrix` or `email`. See the note after this table. |
| `kind` | string | none | `rocketchat`, `matrix` or `email`. |
| `webhook_file` | string | none | For kind `rocketchat` only. |
| `homeserver`, `room_id`, `token_file` | string | none | For kind `matrix` only. |
| `host`, `port`, `tls`, `ca_file`, `username`, `password_file`, `from`, `to` | | | For kind `email` only. They have the same meaning and checks as in `[notify.email]`. |

Note for `name`: PatchSight stores what it already sent to each target under this name (the delivery state).
If you rename a target, PatchSight starts a new state for it. Do not rename a target without a reason.

## `[chatbot]` (EXPERIMENTAL)

Why: people can ask a CVE id in chat and get an answer.

The bot answers CVE ids and links to allowlisted news articles. It runs as its own process:
`patchsight chatbot -config ...`. It opens the database read-only and reuses `[notify.matrix]`.
It needs `[notify]` enabled with Matrix. The rooms must not be end-to-end encrypted (the bot could not read them).

| Key | Type | Default | Meaning |
|---|---|---|---|
| `enabled` | bool | `false` | Turn the bot on. Other `[chatbot]` keys without it are an error. |
| `allowed_senders` | list of strings | `[]` | Matrix user ids (`@user:server`) whose messages the bot answers. **Required.** At most 100. |
| `rooms` | list of strings | all Matrix notify rooms | Limit the bot to some of the notify rooms. |
| `state_dir` | string | none | Absolute path. Only the bot may write there. It holds the sync position (where the bot stopped reading) and caches. The user of the bot must own the directory, and the group and others must not have write access (for example mode `0700`). Else the bot does not start. **Required.** |
| `article_domains` | list of strings | `[]` | Sites whose links the bot may read. An entry matches the host or a subdomain. It may carry a path, where `*` stands for one path segment. Lower-case ASCII only. Empty means the bot fetches no link. At most 100. |
| `redirect_domains` | list of strings | `[]` | Known short-link hosts. The bot follows a short link only to a target on `article_domains`. All hops must use https. At most 100. |

## `[nvd]`: NVD feed for external assets

Why: external assets have no Trivy scan. PatchSight finds their holes in the NVD list instead.

The [NVD](GLOSSARY.md#nvd) is the US national list of CVEs. External assets are things that PatchSight cannot scan. See [External assets](#external-assets-assets_file).
There is no default URL. An empty `url` means off. PatchSight then matches assets against KEV and CSAF only.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `url` | string | empty (off) | NVD CVE API 2.0 base address, or an internal mirror (a copy). https. No query or fragment. |
| `api_key_file` | string | empty | Optional key that raises the NVD rate limit. Needs `url`. |
| `refresh` | duration | `24h` | `1h` to `168h`. |
| `allow_http` | bool | `false` | Lab only. |

## `[csaf]` and `[[csaf_provider]]`: vendor advisories for external assets

Why: some makers publish their own security notices. PatchSight can read them for external assets.

[CSAF](GLOSSARY.md#csaf) is a standard format for such notices. A vendor here is the maker of the asset.
This part is off unless a `[[csaf_provider]]` is set. Only then does PatchSight send CSAF requests.
PatchSight never contacts a provider that no asset names. https only.

`[csaf]`:

| Key | Type | Default | Meaning |
|---|---|---|---|
| `refresh` | duration | `24h` | `1h` to `168h`. |
| `allow_http` | bool | `false` | Lab only. |

`[[csaf_provider]]`:

| Key | Type | Default | Meaning |
|---|---|---|---|
| `name` | string | none | Unique. It matches `[a-z0-9-]{1,32}`: lower-case letters, digits and `-`, 1 to 32 characters. Assets name it in their `csaf` list. |
| `url` | string | none | The vendor's `provider-metadata.json`. **Required.** |
| `mirror_url` | string | empty | PatchSight fetches this instead of `url`. It re-bases document URLs onto the mirror host. The vendor is then never contacted. |
| `max_age_days` | int | `365` | Only documents that changed within this many days, `30` to `1825`. |

## `[semaphore]`: Semaphore (EXPERIMENTAL when enabled)

Why: this section lets PatchSight start an update job after an admin approves a proposal.

[Semaphore](GLOSSARY.md#semaphore) is the program that runs the jobs.

With `enabled = false` (the default), PatchSight only analyses:

- It has no approve route.
- It starts no task.
- It reads no secret.
- It shows `url` only as a link.
- It uses the template catalog for the playbook check.

See the comment "Why there is no Task Runner token" in `config.example.toml`.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `enabled` | bool | `false` | Allow approvals that start fixed templates through Semaphore integrations. An integration is a URL that starts one template. Needs `url`, `status_token_file` and `project_id`. |
| `url` | string | empty | Semaphore base URL. https only. No credentials. |
| `allow_http` | bool | `false` | Lab only. |
| `status_token_file` | string | none | File with an API token that has the guest role. It reads task status only. |
| `project_id` | int | `0` | The Semaphore project id. Must be above 0 when enabled. |
| `stacks` | list of strings | `[]` | Allowed values for the `stack` variable. A stack is one group of containers that belong together. |

`[semaphore.templates.<name>]`:

| Key | Type | Default | Meaning |
|---|---|---|---|
| `alias` | string | none | The integration alias. It matches `^[A-Za-z0-9_-]{8,128}$`. Needed when `semaphore.enabled`. |
| `hmac_secret_file` | string | none | File with the HMAC secret of the integration. HMAC is a signature that proves a request is real. Needed when `semaphore.enabled`. |
| `allowed_vars` | list of strings | `[]` | Only `target_host`, `image_tag` and `stack` are allowed. PatchSight requires and checks each listed variable. |
| `fixes` | string | empty | Playbook check: `os_update`, `stack_update`, `disable_service`, `ip_limit`, `reboot` or `package_remove`. |
| `semaphore_template_id` | int | `0` | Playbook check: the template id in the project. Must be above 0. |
| `playbook` | string | empty | Playbook check: the relative path that the template must run. |

Set `fixes`, `semaphore_template_id` and `playbook` all together, or not at all.

## `[[tenant]]` (EXPERIMENTAL)

Why: one PatchSight can serve several customers or teams. Each one must see only its own hosts.

A [tenant](GLOSSARY.md#tenant) is one such customer or team.
Without any `[[tenant]]` block, every host belongs to one built-in tenant with the id `default`.
A host belongs to a tenant when one of its Zabbix host groups is in the tenant's `host_groups`.
See [TENANTS.md](TENANTS.md).

| Key | Type | Default | Meaning |
|---|---|---|---|
| `id` | string | none | Unique and stable. It matches `[a-z0-9-]{1,32}`: lower-case letters, digits and `-`, 1 to 32 characters. `default` is reserved. |
| `name` | string | none | Display name. |
| `source` | string | `default` | Inventory source. Only `default` (the `[zabbix]` section) exists. |
| `host_groups` | list of strings | none, **required** | The Zabbix host groups of the tenant. |
| `viewer_group` | string | none | The login group with read access to this tenant. |
| `admin_group` | string | none | The login group with admin access to this tenant. |
| `notify` | list of strings | `[]` | Names of the `[[notify.target]]` blocks for this tenant. |

## `[mcp]` (EXPERIMENTAL)

Why: AI agents can ask PatchSight questions through a fixed interface.

MCP (Model Context Protocol) is a standard way for AI agents to call tools. This is the agent API of PatchSight.
It is read-only, except that an agent can send feedback on a proposal.
It checks no token itself. A bearer-only oauth2-proxy must stand in front of it. Bearer-only means it accepts only a token, no login page.
See [MCP.md](MCP.md).

| Key | Type | Default | Meaning |
|---|---|---|---|
| `enabled` | bool | `false` | Start the listener. |
| `listen` | string | none | `unix:/path/mcp.sock` (recommended) or `host:port`. **Required** when enabled. It must differ from `listen` and `status_listen`. The MCP listener trusts the identity headers of the proxy, so a TCP address is refused unless `allow_tcp_listen = true`. |
| `allow_tcp_listen` | bool | `false` | Allow a TCP `listen` address. Use it for a lab only. PatchSight logs a warning at every start. |
| `allow_nonloopback` | bool | `false` | Allow a TCP address that is not loopback (together with `allow_tcp_listen`). |
| `allowed_origins` | list of strings | `[]` | Browser origins (`https://host[:port]`) that may call it. MCP clients send none. |

## `[diagnostics]`

Why: this section helps when you test or judge PatchSight. Do not use it in normal production.

Use it only for development and evaluation installs. An evaluation install is a test install for a trial.
It writes host names, package names, CVE ids and error texts to the log.
It never logs secrets, tokens or user names.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `log_snapshot` | bool | `false` | Write inventory, coverage, findings and proposals to the log from time to time. |
| `interval` | duration | `6h` | At least `10m`. |
| `max_findings_per_host` | int | `50` | `1` to `500`. The worst findings come first. |

## `[timeouts]`: limits of the long background builds

Why: on a very large database (about 1.5 million findings) a background build can take longer than its limit.
PatchSight then cancels the build and starts it again, and it never finishes. Raise the limit in that case.
Durations are Go duration strings, such as `5m`. The most you can set is `24h`.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `status_snapshot_build` | duration | `2m` | The limit of one background build of a status API answer. The status API shows an error when it cannot build an answer. |
| `db_job` | duration | `5m` | The limit of one background database job that builds a stored table: the package combination table and the stored header of `/vulns` and `/fix`. |

## `[history]`: patch history

Why: you can answer "When was CVE X fixed on host Y, and by which update?"

PatchSight records each package change and the life of each finding.
Design: [HISTORY-DESIGN.md](HISTORY-DESIGN.md).
The code default is off. The shipped deploy config sets `enabled = true`. To turn it off, delete the section or set `enabled = false`.
Durations are Go duration strings, such as `168h`.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `enabled` | bool | `false` | Record package changes, finding lives and image lives. A "life" is the time from when a finding appears until it closes. |
| `retain_findings` | duration | `17520h` (24 months) | How long PatchSight keeps closed host finding lives and the lives of retired image digests. |
| `gone_grace` | duration | `168h` (7 days) | PatchSight closes the lives of a host that is missing this long (reason `host_gone`). |
| `retain_daily_host_counts` | duration | `9480h` (395 days) | PatchSight keeps daily counts per host at daily detail this long. Then it keeps only the Mondays. |
| `prune_batch` | int | `5000` | The most rows that the nightly prune deletes per transaction. |
| `max_pkg_changes_per_host_day` | int | `10000` | Churn limit of the package change log. See "Churn limits" below. |
| `max_state_events_per_host_day` | int | `50` | Churn limit of the reboot flag and OS events. See "Churn limits" below. |

With `enabled = true`, you do nothing by hand. The first start fills the history with past events:

- It adds past fixes (`verified_fixed` proposals) and rollouts.
- The UI flags these entries as "backfilled" and shows approximate times.
- There is no flag for this, and there is nothing to run.

See [HISTORY-DESIGN.md](HISTORY-DESIGN.md), H10.

### Churn limits

The monitored host supplies its package list. A broken or hostile host can send a different list at each refresh.
PatchSight keeps the package change log forever, so the limits below stop one host from filling the shared database.
The day is the UTC day.

- `max_pkg_changes_per_host_day`: when a host has this many package change rows on one day, its next changed list opens an inventory gap.
  PatchSight then writes one `churn_limit` event and no more change rows for that host on that day.
  The first list of the next day closes the gap and writes the net changes, marked "after a gap".
  The state at the start and at the end of the gap is exact. Only the steps between them are merged.
- A diff that starts below the limit is always written in full.
  A full upgrade of all packages (for example 3000 packages) is therefore never cut, even with a small limit.
  One host writes at most the limit plus one list diff per day.
- `max_state_events_per_host_day`: when a host has this many `reboot_on`, `reboot_off` and `os` events on one day, a new flip does not add a row.
  It changes the last event of the same type of that day to the new time and value, so the last state of the day stays correct.
  PatchSight writes one `churn_limit` event per host and day.
- The host history page shows the `churn_limit` event. Look at the host when it shows: a normal patch day does not reach the defaults.
- `0` or no value selects the default. Set a higher value only when real patch days of your hosts reach the limit.

## `[sla]`: SLA clock

Why: you can see how long findings that have a fix stay open, and which ones are overdue.

The SLA clock only measures. It never blocks, changes or approves anything.
The code default is off. It needs `[history] enabled = true`, because it reads the finding lives of the patch history. PatchSight refuses to start with `[sla] enabled = true` and `[history]` off.
The overdue findings are in the web UI (see [Where it shows](#where-it-shows)) and in the weekly digest ([`[notify.digest]`](#notifydigest)). The digest has two parts: host findings and container image findings. It counts them apart, with the same tiers as the `/fix/overdue` page.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `enabled` | bool | `false` | Turns the clock on. This adds the "OVERDUE" part to the weekly digest and the overdue parts of the web UI. |
| `act_now_days` | int | `7` | Days allowed to fix a finding in the tier Now (and every CVE on KEV). 1 to 3650. 0 means the default. |
| `high_days` | int | `30` | Days allowed for the tier Soon. 1 to 3650. 0 means the default. |
| `rest_days` | int | `90` | Days allowed for the tier Plan. 1 to 3650. 0 means the default. |

### Rules

- **Only fixable findings count.** A finding with no fixed version is never overdue. This includes a parked finding, because a parked finding has no fix.
- **The clock starts when the fix first became available** for the finding on the host. It does not start at the first sighting of the finding.
  - PatchSight takes this time from the patch history (`finding_life.fix_at`): the time of the first scan that showed a fixed version.
  - The history only knows what it saw. A finding that was already open when the history started has no earlier record. For such a finding, the time is the first-seen time of the finding, and the history flags it as approximate. PatchSight does not make up an earlier time.
  - The first scan after a long scan gap shows the fix late. The clock then starts late too. This is a known limit.
- **The tiers.** The SLA clock uses the names of the priority tiers: Now (and KEV), Soon and Plan. Now also holds every CVE on the CISA KEV list. Soon and Plan hold the other findings of those priority tiers. The EPSS score and the severity do not move a finding between SLA tiers.
- **A tier change restarts the clock.** The clock starts again at the time of the scan that saw the new tier. A finding that disappears and returns within 7 days with the same tier keeps its clock. A CVE that is new on KEV moves its findings to the tier Now. The clock starts again at the time when PatchSight first saw the KEV entry (not at the date that CISA gives).
- **A change of the source does not restart the clock.** The vulnerability scan and NVD by CPE can report the same CVE for the same package. When the finding moves from one source to the other, it keeps its clock start, also when the new source gives it another tier.
- **An assessment pauses the clock.** A finding with a current `not_affected` assessment (the way to record an accepted risk) is exempt. When the assessment expires, the clock starts again at the expiry time. A newer assessment with another state (for example `affected`) ends the exemption. The clock then does not start again. It uses its earlier start.
- **Container image findings follow the same rules** and are counted apart from host findings.
  - The unit is one image digest, one CVE and one package. An image that runs in ten containers is one finding, because one new image fixes it.
  - Only digests that a container runs now count. An image that no container runs any more is not measured.
  - The clock starts at the scan that first showed a fixed version, or at the last tier change, or (for a CVE on KEV) at the time PatchSight first saw the KEV entry.
  - An image assessment is valid on its host. A finding is exempt only while every host that runs the image has a current `not_affected` assessment of that CVE for the image. When the last assessment expires, the clock starts again at the latest expiry time.

A finding is overdue when the time since its clock start is more than the limit of its tier.
The count of a host finding is one per host and per CVE source package. This is the unit of the finding lives. When the vulnerability scan and NVD by CPE both report a fix for one CVE and package, it counts once.

### Where it shows

The overdue parts exist only when `[sla]` is on. When it is off, the pages have no overdue number, and `/fix/overdue` does not exist (404); the old `/overdue` URL redirects there when it is on.

- **Start page.** The card "Overdue" gives the host findings and the image findings past their limit, with the count of each tier. Each number links to the list.
- **Overdue list** (`/fix/overdue`, the Overdue tab of To fix). One table of overdue findings. The tabs "Hosts" and "Images" switch the source. The tier links (all, Now, Soon, Plan) filter the list. Each column header sorts the whole list, not only the visible page, and "Items per page" sets the page size. The column "Overdue by (days)" is the time past the limit of the tier. Parameters: `source` (`hosts` or `images`), `tier` (0 Now, 1 Soon, 2 Plan), `host`, `digest` (images only), `sort`, `dir`, `per`, `page`.
- **Host page.** The facts line shows the overdue host findings of the host and the overdue image findings of the images that run on it. Each links to `/fix/overdue` with the filter `host`.
- **Image page** (`/images/{digest}`). The card "Overdue" lists the most overdue findings of the image. The column headers link to the full list of the image.
- **Containers** (`/containers`). A note over the table gives the number of overdue image findings with a link to the list.

The numbers on all pages come from the same query as the list, so a count and its list always have the same rows.

### Limits and speed

- The count does not change a finding. It is read at the time of the read. A new KEV entry, a new assessment or an expiry shows at once.
- With history off, the count is 0.
- The migration `0133_sla_clock.sql` adds a generated column and two indexes to `finding_life`. It stores no new data. At 1.5M findings, with more than 800 000 of them overdue (a worst case), the count takes about 170 ms for all hosts and about 125 ms for one tenant.
- The migration `0134_sla_images.sql` does the same for `image_life` (the generated column and the index `il_sla`) and adds the index `hd_repo` on the image repository of a digest. It stores no new data.
- The image findings use the same fields that the history already writes (`fix_at`, `tier_at`). No new tracking is needed.
- The migration `0135_sla_sort_indexes.sql` adds five partial indexes (CVE, package and fixed version of the open lives with a fix). A list page sorted by CVE, host or image, package or fixed version reads the lives in the order of an index and stops after the page. It does this when most findings are overdue. With few overdue findings it sorts only those, which is quick.
- Speed of the pages, measured on a generated fleet of 1.5M findings with a history, one page (page 3) of 100 rows, median of three runs:
  - With 71 000 overdue host findings and 125 000 overdue image findings: the counts take 20 ms (hosts) and 66 ms (images). A page sorted by CVE, host or image, package or fixed version takes 24 to 30 ms (hosts) and 58 to 109 ms (images). A page sorted by tier or time over the limit takes about 50 ms (hosts) and 100 ms (images). The counts for one host or one image take 10 to 17 ms.
  - Worst case, with 296 000 overdue host findings and 549 000 overdue image findings (nearly every finding with a fix is overdue): the counts take 34 ms and 140 ms. A page sorted by CVE, host or image, package or fixed version takes 23 to 25 ms (hosts) and 60 to 69 ms (images). A page sorted by tier or time takes 120 to 170 ms (hosts) and 285 to 295 ms (images).
  - Before the indexes of 0135, the worst case for the sort by CVE, host or package took 270 ms (hosts) and 830 ms (images).
  - The sort by tier or time reads the index parts of all tiers and sorts all overdue findings, so it grows with their number.

## `[cryptography]`: cryptography inventory

Why: the pages `/cryptography` show which cryptography algorithms your hosts offer (SSH, TLS, certificates, OpenSSL settings), and
which of them are weak or quantum-vulnerable. See [CRYPTO-EXPOSURE.md](CRYPTO-EXPOSURE.md).

Old name: this section was called `[crypto]` (and `[[crypto.rule]]`). The old name still works, and PatchSight logs one
deprecation line at start. Use only one of the two names: if both are set, PatchSight does not start. The URLs
`/crypto...` redirect to `/cryptography...`.

The data comes from the Zabbix item `patchsight.crypto.host`. Each host tests its own TLS ports and its own SSH settings and
sends the result (see [ZABBIX-KEYS.md](ZABBIX-KEYS.md), "Cryptography inventory"). PatchSight does not connect to your hosts for
this. A host without a current scan is UNKNOWN (not covered). This is never clean.
The section is off by default.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `enabled` | bool | `false` | Turns the cryptography inventory on. PatchSight then reads the item and rates the data with the policy. |
| `agent_max_age` | duration | `"72h"` | How old the scan of a host may be. An older scan makes the host not covered. 24h to 720h. |
| `match_cves` | bool | `false` | Matches the firmware components to CVEs by CPE (page `/firmware/matching`, column "CVE check" on the host page). Needs `enabled = true` and `[nvd] url`, or PatchSight does not start. See [FIRMWARE.md](FIRMWARE.md), "Matching to CVEs". |
| `network_probe` | bool | not set | The optional network probe, where PatchSight connects to the hosts itself (handshake only). Not set: the probe runs as in older versions and PatchSight logs a warning at start (`patchsight doctor` shows it too). Set `false` after the Zabbix agent rollout. `true` keeps it on without the warning. This probe will be removed in a later version. |

These keys apply only to the network probe (`network_probe` not `false`): `tls_ports`, `starttls_ports`, `ssh_ports`, `targets`,
`deep`, `concurrency`, `timeout`, `interval`, `jitter`, `probe_public`, `public_include` and `exclude`.
`exclude` takes host names, addresses or CIDRs. An excluded host is not probed. It stays visible: `/cryptography` and `patchsight doctor`
show it as "excluded", not as a gap. A host that is off (no report for over 24 hours) needs no entry: it shows as "offline" and gives no
warning. The default is an empty list.
`targets` with `network_probe = false` is an error. The key `replace_default_rules` and the `[[cryptography.rule]]` blocks apply to
all data. All keys, with their defaults and limits, are in [config.example.toml](../config.example.toml) and
[CRYPTO-EXPOSURE.md](CRYPTO-EXPOSURE.md).

The upgrade changes nothing for an existing config: with `enabled = true` and no `network_probe`, the probe keeps running. Set `network_probe = false` when the agent data is complete.

## `[app_plugins]`: plugins of web applications

Why: most vulnerabilities of web applications are in their plugins, themes and modules (WordPress, Drupal, Nextcloud, GLPI, Joomla, Moodle). No package manager knows them. This section keeps the plugin rows that the host job reports in the Zabbix item `patchsight.lang` and shows them on the host page. The job must also run with `PW_PLUGINS=1` (docs/ZABBIX-KEYS.md, "Plugins of web applications").

| Key | Type | Default | Meaning |
|---|---|---|---|
| `enabled` | bool | `false` | Keeps and shows the plugin rows. If it is off, PatchSight drops them. |

No advisory source exists for plugins yet. Each plugin is therefore "Not scanned", never clean.

## `[firmware]`: firmware inventory

Why: the page `/firmware` shows which firmware versions your physical hosts run (BIOS/UEFI, BMC, NICs, disks, fwupd
devices). See [FIRMWARE.md](FIRMWARE.md).

The data comes from the Zabbix item `patchsight.firmware`. Each host reads its own firmware and sends the result (see
[ZABBIX-KEYS.md](ZABBIX-KEYS.md), "Firmware inventory"). PatchSight does not connect to your hosts for this. A host
without a current scan is not covered. This is never "up to date". The section is off by default.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `enabled` | bool | `false` | Turns the firmware inventory on. PatchSight then reads the item. |
| `agent_max_age` | duration | `"72h"` | How old the scan of a host may be. An older scan makes the host not covered. 24h to 720h. |

## `[sandboxed]`: snaps, flatpaks and AppImages

Why: software in a snap, a flatpak or an AppImage file is not in the package list of the host. Without this section,
a host with such applications can look clean. PatchSight cannot see them.

The data comes from the Zabbix item `patchsight.sandboxed` (see [ZABBIX-KEYS.md](ZABBIX-KEYS.md), "Sandboxed
software"). The host script runs as the `zabbix` user and only reads. PatchSight does not connect to your hosts for
this. The section is off by default.

With `enabled = true`:

- A host that has no current list (no item, item unsupported, older than 24 hours, damaged value) is not covered.
  This is never "clean".
- Each snap, flatpak and AppImage that the host reports is shown in the software list of the host. It counts as not
  covered, because there is no reliable product match. It is never "clean".
- A list that can be incomplete (the host cut it at its limit, or a search timed out) is a coverage limit of the
  host.
- Directories that the `zabbix` user cannot read (most home folders, mode 0700) are shown as one entry "N directories
  not readable: AppImage files there are not checked". It counts as "not covered". It does not make the host unknown.
  To check the AppImage files there, give the `zabbix` user the right to enter the folders (see ZABBIX-KEYS.md).

| Key | Type | Default | Meaning |
|---|---|---|---|
| `enabled` | bool | `false` | Turns the inventory on. PatchSight then reads the item. |
## `[kmod]`: kernel modules and NIC drivers

Why: a kernel module that is built outside the kernel tree (DKMS, vendor `.ko` file) and that no package owns is not
covered by any CVE scan. With this section on, PatchSight shows such a module on the host as "not scanned" and counts it
as not covered. See [KMOD.md](KMOD.md).

The data comes from the Zabbix item `patchsight.kmod` (see [ZABBIX-KEYS.md](ZABBIX-KEYS.md), "Kernel modules and NIC
drivers"). PatchSight does not connect to your hosts for this. A host without a current list is not covered. This is never
"clean". The section is off by default.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `enabled` | bool | `false` | Turns the kernel module inventory on. PatchSight then reads the item. |
| `agent_max_age` | duration | `"48h"` | How old the list of a host may be. An older list makes the host not covered. 6h to 720h. |

## `[cryptography_libs]`: cryptography library list

Why: the page `/cryptography/libraries` shows which hosts and images run which cryptography library.
Old name: `[crypto_libs]` (and `[[crypto_libs.family]]`). It still works with a deprecation line. If both names are set, PatchSight does not start.
The list of package names is built in and on by default. Change it here.
See [CRYPTO-LIBRARIES.md](CRYPTO-LIBRARIES.md).

- `disable` (list of text): names of built-in families to remove. An unknown name is an error.
- `[[crypto_libs.family]]`: add a family, or replace the built-in family of the same name.
  `name` is required. `os`, `pypi`, `npm`, `composer`, `golang`, `java`, `cargo` and `nuget` are lists of package names.
  A name can end in one `*` to match a prefix. Case does not matter.

## Agent switch: `PW_LANG_BINARIES` (language scan on the host)

This is not a setting of PatchSight. It is a switch of the host job `pw-lang-scan` (Zabbix agent bundle). Why: Go and Rust programs that were copied to a host have no lockfile, so the normal scan does not see them.

Off by default. To switch it on, write `PW_LANG_BINARIES=1` in `/etc/patchsight/lang-scan.env` on the host. Make the directory `/etc/patchsight` first if it does not exist. The job then reads the build info of Go programs (including the Go version, matched as module `stdlib`) and the `.dep-v0` section of Rust programs built with cargo-auditable. A Go or Rust program without a readable list shows as "not scanned". Details: [ZABBIX-KEYS.md](ZABBIX-KEYS.md), section "Compiled Go and Rust programs".

## External assets (`assets_file`)

Why: some software runs on things that PatchSight cannot scan. It must still be watched.

This is a separate TOML file with `[[asset]]` blocks. It lists third-party software on:

- appliances (boxes sold with software inside),
- NAS devices (network storage),
- vendor VMs (virtual machines from a software maker),
- SaaS (software that you rent online).

Unknown keys or invalid values stop the start.
The database copies the file on every start (the file is the source of truth).
PatchSight never shows an asset as clean.
See [EXTERNAL-ASSETS.md](EXTERNAL-ASSETS.md) and [assets.example.toml](../assets.example.toml).

| Key | Type | Default | Meaning |
|---|---|---|---|
| `id` | string | none | Unique and stable. It matches `[a-z0-9-]{1,48}`. |
| `name` | string | none | Display name, one line. Required. |
| `tenant` | string | `default` | Required when `[[tenant]]` blocks exist. It must name a configured tenant. |
| `kind` | string | none | `manual`, `zabbix` or `saas`. |
| `cpe` | string | none | A [CPE](GLOSSARY.md#cpe) 2.3 string with a vendor and a product. A CPE is a standard name for a product. PatchSight ignores the version part of the string. |
| `hardware_cpe` | string | empty | Optional. A CPE 2.3 string of part `h` that names the hardware model of a firmware or software asset (part `o` or `a`). It is not allowed when `cpe` is itself part `h`. See docs/EXTERNAL-ASSETS.md, "Hardware assets". |
| `version` | string | empty | For kind `manual` only. Empty means unknown. For a hardware asset (`cpe` part `h`) it is the firmware version. |
| `owner` | string | empty | Free text, one line. |
| `review_days` | int | `90` | `1` to `3650`. |
| `csaf` | list of strings | `[]` | Names of `[[csaf_provider]]` blocks. |
| `csaf_products` | list of strings | `[]` | CSAF product ids that mean this asset. At most 50. |
| `kev_vendor`, `kev_product` | string | from the CPE | Override the names that PatchSight matches in the CISA KEV catalogue. |

`[asset.zabbix]`, for kind `zabbix` only:

| Key | Type | Default | Meaning |
|---|---|---|---|
| `host` | string | none | The technical host name in Zabbix. Find it in the Zabbix host settings, field "Host name". |
| `item_key` | string | none | The Zabbix item whose value holds the version. An item is one measured value of a host. |
| `version_re` | string | none | A regular expression (a text pattern) with exactly one capture group. The group picks the version out of the item value. |
| `max_age` | duration | `24h` | `5m` to `720h`. An item value that is older does not count. The version is then "unknown". |

## For developers

- `listen`: the Origin check applies to POST requests and uses `public_url`.
- `/vulns?fix=parked` is the web route that lists parked findings.
- `[history]` tables: `hist_hosts` and `hist_digests` are dimension tables (they hold ids and names).
  PatchSight keeps them even when `[history]` is off, because they are cheap and keep ids and tenant copies correct.
  Only the capture hooks are switched by `enabled`.
- `[history]` backfill: the flag in the UI is "backfilled". See H10 in [HISTORY-DESIGN.md](HISTORY-DESIGN.md).
- `kill_switch_path` is checked by the config validation in `internal/config/config.go`. It is required whatever `[semaphore]` says.
