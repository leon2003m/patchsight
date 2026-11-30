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

Old installs used the name patchwarden. These old names are still accepted:
`patchwarden-admin`, `patchwarden-viewer`, `patchwarden.db` and `/etc/patchwarden/config.toml`.
See the [changelog](../CHANGELOG.md).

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
| `listen` | string | `127.0.0.1:8080` | Address of the web UI. Write `host:port` or `unix:/path/web.sock`. A TCP address that is not loopback is refused unless `allow_nonloopback = true`. We recommend a unix socket that only oauth2-proxy can reach. |
| `allow_nonloopback` | bool | `false` | Allow a TCP `listen` address that is not loopback. Set it only behind a firewall that admits nothing but the proxy. |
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

| Key | Type | Default | Meaning |
|---|---|---|---|
| `kev_url` | string | empty (off) | CISA known-exploited-vulnerabilities list (JSON). |
| `epss_url` | string | empty (off) | EPSS daily scores (`csv.gz`). |
| `refresh` | duration | `24h` | `1h` to `168h`. A feed is stale (too old to trust) after three times this time. |
| `allow_http` | bool | `false` | Lab only. |

## `[vendor]`: vendor verdicts

Why: the maker of your operating system often knows more about a hole than the public lists.

A vendor here is the maker of your operating system: Debian, Red Hat or Ubuntu.
PatchSight shows their opinion as "Vendor says" next to findings. It is for display only. It changes no ranking.
An empty URL switches that source off. See [VENDOR-VERDICTS.md](VENDOR-VERDICTS.md).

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

Note for `third_party_repos`: a finding with no fix, in a package from a third-party apt repository, moves to the plan tier.
The plan tier is a lower tier for items that need planning, not quick action.
These findings stay in the higher tiers: a CVE on [KEV](GLOSSARY.md#kev), an [EPSS](GLOSSARY.md#epss) score above `[vex] epss_floor`, and a finding that a human has assessed.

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
It reads an update template and its host list from [Semaphore](GLOSSARY.md#semaphore) with the read-only status token.
Semaphore is a program that runs update jobs. A template in Semaphore is one saved job. The status token is a secret that can only read.
The section needs `[semaphore] url`, `project_id` and `status_token_file`. It needs them even when `semaphore.enabled = false`,
because PatchSight reads from Semaphore in both cases. `enabled = false` only stops PatchSight from starting tasks.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `enabled` | bool | `false` | Run the check. |
| `template_id` | int | none | The Id of the Semaphore template that runs the OS update. Must be above 0. |
| `file_url` | string | empty | A URL template for host lists that are kept in a repository. It must contain `{path}`. https only. |
| `file_token_file` | string | empty | Optional read token for `file_url`. Needs `file_url`. |
| `allow_http` | bool | `false` | Lab only. |
| `refresh` | duration | `1h` | `5m` to `24h`. |
| `ignore` | list of strings | `[]` | Host names that the check leaves out. |

## `[playbook_repo]`: suggested playbooks

Why: PatchSight can suggest the right update playbook for a finding.

A playbook is a file that lists the steps of an update job. A repository is a place where files are stored with their history.
Forgejo and Gitea are two programs that host such repositories.

This section is off by default. It reads the repository read-only. See [PLAYBOOK-CHECK.md](PLAYBOOK-CHECK.md).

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
When enabled, you need at least one of Rocket.Chat or Matrix. Both are chat programs.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `enabled` | bool | `false` | Send notifications. |
| `allow_http` | bool | `false` | Lab only: `http://` for `public_url`, the webhook and the homeserver. |
| `timeout` | duration | `10s` | Time limit per request, `1s` to `1m`. PatchSight retries once on an HTTP 429 or 5xx error. It follows no redirects. |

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

### `[[notify.target]]` (EXPERIMENTAL, tenants only)

These are named extra targets. A `[[tenant]] notify` list refers to them. A target belongs to exactly one tenant.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `name` | string | none | Unique. It matches `[a-z0-9:-]{1,64}`: lower-case letters, digits, `:` and `-`, 1 to 64 characters. It must not be `rocketchat` or `matrix`. See the note after this table. |
| `kind` | string | none | `rocketchat` or `matrix`. |
| `webhook_file` | string | none | For kind `rocketchat` only. |
| `homeserver`, `room_id`, `token_file` | string | none | For kind `matrix` only. |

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
| `state_dir` | string | none | Absolute path. Only the bot may write there. It holds the sync position (where the bot stopped reading) and caches. **Required.** |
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
| `listen` | string | none | `unix:/path/mcp.sock` or a loopback `host:port`. **Required** when enabled. It must differ from `listen` and `status_listen`. |
| `allow_nonloopback` | bool | `false` | Allow a TCP address that is not loopback. |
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

## `[history]`: patch history

Why: you can answer "When was CVE X fixed on host Y, and by which update?"

PatchSight records each package change and the life of each finding.
Design: [HISTORY-DESIGN.md](HISTORY-DESIGN.md).
The code default is off. A production install turns it on.
Durations are Go duration strings, such as `168h`.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `enabled` | bool | `false` | Record package changes, finding lives and image lives. A "life" is the time from when a finding appears until it closes. |
| `retain_findings` | duration | `17520h` (24 months) | How long PatchSight keeps closed host finding lives and the lives of retired image digests. |
| `gone_grace` | duration | `168h` (7 days) | PatchSight closes the lives of a host that is missing this long (reason `host_gone`). |
| `retain_daily_host_counts` | duration | `9480h` (395 days) | PatchSight keeps daily counts per host at daily detail this long. Then it keeps only the Mondays. |
| `prune_batch` | int | `5000` | The most rows that the nightly prune deletes per transaction. |

With `enabled = true`, you do nothing by hand. The first start fills the history with past events:

- It adds past fixes (`verified_fixed` proposals) and rollouts.
- The UI flags these entries as "backfilled" and shows approximate times.
- There is no flag for this, and there is nothing to run.

See [HISTORY-DESIGN.md](HISTORY-DESIGN.md), H10.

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
| `version` | string | empty | For kind `manual` only. Empty means unknown. |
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
