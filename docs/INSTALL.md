# Install PatchSight with Docker Compose

This page shows how to install PatchSight on one Docker host for production use. It is for admins who run Linux
hosts and Zabbix. If a word is new to you, see the [glossary](GLOSSARY.md). For a quick local try, use the
[quickstart](QUICKSTART.md). For operations detail (certificates, rotation, troubleshooting, backup tests), see the
[runbook](RUNBOOK.md).

This diagram shows how data flows. The arrows show the direction of the requests.

```
Browser -> reverse proxy (TLS) -> oauth2-proxy (OIDC login) -> PatchSight
Zabbix  -> reverse proxy (TLS, HTTP Basic Auth, GET /api/v1/status only) -> PatchSight status API
```

PatchSight has no login of its own. It trusts the identity headers that [oauth2-proxy](GLOSSARY.md#oauth2-proxy) sets.
An identity header is a web header that carries the user name and groups. Anyone who reaches PatchSight directly can
claim any identity. **PatchSight must never be reachable except through the proxy.**

V1 is analysis only. It starts nothing and never writes to Zabbix.

Type all commands in a terminal on the Docker host. A line that starts with `#` is a comment. Do not type it.

## 1. Prerequisites

Check each item before you start. Each item has a reason.

- **A Linux host with Docker Engine and the compose plugin.**
  - The developers tested Docker 29 and Compose 5. They did not test older Compose versions.
    If your Compose is older, upgrade it first.
  - `deploy/compose.yaml` uses these Compose keys: `cpus`, `mem_limit`, `pids_limit`, `sysctls`, `pull_policy`
    and `profiles`. A Compose version that does not know them fails with an error.
  - Check your version: `docker compose version`.
- **[Zabbix](GLOSSARY.md#zabbix) with agent 2 on the hosts that you want to analyse.**
  - The templates and agent scripts were developed and tested against Zabbix 8.0 LTS.
    The template files use the 8.0 export format.
  - The agent side supports Zabbix 6 and 7 (agent 2, active checks, [UserParameter](GLOSSARY.md#userparameter)).
    Nobody verified the template import on 6 or 7.
  - Agent 2 is the program on each host that sends data to Zabbix. An active check is a check that the agent starts
    itself. Hosts need no agent interface, because all items are active checks. An item is one data point (see the
    [Zabbix item](GLOSSARY.md#zabbix-item) entry).
- **An OIDC provider** such as [Keycloak](GLOSSARY.md#keycloak), with a realm (login area) that you control.
  oauth2-proxy talks to it. The provider must put the groups of the user into the `groups` claim.
- **A reverse proxy with TLS in front.**
  - The compose stack in `deploy/` includes [Traefik](GLOSSARY.md#traefik) with ACME certificates.
    ACME is a standard for automatic certificates. Point Traefik at your own ACME CA (certificate authority) or at a public one.
  - If you use another proxy, you must give it the same rules as `deploy/traefik-dynamic.yaml`:
    1. Send the UI to oauth2-proxy.
    2. Put `GET /api/v1/status` behind Basic Auth.
    3. Allow nothing else.
- **The Trivy vulnerability database.**
  - PatchSight scans offline. It never downloads the database during a scan.
  - A separate refresh job downloads it. The host needs internet access to the Trivy database registries
    (`mirror.gcr.io` and `ghcr.io`) for that job. You can use an internal [mirror](GLOSSARY.md#mirror) of them instead.
- **A DNS name for PatchSight**, for example `patchsight.example.com`.
  - Open inbound TCP port 443 from your users and from the Zabbix server.
  - Open port 80 for the redirect from http to https.
  - Open port 443 from your ACME CA if it uses the `tls-alpn-01` challenge (a way to prove that you own the name).
- **Outbound access from the containers** to your Zabbix API, your OIDC provider and, if configured, your chat server.
  PatchSight contacts nothing else unless you turn on a [feed](GLOSSARY.md#feed). A feed is a data source, for example
  the KEV list and EPSS scores.

## 2. Zabbix side

PatchSight gets all host data from Zabbix. This section prepares Zabbix.

### 2.1 Inventory template and agent scripts

The template tells Zabbix which data to collect. The agent scripts collect the data on each host.

1. In the Zabbix web UI, open Data collection, Templates, Import.
   Import `lab/zabbix/patchsight-template.yaml`.
2. Link the template to every host that you want to analyse.
3. On each of those hosts, install the agent scripts from `lab/agent/`.
   Do these steps as the root user. Replace `<repo>` with the path of your PatchSight checkout.

        install -d -m 0755 -o root -g root /usr/local/lib/patchsight
        install -m 0755 -o root -g root <repo>/lab/agent/pw-*.sh /usr/local/lib/patchsight/
        install -m 0644 -o root -g root <repo>/lab/agent/patchsight.conf /etc/zabbix/zabbix_agent2.d/patchsight.conf

   The first command makes the folder. The second command copies the scripts (including the compression wrapper
   `pw-compress.sh`) as root-owned files that nobody else can write.
   The third command copies the UserParameter file. A UserParameter file tells the agent which script runs for which item key.
   If you have the old `patchwarden.conf` on the host, delete it now. A key that is defined twice stops the agent.
4. Optional, on hosts with Python, npm or composer packages: enable the language scan timer.
   A systemd timer runs the scan on a schedule.
   The unit files `pw-lang-scan.service` and `pw-lang-scan.timer` are in `lab/agent/`.
   Copy both to `/etc/systemd/system/` first (unverified: the repository does not document this copy step).

        systemctl daemon-reload
        systemctl enable --now pw-lang-scan.timer

5. Open `zabbix_agent2.conf` on each host. Its usual path is `/etc/zabbix/zabbix_agent2.conf`.
   Use active checks only:
   - Set `ServerActive=` to your Zabbix server or proxy.
   - Delete the `Server=` line, or comment it out with `#`. A `Server=` line turns on passive checks.
   - Set `Hostname` to the host name in Zabbix.
   - Set `Timeout=30`.
6. Restart the agent: `systemctl restart zabbix-agent2`.

A missing item shows as "unknown" in PatchSight. It never shows as "clean".
Item formats are in [ZABBIX-KEYS.md](ZABBIX-KEYS.md).
Zabbix limits plain text items to 65535 bytes. The agent therefore compresses the lists.
PatchSight marks a host as "not covered" when a value is cut, damaged or older than 24 hours.

### 2.2 Read-only API user and token

PatchSight calls exactly three API methods: `host.get`, `item.get` and `history.get`.
The API is the web interface that programs use. A token is a secret key that proves who the caller is.

1. In Zabbix, create a user role. Switch UI access off. Allow only those three API methods (the API allowlist).
2. Create a user group with read permission on the host groups that PatchSight must see.
   Create a user in that group with the role.
3. Create an API token for that user.
4. Save the token to a file. Section 4 shows where.

### 2.3 Status template

The status template lets Zabbix read the health of PatchSight and raise alerts.

1. In Zabbix, import `lab/zabbix/patchsight-status-template.yaml`.
2. Link it to one host that represents PatchSight. A host without agent items is enough. The items are HTTP agent
   items (Zabbix calls a web address itself).
3. On that host, set these macros (Zabbix variables):
   - `{$PW.STATUS.URL}` = `https://patchsight.example.com/api/v1/status`
   - `{$PW.STATUS.USER}` = `pw-status` (default)
   - `{$PW.STATUS.PASSWORD}` as type "Secret text": the password that you create in section 4.
4. Make sure the Zabbix server (or proxy) trusts the certificate of your PatchSight host.
   If a private CA made the certificate, add the root certificate of that CA to the trust store of the Zabbix server
   (the list of certificates that it accepts).

The template delivers triggers (alert rules) for these events:

- critical findings,
- failed or stale scans,
- coverage unknown,
- PatchSight health problems: a stale Trivy database, a failing inventory refresh, no data, or a drop in the host count.

## 3. Get the image and the files

An image is the packaged program that Docker runs. You can build it from the source or pull a ready image.
Follow the steps in this order.

1. Get the source. Replace `<repository url>` with the address of the PatchSight git repository.

        git clone <repository url> /opt/patchsight/src
        cd /opt/patchsight/src
        git checkout v0.1.0                        # use a release tag

2. Get the image. Choose option A or option B.
   - **Option A (recommended): build.** `deploy/compose.yaml` names the image `patchsight:local` and has a build
     entry. This command builds it:

         docker compose -f deploy/compose.yaml --env-file deploy/.env build patchsight

     Run this command after you create `deploy/.env` (the step "Prepare the host files" below).
     The build needs network access only for the Trivy download. The build checks the sha256 fingerprint of the
     download. The Go modules are vendored (copied into the repository).
   - **Option B: pull.** A release tag `vX.Y.Z` publishes the image tags `X.Y.Z` (no `v`) and `latest` (linux/amd64). The `main` branch publishes no image.
     Replace `<owner>` with the name of the GitHub account that owns the repository.

         docker pull ghcr.io/<owner>/patchsight:0.1.0

     Then set `PW_IMAGE` in `deploy/.env` to `ghcr.io/<owner>/patchsight:0.1.0`.

   The compose file uses `pull_policy: never`. Compose never pulls an image by itself. The image must exist on the host first.
   If you build, you do not need to change `PW_IMAGE`. Its default is `patchsight:local`.

Prepare the host files. This table explains each command first.

| Command | Effect |
|---|---|
| `install -d -m 0750 -o root -g 65532 /opt/patchsight/secrets` | Makes the secrets folder. Mode 0750: the owner (root) has full access, group 65532 can read, others have no access. 65532 is the group ID that the containers use. |
| `install -d -m 0755 /opt/patchsight/ca` | Makes the folder for the CA root certificate. |
| `cp deploy/.env.example deploy/.env` | Copies the settings file. Git ignores `deploy/.env`. |
| `cp deploy/patchsight.toml.template /opt/patchsight/config.toml` | Copies the config template. |

Type the commands:

    install -d -m 0750 -o root -g 65532 /opt/patchsight/secrets
    install -d -m 0755 /opt/patchsight/ca
    cp deploy/.env.example deploy/.env
    cp deploy/patchsight.toml.template /opt/patchsight/config.toml

Then edit `deploy/.env`. Section 6 lists every value.

A CA is a certificate authority. If your ACME CA or your OIDC provider uses a private CA, put its root certificate
at the path in `PW_CA_ROOT_FILE`. The file format is PEM (a text file that starts with `-----BEGIN CERTIFICATE-----`).

If both use public CAs, you still need a PEM file at that path. The file must exist. Any valid PEM certificate is
accepted. Set `PW_OIDC_USE_SYSTEM_TRUST=true` in `deploy/.env`.

## 4. Secrets

A secret is a password or key. All secrets are files.
The containers run as user ID 65532 and group ID 65532. The secret files must be readable by this user and group.
Create them with `umask 077` (new files are private) or fix the modes afterwards.
Keep them out of git and out of unencrypted backups.

Go to the secrets folder first. The commands below write into the current folder.

    cd /opt/patchsight/secrets

`PW_SECRETS_DIR` in `deploy/.env` is the path of this folder. Its default is `/opt/patchsight/secrets`.

| File in `PW_SECRETS_DIR` | Content | How to create |
|---|---|---|
| `zabbix_token` | Zabbix API token of the read-only user | Copy it from Zabbix (section 2.2). |
| `audit_key` | Key of the HMAC chain of the audit log, at least 32 bytes | `openssl rand -hex 32 \| tr -d '\n' > audit_key` |
| `oauth2_client_secret` | Client secret of the OIDC client | Copy it from the client page of your OIDC provider (section 5). |
| `oauth2_cookie_secret` | 16, 24 or 32 bytes for the session cookie | `openssl rand -hex 16 \| tr -d '\n' > oauth2_cookie_secret` |
| `status_htpasswd` | A bcrypt `htpasswd` line for the user `pw-status` | See below. |

To save a token in a file, use this form. Replace the text in quotes with the real token:

    printf '%s' 'PASTE-THE-TOKEN-HERE' > zabbix_token

The audit key cannot be rotated or removed later. If you lose it, PatchSight cannot verify the audit log of the
database. Back it up with the database.

### Status API password

The Zabbix macro needs the clear-text password once. The file needs only the bcrypt hash (a one-way scrambled form).
The command below does these things:

- `openssl rand -hex 24` makes a random password.
- `docker run ... htpasswd -niB pw-status` reads the password and prints one line, `pw-status:<hash>`.
- `--network none` gives the container no network. `--rm` removes the container afterwards.

Type:

    STATUS_PASS="$(openssl rand -hex 24)"
    printf '%s' "$STATUS_PASS" | docker run --rm -i --network none --entrypoint htpasswd httpd:2.4-alpine -niB pw-status \
      > /opt/patchsight/secrets/status_htpasswd
    echo "$STATUS_PASS"      # paste into the Zabbix secret macro, then clear your scrollback
    unset STATUS_PASS

"Clear your scrollback" means: remove the printed password from your terminal window. In many terminals the command
`clear` does this. Close the window if it does not.

Check that the file holds one line: `cat /opt/patchsight/secrets/status_htpasswd`.

Then set the owner and the modes:

    chown root:65532 /opt/patchsight/secrets/*
    chmod 0640 /opt/patchsight/secrets/*

## 5. OIDC client

The OIDC client is the entry for PatchSight in your login server. Create it in the admin UI of your OIDC provider.
The names of the settings differ between providers. The values below are what PatchSight needs.

1. Create a confidential client. This means the client has a secret.
2. Allow only the standard flow (the normal browser login). Turn on PKCE with method S256 (an extra protection for the login code).
3. Set the redirect URI (the address where the provider sends the user after login) to
   `https://patchsight.example.com/oauth2/callback`.
4. Add a group membership mapper. It writes the group names into the `groups` claim.
   Write the names without a path.
5. Create two groups: `patchsight-admin` and `patchsight-viewer`. Add your users to them.
6. Copy the client secret into the file `oauth2_client_secret` (section 4).

Use MFA (a second login step, for example a code from an app) at the provider, at least for the admin group.

The stack configures oauth2-proxy for you. You do not need to change it. It accepts only the two groups.
It limits a login to 8 hours and checks the groups again every 15 minutes.

## 6. Configuration

This section sets the values that make the stack fit your network.

### 6.1 The settings file `deploy/.env`

Edit `deploy/.env`. This table gives the meaning of each value and an example.

| Variable | Meaning | Example |
|---|---|---|
| `PW_HOST` | The DNS name of PatchSight. | `patchsight.example.com` |
| `PW_BIND_IP` | The address that the host uses for ports 443 and 80. `0.0.0.0` means all addresses. | `0.0.0.0` |
| `PW_OIDC_ISSUER` | The issuer address of your OIDC realm. It must equal the `issuer` field at `<issuer>/.well-known/openid-configuration`. | `https://keycloak.example.com/realms/main` |
| `PW_OIDC_CLIENT_ID` | The client ID from section 5. | `patchsight` |
| `PW_ACME_CA_SERVER` | The ACME directory address of your CA. | `https://ca.example.com/acme/acme/directory` |
| `PW_ACME_CERT_HOURS` | The lifetime of the certificates in hours. Traefik plans the renewal from it. | `24` |
| `PW_CA_ROOT_FILE` | The PEM file with the CA root certificate (section 3). | `/opt/patchsight/ca/root_ca.crt` |
| `PW_OIDC_USE_SYSTEM_TRUST` | `true` if your OIDC provider uses a public CA. | `false` |
| `PW_SECRETS_DIR` | The secrets folder (section 4). | `/opt/patchsight/secrets` |
| `PW_CONFIG_FILE` | The config file (section 6.2). | `/opt/patchsight/config.toml` |
| `PW_IMAGE` | The image name (section 3). | `patchsight:local` |
| `PW_EDGE_SUBNET` | The address range of the Docker network for the proxy. It must not overlap your LAN (local network). | `10.77.44.0/24` |
| `PW_BACKEND_SUBNET` | The address range of the Docker network for PatchSight. It must not overlap your LAN. | `10.77.45.0/24` |

The example values are placeholders. Replace each of them.
`deploy/.env.example` ends in `.invalid`. A name that ends in `.invalid` never exists.

### 6.2 The config file `/opt/patchsight/config.toml`

Edit `/opt/patchsight/config.toml` and replace every `REPLACE-ME`. Then check that no `REPLACE-ME` is left:

    grep -n REPLACE-ME /opt/patchsight/config.toml            # must print nothing

The essential keys:

```toml
listen = "unix:/run/pw/web.sock"                # fixed by the compose file: no TCP port
status_listen = "unix:/run/pwstatus/status.sock"
public_url = "https://patchsight.example.com"   # exactly https://<PW_HOST>
admin_group  = "patchsight-admin"
viewer_group = "patchsight-viewer"
db_path = "/data/patchsight.db"
kill_switch_path = "/data/KILL"
audit_key_file = "/run/secrets/audit_key"

[zabbix]
url = "https://zabbix.example.invalid/api_jsonrpc.php"   # replace with your real Zabbix address
token_file = "/run/secrets/zabbix_token"
host_groups = []                                # empty = every host the token can read

[trivy]
enabled = true
cache_dir = "/data/trivy-cache"

[semaphore]
enabled = false                                 # V1: analysis only
```

Notes on the keys:

- Paths that start with `/data` or `/run` are paths **inside the container**.
  For example, `/run/secrets/audit_key` inside the container is the file `/opt/patchsight/secrets/audit_key` on the
  host. The compose file maps one to the other.
- `kill_switch_path` is the path of the kill switch. A [kill switch](GLOSSARY.md#kill-switch) is a file. When it
  exists, PatchSight stops all rollouts. In V1 nothing starts, so it stops nothing. An admin can create the file
  without the UI.
- `public_url` must be exactly `https://` plus your `PW_HOST`.

Unknown keys stop the start. Every key is in [CONFIG.md](CONFIG.md).
The optional parts are off until you configure them. These are container image scanning (`[images]`),
KEV and EPSS feeds, vendor verdicts, notifications and the local AI.

### 6.3 Host exposure

Exposure is how easy it is to reach a host from outside. The levels are `internet`, `dmz`, `lan` and `mgmt`.
PatchSight uses it to rank fixes. A person must set it. You must do this step, or the ranking is less precise.

1. Make a file `exposure.toml`. [EXPOSURE.md](EXPOSURE.md) shows the format and how to generate it.
2. Mount it into the container and set `[exposure] file` in `config.toml`.

Without the file every host is "unknown". "Unknown" ranks like `dmz`.

### 6.4 Optional parts

Optional chat notifications and the chat bot have their own override files:
`deploy/compose.notify.yaml` and `deploy/compose.chatbot.yaml`. An override file adds to the main compose file.
To use one, add `-f deploy/compose.notify.yaml` after `-f deploy/compose.yaml` in every compose command.
Rocket.Chat notifications, the bot and multi-tenancy are experimental.

## 7. Start

Type these commands in `/opt/patchsight/src`. Step 3 shows the first start. Run the commands one at a time.

1. Go to the source folder.

        cd /opt/patchsight/src

2. Check the compose file. Exit code 0 means that the files are consistent. Check with `echo $?`.

        docker compose -f deploy/compose.yaml --env-file deploy/.env config --quiet

3. Build the image if you chose option A in section 3.

        docker compose -f deploy/compose.yaml --env-file deploy/.env build patchsight

4. Start the stack.

        docker compose -f deploy/compose.yaml --env-file deploy/.env up -d

5. List all containers, also stopped ones (`ps -a`).

        docker compose -f deploy/compose.yaml --env-file deploy/.env ps -a

6. Load the Trivy database. Without it no scan runs, and the UI shows a banner.

        docker compose -f deploy/compose.yaml --env-file deploy/.env run --rm trivy-db

The last command runs `patchsight trivy-db-refresh`. It does these things:

- It downloads the database into a temporary folder.
- It checks the database.
- It swaps the database in as one step (atomically), so a scan never sees a half-written database.
- It also refreshes the Java database (the list of known holes in Java libraries).

Behind a mirror, pass `-java-db-repository` and `-- --db-repository`. The comments in `deploy/compose.yaml` show how.

Run the refresh every 6 hours. For example, use a systemd timer that runs the command above.
Set up the timer like any systemd timer: write a `.service` file with the command and a `.timer` file with
`OnCalendar=*-*-* 00/6:00:00`.
The UI warns when the database is older than 48 hours.

## 8. First login

1. Open `https://patchsight.example.com/`. You go to your OIDC provider.
2. Log in as a member of the group `patchsight-viewer` or `patchsight-admin`.
   To become a member, ask the admin of your OIDC provider to add you to the group.
   A user in neither group gets HTTP status 403 (not allowed).
3. Wait one poll interval. It is the time between two inventory reads from Zabbix. The default is 5 minutes.
   Then the hosts appear.
4. After the first scan, the page `/vulns` lists findings. A finding is one CVE on one package on one host.

## 9. Health and status endpoints

PatchSight has no separate health endpoint. The status API is also the liveness check (a check that PatchSight runs).
These two commands test it. The second command asks for the password. Type the password that you made in section 4.

    curl -sS -o /dev/null -w '%{http_code}\n' https://patchsight.example.com/api/v1/status                 # 401
    curl -sS -u pw-status https://patchsight.example.com/api/v1/status                                      # 200, {"version":1,...}

The first command prints only the HTTP status code. Expect 401 (not logged in). The second command logs in with
user `pw-status`. Expect a JSON text that starts with `{"version":1`.

- `GET /api/v1/status` returns numbers and states per host. It contains no CVE IDs, package names or links.
  It has no authentication of its own. The proxy enforces Basic Auth. Zabbix pulls it and raises the health triggers.
- `GET /api/v1/status/tenant/<id>` serves one tenant (multi-tenancy, experimental). It needs its own credentials at the proxy.
- Read the container logs: `docker compose -f deploy/compose.yaml --env-file deploy/.env logs patchsight`.
  Look for these things:
  - You see `status api listening`.
  - You do not see `inventory refresh failed`.
  - You do not see `AUDIT LOG VERIFICATION FAILED`.
  - After you load the database, you do not see `trivy DB missing`.
- Only the proxy publishes ports. Check this: `docker ps --format '{{.Names}} {{.Ports}}'`.
  Only the proxy container may show ports.

The full post-install checklist is in [RUNBOOK.md](RUNBOOK.md), section 14.

## 10. Upgrade

Updates are manual. Read the [changelog](../CHANGELOG.md) first.

1. Back up (section 11). Note the running image tag.
2. Check out the new release tag. Then build the image or pull `ghcr.io/<owner>/patchsight:X.Y.Z`.
3. Set `PW_IMAGE` in `deploy/.env` to the new tag. Run `docker compose ... up -d` (with the same `-f` and `--env-file` options as above).
4. Check the logs and the status endpoint.

Database migrations only go forward. A migration is a script that changes the database layout.
PatchSight does not support an older program on a migrated database.
To roll back, restore the backup from step 1 together with the old image.

The other images in the stack are pinned in `deploy/compose.yaml`. Pinned means that each image has a fixed version.
Change them only on purpose. Then test the login and the status pull again.

## 11. Backup

You must back up this state:

- the data volume (the SQLite database and the kill-switch file),
- `/opt/patchsight/config.toml`,
- `deploy/.env`,
- the secrets folder (above all `audit_key`),
- the CA file.

You do not need a backup of these:

- The Trivy database in the data volume. You can download it again.
- The ACME volume.

### Offline backup

An offline backup stops PatchSight for a few seconds. It makes the database file complete, because the WAL
(the write-ahead log, a side file of recent changes) is merged into it.

1. Stop PatchSight.

        docker compose -f deploy/compose.yaml --env-file deploy/.env stop patchsight

2. Copy the data volume into an archive. `<project>` is the compose project name. Find it with `docker volume ls`.
   The volume name ends in `_pw-data`. The command mounts the volume read-only (`:ro`) in a small `busybox`
   container, and `tar` writes a compressed archive to `/opt/patchsight/backup`.

        docker run --rm -v <project>_pw-data:/data:ro -v /opt/patchsight/backup:/backup busybox:1.38.0 \
          tar -C /data --exclude=./trivy-cache -czf /backup/pw-data-$(date +%Y%m%d-%H%M).tgz .

3. Start PatchSight again. Do this even if step 2 failed.

        docker compose -f deploy/compose.yaml --env-file deploy/.env start patchsight

4. Encrypt the archive and copy it off the host. For example, use `age` (see "Rules for every backup" below):

        age -r <public key> -o /opt/patchsight/backup/pw-data.tgz.age /opt/patchsight/backup/pw-data-<date>.tgz

### Online backup (no stop)

Take a consistent copy of each database with the backup function of SQLite. `<volume path>` is the folder of the
Docker volume. Find it with `docker volume inspect <project>_pw-data` (field `Mountpoint`).
Run the command as a user that may read the volume.

    sqlite3 <volume path>/patchsight.db ".backup /backup/patchsight.db"

Then archive that copy together with the config, `.env`, secrets and CA file.
Do not copy a live `.db` file with `tar` or `cp`. Without its `-wal` file the copy can be inconsistent.

### Rules for every backup

- Run it nightly.
- Keep at least 14 days.
- Encrypt to a key that is not stored on the host. For example, use `age` with the private key kept elsewhere.
- Test a restore regularly:
  1. Decrypt into a scratch directory (an empty temporary folder).
  2. Run `sqlite3 <restored db> "PRAGMA integrity_check"`. Expect the answer `ok`.

A restored database needs the `audit_key` that was in use when it was written.
The restore procedure is in [RUNBOOK.md](RUNBOOK.md), section 12.

## Migrating from patchwarden

PatchSight was called "patchwarden" before. This section is for you only if you ran it under the old name.
Do not just replace the files. The compose project, volumes, Zabbix keys, groups and config path carry the old name.
PatchSight still accepts the old Zabbix keys, the old config path and the old database name during the move.
The steps are in [RUNBOOK.md](RUNBOOK.md), section 18.
