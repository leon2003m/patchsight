# lab/auth: Keycloak + oauth2-proxy + PatchSight

Compose project `pwauth`, joins the existing lab network `pwlab_pwlab`
(start the lab first: `make -C lab up`). Everything binds to 127.0.0.1.

    make -C lab/auth up      # init secrets + realm, build the app image, start, wait healthy
    make -C lab/auth e2e     # python3 -I e2e.py (PASS/FAIL per check, exit 1 on failure)
    make -C lab/auth down    # keep volumes and secrets
    make -C lab/auth reset   # delete pwauth volumes AND .secrets, recreate (pwlab is not touched)

| Part | Image | Where |
|---|---|---|
| Keycloak (`start-dev`, H2) | `quay.io/keycloak/keycloak:26.8.2` | http://keycloak.localhost:18110 |
| oauth2-proxy (`keycloak-oidc`, PKCE) | `quay.io/oauth2-proxy/oauth2-proxy:v7.15.6-alpine` | http://127.0.0.1:18100 (use this) |
| Traefik (status API only) | `traefik:v3.7.13` | http://127.0.0.1:18105/api/v1/status (Basic Auth) |
| socat bridge | `alpine/socat:1.8.0.3` | shares Traefik's network namespace |
| PatchSight | built from `/Dockerfile` (distroless static, nonroot, `-trimpath`, vendored) | no published port |

Realm `patchsight`: groups `patchsight-admin`, `patchsight-viewer`; confidential
client `patchsight` (standard flow only, PKCE S256) with a group-membership mapper
(claim `groups`, no full path). Users `pw-admin`, `pw-viewer`, `pw-nobody`.
Passwords, client secret, cookie secret, Keycloak admin password and the admin's TOTP
secret (base32, pre-provisioned in the realm import) are generated into
`.secrets/` (gitignored, 0700), never printed. Rendered realm: `.secrets/patchsight-realm.json`.

**MFA**: conditional. Custom browser flow `browser-pw`: password for everybody, then
`Condition - user role` (realm role `pw-mfa`, granted by group `patchsight-admin`)
+ `OTP Form`. Viewers and nobody log in with password only; admins need a TOTP code.

**Issuer**: browser and oauth2-proxy both use `http://keycloak.localhost:18110/realms/patchsight`.
`*.localhost` resolves to loopback on the host; inside the `edge` network the Keycloak
container carries that alias and listens on the same port, so full OIDC discovery and
issuer/signature verification work unchanged.

**Isolation**: PatchSight listens on a unix socket (`/run/pw/web.sock`) in a volume
shared only with oauth2-proxy. It has no TCP port at all (it must be on `pwlab_pwlab` to
reach Zabbix/Semaphore, so a TCP bind would be reachable by every lab container).
Read-only rootfs, `cap_drop: ALL`, `no-new-privileges`. It runs as the host uid so it can read the
0600 token files mounted read-only from `lab/.secrets/` (`volume-init` chowns the data volumes).

oauth2-proxy sets `X-Forwarded-User/Email/Groups` (`--pass-user-headers`; groups are
comma-joined, which is what `internal/web/auth.go` parses).

The lab runs PatchSight as in V1: analysis only (`[semaphore] enabled = false`). No Semaphore token
or HMAC secret is mounted. `e2e.py` proves there is no approve path: no approve UI, no approvals
page, and `POST .../approve` is 404 for the admin session (a route that existed would answer 403 to
the bad CSRF token first). The approval path itself (`enabled = true`) is covered by the Go tests.

Note: Keycloak 26.8 marks its cookies `Secure` even over plain http. Browsers still send them to
`*.localhost` (trustworthy origin); `e2e.py` emulates that in its cookie jar.

## Multi-tenancy lab (docs/TENANTS.md, build-order step 4)

Extra Keycloak groups `patchsight-acme-viewer`, `patchsight-acme-admin` (carries `pw-mfa`, so TOTP like
`pw-admin`; secret `.secrets/otp-acme-admin.b32`) and `patchsight-beta-viewer`; users `acme-viewer`,
`acme-admin`, `beta-viewer` and `nogroup` (no PatchSight group), passwords in `.secrets/password-<user>`.
A fresh `make up` imports them (`scripts/init.py` renders them into the realm). On an already running lab:

    make -C lab/auth tenants       # idempotent: Keycloak groups/users via the admin API + Zabbix host groups

Zabbix host groups `ACME/Linux` and `Beta/Linux` (added by `lab/scripts/bootstrap.py`, also run alone as
`bootstrap.py tenants`; the read-only API user gets read rights on them): `pw-debian13` -> acme,
`pw-debian12` -> beta, `pw-ubuntu2404` -> neither (unassigned), `pw-tenant-both` (agentless Zabbix host,
no data) -> both (ambiguous).

oauth2-proxy needs no change: it has no `--allowed-group`, so every authenticated user, `nogroup`
included, reaches the app, which decides (403 for no matching group).

The tenant config is `patchsight-tenants.toml` (not the default). `make -C lab/auth tenants-on` appends it
to `patchsight.toml` and recreates only the PatchSight container (compose `PW_CONFIG`);
`tenants-off` goes back. `e2e.py` always checks login, TOTP, groups at the proxy and the nogroup 403; the
access-filter checks (acme sees only acme, beta host -> 404, global admin sees unassigned+ambiguous) are
SKIPped until you run `PW_E2E_TENANT_SCOPE=1 python3 -I e2e.py` against a build with step 2 and `tenants-on`.

Per-tenant status endpoint (step 3b): `traefik-dynamic.yaml` has one router per tenant with an exact path
(`/api/v1/status/tenant/acme`, `/tenant/beta`), each with its own `basicAuth` middleware and users file
(`.secrets/status-htpasswd-<id>`, user `pw-status-<id>`, generated by `scripts/init.py`; the global router keeps
`status-htpasswd`). A tenant's credentials work on that one path only: the global endpoint, another tenant's path
and everything else give 401 or 404. Adding a tenant means a router, a middleware and a users file (and an entry in
`STATUS_TENANTS` in `init.py`). With `PW_E2E_TENANT_SCOPE=1` and `tenants-on`, `e2e.py` checks the 200 with only
that tenant's hosts, the 401s across paths and credentials, unknown ids and the encoded path variant (Traefik
normalises `%61cme` to `acme` before routing, so it is the acme endpoint, not a bypass); without the switch these
checks are SKIPped. Per-tenant notification routing is checked by `make -C lab verify-notify-tenants`.

## Assessment chat check (docs/ASSESSMENT.md, "Chat")

    make -C lab/auth mcp-e2e           # MCP agent API through a bearer-only oauth2-proxy (docs/MCP.md); same prerequisites, restores tenants-on
    make -C lab/auth assess-notify     # needs make -C lab up, make -C lab/auth up and make -C lab/auth tenants

Opt-in. Creates (idempotently, like `make -C lab verify-notify-tenants`) a private Rocket.Chat channel and Matrix room
per tenant, generates `.secrets/patchsight-assess-notify.toml` (`patchsight.toml` + the global lab channel/room as
`[notify]` + per-tenant `notify = [...]` targets + the tenant blocks), and recreates ONLY the pwauth PatchSight
container with it (`compose.notify.yaml` adds the chat secret mounts). Through the real login (`e2e.py`'s `login`)
it saves assessments as `acme-admin` (acme host), as `pw-admin` (beta host, unassigned host) and tries one as
`acme-admin` on a beta host (404), then revokes the facts the assessments rely on (the system reopens them), and reads
the rooms: tenant room plus global room get the confirmation and the reopen, never the other tenant's room, nothing
for the refused write, no fact value anywhere, the note cut to at most 120 characters. PASS/FAIL per check, exit 1 on
any FAIL. It takes about 3 minutes (delivery tick plus a 35 s settle) and is repeatable: the revoke leaves every
assessed finding under investigation again. A trap puts the normal `tenants-on` config back at the end, also on
failure. Needs `lab/.secrets` (Rocket.Chat/Matrix tokens from `make -C lab verify-notify-tenants` setup).

## Tenants and external assets check (docs/TENANTS.md, docs/EXTERNAL-ASSETS.md step 7)

    make -C lab/auth tenants-assets-e2e     # needs make -C lab up, make -C lab/auth up and make -C lab/auth tenants

Opt-in, about 6 minutes, PASS/FAIL per check, exit 1 on any FAIL (a tenant leak is a FAIL). `scripts/tenants-assets.sh`
rebuilds the app image, starts `feedfix` (busybox httpd serving fixture NVD and CISA KEV feeds from `feedfix/`, so no
internet is needed; the product `brokenvendor:brokenprod` answers HTTP 500 for the "broken feed" case) and recreates ONLY
the patchsight container with a generated config: `assess-notify.py gen` (tenants, tenant rooms, global rooms) plus
`assets_file` (`assets-lab.toml`, 7 assets in two tenants, ids get a per-run suffix because reviews are append-only and a
chat message is sent once per asset and CVE), `[nvd]` and `[exploit]` at feedfix. A trap removes feedfix and restores the
`tenants-on` config. `scripts/tenants-assets.py check` then, through the real login, checks: per-tenant status counters
(`assets{affected,assess,review_due,version_unknown}`, `feeds{stale}`), that each tenant's users see nothing of the other
tenant, the unassigned or the ambiguous hosts on every UI page, that direct URLs of foreign hosts, assets and proposals are
404, the asset states (affected, versionless = assess and never clean, Zabbix item version, version unknown, feed stale),
that every table is sortable, reviews and `review_due`, that the cached KEV/NVD data survives a restart with the feed
server stopped, and the chat messages in the real Rocket.Chat and Matrix rooms. Not covered: the MCP endpoint (it has no
asset tools; its tenant scope is `make -C lab/auth mcp-e2e` and the Go leak tests). A lab still on the pre-rename realm
(container `pwauth-patchwarden-1`) is detected and handled (`PW_LAB_LEGACY=1`).
