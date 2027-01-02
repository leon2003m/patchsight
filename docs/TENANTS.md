# Tenants: how several customers share one PatchSight

This page explains tenants: how one PatchSight serves several customers or teams, and how each one sees only its own hosts.
You need it if you run one PatchSight for more than one customer, or if you want to know how PatchSight keeps their data apart.
Test steps and code details are in the sections near the end.

## What a tenant is

Why: you must know the words before you read the design.

- A [tenant](GLOSSARY.md#tenant) is one customer or team. Each tenant sees only its own [hosts](GLOSSARY.md#host).
  A host is one computer or server.
- A single-tenant install is a PatchSight with no tenants set. It works as it always did.
- [Zabbix](GLOSSARY.md#zabbix) is a monitoring program. PatchSight reads its hosts from Zabbix.
- A [host group](GLOSSARY.md#host-group) is a named group of hosts in Zabbix.
- An inventory source is the place where PatchSight reads hosts from. Today there is one: the `[zabbix]` section of the config.

Two models exist. The team decided on 2026-11-11 to support both, and to build model A first.

| Model | Meaning | State |
|---|---|---|
| **Model A** | One shared Zabbix. A tenant is one or more Zabbix host groups. | Build first. |
| **Model B** | One Zabbix per tenant. Each has its own URL and API token. | Later. |

Guiding line:

- Model B must be possible later without a rebuild of the data model. The data model is the way PatchSight stores its data.
- A single-tenant install must behave exactly as before.

## Status of the build

Why: the page names six build steps. This table says which are done.

| Step | What | State |
|---|---|---|
| 1 | The `[[tenant]]` config block, the built-in `default` tenant, assignment of hosts, the counters of unassigned and ambiguous hosts. | Built. |
| 2 | Scoped reads and route checks in the web UI. | Built. |
| 3 | Per-tenant notify targets and the per-tenant status endpoint. | Built. |
| 4 | Lab check with two Keycloak users. Notes are in "Lab checks". | Unverified. Notes exist. |
| 5 | External assets, which carry a tenant id from the start. | Unverified here. |
| 6 | Model B, when needed. | Not built. |

## Tenants live in the config, not in the UI

Why: tenant setup is security-relevant. It belongs in a file that people review and keep in git.

Tenants are edited rarely. A UI editor would be a new admin area for little gain.

Add one `[[tenant]]` block per tenant to the config file. See [CONFIG.md](CONFIG.md) for all keys.
An example:

```toml
[[tenant]]
id            = "acme"            # [a-z0-9-]{1,32}, stable, used in URLs and logs
name          = "ACME GmbH"
source        = "default"         # which inventory source; model B adds more sources
host_groups   = ["ACME/Linux", "ACME/Windows"]
viewer_group  = "patchsight-acme-viewer"
admin_group   = "patchsight-acme-admin"
notify        = ["rocketchat:acme", "matrix:acme"]   # names of configured targets
```

What each key means:

| Key | Meaning |
|---|---|
| `id` | Lower-case letters, digits or dashes, 1 to 32 characters. It never changes. PatchSight uses it in URLs and logs. |
| `name` | The display name. |
| `source` | The inventory source. Model A has one value: `default`. It is the `[zabbix]` section. |
| `host_groups` | The names of the Zabbix host groups of this tenant. Copy them from Zabbix. |
| `viewer_group` | The login group with read access. Create this group in your login system, for example [Keycloak](GLOSSARY.md#keycloak). |
| `admin_group` | The login group with admin access. |
| `notify` | The names of the chat targets of this tenant. You set them in `[[notify.target]]` blocks. See [CONFIG.md](CONFIG.md). |

Design decisions:

- With no `[[tenant]]` block, a built-in tenant `default` exists.
  It covers every host in `zabbix.host_groups`. It uses the existing groups and targets.
  So nothing changes for an existing install.
- The existing `admin_group` and `viewer_group` become **global**. A global group sees all tenants.
  This is the old behaviour. So users of an existing install need no change in the login system.
- Model B adds `[[source]]` blocks (a URL and a token file) and points tenants at them.
  The collector loops over the sources. The collector is the part of PatchSight that reads hosts from Zabbix. Nothing else changes.

## Host to tenant assignment

Why: every host must end up in the right tenant, or in a place where an admin can see the problem.

The collector assigns hosts at every refresh. A refresh is one read of Zabbix. It uses the Zabbix groups of the host.
PatchSight stores the result in the database as `hosts.tenant_id` and `hosts.source_id`. A new migration adds these columns.
A migration is a step that changes the database layout. It runs by itself at the start.

**A host must never silently drop out.** This is the same rule as in the host-name fix. Three cases exist:

| Case | What PatchSight does |
|---|---|
| The groups of the host match exactly one tenant. | The host belongs to that tenant. |
| The groups match **no** tenant, but the host is in the collected scope. | PatchSight scans the host. It assigns the host to no tenant. Only global admins see it. PatchSight counts it in `health.inventory.unassigned_hosts` and shows a banner. |
| The groups match **more than one** tenant. This is a config error. | PatchSight scans the host and assigns it to no tenant. It counts it in `health.inventory.ambiguous_hosts` and shows a banner. It does not show the host to both tenants. That would leak (show without permission) one tenant's host to another. |

Host names stay unique per install. So `/hosts/{name}` keeps working.
In model B, two sources can have a host with the same name, for example `web01`.
PatchSight already makes the name unique, and the source becomes part of the added suffix. URLs do not change.

## Who sees what

Why: a user of one tenant must not see data of another tenant.

- [oauth2-proxy](GLOSSARY.md#oauth2-proxy) is the login program in front of PatchSight. It tells PatchSight the groups of each user.
- PatchSight maps the groups of a user to a "scope". A scope is the list of tenants that the user may see.
  - A user in a global admin or viewer group sees everything. This includes hosts with no tenant.
  - Any other user sees the tenants whose `viewer_group` or `admin_group` match a group of the user.
  - The role per tenant follows the matched group. A role says what a user may do: viewer reads, admin also approves.
- The routes that approve an action check the admin role **for the tenant of the host**. They do not check it globally.
- **Fail closed** means: when in doubt, deny. A user with an empty scope gets a "403" page. The page names the group that the user lacks.
  The user never sees an empty list that looks like "no findings".
- Every read of stored data in the web layer takes a scope. PatchSight filters in the database query, not afterwards.
- A host, proposal or finding of another tenant gives "404 not found", not "403 forbidden".
  Then the user cannot even learn that the item exists.
- Global data is shared. This is CVE texts, advisories and the Trivy database. A [CVE](GLOSSARY.md#cve) is the public ID of one known security hole.
  [Trivy](GLOSSARY.md#trivy) is the scanner.
  A user reaches global data only through a host that the user may see.
  One exception exists: the detail text of an advisory. It holds nothing about a tenant.
- The audit log records the tenant for each action. The audit log is the list of all actions in PatchSight.

## What an admin must do

Why: two tasks are outside PatchSight. Tenant users cannot work until someone does them.

Infra (the team that runs your servers) owns both tasks. Decided with infra, option (a):
the install template builds the group list from the config, and CI checks it.

1. **Let tenant users through oauth2-proxy.**
   - The deploy compose file passes `--allowed-group=patchsight-viewer` and `--allowed-group=patchsight-admin` to oauth2-proxy.
   - That rejects a user who has only a tenant group, before PatchSight sees the user.
   - The install template builds the `--allowed-group` list from the config:
     the two global groups, plus the `viewer_group` and `admin_group` of every tenant.
   - CI (the automatic checks) checks that the rendered compose file has exactly the groups of the config.
   - Roll it out together with the live tenant mapping. It is deploy config of each install.
   - The lab proxy has no group filter. The lab is the test setup.
2. **Give each tenant its own route for the status endpoint.** See "Status API per tenant" below.

## Notifications

Why: a tenant gets chat messages about its own hosts only.

- A notification is a short chat message. A target is one chat place that receives messages.
  Two chat programs exist: Rocket.Chat and [Matrix](GLOSSARY.md#matrix).
- `[notify.rocketchat]` and `[notify.matrix]` are unchanged. They are the global targets (the operator targets).
- `[[notify.target]]` adds named extra targets. See [CONFIG.md](CONFIG.md). A target has:
  - `name`: `[a-z0-9:-]{1,64}`. It must not be `rocketchat` or `matrix`. Those names are reserved (kept for the global targets).
  - `kind`: `rocketchat` or `matrix`.
  - the same fields and checks as the global sections. Secrets are given as files.
  - An example is in `config.example.toml`.
- `[[tenant]].notify` lists target names.

Routing, in plain words:

| Host | Where the message goes |
|---|---|
| A host with a tenant | The targets of that tenant, and the global targets (if any). |
| A host with no tenant, or an ambiguous tenant | The global targets only. |
| A tenant with an empty `notify` list | The tenant gets nothing of its own. |

With no `[[tenant]]` and no `[[notify.target]]`, the behaviour is exactly as before.
Global targets also get everything, as before, if you set them.

Config errors. PatchSight finds them at start, even with `notify.enabled = false`, so a mistake shows early:

- an unknown target name,
- a duplicate target name,
- a name that is `rocketchat` or `matrix`,
- a target used by two tenants (it would share one channel between them),
- a target that no tenant uses (it would never send, so it is an error, not a warning).

`notify.enabled = true` needs at least one global target or one named target.

## Status API per tenant

Why: [Zabbix](GLOSSARY.md#zabbix) reads the health of PatchSight from a web address. Each tenant gets its own address.

The API (a way for programs to talk to PatchSight) works like this:

- `/api/v1/status` stays global. It is for the operator's Zabbix.
- `GET /api/v1/status/tenant/{id}` gives the same data for one tenant. `{id}` is the tenant id.
  It uses the same status listener. Zabbix calls it, not a person.
- The health counters stay global on `/api/v1/status`. A tenant endpoint shows only the hosts of its tenant.
- The tenant endpoint has the same JSON shape as `/api/v1/status`. JSON is a text format for data. The `health` part differs:

| Field | On the tenant endpoint |
|---|---|
| `health.host_count` | Counts this tenant's hosts only. |
| `health.trivy_db` | Kept. It is the age of the shared vulnerability database. |
| `health.inventory` | `last_ok_at`, `age_seconds`, `last_attempt_at`, `failed`, `reason` and `stale` are kept. They say if the inventory of the install is current. They say nothing about tenants. |
| `skipped_hosts`, `skipped_host_ids`, `unassigned_hosts`, `ambiguous_hosts` | **Absent.** They are global. They cannot be linked to one tenant. They would reveal other tenants or the tenant setup. A Zabbix template for a tenant must not depend on them. |

- Without an `assets_file`, `/api/v1/status` is unchanged byte for byte.
  With an `assets_file`, it gains the objects `assets` and `feeds` (see the "External assets" part of [ZABBIX-KEYS.md](ZABBIX-KEYS.md)). The tenant endpoint has them per tenant.
- A bad request gets a bare 404. This covers an unknown or invalid id, a trailing slash, extra path parts and encoded variants of the path.
  Methods other than GET give 405, only for a valid tenant path.
- PatchSight has no login code for this endpoint. The reverse proxy does the login.
  A [reverse proxy](GLOSSARY.md#proxy-reverse-proxy) is a program in front of PatchSight that receives all requests first.
  Here it is [Traefik](GLOSSARY.md#traefik). It uses Basic Auth: a user name and password per request.
- **Infra task for Traefik:** make one router per tenant path.
  - A router is a Traefik rule that sends one URL to PatchSight.
  - Match the exact path `/api/v1/status/tenant/<id>` and the method GET.
  - Give each router its own `basicAuth` users file (a file of user names and password hashes).
  - Then the credentials of tenant A cannot reach the path of tenant B.
  - No tenant user gets the global `/api/v1/status`.
  - Do not use a prefix router with one shared users file.

The reason for Basic Auth in the proxy is in the Zabbix status auth decision (see the project notes).

## Leak tests

Why: a leak between tenants is the worst fault of this feature. The build has tests for it.

A leak test is a test that tries to see data of another tenant.

- Setup: two tenants, CVEs that appear in both, packages with the same name, one unassigned host and one ambiguous host.
- For **every route in the route table**, the test sends a request as four users:
  a tenant A viewer, a tenant A admin, a global viewer, and a user with no matching group.
  The test goes through the whole table, so nobody can forget a new route.
  - Tenant A answers never contain host names, IPs, proposal IDs or finding counts of tenant B.
  - An object ID of tenant B gives 404.
  - The user with no group gets 403 everywhere, except for the static files (fixed files like images).
- The same check runs for the per-tenant status endpoint and for the notification routing.
- A lab check uses real Keycloak groups through oauth2-proxy: two test users and two host groups in the lab Zabbix.
  [Keycloak](GLOSSARY.md#keycloak) is the login system of the lab.

## Build order

1. The `[[tenant]]` config block and the built-in default tenant. The migration that adds `tenant_id` and `source_id`. Assignment in the collector. The counters of unassigned and ambiguous hosts. No visible change yet.
2. The `Scope` mapping, scoped reads and the route leak tests.
3. Per-tenant notify targets and the per-tenant status endpoint. The notification part is called step 3a in the code notes. The status endpoint part is the second half of step 3.
4. Lab check with two Keycloak users. See "Lab checks" below.
5. External assets, which carry a `tenant_id` from the start.
6. Model B, when needed: `[[source]]` blocks and a collector loop per source.

## Lab checks

Why: these checks prove that step 3 works in a real setup. They are the notes for step 4.

These steps are for testers. An admin does not need them. Run them on a developer machine in the repository.

- **Status endpoint.** The file `lab/auth/traefik-dynamic.yaml` has one exact-path router and one users file per tenant.
  1. Run `make -C lab/auth tenants tenants-on`.
  2. Run `PW_E2E_TENANT_SCOPE=1 python3 -I lab/auth/e2e.py`.
  3. The test expects these results:
     - 200, with only the hosts of the tenant, for the credentials of that tenant;
     - 401 for the credentials of the other tenant;
     - 401 for the global credentials on a tenant path;
     - 401 for the credentials of a tenant on `/api/v1/status`;
     - 401 for no credentials;
     - 401 or 404, and no data, for unknown or malformed ids.
  4. Traefik turns `%61cme` into `acme` before it picks a route. So that variant is the same endpoint and needs the same credentials. It is not a bypass.
- **Notify routing.** Run `make -C lab verify-notify-tenants`.
  - It starts a throwaway app with two tenants. Each has its own Rocket.Chat channel and Matrix room. A global room and channel exist too.
  - Real proposals for the lab hosts must arrive only in the rooms of the owning tenant, and in the global rooms.
  - The lab makes proposals only for `pw-debian13` (tenant acme) and `pw-ubuntu2404` (unassigned).
  - `pw-debian12` (tenant beta) has no upgrade that can fix it. So beta is checked in the negative only.
    Its rooms must stay free of the proposals of acme and of the unassigned host.
  - The unassigned host must show up in the global rooms only.
  - Not covered by the lab: a host that moves between tenants while a message waits, a tenant with no own targets, and a chat server that is down.
    Unit tests cover these.

## For developers

Code details of each step, as built.

### Step 1

- PatchSight checks `[[tenant]]` at load time:
  - `id` matches `[a-z0-9-]{1,32}`, is unique and is not `default` (reserved for the built-in tenant);
  - `host_groups` is required and not empty;
  - `source` is empty or `default`.
- `viewer_group` and `admin_group` are used from step 2. `notify` is used from step 3a.
- Migration `0022_tenants.sql` adds `hosts.tenant_id` (NULL means unassigned or ambiguous) and `hosts.source_id` (`default`).
  It also adds the counters in `refresh_state`. Existing hosts become `default` until the next refresh.
- The collector assigns on every refresh, after the `zabbix.host_groups` scope filter. It rewrites the columns each time.
  So a config change takes effect at the next run.
  PatchSight still collects and scans unassigned and ambiguous hosts. It logs an ambiguous host with the matching tenant ids.
- Counters: `health.inventory.unassigned_hosts` and `ambiguous_hosts` in the status API. They are always present and 0 without tenant blocks.
  They also appear in the diagnostics summary, and as a banner on every page.
- `assignNames` already derives a unique host name. In model B the source becomes part of the collision suffix.

### Step 2

- `Identity.Groups` comes from oauth2-proxy. It is parsed in `internal/web/auth.go`, which is **not changed**.
  A new function in a separate file maps the groups to a `Scope`:
  - a global admin or viewer group gives `Scope{All: true}`;
  - otherwise the set of tenant ids whose `viewer_group` or `admin_group` matches.
- Every store read that the web layer uses takes a `Scope` argument.
  No unscoped variant is reachable from `internal/web`. A test enforces this by listing the store methods that the web package calls.
  Filtering happens in SQL (`WHERE h.tenant_id IN (…)`), not afterwards in Go.
- `internal/web/scope.go`: `scopeOf(Identity)` gives a global role (global groups: all tenants and hosts with no tenant)
  plus a role per tenant (its `admin_group` or `viewer_group`). Without `[[tenant]]` blocks only the global groups count.
- `internal/store/scope.go`: `store.Scope{All, Tenants}`. The zero value is empty and matches nothing.
  Every read that the UI uses has a `...Scoped` variant that filters in SQL (`host IN (SELECT name FROM hosts WHERE tenant_id IN ...)`).
  The web package holds a narrow `webStore` interface.
  `scope_test.go` fails if the package calls a store method without a scope parameter, or builds a scope itself.
- `guard`: an empty scope gives 403 with the viewer groups named.
  Otherwise the highest role anywhere must reach the role of the route. Handlers check the role for the tenant of the host.
  Objects of another tenant give 404. A tenant viewer who approves gets 403.
- The banners for unassigned, ambiguous and skipped hosts are shown to global users only.
  Audit entries for a host get a ` tenant=<id>` tag (or `tenant=none`) inside `params`. The hash chain therefore covers it.
- A `/vulns?host=` filter that names a host outside the scope acts like an unknown host. The list is empty and the name is not echoed.
- Leak tests: `internal/web/leak_test.go`.
- Approvals: the write checks the host against `Scope.AdminStore()` inside its transaction.
  `AdminStore()` holds only the tenants that the user administers, or all hosts for a global admin.
  A refresh can move a host to a tenant where the user is only a viewer. This can happen between the role check of the handler and the write.
  Then PatchSight refuses the write.
  `FinishApproval` records the Semaphore task id of an approval that was just created. It is unscoped on purpose.
  So a reassignment during the call cannot lose the task id.
- The 403 text for an empty scope names only the global viewer group. A user in no tenant then does not learn which tenants exist.
  The full list of groups goes to the log.
- Known and accepted: a few scoped reads (`HostPackagesScoped`, `HostKernelBuildsScoped`) check visibility and then read, in two statements.
  A reassignment in between can show the own data of the host once to a user who just lost access. No other host's data is reachable.

### Step 3a (notifications)

- Fix proposals are the only sender today (`internal/proposalnotify`).
  A proposal belongs to one host, so one event belongs to one tenant.
- Every target (global or tenant) keeps its own cursor and backoff under its name in `notify_cursor` and `notify_backoff`.
  So the state survives restarts, per name.
- A tenant target skips events of other hosts. The cursor still moves past them.
- PatchSight reads the tenant of the host from `hosts.tenant_id` when it delivers the event, not when the event happened.
  A host that was reassigned in between is announced to its new tenant.
- If PatchSight cannot read the assignment, it sends nothing to a tenant target (fail closed). The target backs off.
- A new target starts at the end of the history. Adding a target or moving a host does not replay old events into a channel.
- `notify.Router` (`Send(ctx, tenant, msg)`) is the helper for any future direct sender.
  It sends to the global targets plus the targets of that tenant. Tenant "" means global only.
  Split a message that covers hosts of several tenants per tenant, or send it with tenant "" (global only).
  Never put the hosts of two tenants into one tenant message.
- Tests: `internal/proposalnotify/tenant_test.go`, `internal/notify/router_test.go`, `TestNotifyTargets*` in `internal/config/config_test.go`.

### Per-tenant status endpoint

- Package `internal/statusapi`, `HandlerSnapshot`, on the same status listener.
- `{id}` must match `^[a-z0-9-]{1,32}$` and be a configured tenant id.
  `config.EffectiveTenants()` gives these: the `[[tenant]]` ids, or `default` when there are none.
- Anything else gives a bare 404. This covers an unknown or bad id, `/api/v1/status/tenant/`, a trailing slash, extra segments,
  encoded variants (`%2F`, `%2e%2e`, `%61`: any request whose path needed escaping), and `..`.
- PatchSight ignores the query string.
- Methods other than GET give 405 only for a valid tenant path. 404 comes first, as on the global endpoint.
- The headers are the same as on the global endpoint (`no-store`, `nosniff`).
- PatchSight filters hosts in SQL (`Store.HostStatusScoped` with `TenantScope(id)`, the `hosts.tenant_id` column). It never filters the global list in Go.
- A host with no tenant (unassigned or ambiguous) is in no tenant response.
- If the source cannot scope, the endpoint answers 404, never the global list.
- The golden test `TestGlobalStatusGolden` checks that `/api/v1/status` is unchanged.
- Tests: `internal/statusapi/tenant_test.go` (`TestTenantEndpointNoLeak`, `TestTenantEndpointPaths`, `TestTenantEndpointDefaultAndDisabled`, `TestTenantHealthFields`, `TestTenantEndpointFollowsReassignment`).
- The Traefik rule for the exact path is `Path(`/api/v1/status/tenant/<id>`)` plus `Method(GET)`.
- The leak test iterates `Routes()`.
