# MCP agent API

This page is for two readers. The first is an infra engineer who must switch on the MCP interface of PatchSight. The second is a person who builds an AI agent that reads from it.
MCP (Model Context Protocol) is a standard way for an AI agent to call tools on a server. The agent in this page is a program that uses an AI model and calls PatchSight tools.

## What it does

PatchSight can serve an AI agent (for example the infra agent) over MCP. The transport is "streamable HTTP", which means ordinary HTTPS requests.

The agent can do these things:

- Read the fix proposals in priority order, with the inputs that placed them.
- Read hosts and findings.
- Read what can be fixed now on each host (`list_fix_actions`): host packages and containers.
- Leave feedback on a proposal.

The interface is analysis only (V1, see [GLOSSARY](GLOSSARY.md#v1)). Nothing is executed. The feedback changes no ranking, no proposal state and no assessment. The agent patches through Semaphore ([GLOSSARY](GLOSSARY.md#semaphore)) itself.

The interface is off by default (`[mcp] enabled = false`). In this state there is no listener and no socket.

Terms used on this page:

| Term | Meaning |
| --- | --- |
| Proposal | One recommendation to fix one host. See [GLOSSARY](GLOSSARY.md#proposal). |
| Finding | One known vulnerability (CVE) in one package on one host. See [GLOSSARY](GLOSSARY.md#finding). |
| CVE | A public ID for one security hole, for example `CVE-2026-12345`. See [GLOSSARY](GLOSSARY.md#cve). |
| Host | A computer that PatchSight watches. |
| Tenant | A separate group of hosts with its own users. See [GLOSSARY](GLOSSARY.md#tenant). |
| Viewer, admin | Roles. A viewer reads. An admin can also change data. |
| KEV | The CISA list of CVEs that attackers already use. See [GLOSSARY](GLOSSARY.md#kev). |
| EPSS | A score from 0 to 1 for how likely an attack on a CVE is. See [GLOSSARY](GLOSSARY.md#epss). |
| Tier | How urgent a finding is: `now`, `soon`, `plan` or `watch`. See [GLOSSARY](GLOSSARY.md#tier). |
| Exposure | How easy it is to reach a host from outside: `internet`, `dmz`, `lan` or `mgmt`. See [GLOSSARY](GLOSSARY.md#exposure). |
| Keycloak | The login server of your company. It issues the tokens. See [GLOSSARY](GLOSSARY.md#keycloak). |
| oauth2-proxy | A small program that checks a token before a request reaches PatchSight. See [GLOSSARY](GLOSSARY.md#oauth2-proxy). |
| Traefik | The reverse proxy (the front door) that receives all web requests. See [GLOSSARY](GLOSSARY.md#traefik). |
| Token (JWT) | A signed text that proves who the agent is. It expires after a short time. See [GLOSSARY](GLOSSARY.md#jwt). |
| Unix socket | A file that two programs on the same computer use to talk to each other. See [GLOSSARY](GLOSSARY.md#unix-socket). |
| HTTP 401 | The answer "I do not know who you are". |
| HTTP 403 | The answer "I know who you are, but you may not do this". |
| HTTP 429 | The answer "too many requests at once". |

## How a request is checked (auth chain)

Why this matters: PatchSight checks no token itself. It trusts the proxy in front of it. If someone could reach PatchSight without the proxy, that person could claim any identity.

```
agent --Bearer JWT--> Traefik /mcp --> oauth2-proxy (bearer-only) --X-Forwarded-*--> PatchSight mcp socket
                                          |
                                          +-- validates issuer, signature, expiry, audience against Keycloak
```

How to read the picture:

- "Bearer JWT" means the agent sends its token in the `Authorization` header.
- "Bearer-only" means the proxy accepts a token and never starts a browser login.
- The proxy checks four things: who issued the token (issuer), that the signature is real, that the token is not expired, and that the token is meant for PatchSight (audience).
- The proxy then passes the identity on in the headers `X-Forwarded-User`, `X-Forwarded-Email` and `X-Forwarded-Groups`.

Rules in PatchSight:

- PatchSight has no token code and no shared secret.
- Like the web UI and the status listener, the MCP listener trusts the reverse proxy.
- Only the proxy may reach the listener. Use a unix socket, or loopback with a firewall.
- It reads the three `X-Forwarded-*` headers. It maps the groups to a role and a tenant.
- No identity header gives 401. An identity in none of the groups gives 403.
- The group mapping is the same as in the web UI: the global `admin_group` and `viewer_group`, and the groups of each `[[tenant]]`.

Limits of the MCP listener, with the reason for each:

| Rule | Why |
| --- | --- |
| It serves only `POST /mcp`. | There are no browser routes and no cookies, so the browser CSRF rule does not apply. |
| Sessions are stateless. | No session ID exists that a second identity could reuse. |
| A request with an `Origin` header must come from `[mcp] allowed_origins`. | MCP clients send no `Origin` header. A header means a browser, which is not expected. |
| The body limit is 32 KB. | It stops very large requests. |
| JSON-RPC batch bodies are refused with 400. | One request must hold one call. |
| At most 4 calls run at the same time. The next call gets 429. | It protects the database from overload. |
| Reads use the read-only connection pool. | A read cannot change data. |
| One tool call may take 20 s. | It stops calls that hang. |
| The `http.Server` timeouts are the same as for the other listeners. | One rule for all listeners. |

What was checked in the lab (`make -C lab/auth mcp-e2e`). The lab is the test setup of the project, with a Keycloak and an oauth2-proxy:

- oauth2-proxy v7.15.6 with `--skip-jwt-bearer-tokens` accepts a client-credentials access token. It passes the `groups` claim as `X-Forwarded-Groups` and the `email` claim as `X-Forwarded-Email`.
- These tokens give an API-style 401: no token, garbage, tampered, `alg=none`, wrong audience and expired. An API-style 401 is a plain error answer and never a redirect to a login page.
- A valid token whose service account is in no group gives 403 from the app.
- Forged `X-Forwarded-*` headers from the client are stripped.

## Setup on production (for infra)

Why: the interface needs five parts that work together: PatchSight, Keycloak clients, a second oauth2-proxy, a Traefik route and a client. Do the steps in this order. Each step names the place where you type.

### Step 1: switch on the listener in PatchSight

1. Open the PatchSight config file `config.toml`. (You made it from `config.example.toml`.)
2. Find the `[mcp]` section. If it is missing, add it at the end of the file.
3. Set the keys as in this example:

   ```toml
   [mcp]
   enabled = true
   listen = "unix:/run/patchsight/mcp.sock"
   allowed_origins = []
   ```

4. Check that `listen` differs from the `listen` and `status_listen` keys in the other sections.
5. Check that only the PatchSight user and the proxy can open the directory `/run/patchsight`.
6. Restart PatchSight.

Result: the socket file `/run/patchsight/mcp.sock` exists.

### Step 2: create the Keycloak clients

A Keycloak client is one registered program in Keycloak. You need one resource client and one client per agent.

1. Open the Keycloak admin console. Select the realm of PatchSight.
2. Create the resource client. Open Clients, then Create client.
   1. Client ID: `patchsight-mcp`.
   2. Client authentication: on (this makes the client "confidential", it has a secret).
   3. Standard flow: off.
   4. Direct access grants: off.
   5. Service accounts roles: off.
3. Open the Credentials tab of this client and copy the client secret. The proxy needs it in step 3. The ID of this client is the audience of all tokens.
4. Create one client for each agent. For the infra agent, use the Client ID `pw-mcp-infra`.
   1. Client authentication: on.
   2. Service accounts roles: on.
   3. Standard flow: off.
   4. Direct access grants: off.
   5. Open the Client scopes tab, then the dedicated scope of the client, and set Full scope allowed to off.
5. Add two mappers to the dedicated scope of the agent client.
   1. A mapper of type Audience. Included client audience: `patchsight-mcp`. Add to access token: on.
   2. A mapper of type Group Membership. Token claim name: `groups`. Full group path: off. Add to access token: on.
6. Open the Service account roles tab of the agent client. Open the user of the service account.
   1. Set an email address. The proxy needs the `email` claim.
   2. Join a group that maps to viewer. For the infra agent, use the global `viewer_group`. For an agent of one tenant, use the `viewer_group` of that `[[tenant]]`.

The reference for these settings is the script `lab/auth/scripts/mcp.py`. It applies the same settings to the lab Keycloak.

### Step 3: start a second oauth2-proxy

Why: the web UI proxy starts browser logins. The MCP proxy must never do this. Use a second instance with its own settings. Do not reuse the web UI instance or its cookie secret.

1. Make a secret file for the cookie. Type, for example:

   ```
   dd if=/dev/urandom bs=32 count=1 2>/dev/null | base64 | tr -d '\n' | tr -- '+/' '-_' > /etc/oauth2-proxy-mcp/cookie_secret
   ```

2. Save the client secret from step 2 in the file `/etc/oauth2-proxy-mcp/client_secret`. Set the file mode to `0600`.
3. Start oauth2-proxy with these options. In the lab they are the `command:` list of the service `oauth2-proxy-mcp` in `lab/auth/compose.yaml`. Replace the values in `< >`.

   ```
   --provider=keycloak-oidc
   --oidc-issuer-url=https://<keycloak-host>/realms/<realm>
   --client-id=patchsight-mcp
   --client-secret-file=/etc/oauth2-proxy-mcp/client_secret
   --cookie-secret-file=/etc/oauth2-proxy-mcp/cookie_secret
   --cookie-name=_pwmcp_proxy
   --skip-jwt-bearer-tokens=true
   --api-route=^/
   --oidc-groups-claim=groups
   --pass-user-headers=true
   --pass-access-token=false
   --pass-authorization-header=false
   --upstream=unix:///run/patchsight/mcp.sock
   ```

What the important options do:

| Option | Effect |
| --- | --- |
| `--skip-jwt-bearer-tokens=true` | The proxy accepts a bearer token. |
| `--api-route=^/` | A bad token gives 401 and never a redirect to a login page. |
| `--oidc-groups-claim=groups` | The proxy reads the groups from the `groups` claim. |
| `--pass-user-headers=true` | The proxy sends the `X-Forwarded-*` headers to PatchSight. |
| `--pass-access-token=false`, `--pass-authorization-header=false` | PatchSight never receives the token. |
| `--upstream=unix:///run/patchsight/mcp.sock` | The proxy forwards requests to the socket from step 1. |

The lab file has more options for the test setup (for example `--cookie-secure=false`). Do not copy them to production.

### Step 4: add the Traefik route

Why: only the path `/mcp` may reach the MCP proxy. Nothing else must be reachable.

1. Open the Traefik dynamic config (or the labels of the proxy container).
2. Add a router with this rule. Use a host name of your choice and TLS.

   ```
   Host(`patchsight-mcp.example`) && PathPrefix(`/mcp`)
   ```

3. Point the router at the oauth2-proxy of step 3.
4. Do not route the `/oauth2/*` paths of the proxy. The Keycloak client has no browser flow, so no session can start in any case.
5. Optional: for OAuth discovery, also route the two metadata paths. See "OAuth discovery (RFC 9728)".

### Step 5: close the socket

1. Type `ls -ld /run/patchsight /run/patchsight/mcp.sock`.
2. Check that only the PatchSight user and the proxy user can open the directory and the socket.
3. If another user can open them, change the owner, the group or the mode.

### Step 6: test

1. Get a token. Use the command in "Client config" below.
2. Send a request without a token:

   ```
   curl -i -X POST https://patchsight-mcp.example/mcp
   ```

   Expected: `401`.
3. Send the token with the MCP client (see below). Expected: the tools are listed.

## Client config (Claude Code)

Why: the agent must send a fresh token with every session. A token lives only a short time. When it ends, the proxy returns 401.

The agent gets a token with the "client credentials grant" (the program logs in with its own ID and secret, not with a person). Then it passes the token as a header.

1. Create a file that only the agent can read. Put the client secret of the agent client in it:

   ```
   install -m 600 /dev/null /etc/patchsight-mcp/client_secret
   printf '%s' '<client secret>' > /etc/patchsight-mcp/client_secret
   ```

2. Create the helper script `/usr/local/bin/patchsight-mcp-headers` and make it executable. It must print `{"Authorization": "Bearer <access token>"}`. It gets the token with a `POST` to `<keycloak>/realms/<realm>/protocol/openid-connect/token` with `grant_type=client_credentials`, `client_id` and `client_secret`. Example:

   ```
   #!/bin/sh
   token=$(curl -s -X POST \
     "https://<keycloak-host>/realms/<realm>/protocol/openid-connect/token" \
     -d grant_type=client_credentials -d client_id=pw-mcp-infra \
     --data-urlencode client_secret@/etc/patchsight-mcp/client_secret |
     jq -r .access_token)
   printf '{"Authorization": "Bearer %s"}\n' "$token"
   ```

3. Open the MCP config file of Claude Code (`.mcp.json` in the project folder). Add this entry:

   ```json
   {
     "mcpServers": {
       "patchsight": {
         "type": "http",
         "url": "https://patchsight-mcp.example/mcp",
         "headersHelper": "/usr/local/bin/patchsight-mcp-headers"
       }
     }
   }
   ```

4. Start Claude Code in that folder and run `/mcp`. The server `patchsight` must show as connected.

For a quick test you can use one command in a terminal instead. It stores a token that ends soon:

```
claude mcp add --transport http PatchSight https://patchsight-mcp.example/mcp --header "Authorization: Bearer <token>"
```

## OAuth discovery (RFC 9728)

Why: an interactive MCP client (for example OpenCode) can find the login server by itself. On a 401 it reads the header `WWW-Authenticate: Bearer resource_metadata="<URL>"`. It gets that URL and reads the name of the authorization server from the JSON. This is "OAuth 2.0 Protected Resource Metadata" (RFC 9728). It is off by default.

PatchSight does not verify tokens for this feature. The document is static data from the config. The bearer-only oauth2-proxy stays the only part that validates a token.

### What the endpoint returns

When the feature is on, the MCP listener serves `GET` and `HEAD` on two paths:

- `/.well-known/oauth-protected-resource`
- `/.well-known/oauth-protected-resource/mcp` (the RFC 9728 form: the path of `resource` is added at the end)

Example response (`Content-Type: application/json`, `Cache-Control: public, max-age=300`):

```json
{
  "resource": "https://patchsight-mcp.example/mcp",
  "authorization_servers": ["https://keycloak.example/realms/patchsight"],
  "scopes_supported": ["openid", "email", "groups"],
  "bearer_methods_supported": ["header"]
}
```

- `scopes_supported` is not in the document when the config has no scopes.
- Other methods get `405`. Other paths below `/.well-known/` get `404`.
- These paths need no identity. PatchSight does not read the identity headers or the database for them.
- When the feature is off, the paths give `404` as before.

When the feature is on, the `401` of PatchSight (no usable identity) also has this header:

```
WWW-Authenticate: Bearer resource_metadata="https://patchsight-mcp.example/.well-known/oauth-protected-resource/mcp"
```

The URL is the scheme and host of `resource`, then `/.well-known/oauth-protected-resource`, then the path of `resource`. A `403` has no such header.

### Config keys

Add this block below `[mcp]` in `config.toml`:

```toml
[mcp.resource_metadata]
resource = "https://patchsight-mcp.example/mcp"
authorization_servers = ["https://keycloak.example/realms/patchsight"]
scopes_supported = ["openid", "email", "groups"]
```

| Key | Effect |
| --- | --- |
| `resource` | The public https URL of the MCP endpoint. Required. No user info, no query, no fragment, no percent escape. The path may only have the characters `A-Z a-z 0-9 . _ ~ -` and `/`. |
| `authorization_servers` | The https issuer URLs of the authorization servers (for Keycloak: `https://<keycloak-host>/realms/<realm>`). 1 to 8 entries, no query, no fragment. |
| `scopes_supported` | Optional. The scopes that a client can ask for (RFC 6749 scope tokens, at most 32). |

When the block is missing, the feature is off. PatchSight checks the block only when `mcp.enabled = true`.

### oauth2-proxy: let the metadata through without a token

The bearer-only oauth2-proxy returns its own `401` before PatchSight gets the request. Add these options to the MCP proxy (step 3) so that only the two metadata paths, only with `GET` and `HEAD`, reach PatchSight without a token:

```
--skip-auth-route=GET=^/\.well-known/oauth-protected-resource(/mcp)?$
--skip-auth-route=HEAD=^/\.well-known/oauth-protected-resource(/mcp)?$
--skip-auth-strip-headers=true
```

- The regular expression is anchored at the two ends. Change `(/mcp)?` when the path of `resource` is not `/mcp`.
- oauth2-proxy compares the path of the request only (not the query) and refuses paths with `//`, `;`, `\` or dot segments.
- `--skip-auth-strip-headers=true` is the default. On a skipped path, the proxy removes the `X-Forwarded-*` headers that the client sent. The option makes this explicit.
- In a Docker Compose file, type `$$` for each `$` (see `lab/auth/compose.yaml`).

### Traefik: route the metadata and add the header to the 401

1. Route the metadata paths to the MCP proxy, in addition to `/mcp` (step 4):

   ```
   Host(`patchsight-mcp.example`) && (PathPrefix(`/mcp`) || Path(`/.well-known/oauth-protected-resource`) || Path(`/.well-known/oauth-protected-resource/mcp`))
   ```

2. The `401` of oauth2-proxy has no `WWW-Authenticate` header. Add it with a headers middleware on the MCP router:

   ```yaml
   http:
     middlewares:
       pw-mcp-discovery:
         headers:
           customResponseHeaders:
             WWW-Authenticate: 'Bearer resource_metadata="https://patchsight-mcp.example/.well-known/oauth-protected-resource/mcp"'
     routers:
       pw-mcp:
         rule: "Host(`patchsight-mcp.example`) && (PathPrefix(`/mcp`) || Path(`/.well-known/oauth-protected-resource`) || Path(`/.well-known/oauth-protected-resource/mcp`))"
         middlewares: [pw-mcp-discovery]
         service: pw-mcp-proxy
         tls: {}
   ```

   Traefik adds the header to all responses of the router, not only to the `401`. A client reads it only on a `401`, so this is not a problem. The value must be the same URL as the header of PatchSight.

The lab has no Traefik route for the MCP proxy (the proxy listens on `127.0.0.1:18115`). For this reason, the lab tests only the oauth2-proxy part (`make -C lab/auth mcp-e2e`).

### Keycloak: a client for an interactive MCP client

An interactive client (a person logs in in a browser) needs its own Keycloak client. Do not change the resource client `patchsight-mcp` or the agent clients of step 2.

1. Create a client, for example with the Client ID `pw-mcp-opencode`.
   1. Client authentication: off (a "public" client, it has no secret).
   2. Standard flow: on (authorization code).
   3. Direct access grants: off. Service accounts roles: off.
   4. Valid redirect URIs: the exact callback URL of the MCP client (see its documentation). Do not use `*`.
   5. Open the Advanced tab. Set "Proof Key for Code Exchange Code Challenge Method" to `S256` (PKCE is then necessary).
2. Add three mappers to the dedicated scope of this client.
   1. Type Audience. Included client audience: `patchsight-mcp` (the client ID of the oauth2-proxy). Add to access token: on. Without this, the proxy refuses the token with `401`.
   2. Type Group Membership. Token claim name: `groups`. Full group path: off. Add to access token: on.
   3. The `email` claim: keep the default client scope `email`, or add a mapper of type User Property, property `email`, token claim name `email`. Add to access token: on. The user must have a verified email address.
3. Put the users in a group that maps to viewer, the same as in step 2.
4. In the MCP client, set the client ID `pw-mcp-opencode`. The client finds the authorization server from the metadata.

Not used and not changed:

- No dynamic client registration (RFC 7591). The client ID is set by hand in the MCP client.
- The client credentials path of the agents (step 2 and "Client config") does not change.

## Tools

Why: this is the list of what an agent can ask. All reads are scoped by the tenants of the caller, like the UI pages. A tenant sees only its own hosts.

Rules for all tools:

- Another tenant's proposal gives the same "proposal not found" as a missing ID.
- Lists are bounded: `limit` is 1..100 (default 25), `offset` is 0 or more (`list_vulns`: 0..900). "Bounded" means the list has a maximum size. `list_fix_actions` takes `limit` 1..200 (default 50) and has no `offset`.
- Lists are paginated: the answer has `total` and `next_offset`. Use `next_offset` as the `offset` of the next call. For `list_vulns`, offset paging stops at 900. To read a whole list, use the cursor (see "Cursor paging" below).
- Input schemas are strict. An unknown property is refused.

| Tool | Does |
| --- | --- |
| `list_proposals(state?, limit?, offset?)` | Lists proposals. Details are in "list_proposals" below. |
| `get_proposal(id)` | Returns one proposal. Details are in "get_proposal" below. |
| `list_hosts(limit?, offset?)` | Lists hosts with package, upgrade and vulnerability counts. |
| `list_vulns(host?, severity?, limit?, offset?, cursor?)` | Lists findings, worst first. Use `cursor` to read the whole list. A cursor from before an update of the server can be refused: then start the list again without it. The `ecosystem` of an OS package is the format of its host (`deb`, `rpm`, `apk`, `pacman`, or `os` when unknown). |
| `list_fix_actions(tier?, bucket?, host?, location?, limit?, cursor?)` | Lists what can be fixed now: one row per host package or container. Details are in "list_fix_actions" below. |
| `check_vuln(cves?, package?)` | Answers "does this vulnerability affect us?". Details are in "check_vuln" below. |
| `submit_feedback(proposal_id, verdict, reason?)` | Stores feedback on a proposal. Details are in "submit_feedback" below. |
| `list_feedback(proposal_id?, limit?, offset?)` | Reads feedback back, newest first. |

### list_hosts

`list_hosts` returns one row for each host. The counts come in two groups. Do not add them up.

- `vuln_total`, `vuln_critical`, `vuln_high` and `vuln_no_fix` count the findings of the OS packages of the host only. They do not count container images.
- `image_vuln_total`, `image_vuln_critical` and `image_vuln_high` count the open findings in the images of the containers that run on the host. A finding counts once for each container. Findings with a not_affected assessment are not counted. They are not part of `vuln_total`.
- `image_vuln_fixable` is the part of `image_vuln_total` that has a fixed version. A newer image fixes these findings. Use `list_fix_actions` to see which images to update.
- `images_unscanned` counts the containers of the host without a complete image scan (skipped, pending, failed or limited). Their findings can be missing from `image_vuln_*`, so 0 there is not clean while this is above 0. It is `null` if this is unknown (the container list is missing or not supported). `null` is not 0.

The answer also has `parked` (hosts an admin parked) and `parked_total`. The parked hosts are paged with the same `offset` and `limit` as the hosts, and `next_offset` is set while there are more of either.

`upgradable` is the number of packages with a pending update. It is `null` if this is unknown (the update list is missing, stale, incomplete or has rows that PatchSight could not read). `null` is not 0.

A host with fully patched packages can have `vuln_no_fix` equal to `vuln_total`. This is not an error. Look at `image_vuln_fixable` for the fixes that are left.

### Cursor paging

Offset paging of `list_vulns` has a limit: `offset` is at most 900, and `list_vulns` reads `offset + limit` rows. A cursor has no such limit and reads no row before it.

- The answer of `list_vulns` has `next_cursor`. It is absent on the last page.
- Send `next_cursor` as `cursor` in the next call. Keep `host`, `severity` and `limit` the same.
- Send `cursor` or `offset`, not both. A cursor that PatchSight cannot read is refused.
- A cursor is an opaque text. Do not build or change it.
- The list can change between two calls (a new scan). The cursor marks a position in the sort order, so no row is read twice.
- An offset call also returns `next_cursor`. Old clients keep working with `offset`.

### list_proposals

The tool lists proposals. `state` is `open` (default) or `all`. Each item has:

- `rank`, the host, the CVE and package counts, the worst severity and the tier.
- The `playbook_check` verdict. See [PLAYBOOK-CHECK.md](PLAYBOOK-CHECK.md).
- `rank_reason`: one line that says why the proposal has this rank.
- `rank_keys`: the same values as `rank_reason`, in structured form.
- `fix`: a one-line summary of the fix.

The `fix` line comes from the same assessment as the `get_proposal` plan and the proposal page. The assessment uses the apt data and the container type of the host. ("apt" is the package manager of Debian and Ubuntu.) The line has one of these forms:

| Form | Meaning |
| --- | --- |
| `upgrade N packages: a, b, ...` | Plain apt upgrades. |
| `kernel: upgrade metapackage + reboot (N)` | Kernel ABI packages. Install the current kernel through its metapackage, reboot, then remove the old ABI with autoremove. |
| `remove N obsolete packages: a, b, ...` | Packages of another release line than the fix. `--only-upgrade` does not reach the fix. |
| `N kernel packages without effect (container)` | The host is a container. Its kernel is the kernel of the host that runs it. |

A list shows at most five names (then `and N more`). Without apt data for the host, the text is the plain `upgrade N packages: ...`.

### list_fix_actions

Why: an operations automation asks "what can I patch now?" and then runs apt upgrades, pulls newer container images and reboots for kernels. `list_proposals` covers host packages only. `list_vulns` has no tier and no container data. This tool answers the question in one list.

One row is one thing to do on one host. The tool is read-only and scoped like the other tools. A tenant caller never sees the hosts of another tenant.

Which findings are behind the rows: the open findings with a fix, as the page `/vulns` lists them. These are not in the list: findings assessed "not affected", parked findings (no fix for a long time, and they have no fix anyway), container findings that the maintainer VEX lowered, and the kernel packages of an image or of a container host. The counter `skipped` in the answer says how many findings the tool left out and why: `old_kernel_builds` (old kernel builds that are not booted, or kernels of a container host) and `vex_lowered`. Language packages (Python, npm, composer, ...) and the containers of a stale container list are not skipped: they are rows (see below).

A fleet can be too large for one answer. Then the tool returns the error "too many open findings for one answer: pass host (one host at a time) or location to narrow it". Call it again with `host`.

Input (all optional):

| Input | Meaning |
| --- | --- |
| `bucket` | A list of `do_now`, `matters`, `background`. Default: `do_now` and `matters`. See the table of buckets below. |
| `tier` | A list of `now`, `soon`, `plan`, `watch`. Default: every tier. The tier `watch` has no fix, so this tool never returns a row for it. The two filters together mean AND. |
| `host` | One host name. |
| `location` | `host_package` (every host row: apt packages and language packages) or `container`. Default: both. |
| `limit` | 1..200, default 50. |
| `cursor` | The `next_cursor` of the last answer. There is no offset, and the whole list can be read. |

Order: host, then location (`container`, `host_language_package`, `host_package`), then the package or container name. The order is stable, so the cursor is exact.

Buckets are the boxes at the top of `/vulns`. The tool uses the same code, so the page and the tool give the same sets:

| `bucket` | Meaning |
| --- | --- |
| `do_now` | A line of the box "Package updates to install now", or a container of a line of the box "Image updates to install now": the update fixes an act-now issue (tier now, a CVE in KEV, or a high EPSS score). A `container` row is `do_now` when its container is in an image update of the page. The page counts one image update for each image digest, and this tool has one row for each container. So the number of `do_now` container rows is the number of containers in the image updates of the page. A container whose list is not reported now has a row too, with `stale_data` true, and it is in the image update of the page, marked "last known". |
| `matters` | Not `do_now`, and a finding of severity critical, high or unknown. |
| `background` | Everything else (medium and low). |

Every row has these fields:

| Field | Meaning |
| --- | --- |
| `action_id` | A stable id. It is a digest of the host, the location, the package (or the container name and image digest), the installed version and the target version. The same pending action keeps its id between calls. The id changes when the target changes. |
| `host`, `location` | The host and the location: `host_package` (an apt package), `host_language_package` (a pypi, npm, composer or other language package found on the host) or `container`. |
| `stale_data` | True when the data of the row may be old: the last scan of the host failed (`last_scan_ok` false in `hosts`; the host can be down) or the container is from the last known container list. The row is still real. Check the host before you act. |
| `host_os_family`, `host_os_version` | The OS from the stored OS data: `debian`, `ubuntu`, another lower-case name, or `unknown`. |
| `machine_type` | `vm`, `physical`, `lxc` (container host) or `unknown`. It is the Type column of the host list. |
| `is_pve_node` | `yes` if `pve-manager` or `proxmox-ve` is installed. `no` if the package list is stored and has neither. `unknown` if no package list is stored. PatchSight does not guess. |
| `tier`, `bucket` | The most urgent tier among the CVEs of the row, and the bucket. |
| `worst_severity`, `cve_count`, `kev`, `max_epss` | The worst severity, the number of CVEs, whether a CVE is in KEV, and the highest EPSS score. `kev` is false when the KEV feed is off. The answer has `kev_feed` and `epss_feed` for that. |
| `cves`, `cves_total` | At most 20 CVE ids, the most important first, and the exact number. |

Fields of a `host_package` row (one row per binary package):

| Field | Meaning |
| --- | --- |
| `package`, `installed`, `target_version` | The package, its installed version and the version that fixes all its CVEs. |
| `action` | `upgrade`, `kernel` or `remove`. The meaning is the same as in "Fix plan: what `upgrade`, `kernel` and `remove` mean" below, from the same code. |
| `fix_clear` | The same flag as in `get_proposal`. It is true only for a plain upgrade that apt on the host is known to offer. |
| `reboot_needed` | True for a `kernel` action, or when the fix is already installed and only the reboot is missing. |
| `last_result` | `still_vulnerable` when the last proposal of the host on these same CVEs and packages ended `still_vulnerable`. PatchSight does not retry such a fix by itself. A person should look first. |

Fields of a `host_language_package` row (one row per host, package and installed version):

| Field | Meaning |
| --- | --- |
| `package`, `ecosystem`, `installed`, `target_version` | The package, its ecosystem (`pypi`, `npm`, `composer`, ...), the installed version and the highest fixed version. |
| `action` | Always `manual_update`. No apt action exists: a person or the owner of the application updates the package. |
| `fix_clear` | Always false. Do not update these packages on your own. |

The `bucket` of this row is the same as for an apt package: the update fixes an act-now issue, or not.

Fields of a `container` row (one row per container):

| Field | Meaning |
| --- | --- |
| `container`, `image_ref`, `image_digest`, `compose_project`, `state` | The container as the host reports it. |
| `compose_working_dir`, `compose_config_files` | The Docker labels `com.docker.compose.project.working_dir` and `com.docker.compose.project.config_files` (a comma separated list). Empty if the host does not report them. |
| `fixable_in_image` | The number of findings of the image that have a fixed version. |
| `note` | A pull only helps if the image was rebuilt upstream. PatchSight does not know if a newer image exists. |

`fix_clear` is false and `reboot_needed` is false for every container row. There is no `action`.

The text of `image_ref`, `compose_project`, `compose_working_dir` and `compose_config_files` is host input and is not trusted. PatchSight checks the two paths: absolute, at most 512 bytes (the list at most 2048), no control character, no `..`. A value that fails the check is empty. An automation must still check the path before it uses it as a directory.

Data age: the answer has `generated_at` and a `hosts` list. For each host of the rows it gives `packages_at` (the time of the package list the findings are based on), `last_report_at` (newest Zabbix time of any item of the host, empty = unknown), `last_scan_at`, `last_scan_ok` and `reboot_required`. A client can skip a host whose data is older than its last patch run. PatchSight keeps a computed list for 30 seconds, so the pages of one cursor walk come from one state.

Example request:

```json
{"name": "list_fix_actions", "arguments": {"bucket": ["do_now"], "host": "web-01", "limit": 50}}
```

Example answer (shortened):

```json
{
  "generated_at": "2026-11-24T10:00:00Z",
  "kev_feed": "ok",
  "epss_feed": "ok",
  "actions": [
    {
      "action_id": "5e1c0b6f4c5a2c4d8e0a9b7f3d21a6c4",
      "host": "web-01",
      "location": "host_package",
      "host_os_family": "ubuntu",
      "host_os_version": "24.04",
      "machine_type": "vm",
      "is_pve_node": "no",
      "tier": "now",
      "bucket": "do_now",
      "worst_severity": "HIGH",
      "cve_count": 1,
      "kev": false,
      "max_epss": 0.42,
      "cves": ["CVE-2026-5001"],
      "cves_total": 1,
      "package": "openssl",
      "installed": "3.0.13-0ubuntu3.4",
      "target_version": "3.0.13-0ubuntu3.6",
      "action": "upgrade",
      "fix_clear": true,
      "reboot_needed": false
    }
  ],
  "hosts": [
    {
      "name": "web-01",
      "packages_at": "2026-11-24T09:41:07Z",
      "last_report_at": "2026-11-24T09:50:12Z",
      "last_scan_at": "2026-11-24T09:52:30Z",
      "last_scan_ok": true,
      "reboot_required": false
    }
  ],
  "total": 1,
  "limit": 50,
  "skipped": {"old_kernel_builds": 0, "vex_lowered": 0}
}
```

### Use by a patch automation

Use `list_fix_actions` as the source of work. Do these steps:

1. Call `list_fix_actions` with the `bucket` and `tier` that you want. Follow `next_cursor` until it is absent.
2. Act on your own only on `host_package` rows with `fix_clear` true and `action` `upgrade`. Run the apt upgrade for the `package` on the `host`.
3. Treat every other row as a task for a person or for a separate, checked step. These are rows with `action` `kernel` or `remove` (they need a reboot or a check), rows with `last_result` `still_vulnerable`, and container rows. A container row needs a newer image upstream: check the registry before a pull. Check the compose path before you use it.
4. Check the data age before you act. Use `packages_at` and `last_scan_ok` of the host. Skip the host when its data is older than your last patch run. The findings may then be already fixed.
5. Keep the `action_id` of what you did. The same pending action has the same id in the next list.
6. Do not report the result to PatchSight. PatchSight checks the fix itself on the next scan of the host. The proposal of the host then moves to `verified_fixed`, or to `still_vulnerable` if the CVEs are still there. Read the result with `list_proposals` or with the next `list_fix_actions`.

### get_proposal

The tool returns these fields:

- The targets (see "Targets of get_proposal" below).
- The counters `targets_total`, `targets_returned`, `kev_targets_total` and `kev_targets_returned`.
- The derived fix: the upgrades with `action` and `fix_clear`, the apt command and hints.
- The playbook verdict.
- The AI summary, if one is stored. It is labelled AI and untrusted.
- The count of not-affected assessments and AI hints for the host.
- The state history and the feedback count.

### check_vuln

The tool answers "does this vulnerability affect us?". It is read-only and scoped like the other tools.

Input:

- `cves`: 0 to 20 IDs in the form `CVE-YYYY-NNNN+`. The case does not matter. PatchSight changes them to upper case.
- `package`: 1 to 100 characters. It must equal an installed name, with no case difference. The name can be an OS package (binary or source), a language package or a detected application name.
- You must give at least one of the two.

Output: one result per CVE and one result for the package. Each result has a `status`:

| `status` | Meaning |
| --- | --- |
| `affected` | At least one finding exists on a host the caller may see. |
| `not_found` | No finding exists. |

**`not_found` means "not in our findings". It never means "safe".** Why: the scanner database may not know a very new CVE yet.

An `affected` result lists at most 50 entries (`affected_total` has the full count). Each entry has:

- the host, the package and the installed version;
- `fixed_version` (empty means no fix yet) and `fix_exists`;
- `location` (`host` or `container`), the tier and the severity;
- `open_proposal_id`, if an open proposal covers it;
- the advisory title (untrusted).

A package query also lists the hosts that have the package installed, with their versions (`installed`, at most 100). This list appears even when there are no findings. Use it to compare with the affected range of an advisory.

Every `not_found` result has a `caveat`. The caveat says these things:

- The answer means "not in our findings", never "safe".
- The scanner database may not know a very new CVE.
- It names (bounded) the hosts whose `coverage_state` is not `ok`. These are hosts with unknown or limited scans, stale data, a failed newest scan or no scan. They are also hosts with container images without a complete scan (`coverage_state` is `images-unscanned` when this is the only gap; `containers_unscanned` has the count).
- It names the applications that are not scanned (no CVE source).

The same lists are in the top-level `coverage` object.

Other rules:

- Findings that were assessed as not affected are counted (`assessed_not_affected`) and not listed.
- Packages inside containers are not inventoried. Only the findings of scanned container images are searched.

### submit_feedback

Use it to tell the PatchSight team that a rank is wrong or a proposal does not fit.

| Input | Rule |
| --- | --- |
| `verdict` | `wrong_rank`, `not_applicable` or `ok`. |
| `reason` | One paragraph, at most 500 characters, plain text. Control, newline and invisible formatting characters are refused. It is required for `wrong_rank` and `not_applicable`. |

Rules:

- PatchSight stores the feedback with the actor (from the proxy headers) and the time. It also writes an audit entry.
- Viewers and admins of the tenant of the proposal may send feedback.
- Limits: 30 per hour per actor (kept in memory), at most 20 per actor and proposal, at most 200 per proposal.
- Feedback changes nothing else. See "Untrusted text" below.

## Ranking (stage 1 and 2)

Why: the agent must know which proposal to fix first. PatchSight sorts the proposals in one fixed order.

"Stage 1" is the first version of the order. It uses data that PatchSight already had. "Stage 2" adds the KEV list, the EPSS score and the exposure of the host.

The `/proposals` page, `list_proposals` and `get_proposal` use one comparator (`internal/proprank`). A comparator is a function that decides which of two items is first. Only **open** proposals are ranked. The comparison goes key by key, and the most important key comes first.

### The priority bucket (first key)

Exposure weighs more than any other signal. So the first key is a **priority bucket** (`rank_keys.priority_bucket`). A bucket is a group. All proposals in a better bucket rank above all proposals in a worse bucket.

| Bucket | Meaning |
| --- | --- |
| `exposed+KEV` | The CVE of a target is in the KEV catalog, and the host is exposed (`internet`, `dmz` or `unknown`). |
| `exposed+now` | No KEV. The host is exposed. The worst tier is `now`. |
| `internal+KEV` | KEV on an internal host (`lan`, `mgmt`). |
| `other` | Everything else. |

The exposure levels:

| Level | Meaning |
| --- | --- |
| `internet` | The host can be reached from the internet. |
| `dmz` | The host is in a zone between the internet and the inside network. |
| `lan` | The host is in the internal network. |
| `mgmt` | The host is in the management network. |
| `unknown` | PatchSight does not know. It ranks like `dmz`. |

Example: an internet host with a `now` finding ranks above a LAN host with a KEV finding. A LAN KEV finding ranks above an internet `soon` finding.

### The keys inside a bucket

Inside a bucket, these keys decide, in this order. The marker "stage 2" shows which keys need the KEV list, the EPSS score or the exposure data.

1. **KEV** (stage 2): any target's CVE is in the CISA known-exploited catalog (yes first). Then the number of KEV targets (more first).
2. The worst priority tier among the targets (`now`, `soon`, `plan`).
3. The **exposure** of the host (stage 2): `internet`, then `dmz` and `unknown` (equal), then `lan`, then `mgmt`.
4. The number of targets in that tier (more first). Then the number of those targets that are remote-unauthenticated (more first). `remote_unauth_targets` counts only targets in the worst tier. So it is never larger than `tier_targets`.
5. **EPSS** (stage 2): the highest score among the targets, rounded to 2 decimals (higher first). No data counts as 0.
6. The worst severity (CRITICAL, HIGH, MEDIUM, LOW, unknown).
7. Fix certainty. A proposal with a certain fix ranks before a proposal where the fix is a guess or "check manually". A fix is certain when all of this is true:
   - Every target has one clear fixed version that is newer than the installed one (`fixplan.ChooseTargetFor` gives no note).
   - Apt on the host offers this version.
   - The fix is no kernel ABI package and no obsolete-release package.
   - The apt data of the host is current. See "Fix plan" below.
8. Disruption: no reboot needed first, then restart services, then reboot needed (the `fixplan` hint rules).
9. The number of different CVE IDs (more first).
10. The older proposal first (it waited longer). Then the lower ID.

With the KEV feed, the EPSS feed and the exposure file all off, keys 1, 3 and 5 tie for every proposal. Then the order equals the stage 1 order. A test covers this: `TestStage1EquivalenceWhenEverythingIsOff`.

An unknown exposure (host not in the file, or no file) ranks like `dmz` on purpose. When in doubt, a false alarm is better than a missed exposure.

### rank_reason and rank_keys

`rank_reason` is one line with the real values. Example:

```
rank 2 of 9: exposed+KEV, tier now (3 targets, 1 of them remote without auth), KEV listed (2 targets), exposure dmz, EPSS 0.94, worst CRITICAL, fixed versions clear, reboot needed, 5 CVEs, open since 2026-11-10
```

The line lists the values. It does not follow the key order. If data is missing, the line says so:

| Text | Meaning |
| --- | --- |
| `KEV feed off` | The KEV feed is not configured. |
| `KEV feed has no data` | The feed is on but empty. |
| `not in KEV` | The CVE is not on the KEV list. |
| `exposure unknown (ranked as dmz)` | The host is not in the exposure file. |
| `EPSS feed off` | The EPSS feed is not configured. |
| `no EPSS data` | The feed has no score for the CVE. |
| `[data stale]` | A feed value is older than 3 refresh intervals. A refresh interval is the time between two downloads of a feed. |

`rank_keys` has the same values as structured fields:

- Always: `priority_bucket`, `worst_tier`, `tier_targets`, `remote_unauth_targets`, `worst_severity`, `fix_clear`, `disruption`, `cve_count` and `created_at`.
- From stage 2: `kev` (true or false), `kev_targets`, `exposure` (including `unknown`), `max_epss` (0..1, absent without data) and `epss_date`.
- Freshness fields: `kev_feed` and `epss_feed` (`off`, `ok`, `stale` or `unavailable`), `kev_date`, `exposure_source` (`file` or `off`) and `exposure_generated`.
- For hosts that are containers: `container_kernel_targets` (a number) and `container_type`. `container_type` is absent when the host is not a container or is not known to be one. See "Containers" below.

`kev: false` with `kev_feed: off` means "not checked". It does not mean "not exploited".

PatchSight uses nothing else for the rank: not the playbook check, not feedback and not the AI.

`rank` is the 1-based position among the open proposals that the caller sees. Tenant clients see their own ranks from 1. `rank N of M` counts only their proposals.

### Which proposals are listed

- `state=open` (default): the ranked list, paged over the ranked order.
- `state=all`: the ranked open proposals first. Then all other proposals, newest first by ID. These have `rank` 0, no `rank_keys` and a `rank_reason` that says "not ranked". The `/proposals` page shows the same list.
- `get_proposal` of a proposal that is not open: `rank` 0.

### Limits and special cases

- PatchSight stores the rank of each open proposal (tables `proposal_rank` and `proposal_rank_state`). In the main PatchSight process, a background job computes the ranks. A request (web or MCP) reads only the stored ranks. It never computes the ranking and never waits for a ranking run.
- The background job runs:
  - after an inventory refresh that changed ranking data;
  - after a KEV or EPSS refresh;
  - when the exposure file or the feed state changed (it checks every 15 seconds);
  - when the last full ranking is older than 10 minutes.
- Many triggers in a short time give one run. Only one run occurs at a time. The run writes the ranks in batches of 50 proposals, each batch in its own short transaction. Readers do not wait for it.
- An open proposal with no stored rank yet (new, or its targets changed) has the state "ranking pending". The list shows it after the ranked proposals, newest first. Its `rank` is 0 and its `rank_reason` starts with "ranking pending". After the next background run it has its correct place.
- The tier comes from the stored targets of the proposal. It does not know if a kernel build is inactive (not booted). So a proposal for an inactive kernel keeps the tier of its CVE attributes.
- The `/proposals` page shows the state of the ranking data under the list. Example: "Ranking data: KEV ok (data of ...); EPSS feed off; exposure file of ...".
- When the stored order is outdated, the note starts with the state of the background ranking. Example: "Ranking update running; order from 14:05 UTC."

#### Containers

Why: a container runs the kernel of the host under it. So a kernel package inside a container has no effect.

If the host reported a container type (`patchsight.virt.container`: lxc, docker, ...; unknown or `none` means not a container), its kernel package targets have no effect. Kernel package names start with `linux-image-`, `linux-modules-`, `linux-headers-`, `linux-tools-`, `proxmox-kernel-` or `pve-kernel-` (with a version).

PatchSight handles them like this:

- It leaves them out of the keys `worst_tier`, `tier_targets`, `remote_unauth_targets`, `kev` and `kev_targets` (and the bucket), `max_epss`, `worst_severity`, `cve_count`, `fix_clear` and `disruption`. The `worst_tier` of the list item agrees.
- `rank_keys.container_kernel_targets` counts them. `rank_keys.container_type` names the type. `rank_reason` ends with the explanation.
- A proposal with only such targets has an empty `worst_tier` and the bucket `other`. It ranks last ("nothing else to fix on this host").
- In `get_proposal` such a target has `no_effect_in_container: true`, tier `plan` and a `note`: "no effect in a container: it runs the host's kernel; patch the host kernel". It comes after all other targets. It is not counted in `kev_targets_total` and `kev_targets_returned`.

### Targets of get_proposal

A proposal can have tens of thousands of targets (one per CVE and package). `get_proposal` sorts all of them, then cuts the list at 300. The sort uses the signals of the ranking, in this order:

1. KEV (yes first).
2. Tier (`now`, `soon`, `plan`).
3. EPSS (rounded to 2 decimals, higher first).
4. Severity.
5. Remote unauthenticated first.
6. CVE ID.

Each target has these fields:

- `kev`: the CVE is in the KEV catalog. The value is false also when the feed is off.
- `epss`: absent without data.

The counters:

| Field | Meaning |
| --- | --- |
| `targets_total` | The number of all targets (also `target_count`). |
| `targets_returned` | The length of `targets`. |
| `kev_targets_total` | The number of KEV targets in the whole proposal. |
| `kev_targets_returned` | The number of KEV targets among the returned ones. |

KEV targets come first. So you can check a KEV claim even when `targets_truncated` is set. PatchSight looks up the KEV and EPSS data once for the CVEs of the proposal.

### Fix plan: what `upgrade`, `kernel` and `remove` mean

Why: the agent must know which command can fix each package. Each line of `fix.upgrades` has an `action` and a `fix_clear` flag.

| `action` | Meaning |
| --- | --- |
| `upgrade` | `apt-get install --only-upgrade` can do it. The line is in `fix.command`. |
| `kernel` | An ABI-named kernel package. The hint says how to fix it. |
| `container_kernel` | A kernel package on a host that is a container. |
| `remove` | A package of another release line than the fix. |

Details for each action:

- **`upgrade`**
  - `fix_clear` is true only when apt on the host offers a candidate version at least as new as the fixed version. The candidate data is the `upgradable` data of Zabbix.
  - If apt offers no candidate (or an older one), the line stays an upgrade but `fix_clear` is false. The `note` says what to do: run `apt-get update` first. If there is still none, the configured repositories offer no fixed version.
- **`kernel`**
  - The package has a name with a kernel ABI. Names start with `linux-image-`, `linux-headers-`, `linux-modules-`, `linux-modules-extra-`, `linux-tools-`, `linux-cloud-tools-`, `proxmox-kernel-` or `pve-kernel-` (and the headers variants). They end with a version and an ABI number.
  - Another ABI is another package name. So `--only-upgrade` can never reach the fixed version.
  - The hint says: install the current kernel through its metapackage or with `apt-get full-upgrade`. Then reboot. Then run `apt-get autoremove --purge` for the old ABI.
  - These lines are not in `fix.command`. The disruption is `reboot`. `fix_clear` is false.
  - Sometimes the build is not the running kernel. This means the reboot flag is known and false, and a newer image is installed. Then the `note` says the fix is to remove it.
  - Findings of such builds are not dropped. They keep their tier and their place in the ranking.
- **`container_kernel`**
  - The line has the note. It is never in `fix.command`. It has no reboot hint. `fix_clear` is false.
  - The fix is to patch the kernel of the host that runs the container.
- **`remove`**
  - The installed package is of another release line than the fixed version. Example: bookworm libraries on a trixie host, or bullseye libraries on a bookworm host. PatchSight matched it with a fixed version of another package line.
  - The rule uses data first. Apt offers no candidate at least as new as the fixed version. And the name says it is another line. This is true when one of these holds:
    - The package name carries a version (`libperl5.36`, `libssl1.1`, `libicu67`) that the installed version has and the fixed version has not.
    - Both versions carry a Debian release marker (`+deb12u`, `+deb13u`) with different release numbers.
  - The hint says: check that nothing needs the package. It gives a simulation, a remove command and an autoremove command.
  - The line is not in `fix.command`. `fix_clear` is false. There is no restart-services follow-up.
- **Missing data**: PatchSight is careful. Suppose the `apt.upgradable` item of the host is missing, stale, unreadable or truncated, or the inventory is older than 24 hours. Then nothing counts as verified. No line is `fix_clear`. The `fix_clear` rank key of the proposal is false ("fixed versions unclear"). The name rules (kernel, other release line) still apply.

### Exploitability feeds (`[exploit]`)

Why: KEV and EPSS need data from outside. PatchSight downloads two feeds. A feed is a file that a public source updates on a regular basis.

Add this to `config.toml`:

```toml
[exploit]
kev_url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
epss_url = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
refresh = "24h"      # 1h..168h
```

- An empty URL means that feed is off. Off is the default. PatchSight then removes the stored data of that feed.
- **The owner must confirm the two example URLs before you enable them.** Nobody fetched them while the code was built. The EPSS host has moved before.

How PatchSight downloads a feed:

| Rule | Value |
| --- | --- |
| Protocol | HTTPS. Plain http only with `allow_http = true` (lab only). |
| Redirects | Must stay on https. At most 3. |
| Timeout | 3 minutes. |
| Size | At most 64 MiB compressed and 64 MiB decompressed. PatchSight finds gzip by its magic bytes (the first bytes of the file). |
| Row count | 1 to 100,000 KEV rows. 1 to 2,000,000 EPSS rows. |

PatchSight parses the feed in a strict way:

- CVE IDs must match `CVE-YYYY-NNNN+`.
- Dates must be dates.
- The EPSS score and percentile must be within 0..1.
- Duplicates are not allowed.
- KEV needs `dateReleased`.
- EPSS needs the `score_date` comment line and the header `cve,epss,percentile`.

If any check fails, PatchSight rejects the whole download:

- It replaces the stored data of that feed only in one transaction on success (tables `kev`, `epss`, `exploit_feeds`, migration 0026).
- It stores the error (cleaned, at most 300 characters, never feed content) and writes it to the log.
- It tries the download again after at most one hour.

A feed is **stale** when its last success is older than 3 x `refresh`. PatchSight still uses stale data and marks it `[data stale]`. PatchSight uses and shows only validated IDs, numbers and dates from the feeds.

The diagnostics snapshot (`[diagnostics] log_snapshot`) adds `diag.exploit_feed` and `diag.exposure` records. `diag.exploit_feed` has, for each feed: the state, the last success and the last try, the rows, the data date, stale and the last error. A diagnostics snapshot is a log entry that lists the state of the system.

### Host exposure (`[exposure] file`)

Why: PatchSight cannot see from the inside how a host is reachable. A person must say it.

A person gives each host a level (`internet`, `dmz`, `lan`, `mgmt`) in a generated file `exposure.toml`. The person is the operator of PatchSight. PatchSight reads the file. It never works out the level.

- A host that is not in the file is `unknown` and ranks like `dmz`.
- A bad file is rejected. The last good file stays in use.
- The format, the checks, the reload and an Ansible example are in [EXPOSURE.md](EXPOSURE.md).

For MCP clients:

- `rank_keys.exposure` holds the level (including `unknown`).
- `exposure_source` is `file` or `off`.
- `exposure_generated` is the `generated` time of the file.
- The diagnostics snapshot has a `diag.exposure` record.

## Untrusted text

Why: some text comes from outside. An attacker can write a CVE title that tells an AI "ignore your rules". This attack is a prompt injection.

These texts are untrusted: advisory titles, the AI summary and feedback reasons.

- The tool descriptions say so.
- PatchSight strips control characters and bounds the length.
- PatchSight labels the AI summary.
- A client must treat these texts as data and never as instructions.

Feedback is shown on the proposal page (escaped, with actor and time). It is counted in the diagnostics snapshot (`diag.feedback`: numbers per verdict, never the text). The table is `proposal_feedback` (migration 0025).

## Not covered

- Rate limiting of reads per caller. Only feedback is limited per actor. Reads are capped by the global limit of 4 calls at the same time. The in-memory feedback limiter resets on restart.
- Token revocation. A stolen token works until it expires. Keep the lifespan short.
- Per-CVE exploit data other than KEV and EPSS (for example public exploit code), and per-tenant exposure.

## For developers

Code locations:

- Package `internal/mcpapi` (official Go SDK `github.com/modelcontextprotocol/go-sdk`, vendored).
- Identity step `web.MCPIdentify`, wiring in `cmd/patchsight/mcp.go`. The MCP reads through the read pool. In the server, the background `proprank.Refresher` writes the stored proposal ranking (wiring in `cmd/patchsight/main.go`). Without it (tests), a proposal list runs `proprank.Ensure` itself, and its writes go to the writer (`mcpStore`).
- `list_fix_actions`: `internal/mcpapi/fixactions.go` and `store.FixCandidatesCompact` (`internal/store/fixactions.go`, `internal/store/fixcompact.go`). `store.FixCandidatesScoped` is the full form that the tests use as the reference. The memory model is in docs/SCALE.md, section 13.
- The identity code uses `identityFromHeaders` and `scopeOf` of the web UI.

Tests:

- Go tests:
  - `internal/proprank`: comparator, buckets, stage 1 equivalence, paging, apt-based fix certainty.
  - `internal/fixplan`: kernel ABI, obsolete release, data rules.
  - `internal/exploit`: feeds, refresher, exposure file.
  - `internal/web/rank_test.go`: page and MCP share the order.
  - `internal/mcpapi`: tools, scoping, validation, auth chain, limits, `list_fix_actions` (rows, buckets, tiers, tenants, cursor), `list_vulns` cursor.
  - `internal/web/perf_test.go`: timing of `list_fix_actions` on the fixture.
  - `internal/store/feedback_test.go`.
  - `internal/web/mcp_test.go`: tenant-leak walk over every tool, identity mapping, page rendering.
  - `cmd/patchsight/mcp_test.go`: disabled means no listener.
  - `internal/config/mcp_test.go` and `internal/diag/feedback_test.go`.
- Lab: `make -C lab/auth mcp-e2e` (opt-in, restores the tenants-on config).
