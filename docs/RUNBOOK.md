# PatchSight production runbook

This page tells an admin how to install PatchSight on one Docker host, run it, and repair it. Use it for a real
(production) install. For a test on a laptop, use [QUICKSTART.md](QUICKSTART.md) instead.

PatchSight is a tool that shows which security holes ([CVEs](GLOSSARY.md#cve)) affect your Linux computers
([hosts](GLOSSARY.md#host)). It reads the list of hosts from [Zabbix](GLOSSARY.md#zabbix) and finds the holes with
[Trivy](GLOSSARY.md#trivy). Zabbix is your monitoring system. Trivy is a scanner.

## How the parts connect

Why: you must know which part talks to which part, because PatchSight has no login of its own.

    Browser -> Traefik (TLS from the internal step-ca) -> oauth2-proxy (Keycloak, MFA) -> PatchSight
    Zabbix  -> Traefik (HTTP Basic Auth, GET /api/v1/status only)             -> PatchSight status API

| Part | What it does |
|---|---|
| [Traefik](GLOSSARY.md#traefik) | The front door. It accepts the https connection from users and from Zabbix, and sends each request to the right part. |
| [oauth2-proxy](GLOSSARY.md#oauth2-proxy) | The login guard. It sends users to Keycloak to log in, then adds identity headers (extra lines in the request that name the user and the user's groups). |
| [Keycloak](GLOSSARY.md#keycloak) | Your login server. It holds the users and groups. It can ask for a second proof of identity ([MFA](GLOSSARY.md#mfa)). |
| [step-ca](GLOSSARY.md#step-ca) | Your internal certificate authority. It gives Traefik the https certificate. |

PatchSight contains no login code. It trusts the identity headers that `oauth2-proxy` sets, and nothing else.
**So nobody must reach PatchSight except through the proxy** (section 7).

PatchSight V1 is analysis only (`[semaphore] enabled = false`):

- There is no approve path.
- PatchSight starts nothing.
- PatchSight never writes to Zabbix.
- You start rollouts by hand in [Semaphore](GLOSSARY.md#semaphore). Rollouts are not part of this runbook.

Files that this runbook refers to:

- `deploy/compose.yaml`
- `deploy/.env.example`
- `deploy/traefik-dynamic.yaml`
- `deploy/patchsight.toml.template`
- `deploy/compose.notify.yaml` (optional)
- `deploy/compose.chatbot.yaml` (optional)
- `deploy/check-config-keys.py`
- the folder `docs/` with the other pages, for example [CONFIG.md](CONFIG.md) and [ZABBIX-KEYS.md](ZABBIX-KEYS.md)
- the folder `lab/` (see the next section)

**What is the lab?** The `lab/` folder in the PatchSight source holds the [lab](GLOSSARY.md#lab). The lab is a test
setup that runs on one computer. It has a real Zabbix, test hosts and a test Keycloak. It uses throwaway secrets
and plain http. This runbook takes some ready-made files (templates and scripts) from `lab/`. You get them when you
clone the PatchSight source in section 3.1. You do not run the lab itself in production.

**How to read the markers.** `TODO(admin)` marks a task that depends on your environment. Nobody could check it when this
runbook was written. Section 17 lists all of them. It also lists what was tested and what was not.

**Words in this runbook.** A "host" is a Linux computer that PatchSight analyses. The "Docker host" is the one computer
where PatchSight runs. An "[image](GLOSSARY.md#container-image)" is the package that a container starts from. A "[finding](GLOSSARY.md#finding)" is one
security hole on one host.

## 1. What runs where

Why: you can then see which container does which job.

All containers start from one compose file. [Docker Compose](GLOSSARY.md#compose) is the tool that starts a group of containers from one file. A "compose command" is a command that begins with `docker compose`.

| Container | Image | Network | Published | Purpose |
|---|---|---|---|---|
| `traefik` | `traefik:v3.7.13` | `edge` | host `80`, `443` | Does TLS (ACME from step-ca). Sends the UI to the proxy. Sends the status API (Basic Auth) to the bridge. |
| `oauth2-proxy` | `quay.io/oauth2-proxy/oauth2-proxy:v7.15.6-alpine` | `edge` | none | Does the Keycloak login and the group check. Sets `X-Forwarded-*`. |
| `patchsight` | built from `Dockerfile` | `backend` | none | The app. It uses **unix sockets only**. It has no TCP listener. |
| `status-bridge` | `alpine/socat:1.8.0.3` | shares the network namespace of Traefik | none | Traefik cannot use a [unix socket](GLOSSARY.md#unix-socket) as target. `socat` forwards `127.0.0.1:8081` to the status socket. |
| `volume-init` | `busybox:1.38.0` | none | none | A one-shot job. It gives the volumes to uid 65532 at every `up`. |
| `trivy-db-init` | the PatchSight image | `backend` | none | A one-shot job at every `up`. It downloads the Trivy database only when the data volume has none. A failed download does not stop the start. |
| `trivy-db` | the PatchSight image | `backend` | none | A manual job (profile `tools`). It downloads the Trivy database. |

A unix socket is a file that two programs on the same computer use to talk to each other. It is not reachable over the network.

Your existing services are **not** part of this stack: Keycloak, step-ca, Zabbix, Rocket.Chat and Matrix.

All containers have these settings:

- They run as uid/gid 65532 (the `nonroot` user of the image).
- The root file system is read-only.
- `cap_drop: ALL` (they have no special Linux rights).
- `no-new-privileges`.
- They have limits for memory, CPU and processes.
- `restart: unless-stopped`.

State that must survive (PatchSight loses data without it):

- The Docker volume `patchsight_pw-data`. It holds the [SQLite](GLOSSARY.md#sqlite) database (the file that stores all PatchSight data), the kill-switch file and the Trivy database. If it is lost, you lose all findings and the audit log.
- The volume `traefik-acme`. It holds the certificates. Traefik can request them again, so this is not critical.
- The host files of section 3: config, secrets and `.env`.

The compose project is named `patchsight`. So the volumes are called `patchsight_<name>`. Check them with `docker volume ls`.

## 2. Prerequisites

Why: the install fails or is unsafe if one of these is missing. Check each item before you start.

### 2.1 What you need

- A Linux host with Docker Engine and the compose plugin.
  - The stack was tested with Docker 29.9.3 and Compose 5.7.0.
  - TODO(admin): older Compose versions were not tried. `deploy/compose.yaml` uses `cpus`, `mem_limit`, `pids_limit`, `sysctls`, `pull_policy` and `profiles`. If your Compose is older, run `docker compose config --quiet` (section 3.4) to see if it accepts the file.
- Outbound access from the Docker host (see 2.2) to pull images and to build the image.
- A DNS name for PatchSight that points at this host. This runbook calls it `PW_HOST`.
- Inbound TCP port 443 (and port 80 for the redirect) from your users, from the Zabbix server, **and from step-ca**. step-ca needs it because the ACME check `tls-alpn-01` connects to `PW_HOST:443`. [ACME](GLOSSARY.md#acme) is the standard way that Traefik asks a certificate authority for a certificate.
- Your internal step-ca with an **ACME provisioner**, and its root certificate as a PEM file (a text file that holds a certificate).
- A Keycloak realm that you control (section 6). The Docker host must reach it over https.
- A Zabbix server (section 9) with an API token for a read-only user. The Zabbix server must reach `https://PW_HOST/api/v1/status` and must trust the step-ca root.
- Two private IP ranges (subnets) for the Docker networks. The defaults are `10.77.44.0/24` and `10.77.45.0/24`. TODO(admin): pick ranges that do not collide with your LAN (your local network). Set them in `PW_EDGE_SUBNET` and `PW_BACKEND_SUBNET` in `deploy/.env`.

### 2.2 Network connections that leave your network (egress)

Why: if your firewall blocks outbound traffic by default (default-deny), you must allow each connection that you use. If you do not, the related feature fails.

PatchSight and its helper tools make outbound connections. **PatchSight does contact other hosts.** Some connections are
always needed. Others happen only when you turn on a feature. All optional features are off by default. All outbound
requests use https, except where you set `allow_http` (lab only).

**Always needed**

| From | To | When | Why |
|---|---|---|---|
| Docker host | `docker.io`, `quay.io`, `gcr.io` (the image registries) | install and update | Pull the container images. |
| Docker host | `github.com`, and the Go module servers (by default `proxy.golang.org` and `sum.golang.org`) | image build only | The `Dockerfile` clones the Trivy source at a pinned tag, then downloads patched Go modules. The PatchSight Go modules themselves are vendored (included in the source). Not verified: the exact Go module hosts depend on your `GOPROXY` setting. |
| PatchSight container | your Zabbix API URL (`zabbix.url`) | every `poll_interval` | Read the host list (section 9.1). |
| `oauth2-proxy` | your Keycloak (`PW_OIDC_ISSUER`) | every login | Check the login. |
| Traefik | the ACME address of step-ca (`PW_ACME_CA_SERVER`) | certificate request and renewal | Get the https certificate. |
| `trivy-db` job | `mirror.gcr.io/aquasec/trivy-db:2`, fallback `ghcr.io/aquasecurity/trivy-db:2`; and the matching Java database (`trivy-java-db:1`) | every run of the job (section 11) | Download the Trivy databases. Use your own mirror if egress is restricted. |

**Only when the feature is on** (the shipped deploy config turns on `[exploit]` and `[vendor]`)

| Feature (config section) | To | Why |
|---|---|---|
| Notifications (`[notify]`, section 10) | your Rocket.Chat webhook URL, your Matrix homeserver | Send chat messages. |
| Matrix chat bot (`[chatbot]`, section 10) | your Matrix homeserver; the hosts in `article_domains` and `redirect_domains`; your LLM and NVD hosts if set | Answer CVE questions. |
| Container scans (`[images]`) | each registry in `images.registries`; the Harbor API of that registry when a Harbor policy blocks the pull | Trivy pulls the images by digest. |
| Maintainer VEX (`[vex]`, [MAINTAINER-VEX.md](MAINTAINER-VEX.md)) | the image registry (`oci`); `github.com` and other hosts in `repo_urls` (`repo`) | Get the statements of image makers. |
| Vendor verdicts (`[vendor]`, [VENDOR-VERDICTS.md](VENDOR-VERDICTS.md)) | `security-tracker.debian.org`, `access.redhat.com`, `ubuntu.com` (port 443; only the sources you turn on) | Get the reasons of the distribution. |
| Exploit feeds (`[exploit]`) | the host of `kev_url` (CISA KEV) and the host of `epss_url` (EPSS) | Rank findings by how likely an attack is. |
| Arch Linux Security Tracker (`[arch]`, [ZABBIX-KEYS.md](ZABBIX-KEYS.md)) | `security.archlinux.org` (port 443) | Get the advisories for Arch Linux hosts. Without it these hosts are not covered. |
| NVD data for external assets (`[nvd]`) | the host of `nvd.url`, for example `services.nvd.nist.gov` | Get CVE data for assets that are not hosts. |
| Vendor CSAF advisories (`[[csaf_provider]]`) | the host of each provider `url`, or only the host of `mirror_url` if you set it | Get advisories of device makers. |
| Application advisories (`[advisories]`) | `api.github.com`; with `packagist = true` also `repo.packagist.org` | Get advisories for applications that Trivy does not know. |
| Semaphore (`semaphore.url`, with a status token) | your Semaphore host | Read the template list (playbook check, update coverage). With `semaphore.enabled = true` it also starts tasks. |
| Update coverage (`[update_coverage]`) | your Semaphore host and the host of `file_url` if you set it; or, with `git_inventories`, only the host of `[playbook_repo] api_url` | Read the update inventory. |
| Playbook repository (`[playbook_repo]`) | the host of `api_url` (your Forgejo or Gitea) | Read the playbook files. |
| Local AI (`[llm]`) | the host of `llm.url`. The default is `http://127.0.0.1:8086`, the same machine. | Add display text and ask questions about CVEs. |

Notes on the tables:

- In the second table, the config section is in brackets.
- Each connection goes to a host that you set in the config. Three kinds of host are fixed: the hosts for the Trivy database, the GitHub and Packagist hosts of `[advisories]`, and the hosts that Trivy itself uses for VEX.
- A section that is missing from the config, or has `enabled = false`, makes no connection.

### 2.3 If your egress is default-deny

TODO(admin): do one of these:

- Mirror the registries that you need on a host inside your network.
- Build the image on another computer. Then move it with `docker save | docker load`.

## 3. Install

Why: this section creates the files and containers in the right order. Do the steps in order.

### 3.1 Get the image

A release tag `vX.Y.Z` publishes a ready-made image, `ghcr.io/<owner>/patchsight:X.Y.Z` (no `v` in the image tag). `<owner>` is the lowercase name of the GitHub account that owns the repository. The image is also tagged `latest`, for linux/amd64, with SBOM and provenance. Branch builds publish no image. The package may need to be made public in the GitHub settings before others can pull it. The file `.github/workflows/release.yml` builds it.

This runbook builds the image on the Docker host from a checkout of the source. Why: you then deploy exactly the commit that you reviewed.

1. Clone the source. TODO(admin): use your own remote and path.

       git clone <your PatchSight remote> /opt/patchsight/src
       cd /opt/patchsight/src

2. Note the commit that you deploy:

       git log -1 --format=%H

The build needs network access (see section 2.2, "image build only"). It needs it for the pinned Trivy source and for patched Go modules. The PatchSight Go modules are vendored (`-mod=vendor`).

### 3.2 Host files

Why: the containers read the config, the secrets and the root certificate from files on the Docker host. They run as uid 65532, so the file owners must fit.

1. Create the secrets folder and the certificate folder:

       install -d -m 0750 -o root -g 65532 /opt/patchsight/secrets
       install -d -m 0755 /opt/patchsight/ca

2. Copy the step-ca root certificate (a public certificate) and make it readable:

       cp <step-ca root certificate> /opt/patchsight/ca/root_ca.crt
       chmod 0644 /opt/patchsight/ca/root_ca.crt

3. Copy the settings file for the Docker host. The file `deploy/.env` is ignored by git:

       cp deploy/.env.example deploy/.env

4. Copy the config template:

       cp deploy/patchsight.toml.template /opt/patchsight/config.toml

5. Open `deploy/.env` in an editor. Change every value. The comments inside the file explain each one.
   The variables `PW_*` are settings for Docker Compose. They live in this file.
6. Open `/opt/patchsight/config.toml` in an editor. Replace every `REPLACE-ME`.
7. Check that no `REPLACE-ME` is left. The command must print nothing:

       grep -n REPLACE-ME /opt/patchsight/config.toml

Rules for the config:

- `public_url` must be `https://<PW_HOST>`, exactly. PatchSight uses it for the Origin check and in notification links. The Origin check is a test that rejects a form that comes from another web site.
- The keys are explained in `config.example.toml` and in [CONFIG.md](CONFIG.md).
- An unknown key makes PatchSight refuse to start.
- A script checks that the key names in this runbook and in `deploy/` exist in `internal/config/config.go`:

      python3 -I deploy/check-config-keys.py

### 3.3 Secrets

Why: PatchSight, Traefik and oauth2-proxy read secrets from files. No secret is in the config or in the environment.

You need five files in `/opt/patchsight/secrets`. Section 8 has the details of each file. Create them in this order:

1. `audit_key`. Run in `/opt/patchsight/secrets`:

       openssl rand -hex 32 | tr -d '\n' > audit_key

2. `oauth2_cookie_secret`:

       openssl rand -hex 16 | tr -d '\n' > oauth2_cookie_secret

3. `status_htpasswd`. Follow the steps under "Status API password" in section 8.
4. `oauth2_client_secret`. Create the Keycloak client first (section 6.1). Then copy the client secret from the "Credentials" tab of the client:

       printf '%s' '<client secret from Keycloak>' > oauth2_client_secret

5. `zabbix_token`. Create the Zabbix token first (section 9.1, step 8). Then run:

       printf '%s' '<token from Zabbix>' > zabbix_token

6. Set owner and mode on all files:

       chown root:65532 /opt/patchsight/secrets/*
       chmod 0640 /opt/patchsight/secrets/*

The stack does not start until all five files exist.

### 3.4 Build, check, start

Why: the check finds errors in the settings before you start any container.

All commands run in `/opt/patchsight/src`. The option `-f` names a compose file. The option `--env-file` names the settings file.

1. Go to the source folder:

       cd /opt/patchsight/src

2. Check the files. Exit code 0 means that the file and the variables fit together:

       docker compose -f deploy/compose.yaml --env-file deploy/.env config --quiet

3. Build the image:

       docker compose -f deploy/compose.yaml --env-file deploy/.env build patchsight

4. Start all containers:

       docker compose -f deploy/compose.yaml --env-file deploy/.env up -d

5. Show their state:

       docker compose -f deploy/compose.yaml --env-file deploy/.env ps

`config --quiet` fails with a message that names the variable if one of these is not set: `PW_HOST`, `PW_OIDC_ISSUER`,
`PW_ACME_CA_SERVER`, `PW_CA_ROOT_FILE`, `PW_SECRETS_DIR`, `PW_CONFIG_FILE`. It does **not** check that the files exist or that the values are right. The post-install checks in section 14 do that.

After this step, load the Trivy database (section 11). Then run section 14.

## 4. Traefik with a step-ca certificate

Why: users and Zabbix connect over https. Traefik gets its certificate from your internal step-ca, so your computers trust it.

`deploy/compose.yaml` sets up one ACME resolver named `stepca` (`--certificatesresolvers.stepca.acme.*`):

| Setting | Value |
|---|---|
| CA server | `PW_ACME_CA_SERVER` |
| Challenge | `tlschallenge` (this is `tls-alpn-01`; only port 443 is needed) |
| Certificate storage | volume `traefik-acme`, file `/acme/acme.json` |
| Host name | taken from `PW_HOST` by `{{ env "PW_HOST" }}` in `deploy/traefik-dynamic.yaml` |
| Trust of the ACME connection | `LEGO_CA_CERTIFICATES=/run/ca/root.crt` (this is the file `PW_CA_ROOT_FILE`) |

Prepare step-ca. TODO(admin): use your CA and your names.

1. Make sure step-ca has an ACME provisioner. Add one with `step ca provisioner add acme --type ACME`. The CA container creates one when you start it with ACME.
2. Write down its directory URL: `https://<ca host>:<port>/acme/<provisioner name>/directory`. This is `PW_ACME_CA_SERVER`.
3. Make step-ca resolve `PW_HOST` to this host, and let it reach port 443.
4. Set `PW_ACME_CERT_HOURS` in `.env`. The default is `24`. It must equal the certificate lifetime that the provisioner issues. Traefik renews by itself, but it needs to know the lifetime. Traefik's own default is 2160 hours, and its renewal timing follows this value. To see what your provisioner issues, check the `claims` of the provisioner in the step-ca config (`defaultTLSCertDuration`). Or look at the dates of a certificate that it issued.
5. Only if your CA policy forbids tls-alpn-01: switch the resolver to `httpchallenge` or `dnschallenge`.
   - `httpchallenge` needs port 80 published. It is already mapped.
   - `dnschallenge` needs settings for your DNS provider.
   - This changes only the `--certificatesresolvers.stepca.acme.*` flags. It was not tried.

What was tested:

- A throwaway `smallstep/step-ca` (with ACME) gave Traefik a certificate for the test host name over tls-alpn-01.
- A client that trusted only that root verified the chain.
- A wrong permission on `root.crt` (not readable by uid 65532) makes Traefik log `create certificates pool: error reading "/run/ca/root.crt": ... permission denied`, followed by a Go stack trace.

Other settings in `traefik-dynamic.yaml`:

- Two routers on `PW_HOST`:
  - `pw-status`: `GET /api/v1/status` only, priority 100, Basic Auth.
  - `pw-ui`: everything else goes to `oauth2-proxy`.
- `Strict-Transport-Security`: 1 year, no subdomains, no preload.
- TLS 1.2 or newer.
- Any other `Host` gets the 404 page of Traefik.
- The dashboard and API of Traefik are off. The only extra listener is the ping on `127.0.0.1:8082` inside the container. It serves the healthcheck.
- Port 80 only redirects to https.

Renewal is automatic when `PW_ACME_CERT_HOURS` is right. Nobody watched a renewal (see section 17). If the certificate file `acme.json` is lost, Traefik requests a new certificate at start.

## 5. The image and the data volume

Why: this section explains why some usual Docker tools do not work on the PatchSight container.

The image is distroless (`gcr.io/distroless/static-debian12:nonroot`). [Distroless](GLOSSARY.md#distroless) means the image holds the program and nothing else: no shell and no tools.

- Because of this, `docker exec` does not work on the `patchsight` container.
- Because of this, the container has no container healthcheck for PatchSight. A [healthcheck](GLOSSARY.md#healthcheck) is a command that Docker runs to test if a container is well. Use the checks in section 14.
- The container has a [tmpfs](GLOSSARY.md#tmpfs) on `/tmp`. A tmpfs is a folder that lives in memory. The Trivy runner writes its SBOM (the list of packages of a host) there, because the root file system is read-only.

## 6. oauth2-proxy and Keycloak

Why: users log in through Keycloak. The proxy checks the login and the group, then passes the user name and groups to PatchSight.

### 6.1 Keycloak client (TODO(admin): do this in your realm)

Why: Keycloak must know the proxy as a client (a program that may ask Keycloak to log users in). The settings in the table below must match exactly. If one is wrong, the login fails.

The settings come from two places. `lab/auth/scripts/init.py` renders them for the lab realm (Keycloak 26.8.2). A throwaway realm that was used to test this runbook imported them too. The exact menu names in **your** Keycloak console were not checked. The names in the steps below are the usual ones and can differ in your version.

Steps:

1. Log in to the Keycloak admin console. Select your realm.
2. Create the realm groups `patchsight-viewer` and `patchsight-admin`. Put your users in them. These names must equal `viewer_group` and `admin_group` in the PatchSight config. The groups decide who may log in.
3. Create a client with the settings in the table (menu "Clients").
4. Add the group mapper to the client (the client's dedicated scope, "Mappers"). Use the values in the table.
5. Open the "Credentials" tab of the client. Copy the client secret. You need it in section 3.3, step 4.

| Setting | Value |
|---|---|
| Client ID | `patchsight` (or set `PW_OIDC_CLIENT_ID`) |
| Protocol / client authentication | OpenID Connect. Confidential: client authentication on, client-secret. |
| Flows | Standard flow only. Implicit, direct access grants and service accounts are off. |
| Valid redirect URI | exactly `https://<PW_HOST>/oauth2/callback`. No web origins. |
| [PKCE](GLOSSARY.md#pkce) | Method `S256` (client attribute `pkce.code.challenge.method`). The proxy sends `S256` (`--code-challenge-method=S256`). PKCE is an extra protection for the login code. |
| Full scope allowed | off |
| Mapper | Type "Group Membership". Token claim name `groups`. **Full group path off** (the claim holds `patchsight-admin`, not `/patchsight-admin`). Add to ID token, access token and userinfo. |
| Realm groups | `patchsight-viewer`, `patchsight-admin` |

Settings of the proxy:

- `PW_OIDC_ISSUER` must be exactly the `issuer` value of `<issuer>/.well-known/openid-configuration`. If it is not, the proxy fails at start.
- Keycloak is reached over https. Its certificate must chain to the root in `PW_CA_ROOT_FILE` (`--provider-ca-file=/run/ca/root.crt`).
- If the Keycloak certificate comes from a public CA such as Let's Encrypt, set `PW_OIDC_USE_SYSTEM_TRUST=true`. Then oauth2-proxy also trusts the CA bundle of its image.
- Do not replace `PW_CA_ROOT_FILE` for this. Traefik needs that file for step-ca.

The roles:

- Group `patchsight-viewer` may read.
- Group `patchsight-admin` may also approve, **only with `semaphore.enabled = true`**. In V1 both groups see the same.
- Read access already shows the weak points of every host. Treat both groups as sensitive.

### 6.2 Group restriction

Why: two layers check the group. One layer alone could fail without notice. Both must agree.

1. **oauth2-proxy.** It uses `--allowed-group=patchsight-viewer` and `--allowed-group=patchsight-admin` (in `deploy/compose.yaml`). A user in neither group gets no session (error 403). `--email-domain=*` is on purpose: the group decides, not the mail domain.
2. **PatchSight.** It reads `X-Forwarded-Groups` (a comma-separated list). It maps `admin_group` and `viewer_group` to roles. No identity header gives error 401. No matching group gives error 403.

If you rename a group in Keycloak, change the config and the two `--allowed-group` flags.

### 6.3 MFA (decision TODO(admin))

Why: [MFA](GLOSSARY.md#mfa) (multi-factor authentication) asks for a second proof, such as a code from a phone app. Even the viewer role shows all CVEs of all hosts. So a stolen password would be a big risk.

MFA is **not required for PatchSight to run**. It is a security decision for you to make before you give users access. Keycloak enforces MFA. PatchSight and the proxy do not.

Choose one design:

- **A (recommended for V1, not tested here).** Require a second proof from everybody who may log in.
  Use the standard browser flow with the OTP step set to required. Or use the required action "Configure OTP" for the two groups. TODO(admin): choose and test this in your realm.
- **B (what the lab does; tested by `lab/auth/e2e.py`).** A custom browser flow `browser-pw`. Everybody enters a password. Then a conditional sub-flow runs: `Condition - user role` (realm role `pw-mfa`, granted by group `patchsight-admin`) and `OTP Form`. Viewers log in with a password only. The JSON is in `lab/auth/scripts/init.py` (`authenticationFlows`). In V1 this protects nothing extra, because the admin role has no extra function.

**Rule for both designs: enroll the OTP first, then add the admin group.**
Keycloak does not deny a login when a required OTP step has no OTP credential. It shows the "Configure OTP" page instead.
Thus a person who knows only the password of an admin-group member without OTP can enroll an own OTP app and get the admin role.
The realm key `userSetupAllowed: False` does not stop this.

1. Add a new user without an admin group (`patchsight-admin` or a tenant admin group that grants `pw-mfa`).
2. The user logs in and enrolls OTP. Make sure that the user does this, for example in a call.
3. In the admin console, open the user, tab "Credentials". Make sure that it shows an `otp` credential.
4. Only then add the user to the admin group.

Before you delete or reset the OTP credential of an admin, remove the user from all admin groups. Then do steps 2 to 4 again.

The throwaway test realm of this runbook had **no MFA**. Only the group restriction, the login and the cookies were tested.

### 6.4 Session values

Why: these flags decide how long a login lasts and how fast a removed user loses access.

| Flag | Value | Why |
|---|---|---|
| `--cookie-expire` | `8h` | The hard limit of one login. The default would be 168h (a week). 8h is one working day. |
| `--cookie-refresh` | `15m` | oauth2-proxy stores the groups in its session cookie at login. With a refresh every 15 minutes, Keycloak checks the session again. A group that you remove, or a user that you disable, takes effect in about 15 minutes. Without the refresh it takes effect at expiry. (Design statement: `docs/REFERENCE.md` and `lab/auth/compose.yaml`.) |
| `--cookie-csrf-per-request=true`, `--cookie-csrf-expire=30m` | | Each login attempt gets its own CSRF cookie. A [CSRF](GLOSSARY.md#csrf) cookie is a one-time token that stops a foreign page from sending a request in your name. With one shared cookie, several tabs overwrote each other's cookie. The login then ended on the oauth2-proxy 403 page (seen on prod 2026-11-15). A login that is not finished in 30 minutes starts over. |
| `--cookie-secure=true`, `--cookie-samesite=lax`, `--cookie-name=_pw_proxy` | | Https only. `lax` is needed for the redirect back from Keycloak. (The own CSRF cookie of PatchSight is `SameSite=Strict`.) |

Seen on the throwaway stack: the session cookie is `Path=/; Max-Age=28800; HttpOnly; Secure; SameSite=Lax`.

Not tested: the 15-minute refresh with a group that is removed during a session.

TODO(admin): the Keycloak SSO session idle time, the SSO session maximum, and the refresh-token lifetime of the client must be at least 15 minutes. If one is shorter, the refresh fails and the user must log in again. The symptom is that Keycloak throws users out to its login page.

## 7. PatchSight is reachable only through the proxy

Why: the app trusts `X-Forwarded-Email`, `X-Forwarded-User` and `X-Forwarded-Groups` without a check. Anyone who talks to the app directly can pretend to be any user. These six measures prevent that.

1. **No TCP listener.** The config sets `listen = "unix:/run/pw/web.sock"`. The code refuses every TCP bind (loopback too) unless `allow_tcp_listen = true`. Do not set that key.
   Check: `netstat -lnt` in the network namespace of the container shows no listener except Docker's DNS. [`netstat`](GLOSSARY.md#netstat) lists the open network ports.
2. **The socket is in a volume that only oauth2-proxy shares** (`pw-sock`). The status socket is in `pw-status`. Only `status-bridge` shares it.
   Check: run this command. It must list only `patchsight` and `oauth2-proxy` (and the exited `volume-init`).

       docker ps -a --filter volume=patchsight_pw-sock --format '{{.Names}}'

3. **Networks.** PatchSight is only on `backend`. `backend` allows outbound traffic to Zabbix and to the notification targets. PatchSight is not on `edge`. So Traefik and the proxy have no network route to it, and its name does not resolve there.
4. **Only Traefik publishes ports** (80 and 443). oauth2-proxy has no `ports:`. Do not add any. Do not attach other containers to `edge` or `backend`.
5. **Traefik routes only two things** to the outside world: the UI (to oauth2-proxy) and `GET /api/v1/status` (to the status bridge, behind Basic Auth). The bridge listens on `127.0.0.1:8081` inside the network namespace of Traefik.
6. **oauth2-proxy treats identity headers from a client as untrusted** (`--reverse-proxy=false`; default header stripping).
   - Checked: a forged `X-Forwarded-Email` or `X-Forwarded-Groups` without a session gives a 302 to the login. This also holds when you send it straight to the proxy's port from inside the network.
   - `lab/auth/e2e.py` also checks that forged admin headers on a session without the group stay 403.

Residual trust (the risk that stays): whoever is root or in the `docker` group on this host can speak to PatchSight with any header. The same holds for anyone who can start a container that mounts `pw-sock`. Keep the admin group of this host small.

Advice: put a firewall on the host that admits only port 443 (and 80) from the networks that you expect. TODO(admin): write the rules for your firewall. If you can, limit the status path to the Zabbix server.

## 8. Secrets

Why: a leaked secret gives an attacker access. So no secret is in the config, the environment or the image. All secrets are files.

PatchSight reads the secret files once at start (`internal/secret`). It removes spaces at the ends of the value. An empty file is an error. It never logs the values. PatchSight does **not** check the file permissions. You must check them.

| File (in `PW_SECRETS_DIR`) | Content | Read by | How to create |
|---|---|---|---|
| `zabbix_token` | The Zabbix API token of the read-only user | PatchSight (`zabbix.token_file`) | Create it in Zabbix (section 9.1). |
| `audit_key` | The key of the HMAC hash chain of the audit log (the chain is the tamper check of the log). At least 32 bytes. | PatchSight (`audit_key_file`) | `openssl rand -hex 32 \| tr -d '\n' > audit_key` (64 characters) |
| `oauth2_client_secret` | The Keycloak client secret | oauth2-proxy | Copy it from the "Credentials" tab of the Keycloak client (section 6.1). |
| `oauth2_cookie_secret` | The key that encrypts the session cookie of the proxy. It must be 16, 24 or 32 bytes. | oauth2-proxy | `openssl rand -hex 16 \| tr -d '\n' > oauth2_cookie_secret` (32 characters) |
| `status_htpasswd` | A bcrypt `htpasswd` line for user `pw-status` ([htpasswd](GLOSSARY.md#htpasswd) is a file format for a user name and a hashed password) | Traefik | See "Status API password" below. |
| `rocketchat_webhook`, `matrix_token` | Only with notifications (section 10) | PatchSight | Section 10 |

File rules:

- The command `tr -d '\n'` removes the line break at the end. Why: a line break at the end of a secret can make the secret wrong for some programs.
- Write files without a line break at the end where possible. Use `printf '%s' ...`.
- Mode `0640`, owner `root:65532`. The folder is `0750 root:65532`. (The containers run as 65532. This was tested.)
- Do not make a file world-readable.
- Keep the files out of git and out of unencrypted backups.

### Status API password

The clear-text password is needed once, for Zabbix. The server keeps only the hash. The `htpasswd` program runs in a container, as the lab does it.

1. Run these commands:

       STATUS_PASS="$(openssl rand -hex 24)"
       printf '%s' "$STATUS_PASS" | docker run --rm -i --network none --entrypoint htpasswd httpd:2.4.66-alpine -niB pw-status > /opt/patchsight/secrets/status_htpasswd
       echo "$STATUS_PASS"

2. Copy the printed password into the Zabbix secret macro `{$PW.STATUS.PASSWORD}` (section 9.2).
3. Clear your terminal history and scrollback.
4. Run `unset STATUS_PASS`.

### Rotation

Why: you replace a secret to limit the damage of a leak. Rotate at least once a year and after any suspicion. The rollout design in `SECURITY.md` requires this. Always revoke the old value afterwards.

In the commands below, `docker compose ...` means `docker compose -f deploy/compose.yaml --env-file deploy/.env`.

| Secret | Steps |
|---|---|
| Zabbix token | Create a new token for the same user. Overwrite `zabbix_token`. Run `docker compose ... restart patchsight`. Delete the old token in Zabbix. |
| Audit key | **You cannot rotate it.** There is no re-keying. A replaced key makes the chain check fail. A removed key stops PatchSight from starting. Back it up with the same care as the database. |
| Keycloak client secret | Make a new one in Keycloak. Overwrite `oauth2_client_secret`. Run `docker compose ... restart oauth2-proxy`. Users cannot log in for a short time. |
| Cookie secret | Overwrite `oauth2_cookie_secret`. Run `docker compose ... restart oauth2-proxy`. All sessions end. Everybody logs in again. |
| Status password | Make a new `status_htpasswd` as above. Set the new `{$PW.STATUS.PASSWORD}` in Zabbix. Run `docker compose ... restart traefik` (the file provider does not watch files). |
| Webhook or Matrix token | Write the new value in the file. Run `docker compose ... restart patchsight`. Revoke the old one in Rocket.Chat or Matrix. |

If you suspect a leak, touch the kill switch before you rotate (section 12, "The kill switch"). In V1 it stops nothing, because PatchSight starts nothing. But it is the first step of the incident procedure in `SECURITY.md`. Do it anyway, so that the procedure stays the same in V2.

## 9. Zabbix

Why: PatchSight gets its list of hosts and packages from Zabbix. Zabbix gets PatchSight's status back and raises alarms. PatchSight never writes to Zabbix.

### 9.1 Inventory (PatchSight reads Zabbix)

Why: Zabbix agents on your hosts send the package lists. PatchSight reads them through the Zabbix API and scans them.

**Step 1. Import the template.**

1. Import `lab/zabbix/patchsight-template.yaml` into Zabbix. The template is named `PatchSight` (export format 8.0). On Zabbix 7.0, import `lab/zabbix/7.0/patchsight-template.yaml` instead (format 7.0). The 7.0 files are generated from the 8.0 files with `make zabbix70`; `make check` fails when they drift. In recent Zabbix versions the menu is Data collection > Templates > Import. TODO(admin): the menu path can differ in your Zabbix version. (The lab imports the file through the API in `lab/scripts/bootstrap.py`.)
2. Link the template to every host that you want to analyse.

**Step 2. Install the agent scripts on each of those hosts.**

The Zabbix agent runs small scripts on the host. In Zabbix they are called UserParameters (a UserParameter is a name for a command that the agent runs). The scripts are in `lab/agent/`. "Agent 2" is the newer Zabbix agent.

1. Copy the scripts from `lab/agent/` to `/usr/local/lib/patchsight/`. Include the compression wrapper `pw-compress.sh`. The folder and files must be owned by root.
2. Copy `lab/agent/patchsight.conf` to `/etc/zabbix/zabbix_agent2.d/patchsight.conf`.
3. In the agent config `zabbix_agent2.conf`, set `Timeout=30`.
4. For Python, npm and composer packages, enable the timer:

       systemctl enable --now pw-lang-scan.timer

   (The service file is `pw-lang-scan.service`.)
5. The format of the items is in [ZABBIX-KEYS.md](ZABBIX-KEYS.md).

A missing item shows as "unknown" in PatchSight. It never shows as "clean".

**Step 3. Use active checks only.**

Why: an active check is a check where the agent calls the Zabbix server. The server never connects to the agent. This needs fewer open ports. The items in the template are of type "Zabbix agent (active)". A passive check is the opposite: the server calls the agent. Turn passive checks off so that the agent listens on no port.

Settings in `zabbix_agent2.conf`:

| Setting | Value | Why |
|---|---|---|
| `ServerActive=` | the Zabbix server or proxy | The agent calls this address. Port 10051 must be reachable from the host. |
| `Server=` | **do not set this line** | Agent 2 has no `StartAgents` setting. Without `Server`, it does not listen on port 10050 at all. |
| `Hostname` | the host name in Zabbix | The lab uses the system host name. |

Do not set `ForceActiveChecksOnStart=1`. With it, a restarted agent runs every item at once. After a rollout, all guests of one hypervisor do this at the same moment. Without it, each item first reports at its own point inside its interval. For a new host this takes up to 1 hour for most items, and up to 12 hours for the crypto and firmware inventory. PatchSight shows the data as not covered until then.

The scripts behind the list items run at the lowest CPU and IO priority (`nice` 19, `ionice` best-effort 7). A host without `ionice` uses `nice` only.

Facts about active items (verified in the lab, Zabbix 8.0.0):

- The template sets `timeout: 30s` on every item. It sets 120s on `patchsight.apt.upgradable` and `patchsight.dpkg.origin`, because they build the whole apt cache in memory.
- In Zabbix 8.0, the timeout of the item limits an active item. The `Timeout` of the agent does not limit it alone. With the default of 3 s, the docker item timed out.
- A host in Zabbix needs no agent interface.
- "Execute now" does nothing for active items.
- A new item reaches the agent after the configuration sync of the server (up to 60 s, `CacheUpdateFrequency`) plus `RefreshActiveChecks` (5 s).

Check that passive checks are off:

1. Run this on the host. It must print nothing:

       ss -ltn | grep 10050

2. In Zabbix, open Latest data for the host. Values must still arrive.

**Step 4. Understand the size limit.**

Why: a text item in Zabbix holds at most 65535 bytes. A longer value is cut **without an error**. A package list that is cut looks valid but is incomplete. So the agent compresses the lists, and PatchSight rejects values that look cut.

What happens when a value is too long:

- Zabbix cuts it to exactly 65535 bytes.
- The item stays supported. The agent and the server log nothing.
- The value still starts with `#pw-v1 dpkg`.

Measured in the lab (`lab/scripts/large-values.py`). The results are the same for active and passive items. Passive was tested at 100 KiB, 500 KiB, 1 MiB and 4 MiB. The server cut the values in every case.

| Value sent | What arrives |
|---|---|
| 51 241 B (887 packages), 61 457 B (1061 packages) | Complete. The hash is equal. |
| 65 537 B (1129 packages) | Cut to 65 535 B. The last line loses its last 2 bytes. |
| 102 437 B, 512 057 B, 1 048 601 B, 4 194 357 B, 8 388 617 B | Cut to 65 535 B (1129 packages, the last one with a shortened version). The agent sent 1744, 8571, 17 271, 68 009 and 134 544 packages. |

What this means:

- The plain `patchsight.dpkg` of a lab host is 9.3 to 10.7 kB. That is 175 to 184 packages, about 52 B per package.
- 65 535 bytes hold about 1100 to 1300 packages. Fewer fit if names and versions are long.
- **A real host with more packages sends an incomplete list as plain text.** The format has no end marker or count. So a cut value is a valid beginning of a list.

What the agent does about it:

- The agent compresses the list items. The format is `#pw-gz1 <base64 of gzip>`. The wrapper is `pw-compress.sh`. The format is in [ZABBIX-KEYS.md](ZABBIX-KEYS.md).
- The dpkg lists of the lab shrink from 9.3 to 10.7 kB to 3.2 to 3.4 kB on the wire. That is about 3 times smaller, 15 to 19 bytes per package.
- A host then fits about 3 times as many packages as before: about 3500 to 4300 real packages. The measured numbers and the estimate are in `lab/README.md`, section "Size limit".
- Hosts that still send plain text keep working. PatchSight still accepts plain values.

What you do:

1. Install `pw-compress.sh` next to the other scripts.
2. Use the `UserParameter` lines of `lab/agent/patchsight.conf`.
3. Check a host. Run this on the host:

       /usr/local/lib/patchsight/pw-compress.sh pw-dpkg.sh | wc -c

   The number must be well under 65530. (The plain script `pw-dpkg.sh` prints plain text. Use it for debugging.)
4. If the number is 65530 or more, this host has too many packages even when compressed. PatchSight marks it "incomplete" (see below). A later version would need several items or an end marker.

What PatchSight does with a value:

- PatchSight treats every item that Zabbix **stored with 65530 bytes or more** as probably cut. It does not accept it. The size of the stored value counts. The decoded size does not count. This holds for plain and compressed values.
- A value that is 1 to 5 bytes under the limit is flagged too. This is an accepted false alarm. The margin covers a cut on a UTF-8 boundary.
- A value is also handled as "not covered" if it is a damaged compressed value. Damage means: bad base64, a corrupt, incomplete or nested gzip, data after the stream, an empty payload, no `#pw-v1` header. The same holds if it inflates to more than 4 MiB.
- The limit 65530 is fixed in the code. A Zabbix or database that accepts longer values does not change it. A stored value of 65530 bytes or more is always flagged.
- If the wrapper script fails, the wrapper exits with a non-zero code and prints only a short error text. Agent 2 does **not** mark the item unsupported for a non-zero exit (measured). It stores that text as the value. PatchSight marks the item "not covered", because the text has no header (`truncated_items`). One exception: the docker item can give a container gap code (`container_gap`, see "Container gap codes" in [REFERENCE.md](REFERENCE.md)).

This rule applies to every item that PatchSight parses: dpkg, apt.upgradable, docker, dpkg.origin, unmanaged files and processes, lang, os, reboot.

What you see when an item is cut:

- The collector writes one log line per host and item: `item value probably truncated`, with the length it saw. The line names the host and the item key. It never shows the value.
- The host is marked **not covered**. The host list shows "incomplete". The host page shows a banner that names the item.
- The status API gives `coverage_state` `unknown` and puts the item key in `truncated_items`.
- What the item carries is unknown, not clean. A cut dpkg value gives the host no package list. So no new scan runs. Earlier findings stay as they were, but PatchSight does not show them as current.
- The flag clears with the next complete value.
- The banner on the host page starts with: "The value of ... was cut off by Zabbix, could not be decompressed, has no valid header or was rejected as a whole, or contains lines that could not be read".

**Step 5. Understand outdated values.**

Why: old data can hide a new problem. So PatchSight accepts only fresh values.

- The newest Zabbix value of `patchsight.dpkg`, `patchsight.apt.upgradable` and the coverage items must be at most 24 hours old. You cannot change this limit. The items run every hour.
- A value is flagged when one of these is true:
  - It is older than 24 hours.
  - It is dated more than 1 hour in the future.
  - The item is unsupported (the agent run failed, and Zabbix keeps the old history value), and the last good value is older than the grace time: 4 hours, 30 minutes for the reboot flag. In the grace time PatchSight uses the last good value. Thus an agent timeout under the nightly backup load does not change the coverage. The collector logs `item unsupported, last good value still recent: used` with the host and the key.
  - A dpkg or upgradable item has no value on an otherwise collected host.
- Then the host list shows "outdated". The host page shows a banner that names the items. The status API gives `coverage_state` `unknown` and the keys in `stale_items`. The collector logs `inventory item stale` with the host and the key.
- PatchSight still uses a stale dpkg list. Known findings stay. It does not use other stale values as current data.
- To fix it: check the agent and the item (in Zabbix: Latest data, item state). The flag clears with the next fresh value.
- Proof: `lab/scripts/verify-stale.py`.

**Step 6. Understand scans that could not judge.**

Why: a scan can run and still give a poor result. PatchSight then says so, and does not show "clean".

When this happens, the status API shows `scan_limits`. The host list shows a "limited" marker. The host page shows a banner with one sentence per reason. `coverage_state` is `unknown`. The findings that were found stay.

| Code | Meaning | What to do |
|---|---|---|
| `os-eol` | The OS release is end of life. The advisories of Trivy for it have stopped, so few or no findings mean nothing. | Upgrade the host. |
| `os-unknown` | The Trivy database has no data for this release (the release is newer than the database). | Update the Trivy database. If the code stays, Trivy does not support the release yet. The host is not covered. |
| `findings-capped` | More than 250000 findings. PatchSight dropped the lowest severities. A host with many old kernels has about 8000 findings per kernel package. | Remove the old kernels. |
| `findings-rejected` | Report entries failed the checks and PatchSight dropped them. | Look for `rejected` in the log line `vulnerability scan done`. |
| `lang-truncated` | The host cut its Python/npm list at 5000 rows. | No fix. The list ends at 5000 rows. |
| `scan-outdated` | The inventory changed since the last scan. | Wait for the next scan. If the code stays, look for a failed scan in the log. |
| `lang-outdated` | The Python/npm list of the host is older than 24 hours. The timer runs twice a night. A short gap means one run failed; a long one means the timer is off or still the old one-run timer (update the agent scripts). | Check the timer of `pw-lang-scan` on the host. |

For containers, the same codes appear next to "not covered" in the container table. One more code exists: `no-os-no-packages`. It means a busybox or scratch image in which Trivy sees no OS and no packages. Nothing was checked. An image with a Go program but no OS stays covered. The findings in the Go program, and in other language packages of the image, show on the image page under "Language package findings". If the Java database is missing, the scan of an image with jars fails with `Unable to initialize the Java DB`; the image shows as "not scanned".

Package list problems use `truncated_items`. This happens in three cases: a `patchsight.dpkg` line that PatchSight cannot parse (that package is never scanned); a list with a header and no rows; any error of `patchsight.apt.upgradable`. In each case the "incomplete" marker shows. Look at the item value in Zabbix. Look in the collector log for `package list incomplete or empty` or `package item rejected`.

Proof against the real Trivy and database: `lab/scripts/trivy-limits.sh`. Proof on the lab stack: `lab/scripts/verify-stale.py` (cases 6 to 12) and `lab/scripts/verify-images.sh`.

**Step 7. Agent script behavior (deliberate failures).**

Why: the scripts fail loudly on purpose. A loud failure shows "not covered". A quiet failure would show "no containers", which is a wrong "clean".

- A host with a container runtime (docker, podman, containerd/nerdctl, k3s or LXD/incus) but without the Docker socket proxy makes `pw-docker-containers.sh` fail (exit code 3). The host then shows "not covered" for the docker item. The script does not use the `docker` command. To fix it on a Docker host, run `playbooks/agent-install.yml` again: it installs the proxy (`pw-docker-proxy.service`, socket `/run/patchsight-docker/docker.sock`). To fix it on a rootful Podman host, run the playbook with `pw_podman_proxy=true` (unit `pw-podman-proxy.service`). For rootless Podman, run the playbook with `pw_podman_rootless_users` (unit `pw-podman-user-snapshot@<user>.timer`, see "Rootless Podman" in [INSTALL.md](INSTALL.md)). The script also fails while Docker and Podman containers of `root` both run. Other runtimes are not supported. Check the proxy with `systemctl status pw-docker-proxy.service` and, as the `zabbix` user, `curl -s --unix-socket /run/patchsight-docker/docker.sock http://d/containers/json`. A 403 or 405 answer is correct for every other call.
- A container whose image is not in a registry (built on the host, or never pulled from a registry) shows "not covered" with the reason "no registry digest" or "not in the registry". PatchSight does not read package files from containers. Push the image to a scanned registry, or accept the gap.
- `patchsight.reboot.required` is 1 whenever the running kernel is older than the installed kernel package. This holds also when `/var/run/reboot-required` does not exist. Reboot the host to clear it.
- A container guest (LXC, Docker) with installed `linux-image-*` packages used to stay at 1. This is fixed with the item `patchsight.virt.container`. To use it, deploy `pw-virt-container.sh` next to `pw-reboot-required.sh`, add its `UserParameter` line, and add the Zabbix item. PatchSight then skips the kernel part for such a host. It marks the kernel packages "no effect in a container" ([KERNEL-NOISE.md](KERNEL-NOISE.md)). Without that item, a container host behaves as it did before.

**Step 8. Create a read-only Zabbix user and token.**

Why: PatchSight must be able to read and nothing else. A leaked token then does little harm.

1. In Zabbix, create a user, a role and an API token. The PatchSight client calls exactly three API methods (`internal/zabbix/zabbix.go`): `host.get`, `item.get`, `history.get`.
2. Allow only these three methods in the role. (The lab, in `lab/scripts/bootstrap.py`, allows a wider list. Do not copy that.)
3. Give the user's group read permission on the host groups in scope.
4. Write the token into `secrets/zabbix_token` (section 3.3, step 5).

**Step 9. Set the Zabbix address in the config.**

1. Open `/opt/patchsight/config.toml`.
2. Set `zabbix.url`. It must be https and must have no credentials in the URL. Http is refused unless `allow_http = true` (lab only).
3. Optionally set `host_groups` and `poll_interval`.

```toml
[zabbix]
url = "https://zabbix.example.invalid/api_jsonrpc.php"
token_file = "/run/secrets/zabbix_token"
timeout = "15s"
poll_interval = "5m"
host_groups = []
```

PatchSight sends the token as `Authorization: Bearer` (a header that carries the token). It does not follow redirects. When a refresh fails, it keeps the previous snapshot.

**Optional: tenants.**

Why: a [tenant](GLOSSARY.md#tenant) is a customer or team that owns a set of hosts. Tenants are described in [TENANTS.md](TENANTS.md). Step 1 of that plan only assigns hosts and counts them. Every user still sees every host. Without a `[[tenant]]` block, all hosts are in the implicit tenant `default`.

```toml
[[tenant]]
id = "acme"
name = "ACME GmbH"
host_groups = ["ACME/Linux", "ACME/Windows"]
viewer_group = "patchsight-acme-viewer"
admin_group = "patchsight-acme-admin"
```

- A host belongs to the tenant when one of its Zabbix groups is in `host_groups`. This is checked after `zabbix.host_groups`.
- A host that matches no tenant, or several, is still scanned. PatchSight counts it in `health.inventory.unassigned_hosts` or `ambiguous_hosts`, and a banner says so.
- PatchSight redoes the assignment at every refresh.

### 9.2 Status (Zabbix reads PatchSight)

Why: Zabbix needs PatchSight's numbers to raise alarms.

`status_listen = "unix:/run/pwstatus/status.sock"` is already in the template. It serves only `GET /api/v1/status`. The answer has numbers and states per host. It has no CVE ids, package names or links. The listener has no authentication of its own. Traefik enforces HTTP Basic Auth (`pw-status-auth` in `traefik-dynamic.yaml`, user `pw-status`, hash in `status_htpasswd`).

1. Import `lab/zabbix/patchsight-status-template.yaml` into Zabbix (`lab/zabbix/7.0/patchsight-status-template.yaml` on Zabbix 7.0). The template is named `PatchSight status`.
2. Link it to **one** host that represents PatchSight. Use a host without agent items. HTTP agent items need no agent.
3. On that host, set these macros (a macro is a named setting in Zabbix):
   - `{$PW.STATUS.URL}` = `https://<PW_HOST>/api/v1/status`
   - `{$PW.STATUS.USER}` = `pw-status` (default)
   - `{$PW.URL}` = `https://<PW_HOST>` (the web address of PatchSight, used for the host page link in alerts)
   - `{$PW.STATUS.PASSWORD}` as **secret text**: the password from section 8.
   - Defaults that you can keep: `{$PW.STATUS.INTERVAL}` = `5m`, `{$PW.SCAN.MAXAGE}` = `129600` (36 h).
4. Make the Zabbix **server** trust the step-ca root. The HTTP agent item runs on the server or on a proxy, so it is that machine that must trust it. TODO(admin): add the root to the trust store of the server, or set `SSLCALocation` on the server or proxy. Not verified.
5. The template delivers these triggers (a trigger raises an alarm): findings to patch now (priority High); critical findings (priority Information); scan failed or stale; rollout failed; coverage unknown (per host); and the six health triggers of section 9.3. "Rollout failed" cannot occur in V1, because nothing is started.

The trigger "has N findings to patch now" follows `findings.act_now`. A finding counts when a fix is available and at least one of these is true: the CVE is on the CISA KEV list, its EPSS score is at or above the floor of the act-now tier of `/vulns`, or its severity is critical. A finding with a valid not-affected assessment does not count. A planned update that nobody installed still counts. The next step is to install the updates. If the risk is accepted, record an assessment on the host page. The trigger then clears. The trigger "has critical findings" follows `findings.critical`. That count includes findings without a fix, so its priority is Information.

The `fleet` object counts the same findings once for the whole install. `act_now_cves` counts each CVE once, not once per host. The template has one trigger for it, container images to patch now (Average). It uses `min()` over 1 hour, so it does not flap. The other numbers have no trigger: the per-host High trigger already covers act-now CVEs, and some host always has updates pending. `null` is unknown and is never read as 0. See docs/ZABBIX-KEYS.md.

Expected answer: `{"version":1,"generated_at":"...","hosts":[...]}`. The value `null` means unknown.

Checked with the throwaway stack:

- No credentials: 401.
- Wrong password: 401.
- Right password: 200.
- A POST to the path, and other paths below it, never reach the status API. They fall through to the proxy route and give the login redirect.

### 9.3 Health triggers: PatchSight itself is broken

Why: every host can stay green while PatchSight is blind. These triggers fire when PatchSight itself has a problem.

They fire on the status host. Macros on that host override the defaults.

| Trigger | Priority | Fires when | What to do |
|---|---|---|---|
| `Trivy DB stale or missing` | High | `health.trivy_db` is not present or is older than 48 h (also when `trivy.enabled = false`). | Update the database (section 11). Until then PatchSight does not match new CVEs. |
| `inventory refresh failing or too old` | High | `health.inventory.stale` is true. This means: two refreshes failed in a row (one failure alone does not count); or the last refresh returned zero hosts; or the last success is older than the limit of the server (`max(3 x poll interval, 30m)`); or no refresh succeeded since PatchSight started. There is no macro: the server decides. | See the table below this one. |
| `no data from the status endpoint` | High | No value from the raw item, from the `inventory_failed`, `inventory_stale` or `trivy_db_stale` health items, for `{$PW.STATUS.NODATA}` (default `15m`). | Possible causes: PatchSight is down; the proxy or the Basic Auth password is wrong (item error 401); the URL or certificate is wrong; the `version` is not supported; an old PatchSight has no `health`. Read the item error of `patchsight.status.raw`. |
| `host count dropped by more than half` | High | `host_count` is below half of its maximum within `{$PW.HOSTS.DROPWINDOW}` (default `1d`). | Many hosts left the inventory at once (group, template or token permissions). It does **not** resolve by itself (recovery mode none). Find the cause, then close the problem by hand. |
| `host count dropped` | Warning | `host_count` is lower than its maximum in the window, but not by more than half. | A host left the inventory (group, template or Zabbix removal). Check that this is intended. The trigger resolves by itself after the window. Without it, a vanished host would only disappear from LLD after 7 days. |
| `no hosts in the inventory` | High | `host_count` is `0`. | Nothing is scanned. It resolves when hosts are back. |

The trigger `inventory refresh failing or too old` has these causes. Read the item `patchsight health: inventory refresh failure reason`:

| Reason | Meaning | What to do |
|---|---|---|
| `zabbix_error` | The Zabbix API is down, or the token expired or was revoked. | Check `zabbix.url`, the token file and the API user. |
| `zero_hosts` | Zabbix returned no hosts. The token lost its host group permissions, or `zabbix.host_groups` is wrong. | Fix the permissions or the setting. PatchSight keeps the old inventory and **never** wipes it. It never accepts zero hosts by itself. The trigger stays until Zabbix returns hosts. This also holds on a first start with an empty database. If every host was really removed, reset the database on purpose (see below). |
| `store_error` | A database problem. | Read the logs. |

To reset the database on purpose (TODO(admin): this exact procedure was not tested):

1. Make a backup (section 12).
2. Stop PatchSight and delete the database files with the first two commands of "Restore" in section 12. Do **not** restore a backup.
3. Start PatchSight. This deletes all findings, the history and the audit log. A fresh database needs no `-adopt-audit-key`.

The UI shows a banner on every page when the inventory refresh fails.

Hosts whose Zabbix name is not a valid host name are skipped. An example is the default name `Zabbix server`, which has a space. PatchSight never scans them, and they are not covered. `health.inventory.skipped_hosts` and `skipped_host_ids` (Zabbix ids) list them, and a banner on every page says so. Rename the host (technical name) in Zabbix to fix it.

**Global problems and `coverage_state`.** A stale Trivy database or a failed refresh does not change the per-host `coverage_state`. Why: these are global conditions.

- One High alarm that nobody can miss is better than the same state on every host. The alternative is N alarms of low priority that people acknowledge one by one.
- `coverage_state` keeps its meaning: which sources a host delivered.

- Hosts whose own items go stale still turn `unknown` (the 24 h rule).
- A host whose inventory data (`packages_at`) is older than 24 h turns `unknown` when the status API or the UI reads it. This holds even when the refresh itself succeeds. `stale_items` then names `patchsight.dpkg`.
- `scan_state` also stays as it is. After a long database outage, the trigger "scan failed or stale" still follows after 36 h.

**The `no data` trigger relies on `nodata()`.** `nodata()` is a Zabbix function that fires when no value arrives. The HTTP agent item turns unsupported on connection errors, answers other than 200 and a failed preprocessing step. `nodata()` is evaluated on the missing values.

- This was **not verified on a real Zabbix 8.0 server**.
- `lab/scripts/verify-health.py` checks the inventory trigger path.
- Stop PatchSight once in the lab to see the no-data trigger.
- Also enable the internal notifications of Zabbix "item became not supported", as a second line.

### 9.4 Optional features that read Semaphore and other services

Why: these features are off by default. Each one adds an outbound connection (see section 2.2). Turn on only what you need. None of them starts anything or writes anything, also with `semaphore.enabled = true`, unless the text says otherwise.

**Playbook check (optional).**

- Set `fixes`, `semaphore_template_id` and `playbook` on the `[semaphore.templates.*]` entries. Set a read-only `semaphore.status_token_file` (guest role).
- PatchSight reads the template list of the Semaphore project at start and every 10 minutes. It shows on every proposal page, and in the chat message "proposal opened", whether a reviewed template fits. See [PLAYBOOK-CHECK.md](PLAYBOOK-CHECK.md).
- The global status API carries `health.playbook_check`: `checked_at` (the last successful check), `ok`, and `problems` (templates missing, running another playbook, or not checked). The per-tenant endpoint does not carry it.
- `ok` is false while any configured template does not check ok. It is also false when no token is set.
- The Zabbix template has **no** item or trigger for it yet. A trigger on `problems > 0` needs a template change.
- The diagnostics snapshot lists one `diag.playbook` record per template.

**Automatic update coverage (optional, `[update_coverage] enabled = true`).**

Why: it finds hosts that PatchSight scans but the automatic OS update job never reaches (a stale inventory, or a `--limit` that leaves them out).

- PatchSight reads the update template and its inventory from Semaphore with the read-only status token. Or, with `git_inventories`, it reads the inventory files from the Git repository of `[playbook_repo]` (read only) and does not connect to Semaphore. Use the Git source when Semaphore is in a network that PatchSight cannot reach. `git_limit` is the `--limit` pattern of the update playbook.
- It parses the Ansible inventory (INI and YAML, `[a:b]` ranges, `:children`, `ansible_host`). It applies `--limit` or `-l` (host and group names, `all`, `!x`, `&x`, separated by comma or colon).
- It matches the hosts by name. Short name against FQDN, case-insensitive. Or by Zabbix name, or by any known IP. When both names have a domain, the domains must be the same: an inventory entry `db.example.org` does not cover the host `db.other.example`.
- Inventories of type `file` need `update_coverage.file_url` (with `{path}`). They can use a read token file.
- It refreshes the result in the background every `refresh` (default 1h). It logs one line with the counts: `update coverage covered=.. not_covered=.. unknown=.. ignored=..`. A page load never calls out.
- The hosts list gets a sortable "Auto-update" column: covered, NOT COVERED, unknown, ignored. It shows a count with a link to `/hosts?update=missing`. The link `?update=unknown` lists the undecided hosts. The host page says why.
- It fails closed (a doubt gives "unknown", never "covered"). These cases give "unknown" with the reason: a failed or denied request (a 403 means that the role of the token cannot read templates or inventories); an inventory that cannot be parsed; wildcard, regex or `@file` limits; `-i` overrides; unsupported inventory types.
- Two different FQDNs that share a first label are different hosts.
- With the feature off, none of this appears.

**Suggested playbooks (optional, `[playbook_repo] enabled = true`).**

- PatchSight reads the playbook repository (Forgejo or Gitea; read only; an optional read token in `token_file`) at start and every `refresh` (default 1h). A [Forgejo or Gitea](GLOSSARY.md#forgejo) server hosts git repositories.
- It suggests up to three playbooks, each with a description, per kind of problem. They show on the host page ("Suggested playbooks") and on the proposal page.
- A playbook says what it is for in a header line in its first 30 lines. A reviewer checks it with the playbook. Example (see [PLAYBOOK-CHECK.md](PLAYBOOK-CHECK.md) for the fields):

      # patchsight: fixes=stack_update; apps=nextcloud; description=...

- Without a header, the local AI describes the playbook. This happens only when `[llm] enabled`. It handles at most 20 new or changed files per refresh and caches by blob sha. The suggestion carries the flag "AI suggestion, not reviewed".
- Check it with this log line: `playbook repo refreshed files=.. header=.. invalid_header=.. ai=.. no_description=.. errors=..`. A refresh that fails logs `playbook repo: refresh failed` with the reason. For example, HTTP 403 means that the repository needs a read token.
- The diagnostics records `diag.playbook_repo` and `diag.playbook_repo_problem` show which file has an invalid header and why.
- A page load never calls out. A failed refresh keeps the last list, and the pages say so.
- PatchSight matches templates by playbook path with the Semaphore status token. Without it, the Semaphore line says "template not checked".
- It starts nothing and writes nothing. With the feature off, none of this appears.

## 10. Notifications (Rocket.Chat and Matrix only)

Why: PatchSight can tell your team in a chat when a new proposal opens. Messages carry a short summary and one link below `public_url`. They never approve anything. (An "approval" is the step that starts a rollout. It is not possible in V1.)

The targets are a Rocket.Chat incoming webhook and Matrix. [Rocket.Chat](GLOSSARY.md#rocket-chat) and [Matrix](GLOSSARY.md#matrix) are chat systems. A [webhook](GLOSSARY.md#webhook) is a web address that accepts messages from another program.

You can configure one target or both. For Matrix, all three keys are required. `public_url` must be a valid https URL. `allow_http` stays `false`.

1. Open `/opt/patchsight/config.toml`. Add the section for your target(s):

   ```toml
   [notify]
   enabled = true
   timeout = "10s"

   [notify.rocketchat]
   webhook_file = "/run/secrets/rocketchat_webhook"

   [notify.matrix]
   homeserver = "https://matrix.example.invalid"
   room_id = "!abc:example.invalid"
   token_file = "/run/secrets/matrix_token"
   ```

2. Rocket.Chat. In Rocket.Chat, go to Administration > Workspace > Integrations > New > Incoming WebHook. Enable it. Choose the channel and the post-as user. The generated **Webhook URL contains the token**. Write the URL to `secrets/rocketchat_webhook`. Use the file mode of section 8.
3. Matrix. Create a bot user and a room. Invite the bot and let it join. Get the access token of the bot. Use `POST /_matrix/client/v3/login`, or in Element (a Matrix app) go to Settings > Help & About > Access Token. Do not log that session out. Write the token to `secrets/matrix_token`. The `room_id` is the internal id, not the alias.
4. Mount the secrets. The base compose file mounts no notification secret. You start the stack with an override file (a second compose file that adds settings). Both secret files must exist. If you use only one target, delete the other from `deploy/compose.notify.yaml`. Do two things. First, remove the secret name from the `secrets:` list of the service `patchsight`. Second, remove its entry from the `secrets:` block at the end of the file. Then run:

       docker compose -f deploy/compose.yaml -f deploy/compose.notify.yaml --env-file deploy/.env up -d

5. Use the same two `-f` options for every later compose command. (`-f` names a compose file.)

How delivery works (from `docs/REFERENCE.md`):

- Delivery is at-least-once per target. A message can arrive twice but is never lost.
- A failing target is retried with backoff (a growing wait: 30 s up to 15 min). It does not delay the other target.
- A target that PatchSight sees for the first time starts at the end of the history. It does not get old events.
- Events older than 24 h are skipped (and logged). So turning it on does not flood the channel.
- The log line on trouble is `proposal notify: will retry`, with `target`, `step` and `err`.

Not tested: no Rocket.Chat or Matrix server was available for this runbook. The test `lab/scripts/notify-integration.sh` covers Matrix. Rocket.Chat has only unit tests.

### Chat questions (Matrix bot, optional)

Why: the bot answers questions about CVEs in your Matrix rooms. The docs for it are in `docs/REFERENCE.md`, section "Chat questions (Matrix)".

The bot runs as its own container. It cannot change anything. It has a read-only data volume and only the Matrix token as secret.

Prerequisites:

- The Matrix notification above works.
- The rooms are NOT end-to-end encrypted.
- The bot user has joined the rooms.

1. Add the section to `/opt/patchsight/config.toml`:

   ```toml
   [chatbot]
   enabled = true
   allowed_senders = ["@owner:matrix.example"]   # required, Matrix user ids
   state_dir = "/state"                          # the bot's own writable volume
   # rooms = ["!abc:matrix.example"]             # optional subset of the Matrix notify rooms
   article_domains = ["heise.de", "github.com/advisories"]   # empty = never fetch a link; full list in config.example.toml
   redirect_domains = ["share.google", "t.co", "bit.ly"]     # short links: only resolved, target must be on article_domains
   ```

2. Start the bot. The app must run, because the bot reads the database through the WAL files of the app. ([WAL](GLOSSARY.md#wal) is the write-ahead log of SQLite. It is a side file of the database.) Give all three compose files:

       docker compose -f deploy/compose.yaml -f deploy/compose.notify.yaml -f deploy/compose.chatbot.yaml --env-file deploy/.env up -d

   Why three files: the notify file gives the app the Matrix token, and the chatbot file starts the bot container. The header of `deploy/compose.chatbot.yaml` shows a two-file form without the notify file. That form does not give the app a notification secret.

What you need to know:

- Links work without `[llm]`. The bot looks up the CVE ids in the article text. A link to a site that is not on the allowlist gets the reply "link not fetched".
- To read products out of an article, you need `[llm]`. If the LLM endpoint uses a key, mount that key into the `chatbot` service. Add it to `secrets:` of the override file. The bot reads no other key.
- The NVD lookup for CVEs without findings needs `[nvd]`.
- Log lines: `chatbot started`, `room is end-to-end encrypted`, `chatbot rate limit: reply dropped`, `sync failed, backing off` (an exponential wait, at most 5 minutes).
- If the bot cannot open the database (`open database read-only failed`), check that the app runs and the data volume is mounted.
- Without compose, run: `patchsight chatbot -config /etc/patchsight/config.toml`.

The optional `[llm]` and `[images]` sections are not covered by the deploy files. The registry password and the LLM key need their own secret mounts, like `compose.notify.yaml`.

## 11. Trivy vulnerability DB

Why: PatchSight scans offline. It needs a local copy of the Trivy vulnerability database. Without it, no scan runs.

PatchSight scans with `--skip-db-update --offline-scan` and never downloads the database itself. What you see when the database is missing or old:

- Without a database no scan runs. The log says: `trivy DB missing or unreadable: no scans (update it outside PatchSight)`.
- `/vulns` shows the banner "Trivy vulnerability DB is missing".
- A database older than 48 h gives the banner "older than 48h".
- The same banner on a page that shows vulnerability data means: update the database.

### 11.1 Load or refresh the database

Run the `trivy-db` job. It runs `patchsight trivy-db-refresh`. This uses the Trivy in the PatchSight image and writes `/data/trivy-cache` in the data volume.

    docker compose -f deploy/compose.yaml --env-file deploy/.env run --rm trivy-db

The job needs outbound access to `mirror.gcr.io/aquasec/trivy-db:2` (fallback `ghcr.io/aquasecurity/trivy-db:2`). See section 2.2.

How to read the log. The job writes one line per run. Find it in the output of the job, or in `journalctl -u patchsight-trivy-db` after you set up the timer (11.3):

    msg="trivy db refresh" old=2026-11-12T06:12:44Z new=2026-11-12T12:12:41Z changed=yes
    msg="trivy db refresh: already current" old=... new=... changed=no      # upstream has not published a newer DB yet; normal
    level=ERROR msg="trivy db refresh failed, old DB kept" ...             # check outbound access / mirror

PatchSight picks up the new database without a restart. It checks every minute.

### 11.2 Use your own mirror (if egress is restricted)

A mirror is a copy of the database on your own server.

1. Open `deploy/compose.yaml`. Find the service `trivy-db`.
2. Replace its `command` line. Extra arguments go to Trivy after a `--`. The command rejects unknown flags. Example:

       command: ["trivy-db-refresh", "-trivy", "/usr/local/bin/trivy", "-cache-dir", "/data/trivy-cache", "-java-db-repository", "harbor.example/ghcr/aquasecurity/trivy-java-db:1", "--", "--db-repository", "harbor.example/ghcr/aquasecurity/trivy-db:2"]

3. Make sure your mirror (for example a Harbor proxy or replication project) has both `aquasecurity/trivy-db:2` and `aquasecurity/trivy-java-db:1`.

### 11.3 Run the job every 6 hours with a systemd timer

Why: the upstream database is rebuilt about every 6 hours. A timer keeps your copy fresh. [systemd](GLOSSARY.md#systemd) is the Linux service manager. A timer starts a job on a schedule. The pattern is from `docs/REFERENCE.md`, adapted to compose. The units were not run.

1. Create the file `/etc/systemd/system/patchsight-trivy-db.service` with this content:

       [Service]
       Type=oneshot
       WorkingDirectory=/opt/patchsight/src
       ExecStart=/usr/bin/docker compose -f deploy/compose.yaml --env-file deploy/.env run --rm trivy-db

2. Create the file `/etc/systemd/system/patchsight-trivy-db.timer` with this content:

       [Timer]
       OnCalendar=*-*-* 00/6:30:00
       RandomizedDelaySec=10m
       Persistent=true
       [Install]
       WantedBy=timers.target

3. Tell systemd about the new files:

       systemctl daemon-reload

4. Enable and start the timer:

       systemctl enable --now patchsight-trivy-db.timer

5. Check that it is scheduled:

       systemctl list-timers patchsight-trivy-db.timer

### 11.4 The Java database

The same job also refreshes the Java database (`/data/trivy-cache/java-db/`). Why: Trivy needs it to analyse jars (Keycloak, and anything with Java parts). Without it, such an image fails to scan with `Unable to initialize the Java DB ... '--skip-java-db-update' is specified but no Java DB is found`.

- It uses the same safety rules as the vulnerability database (see "For developers" below).
- It runs independently. A Java database failure keeps the old Java database. It does not touch the result of the vulnerability database. It makes the job exit with a non-zero code. The log line is `trivy java db refresh failed, old Java DB kept`.
- The repository comes from `-java-db-repository <mirror>/trivy-java-db:1` (before the `--`). If that flag is missing but `--db-repository <prefix>/trivy-db:N` is given, PatchSight uses `<prefix>/trivy-java-db:1`.
- `-skip-java-db` turns the Java refresh off.

The Java database is large: the download is about 1 GB and the database is about 1.6 GB on the disk. Thus the job does two checks before it downloads.

**Check 1: did the remote change?** The job reads the manifest of the repository. The manifest is a small text file that names the archive, its size and a digest (a checksum). The job does not download the archive for this check.

- The job keeps the digest of the installed database in the file `java-db/patchsight-source.json`.
- If the digest in the registry is the same, the job downloads nothing. It writes this line and the Java part is a success:

      msg="trivy java db refresh: remote unchanged, no download" version=2026-11-22T00:41:10Z digest=sha256:b9db...

- If the file is missing (a database from an older PatchSight), the job compares dates. If Trivy downloaded the installed database after the registry published the artifact, the job records the digest and downloads nothing.
- If the digest is different, the job downloads the database. If the downloaded database has the same `UpdatedAt` as the installed one, the job keeps the installed one and records the new digest.
- The check works with registries that permit anonymous pulls (for example `ghcr.io`, `mirror.gcr.io`, or a public Harbor proxy project). The job sends no user name and no password. If the registry needs a login, or the job cannot get the manifest, the job writes this warning and downloads as before:

      level=WARN msg="trivy java db: remote manifest not readable, downloading without the unchanged check" err=...

- If you set no repository, the job tries `mirror.gcr.io/aquasec/trivy-java-db:1` and then `ghcr.io/aquasecurity/trivy-java-db:1`. It downloads from the first one that answers.

**Check 2: is there sufficient disk space?** The old database stays until the new one is complete. Thus the volume must hold the archive and the new database at the same time.

- The job calculates: the archive size from the manifest, plus the size of the new database, plus a margin of 5 % and 64 MiB. The size of the new database is an estimate: the installed database plus 10 %, or two times the archive if no database is installed.
- If the free space on the volume of `/data/trivy-cache` is too small, the job does not start the download. It keeps the old Java database, writes no temporary files and exits with a non-zero code:

      level=ERROR msg="trivy java db refresh failed, old Java DB kept" old=... err="not enough free space in /data/trivy-cache for the Java DB download: need 3034567890 bytes, available 2147483648 bytes"

- What to do: make the volume larger, or remove data that you do not need from that file system. Then run the job again. A first install needs about 3.3 GB of free space. An update needs about 3 GB.

### 11.5 Scan settings and tests

Scan settings are in the section `[trivy]` of the config: `enabled`, `binary`, `cache_dir`, `scan_interval`, `timeout`. Keep `cache_dir = "/data/trivy-cache"` (the volume). PatchSight scans Debian and Ubuntu hosts only. It lists everything else as not supported or not covered.

Verified on the throwaway stack: the download works as uid 65532 into the volume. `trivy sbom` with the same flags that PatchSight uses ran as uid 65532 with a read-only root file system and the `/tmp` tmpfs. It returned findings for a test package.

### 11.6 Optional data feeds

Why: these feeds add context to findings. Each one needs an outbound connection (section 2.2).

The shipped deploy config (`deploy/patchsight.toml.template`) turns on `[exploit]` and `[vendor]`, like `[history]`. The code default is off. A feed is off when its section is absent or its URL is empty. Maintainer VEX (`[vex]`) stays off until you turn it on.

| Feature | Config section | Page |
|---|---|---|
| Maintainer VEX (statements of image makers that lower a finding) | `[vex]` | [MAINTAINER-VEX.md](MAINTAINER-VEX.md) |
| Vendor verdicts (the reason of the distribution, shown as "Vendor says") | `[vendor]` | [VENDOR-VERDICTS.md](VENDOR-VERDICTS.md) |
| Exploit feeds: [KEV](GLOSSARY.md#kev) and [EPSS](GLOSSARY.md#epss) | `[exploit]` | [CONFIG.md](CONFIG.md) |

To turn one off: delete its URL line in `/opt/patchsight/config.toml` and restart PatchSight. To turn off a whole section, delete the section. To turn `[vex]` on: add its section, restart PatchSight, and read the page for the checks.

### For developers: how the database refresh works

- Plain `trivy --download-db-only` skips the download while the `NextUpdate` of the cached database is in the future. So it kept an old database for up to about 1.5 days, although upstream builds a new one about every 6 h. The refresh command does not rely on that.
- Every run downloads into a fresh temporary directory `/data/trivy-cache/.db-refresh-*`. It is on the same volume. The vulnerability database needs about 1 GB extra while it runs. The Java database needs about 3 GB extra (section 11.4). Trivy also writes its download archive into this directory (`TMPDIR`), so a failed run leaves no partial file in another place.
- It checks the result: `trivy.db` is present, `metadata.json` is readable, and `UpdatedAt` is not older than the current database.
- Then it swaps the `db/` directory in with one atomic `renameat2(RENAME_EXCHANGE)`. The scanner never sees a missing or half-written database. A scan that has the old `trivy.db` open keeps reading it until it ends.
- On any failure the old database stays. Failures are: a bad download, bad metadata, or an older database. The job removes the temporary directory and exits with a non-zero code.
- Leftovers of a killed run are removed at the next start.
- Only one refresh runs at a time. It holds an exclusive `flock` on `/data/trivy-cache/.db-refresh.lock`. The kernel drops the lock if the run dies. A second run (timer plus manual run) exits with a non-zero code and the message "another trivy-db-refresh run is in progress". It touches nothing of the first run.
- Right before the swap, the live database version is read again. So a database that became newer during the download is never replaced by an older one.
- The Java database refresh uses its own temporary directory, checks `trivy-java.db` and `metadata.json`, swaps atomically, and is never replaced by an older one.
- Before the Java download, the job reads the OCI manifest (`GET /v2/<name>/manifests/<tag>`, with an anonymous pull token if the registry asks for one). It compares the SHA-256 digest of the manifest with `java-db/patchsight-source.json`. That file holds the repository, the digest and the `UpdatedAt` of the database it belongs to. It is inside `java-db/`, so the swap replaces it together with the database. A record for a different repository or a different `UpdatedAt` does not count.

## 12. Backup and restore

Why: the database is the only state that cannot be rebuilt. Without a backup, a disk failure deletes all findings, the history and the audit log.

What is state:

- The SQLite database `/data/patchsight.db` (plus `-wal` and `-shm` while it runs).
- The kill-switch file `/data/KILL`.
- Both are in the volume `patchsight_pw-data`.

What is not state:

- The Trivy database in the same volume. You can download it again, so you exclude it.
- `traefik-acme` needs no backup.

Your normal host backup must cover the host files: `config.toml`, `deploy/.env`, `secrets/` and `ca/`. Encrypt the backup. A backup of the database must be encrypted, and you must test restores.

### Backup

PatchSight stops for a few seconds. Why: the copy is made offline, so the WAL is checkpointed (merged into the main file). The status pull from Zabbix can fail once.

1. Create the backup folder once:

       install -d -m 0700 /opt/patchsight/backup

2. Run these commands:

       cd /opt/patchsight/src
       docker compose -f deploy/compose.yaml --env-file deploy/.env stop patchsight
       docker run --rm -v patchsight_pw-data:/data:ro -v /opt/patchsight/backup:/backup busybox:1.38.0 \
         tar -C /data --exclude=./trivy-cache -czf /backup/pw-data-$(date +%Y%m%d-%H%M).tgz .
       docker compose -f deploy/compose.yaml --env-file deploy/.env start patchsight

3. TODO(admin): decide on encryption (for example `age` or `gpg` on the tarball), an off-host copy and a retention time. The path `/opt/patchsight/backup` is only an example.

### Restore

Tested on the throwaway stack: the database checksum was identical after the restore, PatchSight started, and there was no audit error.

1. Make sure the `audit_key` file that was used when the backup was made is in place (see the note below).
2. Stop PatchSight:

       docker compose -f deploy/compose.yaml --env-file deploy/.env stop patchsight

3. Delete the current database files:

       docker run --rm -v patchsight_pw-data:/data busybox:1.38.0 sh -c 'rm -f /data/patchsight.db /data/patchsight.db-wal /data/patchsight.db-shm /data/KILL'

4. Unpack the backup. Replace `<file>` with the name of your backup file:

       docker run --rm -v patchsight_pw-data:/data -v /opt/patchsight/backup:/backup:ro busybox:1.38.0 \
         sh -c 'tar -C /data -xzf /backup/<file>.tgz && chown -R 65532:65532 /data'

5. Start everything:

       docker compose -f deploy/compose.yaml --env-file deploy/.env up -d

Note about the audit key: the restored database needs the `audit_key` that it was written with. Restore it from the host backup first. If you do not, PatchSight refuses to start (`audit key removed?`, section 15) or reports a failed chain.

After the restore, the next Zabbix poll and the next Trivy pass bring the inventory and the findings up to date.

At start, PatchSight verifies the hash chain of its audit log. If the check fails, it logs `AUDIT LOG VERIFICATION FAILED; task starting is disabled`. This is not important for V1, but it is a sign that someone changed or damaged the database. The chain cannot detect the removal of the newest rows. A restore of an older backup also looks consistent. This is a known limit (`docs/REFERENCE.md`, "Security notes").

### Consistency checks of the database

PatchSight keeps derived tables (counts, sort data, host summaries, history). Three checks recompute them from the rows they come from and compare:

| Check | What it covers | When it runs |
|---|---|---|
| `history` | the history tables | at start and once a day (only with `[history] enabled`) |
| `rollups` | the host summaries of the host list | 10 minutes after the start, then once a day (about 0.1 s) |
| `aggregates` | the derived tables of `/vulns` (counts, sort data, first-seen dates) | at a start that applied a migration; otherwise in the 03:xx UTC hour, in a week in which it has not finished yet |

The `aggregates` check rebuilds the tables in a write transaction and rolls it back. That takes 14 s on a fleet like the lab (40,000 findings), 18 s at 60,000 and about 3 minutes at 300,000 findings, and it would block every other write. So PatchSight runs it on a private copy of the database, made from the read side with `VACUUM INTO`. The copy is in the directory of the database file and is removed at the end. Keep free space of the size of the database there.

PatchSight stores the time and the result of the last `aggregates` run in the database (`history_state`, key `check_run:aggregates`). PatchSight stores "running" before the copy starts. A restart without a migration does not run the check. The stored run decides:

- Passed in this UTC week: the check waits for next week.
- Found differences in this UTC week: the check does not run again this week. The restart shows the differences again (banner, status API, `patchsight doctor`). The details are in the log of that run.
- Still "running" in this UTC week: the last run did not finish (crash or OOM). The check does not run again this week, to avoid a crash loop. It shows as not ok.
- No run, an older run, "running" from an older week, skipped or could not run: the check is due. It runs in the next 03:xx UTC hour, never at another time of day. This also holds after a restore from an old backup.

If the disk has too little free space, the check is skipped and stored as "skipped", not as "passed". PatchSight tries again every day in the 03:xx UTC hour. Before each run, PatchSight removes old copies of a dead process. `patchsight doctor` shows this in the line `consistency` (WARN: skipped, found differences, could not run, did not finish, or no finished run for more than 8 days). A check that found differences does not run again in the same week: after a repair, run `patchsight -verify` to check the result at once.

A failed check has three signs:

- The log has the line `CONSISTENCY CHECK FAILED` (`HISTORY CONSISTENCY CHECK FAILED` for the history check) with the violations.
- The configuration warnings on every page name the check, the number of problems and the time it began to fail.
- The status API has `history_ok`, `aggregates_ok` and `rollups_ok` with the counts and the time (see `ZABBIX-KEYS.md`). Alert on `false`.

To run all three checks by hand, for example from an operator playbook, use:

    docker compose -f deploy/compose.yaml --env-file deploy/.env exec patchsight /patchsight -verify

The command reads the default config file (`-config` names another one). With `-db <file>` it checks that database file and reads no config file (the default history windows apply): `patchsight -verify -db /data/patchsight.db`. It opens the database read-only and writes nothing to it. It prints one block per check and the violations, and it returns exit code 0 if all checks pass, 1 if a check found a violation, and 2 if a check could not run. The `aggregates` check needs a private copy: with `-verify-dir <directory>` you choose where it is made (default: the directory of the database). On a violation, ask the developers before you change anything. The derived tables can be rebuilt: stop PatchSight, and set the row `vulns` of `summary_state` to `stale` or restore a backup (section 12).

### The kill switch

The kill switch is the file `/data/KILL`. If the file exists, PatchSight starts no task. With Semaphore off (the default), PatchSight starts no task anyway, so the switch changes nothing. You need no restart to use it.

1. To turn it on, create the file with a throwaway container:

       docker run --rm -v patchsight_pw-data:/data busybox:1.38.0 touch /data/KILL

2. To turn it off, remove the file:

       docker run --rm -v patchsight_pw-data:/data busybox:1.38.0 rm -f /data/KILL

## 13. Update and rollback

Why: updates are manual and reviewed. You decide what runs on the host, and you can go back.

The Go modules are vendored (included in the source). Review the `vendor/` changes before you deploy.

In these steps, `docker compose ...` means `docker compose -f deploy/compose.yaml --env-file deploy/.env`.

1. Make a backup (section 12).
2. Write down the image tag that runs now:

       cd /opt/patchsight/src
       docker compose -f deploy/compose.yaml --env-file deploy/.env images patchsight

3. Fetch the changes and review them. The first command lists the new commits. The second shows the changes to the migrations, the deploy files and the Dockerfile.

       git fetch && git log --oneline HEAD..origin/main
       git diff HEAD origin/main -- internal/store/migrations deploy Dockerfile

4. Check out the version that you want to deploy:

       git checkout <commit or branch to deploy>

5. Give the new image its own tag. Get the short commit id (the first characters of the commit hash):

       git rev-parse --short HEAD

   Then open `deploy/.env` and set `PW_IMAGE=patchsight:<short commit>`.
6. Build and restart:

       docker compose -f deploy/compose.yaml --env-file deploy/.env build patchsight
       docker compose -f deploy/compose.yaml --env-file deploy/.env up -d

7. Run the checks in section 14.
8. Note the release tag or commit that you deployed.

### Updates with a large database migration

A new program applies new migrations at its start. The server does not answer until they are done. Do not stop it.

Migration `0207` (OS packages stored as `os`) rewrites the large finding tables:

- **Free disk.** With 1.35 million host findings it needed 2.4 GB of free disk on the data volume. A larger database needs more. As a rule of thumb (not measured), keep free at least twice the size of `patchsight.db` plus `patchsight.db-wal`. PatchSight does not check this before it starts the migration.
- **Duration.** About 4 minutes for that database on a small test VM. A slow disk needs longer.
- **If it fails** (for example the disk is full or the process is stopped), the whole migration is rolled back and the database is as before. The log says `migration 0207_os_ecosystem.sql: ...`. Docker restarts the container, so it tries again and again. Stop it (`docker compose ... stop patchsight`), make free space, and start it again.
- **To go back to the old program** after the migration worked, you must restore the backup from step 1 (see "Rollback").

The other images are pinned in `deploy/compose.yaml`. Change those tags on purpose and run section 14 again. After an update of Traefik, oauth2-proxy or Keycloak, test the login and the status pull again.

### Rollback

1. Set `PW_IMAGE` in `deploy/.env` back to the previous tag. The old image is still in the local image store, as long as you did not prune it. (To prune means to delete unused images, for example with `docker image prune`.)
2. Run `docker compose -f deploy/compose.yaml --env-file deploy/.env up -d`.
3. Check if the new version applied a new database migration. Run `git diff` on `internal/store/migrations/`. A new file means a new migration.
4. If there is a new migration, restore the backup from step 1 as well (section 12).

Why step 4: a migration is a SQL file that changes the database layout. Migrations only go forward. There are no down migrations. PatchSight applies each file once and records it in `schema_migrations`. An older program on a migrated database is **not** a tested combination.

The program refuses to start on a database that has migrations it does not know. The message is "the database was migrated by a newer version".

Traefik, oauth2-proxy and socat roll back when you restore the old tag in `deploy/compose.yaml`.

## 14. Post-install checklist

Why: these checks prove that the install is safe and works. Run them after every install and update.

Run the commands on the Docker host, unless the text says otherwise.

- Set two shell variables first. `H` is your `PW_HOST`. `CA` is the step-ca root certificate file:

      H=<your PW_HOST>
      CA=/opt/patchsight/ca/root_ca.crt

- The expected results are what the same commands returned on the throwaway stack, unless a line says otherwise.

1. Containers are up. Traefik and the proxy are healthy. PatchSight has no healthcheck, so `Up` is its state. `volume-init` has exited with 0.

       docker compose -f deploy/compose.yaml --env-file deploy/.env ps -a

2. Only Traefik publishes ports:

       docker ps --filter label=com.docker.compose.project=patchsight --format '{{.Names}}  {{.Ports}}'

   Expect `0.0.0.0:80->80/tcp, 0.0.0.0:443->443/tcp` (or your `PW_BIND_IP`) on `traefik` only.
3. PatchSight has no TCP listener. Only the DNS of Docker on 127.0.0.11 is listed:

       docker run --rm --network container:$(docker compose -f deploy/compose.yaml --env-file deploy/.env ps -q patchsight) busybox:1.38.0 netstat -lnt

4. The socket volumes are shared with the right containers only (section 7, item 2).
5. The certificate comes from step-ca, is valid, and is for the right name. Run this from any machine that has the root certificate:

       openssl s_client -connect $H:443 -servername $H -CAfile "$CA" </dev/null 2>/dev/null | openssl x509 -noout -subject -issuer -dates

   Also look for `Verify return code: 0 (ok)` in the full output of `s_client`.
6. No session means no content, and a spoofed identity is ignored. Expect `302` both times, with `Location` pointing at your Keycloak:

       curl -sS --cacert "$CA" -o /dev/null -w '%{http_code} %{redirect_url}\n' https://$H/hosts
       curl -sS --cacert "$CA" -o /dev/null -w '%{http_code}\n' -H 'X-Forwarded-Email: a@b.invalid' -H 'X-Forwarded-Groups: patchsight-admin' https://$H/hosts

7. Http redirects to https. Expect `301 https://$H/hosts`:

       curl -sS -o /dev/null -w '%{http_code} %{redirect_url}\n' http://$H/hosts

8. The status API and its protection. This is also the liveness check of PatchSight. (A "liveness check" tells you that the program is alive. PatchSight has no separate health endpoint, so this is the check to use.) The option `-u pw-status` makes curl ask for a password. Type the status password from section 8.

       curl -sS --cacert "$CA" -o /dev/null -w '%{http_code}\n' https://$H/api/v1/status                    # 401
       curl -sS --cacert "$CA" -u pw-status https://$H/api/v1/status                                          # 200, {"version":1,...}
       curl -sS --cacert "$CA" -o /dev/null -w '%{http_code}\n' -X POST -u pw-status https://$H/api/v1/status  # 302 (not served by the status API)

9. Browser. Log in as a user in `patchsight-viewer`. Open `https://$H/`. The login goes through Keycloak (with your MFA) and lands on the host list. A user in no PatchSight group gets 403 (no session). TODO(admin): check the MFA prompt for the design that you chose.
   In the developer tools of the browser, the cookie `_pw_proxy` must have `Secure`, `HttpOnly`, `SameSite=Lax` and a `Max-Age` or expiry of 8 h.
10. The logs show a clean start and a working Zabbix poll:

        docker compose -f deploy/compose.yaml --env-file deploy/.env logs --tail 50 patchsight

    Expect `status api listening` and `listening ... rollout_enabled=false`. You must not see these:
    - `inventory refresh failed`
    - `AUDIT LOG VERIFICATION FAILED`
    - `trivy DB missing` (once section 11 is done)
    - `audit log chain is NOT keyed` (the UI would show a banner on every page)

    After one `poll_interval`, the hosts appear on `/hosts`. After the first scan, `/vulns` has no database banner. Not tested here: a real Zabbix poll (the throwaway stack had no Zabbix).
11. Zabbix: the item `PatchSight: status (raw JSON)` on the status host receives data (Latest data). The discovered per-host items appear. Not tested here.
12. The config keys are real. This command prints `RESULT: OK`:

        python3 -I deploy/check-config-keys.py

### 14.1 Doctor: hosts, LLM, cryptography owners and data feeds

Run `patchsight doctor` (see INSTALL.md, "Check the install"). Two groups of lines need a note.

**The `cryptography` line.** It splits the owners that have no usable cryptography result into three groups.

- `not covered`: the host runs, but no port answered and it sent no agent result. This is a gap. The check is a WARN.
  UNKNOWN is never clean. Open a port for the probe, or install the agent part.
- `offline`: the host does not report. PatchSight uses the age of the host package list (the same test as the
  "offline" filter on `/hosts`): older than 24 hours, missing or not usable. An offline host is not counted as
  covered and not as not covered. It gives no WARN. The line lists its name. It is on `/cryptography` too.
  When the host runs again, it moves back to the normal groups by itself.
- `excluded`: the host matches `[cryptography] exclude`. It is not probed on purpose. It gives no WARN. The line and
  `/cryptography` list it.

To skip a host that you keep off, do nothing: it shows as offline. To skip a host that runs, add its name to
`[cryptography] exclude` (docs/CONFIG.md).

**The `hosts` line.** It counts only the Zabbix hosts in scope: in `[zabbix] host_groups` and not in
`exclude_host_groups`. It names the number of hosts out of scope. It is a FAIL when all hosts are out of scope.

**The `llm` line.** The doctor makes no LLM call. It reads the stored results of the precondition extraction.
"AI offline since ..." is OK. The AI host answers HTTP 404 or cannot be reached, for example when the AI host is
off. The extraction is paused, no CVE is stored as failed, and PatchSight tries again every 5 minutes. A wrong
`[llm] url` also gives this state: check `url` and `model` if it stays when the AI host runs.
Else it is a WARN when the newest error is newer than the newest success, or less than 1 hour old. The line shows the
error. Check `[llm] model` and `url`, and that the AI host serves this model. After a repair, the line can stay
a WARN until the next extraction works (the retry wait is at most 6 hours).

**The feed lines.** `feed-exploit` (KEV and EPSS), `feed-vendor` (Debian, Red Hat, Ubuntu), `feed-arch` (Arch Security Tracker), `feed-vex` (VEX repositories), `feed-coverage-git` (update coverage read from Git) `feed-firmware` and `feed-projects` (project repositories, 14.1).

- The doctor reads the refresh state in the database. It makes no network call.
- OK: the last fetch worked, and it is not older than 2 times `refresh`.
- WARN: the feed never worked, is older than 2 times `refresh`, or the last try failed. The line ends with a
  hint in brackets. The hint depends on the error:
  - A network error (dial, timeout, DNS, TLS) gives `egress or DNS to <host>`. Open outbound HTTPS to that host.
  - An HTTP status error (for example 403, 404, 429, 5xx) gives `HTTP <status> from <URL>`. The host answered, so
    the network is open. Check the URL and the access rules of the source.
  - No error and no fetch yet gives `egress to <host>`. Also check that the refresher runs.
- `feed-vendor` reports `idle` for a source that has nothing to ask. The status is OK. Debian is idle when no
  Debian host exists. Red Hat and Ubuntu are idle when no host of that distro has a finding with a CVE id. The
  refresher fetches nothing then, so there is no gap. When such a host gets a finding, the source changes to
  WARN until the first fetch worked.
- Red Hat and Ubuntu are asked per CVE. They keep their state per CVE, so the doctor counts it: `N CVEs queried
  (M not found (404))`, `F failed`, `P still to ask`. The time of the last fetch is the newest successful query.
- A fresh per-CVE source with a few failed queries is OK. The line names the count (`14 failed, retried next round`), and the refresher asks these CVEs again. It is a WARN when: the failed share is 5 percent or more of the answered and failed CVEs; a CVE that worked before has kept failing for more than two refresh times; or no query worked in the last refresh time and a try failed. The hint in brackets only appears with a WARN. A CVE that never worked and fails again counts only in the share. Slow answers for single CVEs (`slow answers from <host>`) count neither in the share nor as a CVE that keeps failing: they are a WARN only when no query worked in the last refresh time. Debian, Arch and the exploit feeds are whole feeds: one failed fetch is a WARN.
- The check is a WARN when a per-CVE source has 20 or more recorded answers and 95 percent or more of them
  are HTTP 404. An answer with no verdict rows (for example a fix that is already released) is not a 404.
  Only the service's own "unknown CVE" answer counts here. Any other 404 is a failed query (`HTTP 404, not the CVE
  service's answer ...`) and the stored verdicts stay.
  Answers stored before this check existed have no recorded type. The doctor does not count them. The base URL may be wrong. Check `[vendor] redhat_url` or `ubuntu_url`.
- `feed-arch` is a WARN until the first fetch worked, also when no Arch Linux host exists. Open outbound HTTPS to `security.archlinux.org`.
- `feed-coverage-git` shows only with `[update_coverage] git_inventories`. It is a WARN until the first read of the inventory files worked, when the last good read is older than 2 times `[update_coverage] refresh`, or when the last read failed. The text of the error names the file and the reason (for example HTTP 404: wrong path, branch or repository; HTTP 403: the read token cannot read the repository). While it is a WARN, every host shows "unknown" in the update coverage column, never "covered". Open outbound HTTPS to the host of `[playbook_repo] api_url`.
- `feed-vex` is a WARN until the first download worked, when the last download is older than 2 times `[vex] refresh`, or when the last try failed. Open outbound HTTPS to the host of `[vex] repo_urls`. Until the first download works, the maintainer VEX statements of repositories are not applied.
- `digest` is a WARN while a send of the weekly digest keeps failing in the current week, and for 2 weeks after a week with no digest sent. Check the mail server or the Matrix homeserver. The job retries with a growing wait (at most 6 hours) until the week ends (docs/CONFIG.md, `[notify.digest]`).
- `not configured`: the feed URL is empty (or `[firmware] enabled = false`). This is OK.
- `feed-firmware` has no outbound host. The hosts send the data in the Zabbix item `patchsight.firmware`. The line
  is a WARN when the newest host data is older than `[firmware] agent_max_age`.

**The `project repositories` line** (`[project_repos]`, docs/CONFIG.md). It reads only the database. It is a WARN when
a configured project was never read, a link has a read error or is not covered for another reason, the last read is
older than 24 hours, the dependencies are not scanned yet, or no project is linked at all. Parked hosts are left out.

## 15. Troubleshooting

Why: match the text that you see to the cause in the tables. Messages marked (seen) were produced while this runbook was written. The others are read from the code and were not reproduced.

In the commands, `docker compose ...` means `docker compose -f deploy/compose.yaml --env-file deploy/.env`.

### PatchSight exits right after start

Run `docker compose ... logs patchsight`. You see one line with `level=ERROR msg=fatal err=...`.

| `err=` | Cause and fix |
|---|---|
| `config: unknown keys: [bogus_key]` (seen) | A key is not in `internal/config/config.go`. Fix or remove it. |
| `config: zabbix.url must be https (http only with zabbix.allow_http = true, lab only)` (seen). The same for `semaphore.url`. | Use an https URL. |
| `read secret file: open /run/secrets/does_not_exist: no such file or directory` (seen) | The `token_file` path is wrong, or the file is not mounted. (A notification secret needs `compose.notify.yaml`.) An empty file gives `secret file is empty: <path>`. A permission problem gives `permission denied`: check the owner and mode of section 8. |
| `config: open /etc/patchsight/config.toml: ...` | `PW_CONFIG_FILE` does not point to a file. (Docker creates a directory if the path does not exist.) |
| `config: kill_switch_path is required`, `config: status_listen must differ from listen ...`, `config: zabbix.token_file is required when zabbix.url is set` | Values in the config are missing or duplicate. |
| `config: notify requires a valid public_url: ...`, `config: notify.enabled needs notify.rocketchat.webhook_file and/or notify.matrix`, `config: notify.matrix needs homeserver, room_id and token_file` | Fix `[notify]` (section 10). |
| `audit key not anchored`, `audit_ok=false`, or the banner "Audit log verification FAILED" after you set `audit_key_file` on an existing database | Start once with `-adopt-audit-key`. It verifies the old chain and appends the `audit_key_enabled` anchor. If it still fails, someone changed the chain. Investigate before you adopt anything. |
| `audit key removed? ...`, `audit key must be at least 32 bytes` | The keyed audit chain needs the original `audit_key`. Restore that file (section 8). A shorter key is rejected. Never make a new key for an existing database. |
| `trivy.binary: exec: ...` | `[trivy] binary` is not found in the image. Keep `"trivy"`. |
| `open database: ...` | `/data` is not writable by uid 65532. Check the result of `volume-init` (`docker compose ... logs volume-init`). |
| `status_listen: ...`, `listen: ... exists and is not a socket` | Something that is not a socket occupies the socket path. |

### Login problems

- The browser shows a Keycloak error "Invalid redirect URI": the redirect URI of the client is not exactly `https://<PW_HOST>/oauth2/callback`.
- 403 after a good Keycloak login: the user is in neither `patchsight-*` group, or the `groups` claim is missing (the mapper, section 6.1). (A user without a group gave 403, seen.)
- 401 from PatchSight: no identity header arrived. Something bypasses the proxy, or `--pass-user-headers` was removed.
- A redirect loop or "csrf" errors: the host of `public_url` or `--redirect-url` differs from the URL in the browser, or the cookie is not stored (not https).
- Everybody is logged out every 15 minutes: the refresh fails. See the Keycloak session lifetimes in section 6.4.

### oauth2-proxy does not become healthy

Run `docker compose ... logs oauth2-proxy`.

- `unable to load provider CA file(s): certificate authority file (/run/ca/root.crt) could not be read - open /run/ca/root.crt: permission denied` (seen): run `chmod 0644` on the file `PW_CA_ROOT_FILE`. uid 65532 must be able to read it.
- `cookie_secret must be 16, 24, or 32 bytes to create an AES cipher, but is 5 bytes` (seen): fix `oauth2_cookie_secret`.
- `failed to discover OIDC configuration: error performing request: Get "https://.../.well-known/openid-configuration": dial tcp: lookup ...` (seen, here a DNS error): the container cannot reach the issuer. A TLS error here means that the certificate of the issuer does not chain to the root in `PW_CA_ROOT_FILE`. A mismatch of the `issuer` value is also a start error.

### Traefik and certificate

- `create certificates pool: error reading "/run/ca/root.crt": ... permission denied` plus a Go stack trace (seen): same cause as above.
- The browser shows a default or untrusted certificate, or Traefik logs ACME errors. Possible causes: step-ca cannot reach `PW_HOST:443` (DNS or firewall); the `PW_ACME_CA_SERVER` URL or the provisioner name is wrong; the root is not the one of the CA. Run `docker compose ... logs traefik`. Not reproduced.
- `404 page not found` from Traefik (seen for a foreign `Host` header): the host of the request is not `PW_HOST`.
- The status pull gives 401 (seen with a wrong password): the macro `{$PW.STATUS.PASSWORD}` and `status_htpasswd` do not match. A 502 means that `status-bridge` or PatchSight is down.

### No data or old data

- `inventory refresh failed; keeping previous snapshot` with `err="zabbix host.get: ..."` (seen, here a DNS error: `lookup ... no such host`). The cause follows after the method name. It is one of: `HTTP status 4xx/5xx`; `API error <code>: <message>` (a bad token or a missing permission); `response larger than N bytes`; or a connection error. The UI shows the last good snapshot meanwhile.
- `item rejected` with `host`, `key` and `err`: the agent item has the wrong format. See [ZABBIX-KEYS.md](ZABBIX-KEYS.md).
- `lang inventory outdated, treated as unknown`: the nightly `pw-lang-scan` did not run in 72 h.
- `trivy DB missing or unreadable: no scans ...` (seen): see section 11.
- `vulnerability scan failed` with `host` and `err`: one host failed. The other hosts continue. The error says why:
  - `trivy timed out after ...`: raise `trivy.timeout`. It applies to each Trivy run. A big host is scanned in several runs.
  - `trivy was killed by signal "killed" (out of memory?)`: the memory limit of the container is too low. A big host is scanned in batches of a limited size. The peak memory of Trivy is about 0.6 GB for a host with four kept kernels.
  - `trivy output exceeds the guard of ... bytes`: runaway output.
  - `batch N of M: ...`: names the batch of a big host that failed.
  - Anything else is the stderr of Trivy.
  - The host page and `scan_state` show the failure. An error that mentions `tmp` means that the `/tmp` tmpfs was removed.
- `image scan failed` or images "not scanned": only with `[images]`. It is not part of this deployment.

### Memory on a small VM

- A VM with 2 to 3 GB of RAM is enough for about 25 hosts. Give the VM no more swap than you accept.
- PatchSight runs one Trivy process at a time. It needs about 0.6 GB. The first scan pass waits `scan_start_delay` (default `3m`) after a start.
- The consistency check of the derived tables copies the database. It does this at a start only after a migration. Otherwise it runs once a week, in the 03:xx UTC hour. It needs free disk space of the size of the database and its WAL. When the space is too small, it skips the copy and logs a warning.
- At each start and before each weekly check run, PatchSight removes `pw-verify-*` copies that a dead process left in the data directory. It removes only entries that have not changed for 30 minutes, because the old service can still run during a restart. `patchsight -verify` makes its copy in a folder `pw-cliverify-*`. The service removes such a folder after 24 hours.
- The compose files set `memswap_limit` equal to `mem_limit`. A service over its limit is stopped and restarted. It does not swap. They also set `GOMEMLIMIT` for `patchsight` and `chatbot`. If you change `mem_limit`, change `GOMEMLIMIT` to about 70% of it.
- The page cache matters too. The database file should fit in the RAM that is left after the containers.

### Volume permissions after a restore or a manual copy

`docker compose ... up -d` runs `volume-init`. It sets the owner 65532 on all volumes. If you copy files in afterwards, run `chown -R 65532:65532` on them.

### Diagnostics snapshot (development and evaluation only)

**Not for a production install.** Why it exists: developers can read the container logs (in [Graylog](GLOSSARY.md#graylog), a log system) but have no shell on the host. PatchSight can then write what it knows to its own log.

The snapshot is **off by default**. The records contain host names, package names and versions, CVE ids, container names, image references and scan error texts. Do not turn it on where these must not reach the log system.

```toml
[diagnostics]
log_snapshot = true             # default false
interval = "6h"                 # default 6h, minimum 10m
max_findings_per_host = 50      # default 50, maximum 500
```

What it does:

- `diagnostics.log_snapshot` starts a background loop. The first snapshot comes one minute after the start. Then one comes every `diagnostics.interval`.
- PatchSight logs one `level=WARN` line at start that says so.
- It reads the database only. It writes nothing.
- It never logs a secret, token, cookie, audit key, or the name of a logged-in user. (The proposal records carry no approval or audit data.)
- Text that looks like a credential in an error (`https://user:pw@host`, `password=...`) is replaced by `***`.

Each record is one log line, `msg=diag.<kind>`, with the attribute `diag_kind=<kind>`. Search for `diag_kind:host`.

- Every record stays well under 8 KB. This is the limit of GELF, the log format of Graylog.
- Values are cut: error texts to 300 characters, finding titles to 120.
- Long lists are cut (`+N more`).
- A proposal with many packages is split into `part=i parts=n`.

| `diag_kind` | One per | Content |
|---|---|---|
| `summary` | snapshot | App version, Trivy database version and age, inventory refresh state, host count, hosts per coverage state, findings by severity (host packages plus scanned containers), image scan counts (`images_scanned`, `images_failed`, `images_not_in_registry`, `images_not_scanned`). |
| `host` | host | Coverage state and the states per source, `stale_items`, `truncated_items`, `scan_limits`, package and container counts, findings by severity and ecosystem, `container_scans` (`name=state(findings)`), open proposals (`id:state:targets`), last scan time and error. |
| `finding` | finding | Worst first, at most `diagnostics.max_findings_per_host` per host: `vuln_id`, `pkg`, `ecosystem`, `installed`, `fixed`, `severity`, `status`, `title`, `location=host` or `location=container` with `container` and `image_ref`. |
| `findings_cut` | host with more findings | `findings_total`, `findings_logged`, `findings_cut`. |
| `proposal` | open proposal | Id, host, state, number of targets, package list `pkg installed -> fixed`. |

No `finding` lines for a host do not mean that it is clean. Read `coverage_state`, `stale_items`, `scan_limits` and `images_not_scanned` first.

To turn it off, remove the section (or set `log_snapshot = false`) and restart.

## 16. Things that are different from the lab (`lab/auth`)

Why: if you know the lab, this list shows what changes in production.

In production:

- There is no Keycloak container and no `start-dev`. You use your own Keycloak.
- There are no `127.0.0.1` ports.
- There is no `http`. `cookie_secure = true`. `allow_http` is unset everywhere.
- Containers run as uid 65532 instead of the host uid.
- oauth2-proxy uses `--allowed-group`.
- Traefik does TLS in front of the UI too.
- There are resource limits and log rotation.
- The networks are fixed (not the lab networks).
- There is a `trivy-db` job.

The lab compose file and its `Makefile` do not change.

## 17. Open items, and what was verified

Why: this section tells you what you must still check yourself.

**Does not exist:** a container healthcheck for PatchSight, and a health endpoint. (A ready-made registry image, release tags and a CI job that builds the image do exist: see section 3.1 and `.github/workflows/release.yml`.)

**Verified while writing.** The test used a throwaway compose project `pwrb`: Traefik, oauth2-proxy and PatchSight from `deploy/`, plus a throwaway step-ca and a throwaway Keycloak 26.8.2 realm with three users and no MFA. These parts were verified:

- `docker compose config --quiet` (also with `compose.notify.yaml`).
- The image build.
- ACME issuance from step-ca over tls-alpn-01, and chain validation.
- An unauthenticated redirect, spoofed headers ignored, the http-to-https redirect, HSTS.
- A real OIDC login (viewer 200, admin 200, user without group 403), including the cookie attributes.
- The status API (401 and 200) and the route separation.
- PatchSight without a TCP listener, not resolvable from `edge`, closed from `backend`.
- The hardening flags and limits, as Docker applies them.
- `root:65532` `0640` secret files.
- The Trivy database download and the offline `trivy sbom` under the hardened runtime.
- Backup, wipe and restore of the data volume.
- The config-error and proxy-error messages marked "seen".

**Not tested:**

- A production Keycloak and any MFA flow. (Design B is covered only by `lab/auth/e2e.py` in the lab.)
- The 15-minute refresh with a changed group.
- A real Zabbix: the poll, the templates, the Basic Auth pull from Zabbix and its CA trust.
- Rocket.Chat and Matrix delivery.
- ACME with a real step-ca policy, and renewal.
- Behavior behind a firewall, or with egress default-deny.
- Docker older than 29.9.3.
- A build from an empty Docker cache. (The layers were cached.)
- The `audit_key` in this stack. (It was added after the throwaway test. Unit tests cover the keyed chain only.)
- The systemd timer units.
- The update and rollback procedure as a whole. (Only its parts: build, `up -d`, restore.)
- The optional feeds VEX and vendor verdicts with a real Trivy and real feeds.

**TODO(admin) list.** Each item names the section:

- The repository remote and the install paths (3.1).
- The Docker and Compose version, and egress or mirrors (2).
- The Docker subnets (2).
- The DNS name, the firewall and port 80 (2, 7).
- The step-ca ACME provisioner, the challenge type and the name (4).
- The Keycloak client, the groups, the claim mapper and the realm token lifetimes (6.1, 6.4).
- The MFA design and its test (6.3).
- Who may be in the `docker` group (7).
- The Zabbix menu paths, the template linking, the API user and token, and the CA trust on the Zabbix server (9).
- The notification targets and tokens (10).
- The Trivy database mirror and the timer (11).
- The backup location, encryption, off-host copy and retention (12).

## 18. Migrating from patchwarden

Why: PatchSight was called `patchwarden` before V1. There is no fallback. A fallback means that an old name still works when the new name is not present. You must move to the new names together with the image update.

What happens when only an old name is present:

| Old name | Result |
|---|---|
| Config file `/etc/patchwarden/config.toml` | With the default config path, PatchSight stops with an error that names the new path. The old file works only when you pass it with `-config`. |
| Database `data/patchwarden.db` | With no `db_path`, PatchSight stops with an error. The old file works only when `db_path` names it. |
| Playbook header `# patchwarden:` | The header is rejected with an error that names the new header. |
| `/etc/patchwarden/docker-host` on a monitored host | The container script stops with an error when it would need this file. |
| Zabbix items `patchwarden.*` | No error. PatchSight does not read them. The host shows up as not inventoried or without data. |

A "monitored host" is a computer that Zabbix collects data from.

The live installation can differ from this repository. The internal rename notes ("Still to do") have the order for it.

**Step 1. Back up, then copy the volumes.**

A volume is the stored data of a container. A Compose project is one named group of containers. The project in `deploy/compose.yaml` is now `patchsight`. Docker puts the project name in front of each volume name. So a new project name means new, empty volumes.

The old project can hold more volumes than `pw-data`. Examples: Matrix server data (Matrix is a chat server), the Traefik ACME certificates (`traefik-acme`; ACME is the protocol that requests certificates) and the chatbot state. Choose one way before you start (internal rename notes, "Still to do", step 4):

- copy EVERY volume of the project; or
- move Matrix to its own project first, then copy every other volume; or
- keep the old project name. Then pass `-p patchwarden` to each `docker compose` command, and do not copy any volume.

Steps:

1. Make a backup (section 12).
2. List the volumes of the old project: `docker volume ls --filter label=com.docker.compose.project=patchwarden`. Also read the old compose file for volumes with a fixed name.
3. Stop the old stack. Use the option that fits:
   - If the old checkout still exists, run the compose `down` command in the old checkout. (`down` stops the containers and removes them. The volumes stay.)
   - If it does not, run `docker compose -p patchwarden -f <old compose file> down`. Do not add `-v`, because `-v` would delete the volumes.
4. Create each new volume and copy the data. For `pw-data`:

       docker volume create patchsight_pw-data
       docker run --rm -v patchwarden_pw-data:/from:ro -v patchsight_pw-data:/to busybox:1.38.0 \
         sh -c 'cp -a /from/. /to/ && chown -R 65532:65532 /to'

   Repeat this for every other volume. Change the volume names. Leave out the `chown` part for volumes of other services, so that they keep their file owners.

Rules:

- Keep the old volumes until the new stack has run through a backup and restore cycle.
- The database file can keep its old name. Then set `db_path` to the full path of that file, for example `db_path = "/data/patchwarden.db"`.
- Check `db_path` before you start the new stack. A wrong path can start PatchSight with a new, empty database.
- The rename does not affect the audit chain. Its HMAC domain (a fixed text inside each signature) keeps the old name on purpose.

**Step 2. Config path.**

- The image starts with `-config /etc/patchsight/config.toml`.
- Mount the config file at this path. `deploy/compose.yaml` does this.
- Move the host files from `/opt/patchwarden` to `/opt/patchsight`. Update `PW_CONFIG_FILE`, `PW_SECRETS_DIR` and `PW_CA_ROOT_FILE` in `deploy/.env`.
- Use `deploy/patchsight.toml.template` for new renders. It sets `db_path = "/data/patchsight.db"`. Keep your existing rendered config. Explicit values always win.

**Step 3. Groups and client.**

1. Create the Keycloak groups `patchsight-admin` and `patchsight-viewer`.
2. Create the client `patchsight`, or keep the old client and set `PW_OIDC_CLIENT_ID` to its name.
3. Put the members in both the old and the new groups.
4. Switch `admin_group` and `viewer_group` in the config. (The defaults are the new names.)
5. Remove the old groups. Remove the two `patchwarden-*` `--allowed-group` lines in `deploy/compose.yaml`.

**Step 4. Start the new stack.**

    cd /opt/patchsight/src
    docker compose -f deploy/compose.yaml --env-file deploy/.env up -d

**Step 5. Zabbix.**

Do this directly after step 4. The hosts have no current data until they report the new keys.

1. On each agent, install `lab/agent/patchsight.conf` and the scripts in `/usr/local/lib/patchsight`. (The "agent" here is Zabbix agent 2.) `playbooks/agent-install.yml` does this.
2. Remove the old `patchwarden.conf` file from the agent config folder (`/etc/zabbix/zabbix_agent2.d/`). Why: a key that is defined twice stops the agent. The playbook removes it too.
3. Move `/etc/patchwarden/docker-host`, if present, to `/etc/patchsight/docker-host`.
4. Import `lab/zabbix/patchsight-template.yaml` (template `PatchSight`). Link it to each host.
5. For each host, unlink the old template and delete it. (To unlink means to remove the link between a host and a template.)
6. For the status host, import `lab/zabbix/patchsight-status-template.yaml` (`PatchSight status`). Copy the macros.
7. Delete the old `patchwarden status` template afterwards. Its triggers and items disappear with it. The new items start with an empty history.

**Step 6. Playbooks.**

Change the header line `# patchwarden: ...` of each playbook to `# patchsight: ...`.

**Step 7. Names outside this repository.**

These are yours to change: the OS user, the systemd units `patchwarden-trivy-db.*`, the registry path `apps/patchwarden`, the source repository and the DNS names. PatchSight does not depend on them.
