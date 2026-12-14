# Quickstart: try PatchSight locally

This page shows how to run PatchSight on your own computer with a test environment (the "lab"). Use it to see what
PatchSight does before you install it for real. It is for anyone who is new to PatchSight. If a word is new to you,
see the [glossary](GLOSSARY.md).

The lab is a complete local environment. It has a real [Zabbix](GLOSSARY.md#zabbix), three Linux test hosts,
[Keycloak](GLOSSARY.md#keycloak), [oauth2-proxy](GLOSSARY.md#oauth2-proxy) and PatchSight.

The lab is for testing only. It uses throwaway secrets (passwords that you can lose without harm).
It uses plain http, with no encryption. Do not use it in production. For a real install, see [INSTALL.md](INSTALL.md).

Everything binds to `127.0.0.1`. This address means "this computer" ([loopback](GLOSSARY.md#loopback)).
Other computers cannot reach the lab.

Type all commands in this page in a terminal. Type them in the top folder of the repository, unless the text says otherwise.

## What you need

Check each item before you start.

| Need | Why | How to check |
|---|---|---|
| Linux with Docker and the compose v2 plugin | The lab runs as Docker containers. | `docker compose version` |
| The `sysbox-runc` Docker runtime | The test hosts are systemd containers that run without `--privileged` (a Docker flag that gives full rights). | `docker info \| grep -i sysbox` |
| `python3` (standard library only) | The lab scripts use it. | `python3 --version` |
| `openssl` and `ssh-keygen` | The lab scripts make secrets and keys with them. | `openssl version` and `which ssh-keygen` |
| Internet access | Image pulls, `repo.zabbix.com` and Debian mirrors at build time, and the [Trivy](GLOSSARY.md#trivy) vulnerability database. | n/a |
| About 2.5 GB of disk and 1.5 GB of RAM | Images and running containers. | `df -h` and `free -h` |

## 0. Get the code

1. Clone the repository. Replace `<repository url>` with the address that you got the code from.

        git clone <repository url> patchsight

2. Go into the new folder. This folder is the "top folder" in the rest of this page.

        cd patchsight

## 1. Start the lab

This step builds and starts Zabbix and the test hosts. It takes several minutes the first time.

    make -C lab up

The command does these things:

- It builds the images.
- It starts Zabbix, the test hosts, a fake apt repository (a package source for the test), a container registry and
  [Semaphore](GLOSSARY.md#semaphore).
- It sets up Zabbix: a template, the hosts, a read-only API user and a token (a secret key for the API).

You get these services:

| Service | URL |
|---|---|
| Zabbix UI and API | http://127.0.0.1:18180 |
| Semaphore | http://127.0.0.1:18130 |

The lab writes the generated credentials to the folder `lab/.secrets/`. Git ignores this folder. The lab never prints them.

The three test hosts are Docker containers named `pw-debian13`, `pw-debian12` and `pw-ubuntu2404`.
They report their packages to Zabbix with the PatchSight agent scripts. `pw-debian13` also runs two Docker stacks.
The fake apt repository offers a newer version of one demo package. Every host therefore has something to fix.

## 2. Load the Trivy vulnerability database

PatchSight scans offline. It never downloads the database itself. The database is the list of known security holes
([CVEs](GLOSSARY.md#cve)) that Trivy uses. Fill the lab's database volume (the Docker storage area for it) once.
Type this command in the top folder:

    bash lab/scripts/trivy-db-update.sh

Run it again later to refresh the database.

## 3. Start Keycloak, oauth2-proxy and PatchSight

    make -C lab/auth up

The command does these things:

- It builds the PatchSight image from the `Dockerfile` in the repository.
- It creates a Keycloak realm (a login area) with groups and users.
- It starts oauth2-proxy, PatchSight and a [Traefik](GLOSSARY.md#traefik) instance for the status API.
- It waits until everything is healthy.

| Part | URL |
|---|---|
| PatchSight (open this address in your browser) | http://127.0.0.1:18100 |
| Status API (needs a user name and password, "Basic Auth") | http://127.0.0.1:18105/api/v1/status |
| Keycloak | http://keycloak.localhost:18110 |

Port 18100 belongs to oauth2-proxy. It passes your request to PatchSight after login.
PatchSight itself has no published port. It listens on a [unix socket](GLOSSARY.md#unix-socket) that only oauth2-proxy can reach.

On most systems `*.localhost` means this computer. If `keycloak.localhost` does not open, add this line to
`/etc/hosts` (you need administrator rights):

    127.0.0.1 keycloak.localhost

## 4. Log in

1. Open http://127.0.0.1:18100 in your browser. oauth2-proxy sends you to Keycloak.
2. Find the password of the user that you want. Type this command in the top folder:

        cat lab/auth/.secrets/password-pw-viewer

3. On the Keycloak page, type the user name `pw-viewer` and the password from step 2.
4. For the admin user `pw-admin`, you also need a TOTP code. A TOTP code is a 6-digit number that changes every
   30 seconds. Read the password with `cat lab/auth/.secrets/password-pw-admin`.
5. Read the TOTP secret: `cat lab/auth/.secrets/otp-pw-admin.b32`. The text is a base32 code (letters and digits).
   Add it to an authenticator app on your phone. Or, to make a code on your computer, type
   `oathtool --totp -b "$(cat lab/auth/.secrets/otp-pw-admin.b32)"`.

The lab has these users:

| User | Group | Role in PatchSight | Login |
|---|---|---|---|
| `pw-viewer` | `patchsight-viewer` | read only | password |
| `pw-admin` | `patchsight-admin` | admin | password and a TOTP code |
| `pw-nobody` | none | no access (HTTP status 403, "not allowed") | password |

The lab generates the passwords. They are in `lab/auth/.secrets/`, in files named `password-<user>`.
An example is `lab/auth/.secrets/password-pw-viewer`.

## 5. Look around

Wait about one poll interval and for the first scan. The poll interval is the time between two data reads from Zabbix.
It is a few minutes. Then open these pages. Add each path to `http://127.0.0.1:18100`.
For example, open `http://127.0.0.1:18100/vulns`.

| Page | What you see |
|---|---|
| `/vulns` | The list of CVEs, with the most urgent first. See the notes below. |
| `/proposals` | One fix proposal per host, with the fix spelled out. |
| `/packages` and `/containers` | The inventory of all hosts. |
| A host page | The host details in tabs: Overview, Vulnerabilities, Software (with "What is not covered by the CVE scan"), Containers, Facts & assessments, History. |

Notes about `/vulns`:

- The page starts with two levels (Matters and Background). The "Do now" box, the number of updates to install, is on Overview and on To fix. Each number links to the findings that it counts.
  - "Do now": the number of updates that have a fix and fix an urgent issue.
    Level 1 counts the action, not the finding. There are two kinds of update.
    A package update is one source package on one host. All kernel builds of a host are one update.
    An image update is one container image (one digest). A finding in an image has no package update:
    a new image fixes it. The row of an image update lists all containers that run the image, and the CVEs that a new image fixes.
    PatchSight does not know whether a newer image exists: check the registry before you pull.
    An issue is urgent when it is in the Immediate [tier](GLOSSARY.md#tier), on [CISA KEV](GLOSSARY.md#kev),
    or has an [EPSS](GLOSSARY.md#epss) score at or above the vendor-VEX floor. The default floor is 0.10.
    The lists of these updates (packages and images, one list at a time) are on To fix.
  - "Matters": the open findings of critical, high or unknown severity.
    The count is split into "fix exists" and "no fix yet".
  - "Background": the same count for medium and low severity.
  - The levels obey the host, subnet, type and location filters. The other filters change only the lists below.
- The "Act on now" list of CVEs is in a fold-out below Matters and Background.
- Below the levels, each CVE has one row. The columns are hosts, packages, worst priority, fix, KEV and EPSS.
  The order is KEV, tier, EPSS.
- To see one row per host, package and CVE, add `?view=findings` to the address. The CVE ID is the first column.
- To see one CVE only, add `?cve=ID` to the address. Replace `ID` with the CVE ID.
- Nothing is hidden. A small line shows the raw total and links to every finding.
- The page also shows findings with priority, fix state, filters and vendor hints.

PatchSight is analysis only in the lab. There is no approve button and nothing starts. This is the V1 design.

## 6. Check that it works

Type these commands in the top folder. Each check prints PASS or FAIL.
If a check prints FAIL, read the lines above it. They name the failed check.
Then run `make -C lab logs` and `make -C lab/auth logs` to read the logs.

    make -C lab verify          # acceptance and attack checks of the lab
    make -C lab/auth e2e        # login, groups, TOTP, no approve path (PASS or FAIL per check)

## Useful commands

    make -C lab status          # docker compose ps
    make -C lab logs            # follow the logs
    make -C lab/auth status
    make -C lab/auth logs

## Tear down

These commands stop the lab. They keep the volumes (the stored data).

    make -C lab/auth down       # stop PatchSight, Keycloak, oauth2-proxy; keep volumes and secrets
    make -C lab down            # stop the rest; keep volumes

To delete the stored data as well, use these commands. **They destroy data.**

    make -C lab/auth reset      # deletes the Keycloak data and lab/auth/.secrets, then makes them new (the lab is not touched)
    make -C lab reset           # deletes Zabbix, Semaphore and registry data and the tokens, then makes them new
    make -C lab clean           # deletes everything, including generated secrets and locally built images

## More detail

See `lab/README.md` and `lab/auth/README.md`. They also describe optional checks for chat notifications,
multi-tenancy and the [MCP](GLOSSARY.md#mcp) API.
