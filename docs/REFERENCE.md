# Operator reference

This page is for the operator of PatchSight: the person who builds it, starts it and keeps it running. It explains each part of PatchSight and why it works the way it does.
Read the [README](../README.md) first for a short overview. Read [INSTALL.md](INSTALL.md) to install it. Every config key is in [CONFIG.md](CONFIG.md) and in `config.example.toml`. You do not need to read this page from top to bottom. Use the table of terms and the section titles to find what you need.

## Words used on this page

The word list is short. Each word has one meaning on this page. The full list is in [GLOSSARY](GLOSSARY.md).

| Word | Meaning |
| --- | --- |
| Host | A computer that PatchSight watches. |
| Package | A piece of software that you install on a host. |
| CVE | A public ID for one security hole. See [GLOSSARY](GLOSSARY.md#cve). |
| Finding | One CVE in one package on one host. |
| Fix proposal | A recommendation to fix the findings of one host. See [GLOSSARY](GLOSSARY.md#proposal). |
| Tier | How urgent a finding is: `now`, `soon`, `plan` or `watch`. See [GLOSSARY](GLOSSARY.md#tier). |
| Tenant | A separate group of hosts and users. See [GLOSSARY](GLOSSARY.md#tenant). |
| Feed | A file from a public source that is updated on a regular basis. PatchSight downloads feeds. |
| KEV | The CISA list of CVEs that attackers already use. See [GLOSSARY](GLOSSARY.md#kev). |
| EPSS | A score from 0 to 1 for how likely an attack on a CVE is. See [GLOSSARY](GLOSSARY.md#epss). |
| Zabbix | The monitoring system that collects data from the hosts. PatchSight reads from it. See [GLOSSARY](GLOSSARY.md#zabbix). |
| Trivy | The scanner that finds CVEs in a list of packages. See [GLOSSARY](GLOSSARY.md#trivy). |
| SBOM | A list of all software parts of one host or image. See [GLOSSARY](GLOSSARY.md#sbom). |
| Semaphore | A tool that runs Ansible playbooks (repair scripts). See [GLOSSARY](GLOSSARY.md#semaphore). |
| Container, image | A container is a program with its own small system. An image is the template that a container starts from. See [GLOSSARY](GLOSSARY.md#container). |
| Registry | A server that stores images. See [GLOSSARY](GLOSSARY.md#registry). |
| Digest | A fixed ID of one exact image, in the form `sha256:<hex>`. See [GLOSSARY](GLOSSARY.md#digest). |
| Lab | The test setup in the project folder `lab/`. You do not need it in production. |
| Admin, viewer | Two roles of a user. A viewer reads. An admin can also change data. |

## What PatchSight does in V1

Why: PatchSight reads data that other people can influence (inventory, advisories and optional AI output). So it must have no way to run commands.

**V1 is a pure analysis backend.** "V1" is the first version of PatchSight. "Backend" means it has a web page and a data store, and no part that acts on hosts. The key `[semaphore] enabled = false` is the default.

V1 has no approve path at all:

- There is no approve route. A `POST` to it returns 404 for every role. (A route is one web address that the program serves. `POST` is the kind of web request that changes data.)
- There is no approve button.
- PatchSight reads no secret for Semaphore.

An admin logs in to Semaphore separately and starts the rollout there. A rollout is the run of a repair script on hosts.

A fix proposal ends as `verified_fixed` when a successful scan of a newer package list shows none of its CVEs. "Newer" means that Zabbix recorded the list after the proposal was created. The section "Fix proposals" has the full rule.

PatchSight holds no SSH keys and runs no commands. In the mode with `[semaphore] enabled = true`, the parameters that it sends to Semaphore are references. They are a host from the inventory, a stack from an allowlist and an image tag that matches a regex. A parameter is never a command, a path or a URL.

The code that starts FIXED Ansible templates through the Semaphore API is still in the repository. It is active only with `[semaphore] enabled = true`. This mode is not part of the V1 promise. The sections below describe that mode where they mention approvals, tasks, the kill switch or rate limits.

Design documents:

| Document | Content |
| --- | --- |
| [ARCHITECTURE.md](ARCHITECTURE.md) | The design of the parts. |
| [../SECURITY.md](../SECURITY.md) | The security model and the rollout design. |
| [ZABBIX-KEYS.md](ZABBIX-KEYS.md) | The Zabbix item formats and the status API. |
| [MCP.md](MCP.md) | The MCP agent API: read proposals and leave feedback. It is read only and sits behind a bearer-only oauth2-proxy. |

## Build and test

Why: you build PatchSight from source. This section shows the commands.

Build facts: PatchSight uses Go 1.27. It uses no cgo (no C code) and no Node. The dependencies are vendored. "Vendored" means a copy of each dependency is in the folder `vendor/`.

Type these commands in a terminal, in the project folder (the folder that holds the file `Makefile`). `make` is a tool that runs the named task.

    make build        # bin/patchsight (static binary)
    make test         # go test -race ./...
    make check        # vet + test + lint + sec
    make fuzz-short   # every fuzz target for 10s (FUZZTIME=30s to change)

What the tasks do:

| Task | Effect |
| --- | --- |
| `make build` | Builds the program file `bin/patchsight`. It is a static binary: it needs no other library. |
| `make test` | Runs all tests, with the race detector (it finds errors in parallel code). |
| `make check` | Runs vet (a code check), the tests, `lint` and `sec`. |
| `make fuzz-short` | Runs each fuzz target for 10 seconds. A fuzz target is a test that feeds random input to a parser. |

`lint` is a style check. `sec` is a security check. They use staticcheck, gosec and govulncheck when these are installed. If a tool is missing, the task prints the install command in the terminal.

Updating dependencies is a manual job. Why: new code in `vendor/` is code that PatchSight runs, so a person must read it. Type this, then read the changes in `vendor/` (the "vendor diff"):

    go get -u ./... && go mod tidy && go mod vendor && make check

## Run

Why: PatchSight needs a data folder, secret files and a config file before it starts.

Do these steps in the project folder:

1. Create the folders:

       mkdir -p data secrets

2. Save the Zabbix API token in a file. Create the token in the Zabbix web interface (User settings, API tokens). Replace the text in `< >`:

       echo -n "<zabbix api token>"    > secrets/zabbix_token

3. Only with `[semaphore] enabled = true`, save the Semaphore API token:

       echo -n "<semaphore api token>" > secrets/semaphore_token

4. Make the secret files private:

       chmod 600 secrets/*

5. Copy the example config:

       cp config.example.toml config.toml

6. Open `config.toml` in a text editor and set your values. At least check `public_url`, the `[zabbix]` section and the `token_file` entries. Each key has a comment. See [CONFIG.md](CONFIG.md).
7. Start PatchSight:

       bin/patchsight -config config.toml

### Login: put oauth2-proxy in front

Why: PatchSight has no login page. A proxy in front of it asks the user to log in. "oauth2-proxy" is such a proxy. "In front" means that every web request goes to the proxy first. The proxy sends the request on to PatchSight.

PatchSight trusts only these three headers from the proxy: `X-Forwarded-Email`, `X-Forwarded-User` and `X-Forwarded-Groups`.

| Group | Right |
| --- | --- |
| `patchsight-viewer` | May read. |
| `patchsight-admin` | May read and may also approve (only with `semaphore.enabled = true`). |

You set the groups in your login system (Keycloak). See [GLOSSARY](GLOSSARY.md#keycloak). The proxy sends them in `X-Forwarded-Groups`.

- No identity header gives 401. This is the HTTP answer "I do not know who you are".
- No matching group gives 403. This is the HTTP answer "you may not do this".

oauth2-proxy fixes the groups in its session cookie at login. A cookie is a small piece of data in the browser. Set `--cookie-expire=8h` and `--cookie-refresh=15m` (see `lab/auth/compose.yaml`). `--cookie-expire` is how long a login is valid. `--cookie-refresh` is how often the proxy asks the login system again. With these values, a group that you remove in Keycloak takes effect within 15 minutes and not after a week.

## Configuration

Why: one file holds all settings, so you can check them in one place.

- See `config.example.toml`. Every key has a comment.
- An unknown key is an error.
- Secrets are never in the config. A `token_file` entry points to a file (for example a systemd `LoadCredential` file).
- PatchSight never reads a secret from the environment and never writes a secret to a log (`internal/secret`).

## External assets (optional, `assets_file`)

Why: some software runs on things that PatchSight cannot inventory (appliances, NAS devices, vendor VMs, SaaS). You list this software in a file by hand. PatchSight then checks it against advisories.

How:

1. Copy `assets.example.toml` to a new file and list your assets in it.
2. Set `assets_file` in `config.toml` to the path of the new file.
3. Restart PatchSight.

Rules:

- Every asset belongs to a tenant. The user who sees that tenant sees the asset on `/assets`.
- PatchSight checks the file at start. A bad file stops the start.
- PatchSight mirrors the file into the database. An asset that you remove from the file is also removed from the database.
- PatchSight matches the advisory feeds (CISA KEV, NVD, vendor CSAF) against every asset. NVD is the US database of CVEs. CSAF is a standard format for advisories of a vendor.
- An asset is never shown as clean. The best result is "no matching advisory known as of <feed date>".

The page `/assets/{id}` has the CVEs and the review forms:

- An admin of the tenant of the asset can mark a CVE `not_affected`, `mitigated` or `affected`. A note is required.
- The admin can also record a review of the whole asset.
- A review silences a CVE only until its feed entry changes.
- Reviews are append-only and audited. "Append-only" means that nobody can edit or delete an old entry.

Notifications and counters:

- New affected CVEs, new CVEs to assess and due reviews go to the chat. The receivers are the targets of the tenant and the global targets.
- The status API and the Zabbix template carry the counters (`assets.*`, `feeds.stale`).
- The front page has an "External assets" line.

More: [EXTERNAL-ASSETS.md](EXTERNAL-ASSETS.md).

## CVE matching (Trivy, host OS packages)

Why: PatchSight must know which CVEs affect which host. Trivy compares the package list of a host with a database of known CVEs.

This is stage 1 of CVE matching and mitigation. Enable it with `[trivy] enabled = true`.

How it works:

- There is no agent program on the hosts.
- PatchSight builds a CycloneDX SBOM for each host. CycloneDX is a standard format for a software list. The input is the Zabbix inventory: the installed packages (dpkg, rpm, pacman or apk) with their source packages, and the OS from `system.sw.os.get`.
- PatchSight runs `trivy sbom` on this list.
- PatchSight matches Debian, Ubuntu, the Red Hat family (RHEL, CentOS, Rocky, Alma, Oracle, Fedora) and SUSE (SLES, openSUSE Leap) with Trivy. It matches Alpine Linux (apk) with Trivy, and Arch Linux with the Arch security tracker. PatchSight lists other distributions as "not covered: OS not supported". The full table is in [INSTALL.md](INSTALL.md), "Supported operating systems".
- For container images, see "Container image scanning" below.

### Scans are offline

Why: a scan must not send data out and must not download code.

- Trivy runs with `--skip-db-update --offline-scan`.
- PatchSight starts Trivy with an argument list only (`argv`, no shell). It uses a private temp directory and a cleared environment. It sets a timeout and caps the output.
- PatchSight never downloads the vulnerability database. The pages `/vulns` and the host pages warn when it is missing or older than 48 hours.

Which scans need the network:

| Scan | Network |
| --- | --- |
| Host SBOM scan (`trivy sbom`) | None. |
| Container image scan | Only the registry that holds the image. |

Both scans use the flags above. The environment holds only `HOME` and `TMPDIR` (and the registry credentials for image scans). No proxy variable is inherited or accepted. Tests check this.

**Not achieved: network isolation of the SBOM scan.** The flags are a promise by Trivy. The system does not enforce them.

- Real isolation needs a separate network namespace.
- In our container (distroless, non-root, `cap_drop: ALL`, `no-new-privileges`, default seccomp) both `clone(CLONE_NEWNET)` and `CLONE_NEWUSER|CLONE_NEWNET` fail with `operation not permitted`. This was observed in the image.
- To allow it, the container would need extra privileges (a capability or an unconfined seccomp profile). We do not add them.
- Use the egress allowlist of the deployment as the real barrier. See `SECURITY.md`, "Operations".

### Big hosts

Why: one old kernel package matches about 8000 CVEs. Trivy writes about 6 KB of JSON for each finding. This makes very large output.

Measured:

| Kernel generations kept | Output | Trivy memory (RSS) |
| --- | --- | --- |
| 1 | 146 MB | 1.3 GB |
| 4 | 528 MB | 3.9 GB |

So PatchSight scans a host in batches:

- Every kernel package is a batch of its own.
- The other packages go in batches of 400 components. Each batch has the OS component.
- PatchSight merges the reports.
- One failed batch fails the scan of the host.
- PatchSight decodes the report as a stream and keeps only validated findings.

Limits:

| Limit | Value |
| --- | --- |
| Output of one trivy run | 512 MiB on stdout. This is a guard against a runaway run, not a buffer. The error is `trivy output exceeds the guard`. |
| Time | `trivy.timeout` for each trivy run (not for each host). |
| Findings | At most 250000 for each host or image. |

Above 250000 findings, PatchSight drops the lowest severities. The scan gets the limit `findings-capped`. This counts as not covered. It is never silently clean.

A failed scan says why:

- `trivy timed out`
- `trivy was killed by signal "killed" (out of memory?)`. Give the container more memory.
- the output guard
- a bad report
- the own stderr text of Trivy

The host page shows the reason. The status API has `scan_state: failed`.

### When PatchSight rescans

- A host is rescanned when its package set or the database changed. PatchSight checks this every minute.
- A host is also rescanned at least every `scan_interval`.
- After a start, the first scan pass waits `scan_start_delay`. The default is `3m`. The value `0s` starts at once.
- Only one Trivy process runs at a time. Host scans and image scans take turns.
- One failing host does not stop the other hosts.

### The `/vulns` page

- `/vulns` needs the viewer role. It is read only.
- It lists findings by severity. You can filter by host and by severity.
- A finding without a fixed version is marked NO FIX. The mitigation options attach to these findings. See [PLAYBOOK-CHECK.md](PLAYBOOK-CHECK.md).

### Parked findings

Why: a finding with no fix for a long time hides the findings that you can act on. PatchSight "parks" such a finding. It moves it out of the main list. Parked findings are not hidden or deleted.

A finding is **parked** when both are true:

- It is a host finding with no fix.
- Its `first_seen` date is older than `[trivy] park_no_fix_days` days. The default is 30. The value `0` switches parking off.

What changes for a parked finding:

- It is out of the default `/vulns` list and out of its counts.
- It is out of the CVE counts of the host list and the host page.
- It is out of "Hosts by worst open severity" on the overview. So the open list shows what you can act on.
- Each such page says how many findings are parked, for example "N parked: no fix for 30+ days". The overview counts the critical ones explicitly.
- The page links to the bucket `/vulns?fix=parked`. That list shows exactly the parked findings. It has the usual sorting and the mitigation hints. Mitigation hints are: shut down or isolate the service, limit access.

What does not change:

- `fix=none` ("no fix yet") still lists every finding without a fix, parked or not.
- PatchSight stores nothing about parking. A parked finding returns to the normal list on its own when a fix is available.
- The status API totals (`findings`), the chat notifications, the proposals and the coverage are unchanged. The status API only adds a `parked` object. See [ZABBIX-KEYS.md](ZABBIX-KEYS.md).
- Container image findings are never parked. Their first-seen date comes from the deployment history of the container, and parking does not use it. See [First seen](GLOSSARY.md#first-seen).

### Counting (kernel noise)

Why: Trivy reports every CVE of a source package once for each binary package. A kernel build has six to nine binary packages (image, modules, headers, tools and more) with about 7400 CVEs each. A plain count would be far too large. See [KERNEL-NOISE.md](KERNEL-NOISE.md).

A source package is the package that holds the source code. A binary package is a package that you install. One source package can make many binary packages.

How PatchSight counts:

- The findings table keeps one row for each binary package. Nothing is dropped.
- Every list and every count uses one finding for each CVE, for each source package build, for each host. A "build" is one version of the source package. PatchSight takes the build from `source_name` and `source_version` of the SBOM component that Trivy matched.
- This rule applies to `/vulns`, the host page, the tier counts, the host list, the status API `findings` and the diagnostics.
- A grouped row shows how many binary packages carry the finding. It lists them. The package search matches any of their names.
- A row with no known source is its own group until the next scan. These rows are language packages and scans from before the source was stored.
- The severity of a group is the highest severity of its rows.

### Kernels that are not booted

Why: a host keeps old kernel files after an update. An old kernel that the host does not run is not a risk for the running system. It only needs cleanup. So PatchSight marks it.

The reboot flag says whether the host needs a reboot. PatchSight marks old kernels only when the reboot flag is known and `0`. In that case the agent guarantees that the booted kernel is the newest installed image of its flavour. (A flavour is a kernel line, for example generic or proxmox.)

Then every older installed kernel build is marked. The names are `linux-image-*`, `proxmox-kernel-*` and `pve-kernel-*`, with all binaries of the same source build. The mark has these effects:

- The tier is Plan.
- The fix text is "old kernel, not booted: remove it (`apt autoremove --purge`)".
- The "Overview" of the host page shows these builds in an own section.
- The page `/vulns` has the filter `kernel=inactive`.
- The findings stay listed and counted.

With the flag `1` or unknown, nothing is marked. PatchSight derives the mark when it reads the data. It does not store it. The "Overview" of the host page also lists one line for each installed kernel build.

### Kernel packages in containers

Why: a container runs the kernel of the host under it. So its own kernel packages do nothing.

A host that reports a container type (agent item `patchsight.virt.container`: LXC, Docker and more) shows these effects:

- Its kernel packages are marked "no effect in a container: it runs the host's kernel; patch the host kernel".
- The tier is Plan.
- They are never hidden.
- They are left out of the proposal ranking, the apt command and the reboot hint.

Only a positive report does this. If the type is unknown, PatchSight works as before. See [KERNEL-NOISE.md](KERNEL-NOISE.md) (Containers) and [MCP.md](MCP.md).

### Where Trivy comes from

- The container image of PatchSight ships a pinned trivy. The build checks its sha256.
- On a plain host install, install trivy yourself and set the key `binary`.

### Keep the vulnerability database fresh

Why: PatchSight never downloads the database. Another job must do it. The host that runs this job needs internet access for this job only.

Use a systemd timer. A systemd service is a job. A systemd timer starts a service on a schedule. `cache_dir` must be writable by the PatchSight user.

1. Create the file `/etc/systemd/system/patchsight-trivy-db.service` with this content:

       [Service]
       Type=oneshot
       User=patchsight
       # trivy-db-refresh fetches into a temp dir and swaps it in, so Trivy's NextUpdate skip never keeps an old DB
       ExecStart=/usr/local/bin/patchsight trivy-db-refresh -trivy /usr/local/bin/trivy -cache-dir /var/lib/patchsight/trivy-cache
       # the same run refreshes the Java DB (needed for jars); behind a mirror add: -java-db-repository <mirror>/trivy-java-db:1 -- --db-repository <mirror>/trivy-db:2

   `Type=oneshot` means the job runs once and then ends.

   The job gives trivy only these environment variables: `PATH`, `HOME`, `DOCKER_CONFIG`, `SSL_CERT_FILE`, `SSL_CERT_DIR`, `HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY` (also in lower case), and all `TRIVY_*` variables. Trivy gets no other variable of the job. Put a proxy or the account of a mirror (`TRIVY_USERNAME`, `TRIVY_PASSWORD`) in these variables.

   The Java DB download is about 1 GB. Before the download, the job reads the manifest of the repository. If the digest is the same as that of the installed Java DB, the job downloads nothing and writes `trivy java db refresh: remote unchanged, no download`. If the free space in `cache_dir` is too small for a download, the job fails before the download with `not enough free space ... need N bytes, available M bytes` and keeps the old Java DB. Keep about 3.3 GB free on the file system of `cache_dir`. See [RUNBOOK.md](RUNBOOK.md), section 11.4.

2. Create the file `/etc/systemd/system/patchsight-trivy-db.timer` with this content:

       [Timer]
       OnCalendar=*-*-* 00/6:30:00
       RandomizedDelaySec=10m
       Persistent=true
       [Install]
       WantedBy=timers.target

   `OnCalendar` sets the times: every 6 hours, at minute 30. `RandomizedDelaySec=10m` adds a random delay of up to 10 minutes. `Persistent=true` runs a missed job after a restart.

3. Load and start the timer:

       systemctl daemon-reload
       systemctl enable --now patchsight-trivy-db.timer

4. Check that the timer runs:

       systemctl list-timers patchsight-trivy-db.timer

In the lab, the script `lab/scripts/trivy-db-update.sh` fills the docker volume `pwlab_trivy-cache`. A docker volume is a data store of Docker. The lab is the test setup of the project.

Accuracy check against `trivy rootfs` on the real lab hosts: `lab/scripts/trivy-integration.sh`. It is opt-in and needs the lab and that database.

## Container image scanning (visibility only)

Why: containers are software too. If PatchSight scanned only hosts, containers would be a blind spot. This scan finds CVEs in the images of the running containers.

This is stage 2. It is off by default. It needs `[trivy] enabled = true`.

Fix proposals and rollouts do not exist for container findings. The "Containers" tab of the host page tells you to update the image by hand.

Source of the data: the running containers of a host (`patchsight.docker.containers`, see [ZABBIX-KEYS.md](ZABBIX-KEYS.md)).

### Scan references of an image

A host chooses the repository in the scan reference of its container (`registry/repo@sha256:...`). Several hosts can name different repositories for one [digest](GLOSSARY.md#digest). The list of containers of a host is untrusted input.

- PatchSight stores each attempt per digest and reference (table `image_ref_scans`): the result, the last error and the time of the next try.
- The scanner tries one reference of every host before it tries a second reference of any host. A host that names many false repositories cannot keep the references of other hosts out of the first tries.
- A reference that failed waits for its retry time (24 hours for "digest not found", else the normal retry time). The scanner skips it until then and tries the next reference.
- One pass tries at most 3 references of a digest. If more references remain, PatchSight stores no failure for the digest. The digest stays due, and the next pass tries the rest.
- A new reference of a digest that failed earlier is tried at once. It does not wait for the old retry time.
- PatchSight removes these records when no container uses the digest any more.
- PatchSight stores the result of a digest once. A host sees that result only when a scan through one of its own references of the digest succeeded. Until then the image shows as "not covered" on that host, with the reason "waiting for the first scan through the image reference of this host". It is never shown as clean, and the findings do not count for that host on any page, in the counts, in the SLA list or in the history. A host that names the digest of another tenant with a false repository thus gets no results of that digest.
- Two hosts that name the same reference share the proof: one successful scan covers both.
- Limit: the scanner uses one set of registry credentials for all tenants. A host that names the exact private reference of an image of another tenant gets that image scanned and sees its findings, if the scanner credentials can read it. See SECURITY.md, "Known limits".

### Ecosystem of OS packages

PatchSight stores every operating-system package (findings, package change log, finding history, package counts) with the value `os`. The package format is not stored for each row: it follows from the OS of the host. Where a host is known, PatchSight shows the format: `deb` (Debian, Ubuntu), `rpm` (Red Hat family, SUSE), `apk` (Alpine Linux) or `pacman` (Arch Linux). This applies to `list_vulns` (MCP) and the diagnostics snapshot, which list current findings. A host with an unknown OS, a host whose last scan failed (its findings may be from before an OS change) or a host that no longer exists shows `os`. The history of a host and the package changes of the host report show `os`: the format at the time of a change is not stored. A list that covers many hosts (`/packages`, `/package?kind=os`) uses the kind `os`. In links, `kind=dpkg`, `kind=deb`, `kind=rpm`, `kind=apk` and `kind=pacman` mean `kind=os`. The CVE history of an operating-system package also lists its vendor-repository findings.

### Language packages in images

Trivy reports two kinds of results for an image: OS packages and language packages (class `lang-pkgs`: Python, Node, PHP, Java, Go, Rust, .NET, Ruby and more). PatchSight stores both.

- All image findings, OS and language, are container findings. `/vulns`, the status API, Zabbix, the act-now counts, the SLA clock, the fix funnel, the history and the ranking (KEV, EPSS) count them in the same way. Each finding has an ecosystem (`os` for OS packages, see "Ecosystem of OS packages"; `pypi`, `npm`, `maven`, `golang` and more for language packages) and, for a language package, a location in the image.
- Language findings show on the image page in the card "Language package findings" with the ecosystem, the package, the installed and fixed version and the location. The image list shows "incl. N language". They never create an apt fix proposal. Only a new image fixes them, and the image update action covers them.
- One package at one version with one CVE counts once per image, even if it is at two locations. The first location is kept.
- Image findings that were stored before this change have the ecosystem `os` and no location until the next scan of the image.
- A Harbor report (used when the registry blocks the pull) does not say which packages are language packages. The image page shows the number of language findings of such a scan as unknown.
- An image without an OS but with language results counts as scanned. The limit `no-os-no-packages` is set only when Trivy reports no OS and no result of any kind.
- Trivy lists a language package only if it has a finding. An image that shows no language finding does not prove that the image has no language package that the database knows. Prefer a false alarm: see the limits above.
- Jar files need the Java database. The scan runs offline (`--skip-java-db-update`) with the Java database of the cache that the `trivy-db` job fills. If that database is missing, Trivy stops with the error `Unable to initialize the Java DB`. The whole image scan then fails and the image shows as "not scanned". It is never shown as clean.
- Assessments (not affected) apply to language findings by CVE and image repository, like for OS findings. 

### Configure it

Add this to `config.toml`:

    [images]
    registries = ["harbor.example:443"]   # allowlist; empty = off
    username = "robot$patchsight"        # optional, pull-only account (Harbor robot)
    password_file = "secrets/registry_password"   # required with username; never in argv or logs
    allow_http = false                    # lab only: plain-http registry (also skips TLS verification)

    [images.proxies]                      # optional: upstream registry -> pull-through proxy prefix
    "ghcr.io" = "harbor.example:443/ghcr-proxy"
    "docker.io" = "harbor.example:443/dockerhub-proxy"

| Key | Meaning |
| --- | --- |
| `registries` | The allowlist of registries that PatchSight may contact. An empty list means the scan is off. |
| `username` | Optional. A pull-only account. Harbor calls it a "robot". Harbor is a registry program. |
| `password_file` | A file with the password. It is required with `username`. The password is never in `argv` (the command line) or in logs. |
| `[[images.credentials]]` | Optional. One account per registry, with `registry`, `username`, `password_file` and an optional `ca_file`. See below. |
| `allow_http` | For the lab only. It allows a registry without TLS, and it skips the TLS check. |
| `[images.proxies]` | Optional. It maps an upstream registry to a pull-through proxy prefix. |

### One account per registry

Each private registry needs its own account. Add one `[[images.credentials]]` entry for each registry:

    [[images.credentials]]
    registry = "harbor.example:443"
    username = "robot$patchsight"
    password_file = "secrets/harbor_password"

    [[images.credentials]]
    registry = "ghcr.io"
    username = "pull-user"
    password_file = "secrets/ghcr_token"
    ca_file = "secrets/internal-ca.pem"   # optional: extra CA for this registry only

- `registry` must be in `registries`. Each registry may appear once. The match ignores case.
- PatchSight sends an account only to its own registry. It scans every other registry anonymously.
- The rule also holds for redirects and for the token server of a Bearer login. A token server on another host is refused.
- An image that is scanned through `[images.proxies]` uses the account of the proxy registry.
- The keys `username` and `password_file` in `[images]` are a shorthand for one entry. Do not use both forms for the same registry.
- Trivy gets the account in its environment (`TRIVY_USERNAME`, `TRIVY_PASSWORD`). It never gets it in `argv`.
- With `ca_file`, PatchSight writes a temporary `SSL_CERT_FILE` for that one scan. It holds the system bundle and the extra CA. The Harbor report client adds the CA to its TLS settings for that registry only.

### How the scan works

- `trivy image` pulls the image **by digest from the registry**. The source is remote. There is no Docker socket. A tag (for example `latest`) can change. A digest cannot. So the digest names exactly the image that the container runs.
- Trivy matches the image against the same offline vulnerability database as the host scan.
- The credentials reach Trivy only through its environment (`TRIVY_USERNAME` and `TRIVY_PASSWORD`).
- The image reference in the inventory is untrusted. A host can send any text. So PatchSight acts like this:
  - It contacts only registries in the allowlist.
  - It checks the repository path and the digest in a strict way.
  - It builds the reference for Trivy itself, in the form `registry/repo@sha256:<hex>`. It ignores tags.
  - A hostile or malformed reference is shown as "not scanned". It never reaches Trivy.
- PatchSight makes one scan for each digest and Trivy database version. The same image on ten hosts is one scan. A database update triggers a rescan.
- PatchSight scans images one after the other, at most 5 for each minute.
- A failed scan is retried after 15 minutes. It never affects the host scans.

### Pull-through proxies (`[images.proxies]`)

Why: some images come from a registry that is not in your allowlist (for example `ghcr.io/mailcow/...`). A pull-through proxy is a project of an allowed registry that fetches and stores images of another registry. PatchSight scans the image through that proxy.

Rules:

- The repository path is the same. Docker Hub short names map to `docker.io/library/<name>`.
- The digest is the same digest that the container runs.
- PatchSight never scans a tag through a proxy. An image without a known digest stays "not scanned".
- The proxy host must be in `registries`. PatchSight checks this at startup.
- PatchSight reuses the `[images]` account.
- The UI keeps the original image reference and adds "scanned via proxy <prefix>".
- If the proxy scan fails, the image is "not covered" with the error. It is never clean.
- The Harbor report fallback (next section) works for proxied images too.
- An empty list means off.

### Fair between hosts

Why: the container list of a host is untrusted. A host can announce thousands of digests that fail at the registry. This must not block the other hosts.

- Every host has its own queue. Images that were never scanned come first. Then come the images with the oldest attempt.
- A pass has 5 slots. PatchSight gives them out round-robin: one digest for each host in each round. The host that was served longest ago goes first.
- One host cannot keep the images of other hosts waiting. It still gets its share. It gets all slots if no other host has anything due.
- The fake digests of that host stay "not scanned" and count as not covered.
- Not limited: how many different digests a host may announce, and the registry requests that its own share causes.

### Harbor project policy: report fallback

Why: a Harbor project can have the policy "prevent vulnerable images from running". This policy refuses the pull of exactly the most vulnerable images (error `PROJECTPOLICYVIOLATION`). Trivy cannot scan an image that it cannot pull. So PatchSight reads the vulnerability report that Harbor made itself.

When it applies: only for that error.

How:

- PatchSight reads Harbor's report of the same digest through the Harbor API v2.0. First it reads the artifact with `with_scan_overview=true`. Then it reads this path:

      /api/v2.0/projects/<project>/repositories/<repo, slashes as %252F>/artifacts/<digest>/additions/vulnerabilities

- It uses the same `[images]` account (Basic auth, which is a user name and a password; anonymous for public projects).
- It stores the findings like a Trivy image scan.
- The "Containers" tab of the host page marks them "source: Harbor report (not our own Trivy scan)".
- PatchSight requests and uses no policy bypass and no CVE allowlist.

What the account needs: read access to the artifacts of the project and their scan reports. That is the Harbor role "Limited Guest" or higher. A pull-only robot with the read permissions "artifact" and "scan" is enough.

The client:

- It uses plain HTTPS with the system trust store (including `SSL_CERT_FILE` and `SSL_CERT_DIR`). Plain http works only with `allow_http`.
- It follows no redirect to another host.
- It reads at most 64 MiB, with a timeout.
- It validates every field like the Trivy parser.

PatchSight uses the report only if all of these are true:

- The Harbor scan of exactly this digest is finished (`Success`).
- The report names the scanned digest.
- The report lists findings.

An old report (more than 7 days) is used too, but the image is marked "scanned, not fully covered". The reason is "Harbor report from <date>, older than 7 days: findings may be out of date". The source text says "stale Harbor report of <digest> from <date>". The findings are real known CVEs, so a false alarm is better than a missed vulnerability. PatchSight logs this at WARN, not ERROR. It also asks Harbor to scan the artifact again (`POST .../artifacts/<digest>/scan`) once for each use. If the account is not allowed to do this (HTTP 401 or 403), PatchSight writes one INFO line and goes on. The request never fails the scan.

An old report that lists no finding is no evidence. The image shows as **not in registry** (missing), with a WARN log line, and is never clean.

In all other cases the image stays "not scanned / scan failing", with the reason and the original pull error. It is never clean. Reasons: scan not finished, no report (404), empty, wrong digest, network error, HTTP 5xx, access refused. These real failures log at ERROR.

One reason has its own state. If Harbor answers 404 for the artifact of the digest, the digest is not in the registry any more. Typically it left the proxy cache. Before PatchSight decides this, it looks in the artifact list for an index that lists the digest as a platform child. It uses the report of that index (an old report is marked, see above). The same is true for the report of the platform child of an index. A stale or empty result for one of these digests never hides a 404 for the scanned digest. If the index has more than one platform, Harbor reports the platforms together, so the report can include findings of other platforms. A false alarm is better than a missed vulnerability, so the report is used, and the source text of the image says so. Harbor can never scan a digest without an artifact or index. The image shows as **not in registry**, with the hint "Image not in the registry: push it to a scanned registry or redeploy the container on a registry image". The container is not covered and never clean. These old images are often the most vulnerable ones. The coverage note on `/vulns` counts them apart. PatchSight tries such a digest again after 24 hours. A 404 for the report of an artifact that exists is not this state: it stays a scan failure.

If Harbor's own scan of the artifact (or of a child or index hop) ended with the status `Error`, `Failed` or `Stopped`, the image stays not scanned and never clean. It is not the "not in registry" state, because the artifact exists. The reason reads "Harbor's own scan of <digest> failed (status Error): not scanned". PatchSight logs WARN, not ERROR, asks Harbor to scan the artifact again, and writes the result in one INFO line. A scan that is still pending or running keeps the old behavior.

Other rules:

- Maintainer VEX does not apply to these findings. KEV and EPSS ranking does apply. (VEX is a statement of a maintainer that a CVE does not affect a product.)
- The scanned digest is often a multi-arch index. A multi-arch index is one digest that points to one image for each CPU type. Harbor does not store such an index as an artifact, especially in a proxy cache. When the index digest gives a 404 there, PatchSight resolves it to its linux/amd64 child (the `Platform` of the Harbor client). It reads the child's report.
- To find the child, PatchSight reads the index manifest with `GET /v2/<project>/<repo>/manifests/<digest>`. It uses an anonymous or Basic-authenticated Bearer token from the same host. If that manifest is blocked too, it reads the `references` of the index in the artifact list of Harbor.
- PatchSight accepts the child only if the index lists it and the report names the child digest.
- One INFO log line is written for each use: `image scan from harbor report ref=... findings=...`.

### Not scanned is not clean

Why: "no findings" would be a false promise for an image that PatchSight could not scan.

PatchSight lists a container as "not scanned" with the reason and with no counts when one of these is true:

- The container has no registry digest (it was built locally or never pulled from a registry). See "Images built on the host".
- The container comes from a registry that is not in the allowlist.
- The reference is invalid.
- The scan failed.
- The scan is still pending.

Such containers count in "Not covered" and in the status API field `not_covered`. The findings of scanned containers add to the `findings` severities of the host there. Details: [ZABBIX-KEYS.md](ZABBIX-KEYS.md).

### Images built on the host

An image that was built on the host (`docker build`, Compose `build:`) is not in a registry. PatchSight never connects
to a host, never pulls such an image and never copies files out of a container. So PatchSight cannot scan it. The
container is **not covered**. It is never clean.

- Without a registry digest, the container shows "not scanned" with the reason "no registry digest: image not in a
  registry, so it is not scanned".
- Docker with the containerd image store gives a local image a digest that looks like the digest of a pulled image.
  The registry then answers "not found". The container shows **not in registry** with the hint "Image not in the
  registry: push it to a scanned registry or redeploy the container on
  a registry image".

To cover such a container, push its image to a registry that PatchSight scans (`[images] registries`), and run the
container from that image.

Older versions read the OS packages of local images with the item `patchsight.docker.image.pkgs`. The agent does
not send this item, and PatchSight does not read it. After the next inventory refresh, the containers show the
reasons above.

### Limits

- PatchSight resolves a multi-arch image for the platform of the host that runs PatchSight.
- The digest must belong to the repository named in `image_ref`. The agent script prefers it.
- The lab check does not cover registry credentials or https. Unit tests cover the credential handling.
- Lab test: `lab/scripts/verify-images.sh` (part of `make -C lab verify`). It runs the real PatchSight and Trivy against the lab registry (`registry:5000`, `registry:2.8.3`) and a deliberately outdated image (`lab/demo-image/Dockerfile.vuln`).

## The host page

The page of one host (`/hosts/{name}`) has a header and six tabs. Every tab has its own address. The header shows the key facts (operating system, IP, type, last inventory, last scan). The tab row shows a count on four tabs. All tabs follow the same tenant rule: a user who may not see the host gets "404 not found" on every tab.

| Tab | Address | What it shows |
|---|---|---|
| Overview | `/hosts/{name}` | Four numbers (open CVEs by severity, updates to install now, reboot pending, items not covered), "What to do now" (the open proposal with the Approve button, the first four packages, the command), the kernel builds, the suggested playbooks and the automatic update state. |
| Vulnerabilities | `/hosts/{name}/vulns` | One table with every finding of the host: OS packages, language packages, PHP applications and containers. The column "Source" tells which. The count on the tab is the number of open findings. |
| Software | `/hosts/{name}/software` | One table with the whole inventory: packages, packages from other repositories, files and programs outside the package manager, language packages, PHP applications and (with `[app_plugins]`) the plugins of web applications. |
| Containers | `/hosts/{name}/containers` | One row per container. The name opens the "Vulnerabilities" tab for that container. |
| Facts & assessments | `/hosts/{name}/facts` | The facts and the findings assessed not affected. The form for a new fact is closed until you open it. |
| History | `/hosts/{name}/history` | The patch history of the host. |

The two big tables are sorted and paged on the server over all rows (default 25 rows, "Items per page" changes it). Every header sorts.

Filters of the "Vulnerabilities" tab (query parameters): `severity`, `source` (`os`, `lang`, `php`, `container`, `container:NAME`), `fix` (`available`, `none`), `status`, `q` (CVE, package or title) and `package` (one exact package name). The values of `status` are: open (the default), `ai` (findings with an AI hint), `parked`, `assessed` (assessed not affected) and `all`. Like `/vulns`, the default view leaves parked findings out, and `fix=none` lists them.

The header of every host tab has two download links, "JSON" and "CSV". They call `GET /hosts/{name}/report?format=json` (the default) and `?format=csv`. The user needs the same role as for the host page, and a host outside the user's scope gives "404 not found". The answer is an attachment (`Content-Disposition: attachment`) and is not cached.

- The JSON report has the style of the status API: snake_case keys and times in ISO 8601. It has the sections `host` (key facts and coverage), `summary`, `findings` (with `tier` and `act_now`), `packages` (with `last_updated`), `assessments`, `facts` and `package_changes` (the last 90 days, newest 500). The list `limits` names every section that is cut or not available. A missing section means unknown, not empty.
- `act_now` is true when a fix exists, no valid assessment silences the finding, and the finding is critical, in the tier "now", or on KEV or at the EPSS floor. This is the rule of the status API.
- Both formats include open CVEs of detected programs with the source "Detected program", product and installed version. The JSON summary counts them without a fix. Each CVE counts once per program version. A valid review can silence it, and a duplicate already reported by the host scan stays with that scan.
- The CSV report is the findings table only, because one flat table opens in a spreadsheet. A cell that starts with `=`, `+`, `-` or `@` gets a leading apostrophe.
- The report has no token, key or Zabbix id. It has only what the host pages show to a viewer. A report holds at most 20000 findings and 20000 packages.

Filters of the "Software" tab: `origin` (`upgradable`, `outside`, `unmanaged`, `language`, `php`) and `q` (name, version or path). The chips show how many items each origin has. "Open CVEs" shows "not scanned" for files and programs outside the package manager (this includes programs in home folders and in `/tmp`, `/var/tmp` and `/dev/shm`; the last three are marked as a security signal), for packages from other repositories without a finding, for PHP applications without a confirmed advisory source and for every plugin of a web application. It shows 0 only where the scan covers the item and found nothing.

The server cannot see the `#anchor` part of a link, so an old bookmark such as `/hosts/{name}#not-covered` opens the overview. The links of PatchSight itself (host list, notices, redirects after a save) point to the right tab. The POST routes (`/hosts/{name}/approve`, `/assess`, `/facts`, `/apps/repo`) are unchanged.

### A new host with an old name

Assessments, host facts, fix proposals and confirmations of a host are stored with the Zabbix host id of the host. When a Zabbix host is deleted and a new one gets the same name, the new host is a different machine. It gets none of these decisions: its findings are open again, its facts are unknown, and an open proposal of the old host is dismissed ("host was replaced by a different Zabbix host"). This also applies when the new host is in another tenant. PatchSight keeps the old rows for the audit trail under the retired name `name#z<old id>` (`name#unbound` when the old id is not known). The confirmation list of the old tenant shows them with this name. The audit log has one `host_replaced` entry with the counts. A host that keeps its Zabbix id keeps its decisions, also when it was missing from some snapshots. Migration 0176 adds the column `zabbix_id` and fills it from the current host or from the patch history of the name.

### Container gap codes

Sometimes the agent cannot list all containers of a host. PatchSight does not show such a host as a host without
containers. It shows a code and the next step. The host page, the status API (`container_gap`,
`container_gap_step`) and the host report give both.

| Code | Meaning | Next step |
|---|---|---|
| `rootless-podman-no-snapshot` | A user runs rootless Podman, and the list of this user is missing or too old. | Set `pw_podman_rootless_users` and run the playbook. |
| `podman-not-set-up` | Podman is there. The agent cannot tell who runs it, or both `root` and a user run it. | For a user: as above. For `root`: set `pw_podman_proxy=true`. |
| `mixed-engines` | Docker containers and Podman containers of `root` run. | Use one program for the containers of `root`. |

A value that was cut is a different case. It stays in `truncated_items`. See "Rootless Podman" in
[INSTALL.md](INSTALL.md).

### Parking a host

Park a host that is off on purpose but stays in Zabbix (for example a Proxmox guest with `onboot=0`). A parked host is not the same as a parked finding (a finding without a fix).

1. Open the host page (`/hosts/{name}`).
2. Open "Park this host". Only an admin of the tenant of the host sees it.
3. Type a short reason (1 to 200 characters) and click "Park this host".

The rule for the data: PatchSight does not collect a parked host. It knows the host by its Zabbix host id. The park follows a rename. Unpark and purge on the page of a parked host act on the Zabbix host id, never on the name. A different host that takes the old name has its own park and SLA status. If Zabbix returns only parked hosts while the stored inventory still has active hosts, the refresh fails with `zero_hosts` and keeps the inventory.

- The host list shows it under "Parked hosts", with the reason and the date. `/hosts?state=parked` shows only these hosts.
- It gives no warning: not in `patchsight doctor`, not on the pages and not in the status API. Doctor shows one line "N hosts parked". If every host in scope is parked, the host check passes even when the group filters exclude other hosts.
- It is not counted and has no fix actions, proposals or overdue findings. Most numbers change at once. The other numbers change at the next inventory update.
- The patch history, assessments, facts and confirmations stay. The current data (packages, findings, containers) leaves the inventory and open proposals are closed.
- The MCP tool `list_hosts` names the parked hosts. `list_fix_actions` leaves them out and gives their number. No MCP tool parks a host.

To unpark, open the host page and click "Unpark this host". The next inventory update reads the host again from Zabbix, and the next scan finds its findings. When a host was parked for longer than the history grace time, its old open findings are closed in the history and start again as new.

The requests are `POST /hosts/{name}/park` (field `reason`), `POST /hosts/{name}/unpark` (field `zabbix_id`) and, from the page of a parked host, `POST /hosts/{name}/purge` (fields `parked_id` and `confirm_name`). The audit log gets `host_parked` and `host_unparked`.

You can purge a parked host, although it stays in Zabbix. Use "Delete the data of this host" on its page after the next inventory update. The host stays parked, so no data comes back.

### Retiring and purging hosts

PatchSight reads only the monitored hosts of Zabbix. A host that you disable in Zabbix is retired, the same as a host that you delete in Zabbix. Its live data (packages, findings, containers, proposals) goes at the next inventory. Its patch history stays, and the history page shows "This host is missing from the inventory since" with the date. To get the host back, enable it in Zabbix again.

The patch history of a retired host stays until the history retention deletes it. To delete all data of a retired host at once, use the purge:

1. Open the history page of the host (`/hosts/{name}/history`).
2. Open "Purge this host". The section shows only to an admin of the tenant of the host, and only when the host is missing from the Zabbix inventory.
3. Type the host name and click "Purge all data of this host".

The request is `POST /hosts/{name}/purge` with the fields `confirm_name`, `history_id` and `zabbix_id`. The rules are:

- The form names the history that it was opened for. When the name stands for another history now, nothing more is deleted ("409 conflict").
- Only an admin of the tenant of the host can purge. Another user gets "403 forbidden". A host outside the scope of the user gives "404 not found".
- A host that is still in the Zabbix inventory (by name or by Zabbix id) is refused with "409 conflict". Park it first (see "Parking a host"), or disable it in Zabbix.
- When the typed name is not the host name, nothing is deleted ("400 bad request").

The purge deletes every row of the host in every table: the patch history (package changes, finding lifecycle, host events, container deployments, daily and weekly activity, daily counts of the host), the live tables, assessments, host facts, proposals with their feedback and approvals, confirmations, firmware, kernel modules and crypto data. It also deletes the rows that a host replacement kept under the retired name `name#z<id>`. A current host with the same name and another Zabbix id keeps its data. The large history tables are deleted in batches of 5000 rows, each in its own transaction, so the database is not locked for a long time. The last transaction deletes the rest and writes one `host_purged` entry in the audit log. The entry has the user, the host name, the Zabbix id, the tenant and the number of deleted rows for each table.

The purge keeps these data:

- The audit log. The entries of the host stay, because the audit chain must stay complete.
- Shared rows: container image digests that another host also used, and the CVE data. A digest that no other host uses is retired.
- The fleet totals of past days (`daily_counts`) stay, but the purge subtracts the counts of the host. So the totals stay equal to the sum of the remaining hosts. The trend charts of past days change by the share of the host.
- The number of the host in `host_ids` is never used again.

The purge refreshes the derived data in the same transaction: the sort keys and the crypto roll-up directly, the CVE totals and the proposal list through their SQL triggers. The purge finds the host through the table `hist_hosts`. PatchSight fills this table also when `[history]` is off, so the purge works in both cases.

## Not covered by the CVE scan

Why: the scan knows only the packages of the supported distributions (Debian, Ubuntu, the Red Hat family, SUSE and Arch Linux) and of the registry ecosystems. So "0 findings" does not mean "clean" for software from anywhere else. PatchSight lists what it cannot judge.

Where you see it:

- The "Software" tab of each host page has a section "What is not covered by the CVE scan". Items that the scan does not cover show "not scanned" in the column "Open CVEs", never 0. The "Overview" shows the number of such items.
- The host list has a "Not covered" column. The "Not fully covered" filter and overview tile include hosts with items outside the scan, even when the inventory is fresh.

Three kinds exist. Each kind has its own agent script. The formats are in [ZABBIX-KEYS.md](ZABBIX-KEYS.md).

To enable them, add the three items from `lab/zabbix/patchsight-template.yaml` to Zabbix. The scripts are `lab/agent/pw-dpkg-origin.sh`, `pw-unmanaged-files.sh` and `pw-unmanaged-procs.sh`.

1. **Packages from outside the distribution.** The installed version has no Debian or Ubuntu archive source.
   - PatchSight decides this from the apt Release origin (`o=Debian` or `o=Ubuntu` in `apt-cache policy`). It does not use mirror URLs. So internal mirrors work.
   - Third-party repositories show their origin (for example `Docker`). Locally installed `.deb` files show `dpkg-status`.
   - If the host has no Debian or Ubuntu source configured (or no apt lists), PatchSight cannot judge the origin. The host then shows one status "unknown" and not every package.
2. **Files outside the package manager.** These are top-level entries of `/opt`, files in `/usr/local/{bin,sbin}` and non-empty directories in `/usr/local/{lib,share}` that no package owns.
3. **Running programs outside the package manager.** These are executables of running processes that no package owns. For interpreters (perl, python, php, ruby, node, java, sh and bash) PatchSight reports the script path. It reports only paths and never command lines.

A fourth source is the container inventory. Containers whose image is not scanned count here too. See "Container image scanning".

A missing, unsupported or malformed item is shown as **unknown**. An empty list is shown as "none found". PatchSight never mixes the two.

One exception: an item can be unsupported for a short time, for example when the agent run times out because the storage is busy. If the last good value is younger than 4 hours, PatchSight keeps using it and the coverage does not change. After 4 hours the item is unknown. The OS release item has the same 4 hours. The reboot flag runs every 10 minutes and has 30 minutes (two failed runs). In these 30 minutes an old `1` stays. An old `0` shows as "reboot unknown", so that no kernel build is marked "not booted" from old data. The coverage does not change. After 30 minutes the reboot flag is unknown. A missing item, or an item with no value, is always unknown.

Example: the GLPI agent from its perl installer (`glpi-agent-<ver>-linux-installer.pl`) installs bundled `.deb` files. So it appears under kind 1 with origin `dpkg-status`.

### Known third-party repositories (`[known_repos]`)

Why: a package from a well-known vendor repository (for example Docker) is not the same as a package from an unknown source. The operator can see at once which vendor to watch.

What it does: when the source of a package matches an entry of the list, PatchSight shows the label "known source: <name>, tracked". The label is on the pages "Package sources" (`/sources`, with the vendor advisory link) and on the Software tab of a host. The host report (`known_source`) has it too.

What it does **not** do: the label does not cover the package. The CVE scan still does not know the repository. The package stays "not scanned" and is never clean. To match some of these packages with NVD, see [THIRD-PARTY-MATCH.md](THIRD-PARTY-MATCH.md). A source that is not in the list has no label and stays "unknown source, not covered".

The built-in list has Docker (`download.docker.com`), Grafana (`apt.grafana.com`, `rpm.grafana.com`), PostgreSQL PGDG (`apt.postgresql.org`, `download.postgresql.org`) and Zabbix (`repo.zabbix.com`). It is always active. It is data only: PatchSight sends nothing and reads nothing for it.

How a source matches:

- Debian family: the repository that the agent reports ("host/path suite"). When the agent reports a repository, only `repo_hosts` decide. A repository that only calls itself "Docker" in its Release file does not match. The host of the entry must equal the host of the repository, or the path of the entry must be a path prefix.
- Red Hat family and SUSE: RPM does not record the repository. PatchSight uses the RPM vendor of the package (`origins`; case, spaces and punctuation do not matter) and the package names.
- Older agents that report no repository: `origins` and `labels` (apt Release `o=` and `l=`).
- `packages` (names, or a prefix with one `*` at the end) limit an entry to the packages that the vendor ships. A package with another name does not get the label.

To add or change entries without a new release:

1. Create a TOML file with `[[source]]` blocks. Fields: `id` (a-z, 0-9, `-`), `name`, `origins`, `labels`, `repo_hosts`, `packages`, `advisory` (an `https://` URL, may be empty).
2. Set `file` in the `[known_repos]` section of `config.toml` to the path of the file.
3. Restart PatchSight.

```toml
[[source]]
id = "acme"
name = "Acme"
repo_hosts = ["apt.acme.example/deb"]
packages = ["acme-*"]
advisory = "https://acme.example/security"

[[source]]
id = "zabbix"          # same id as a built-in entry: replaces it
name = "Zabbix (internal mirror)"
repo_hosts = ["mirror.internal.example/zabbix"]

[[source]]
id = "grafana"
disabled = true        # removes the built-in entry
```

A bad or missing file stops the start. The `advisory` field is not used yet: a later version can match the packages of a source with the advisories of the vendor.
### Confirm unmanaged software (`/confirmations`)

Why: a file or program outside the package manager has no package name, so PatchSight cannot match it against CVE data. Often a person knows what it is, for example an OpenSSH that was built from source in `/opt`. An admin can state this. The statement is a **confirmation**: "this path on this host is product X, version Y".

How it works:

1. Open the **Software** tab of a host and filter by **Unmanaged**.
2. Select **Confirm what this is** at an entry. Only an admin of the host's tenant sees this link.
3. Enter the product name, the CPE vendor and the CPE product (the names in the NVD CPE dictionary, for example `openbsd` and `openssh`), and the version. The version is free text. Vendor and product must be lower case, without colon or space. PatchSight checks only this format. It does not check on the host that the statement is true.
4. Choose where the confirmation applies: this host only, or this path on every host of the same tenant.

PatchSight then matches the product against the NVD by CPE. It uses the same matcher as for external assets (see `EXTERNAL-ASSETS.md`), so the same rules apply: if the version cannot be compared, the CVE is "assess", never "not affected". The NVD feed (`[nvd]`) must be on. Each confirmation is mirrored as an asset with the id `unmanaged:<number>`.

What the host page shows:

| State | Text |
|---|---|
| Not confirmed | "not scanned" (not covered, never clean) |
| Confirmed, NVD data of the product not fetched yet, or not matched since the last fetch or edit | "confirmed, not matched yet" (still not covered) |
| Confirmed, matched, no CVE | "covered (confirmed), no known CVEs" |
| Confirmed, matched, CVEs | the number of open CVEs, with a link to the confirmation |

**Same name as a package.** The findings of a confirmation come only from its CPE vendor and product. A package with the same name never gives its findings to a confirmation, and a confirmation never changes the findings of a package. An OS, pypi or npm package is matched by ecosystem and source. If the product name or the CPE product equals the name of a package on the host (on a host of the tenant, when the confirmation applies to all hosts), the form and the detail page show the text "Same name" with the package and its ecosystem. If the NVD data of the same product name is also fetched under another vendor for an asset of the same tenant, the text names that vendor. The text never names a vendor or product that only another tenant tracks. A hint does not block the confirmation and does not lower a finding. Use it to check that the product and the vendor are right.

Each confirmed entry shows "last confirmed <date> by <user>". An edit by another admin replaces this line. The first confirmation (user and date) stays on the detail page.

When the path is no longer in the list of the host, the confirmation is **stale**. This holds only if the host delivered a current list. A host that delivers no list does not make a confirmation stale. A stale confirmation stays in the database and is listed on the host page and on `/confirmations`. Its findings close, like the findings of any software that disappears. If the path comes back, the findings come back.

The list `/confirmations` shows all confirmations the user may see. Its columns can be sorted. The detail page `/confirmations/{id}` shows the findings and, for admins, the forms to edit or remove the confirmation. Confirm, edit and remove write an entry in the audit log (`unmanaged_confirm`, `unmanaged_confirm_edit`, `unmanaged_confirm_remove`). A tenant admin can act only in their own tenant.

The count "not covered" in the host overview still counts confirmed entries. Only the Software tab and `/confirmations` show the confirmed state.

### PHP applications and GitHub repository advisories (optional, `[advisories]`)

Why: Trivy knows only packages that a registry publishes. A PHP application such as GLPI comes from a release file. Without more data, PatchSight cannot find its CVEs. So every detected PHP application (composer root package, for example `glpi/glpi`) counts as not covered. (Composer is the package manager of PHP. Packagist is its public registry.)

An admin can change this for one application. The admin states in the config which GitHub repository the application belongs to. This statement is a **confirmation**. It is optional. Without it, the application stays "not covered".

1. Open `config.toml`.
2. Add this text. Replace the values with your application:

   ```toml
   [advisories]
   enabled = true
   interval = "6h"                 # 1h..168h
   token_file = ""                 # optional GitHub token; anonymous if empty
   [[advisories.app]]
   name = "glpi/glpi"              # composer root package as detected
   repo = "glpi-project/glpi"      # GitHub owner/name
   ```

3. Restart PatchSight.

An admin can also confirm a verified suggestion in the UI. See "Repository detection" below. Only a confirmed mapping counts. A suggestion never counts.

How PatchSight uses the mapping:

- Once for each repository and interval, it reads `GET https://api.github.com/repos/<owner>/<name>/security-advisories?state=published`. The read is paginated, https only and has no redirects. It has size and page caps. Reaching a cap is a fetch error and never a silent cut.
- It ignores withdrawn advisories.
- It matches the advisories against the installed version. An advisory applies if any of its vulnerable ranges contains the version. PatchSight does not look at the package name and ecosystem of the advisory. The mapping is the confirmation.
- A match is a finding with the ecosystem `github-repo`. These findings:
  - count in the same severity totals and the same status API as other findings. The count is one for each CVE for each source package build (see "Counting");
  - survive Trivy rescans (a rescan neither deletes nor duplicates them);
  - never become fix proposals.
- A range or an installed version that PatchSight cannot parse, or an advisory without a range, is **needs review**. It is never "not affected" and never dropped, except in the patched-version case below.

An application stops counting as not covered only if all of these are true:

- It is mapped.
- `enabled` is true.
- Its version is known.
- The last successful fetch of the repository is younger than twice the interval, and one happened.
- Nothing is in "needs review".

An application with zero matching advisories under these conditions is covered. Otherwise it stays not covered. The "Software" tab of the host page gives one phrase for each reason:

| Phrase | Meaning |
| --- | --- |
| `not configured` | No mapping exists. |
| `version unknown` | PatchSight does not know the installed version. |
| `advisories not fetched yet` | No fetch has happened. |
| `advisories stale, last success <time>` | The last success is too old. |
| `needs review` | A range could not be parsed, or an advisory has no range. |

A failed fetch (error, or rate limit 403 or 429) keeps the last known advisories and records the error. PatchSight retries at the next interval.

Limits:

- The result is only as good as the advisories that the repository publishes. A project with no published advisories gives "covered, no findings".
- PatchSight uses the GitHub version ranges as published. There is one exception for an advisory with a single range and a single patched version. At or above that fix on the same major.minor branch, the advisory does not count. Example: the range `>= 9.2.0, < 11.0.0` with the fix 10.0.28 stops at 10.0.28 but still matches 10.1.0. An unreadable range at or above the fix is not sent to review. When in doubt, the finding stays.
- Anonymous access allows 60 requests per hour for each IP address. PatchSight makes one request for each 100 advisories and each repository.
- The token needs no scopes.

#### Repository detection and update notices (optional, off by default)

Why: you may not know the GitHub repository of each application. PatchSight can look for it and suggest it to an admin.

The agent sends only the composer name, version and path of an application. It never sends a URL. With `detect_repos = true`, PatchSight looks for the GitHub repository of every application that has no mapping. It shows the result as a **suggestion** on the host page.

Add this to `config.toml`:

```toml
[advisories]
enabled = true
detect_repos = true             # suggest repositories (verified, confirmed by an admin in the UI)
packagist = false               # also ask repo.packagist.org for the source URL (the composer names leave the network)
update_check = true             # read the latest release of every mapped repository
repo_interval = "24h"           # 1h..720h: per application (detection) and per repository (release)
detect_batch = 3                # applications examined per minute-round, 1..20
```

Where candidates come from. PatchSight tries these sources in order and stops at the first step that verifies something:

1. The Packagist p2 metadata (only with `packagist = true`).
2. The composer name itself, used as `owner/name` on GitHub. (`owner/name` is the GitHub form of a repository name, for example `glpi-project/glpi`.)
3. The top five hits of a GitHub repository search for the package name.
4. Only if `[llm]` is enabled and nothing verified: the local AI may propose up to three `owner/name` names. They go through the same verification. The suggestion is labelled as an AI guess. See "Local AI summary".

A candidate is shown only if all of these are true:

- The repository exists.
- It is not a fork.
- Its `composer.json` has a `name` that is exactly equal to the detected composer name. PatchSight reads the file at the tag of the installed version, or else at the default branch.

This check proves only that the repository claims the name. The owner of the repository writes `composer.json`. So the labels differ:

- Only the repository that Packagist names as the source is labelled "Verified".
- The others are labelled "claims the name, not verified". A direct hit no longer hides the search alternatives. Check that it is the real repository of the project before you confirm.
- An archived repository is flagged.
- If the version is known and no tag `<version>` or `v<version>` exists, the suggestion is flagged "version tag not found".
- Candidates that fail verification are only counted in the log and the diagnostics. They are never shown.

**A suggestion counts for nothing until a global admin confirms it.**

- The button is "Confirm repo" on the "Software" tab of the host page (section "PHP applications and their advisory coverage"). "Reject" removes the suggestion for good.
- Confirming stores a mapping. It behaves exactly like an `[[advisories.app]]` entry. The config wins on a conflict. PatchSight audits the confirmation.
- A mapping is global and changes the coverage for every tenant. So a tenant admin cannot confirm. Tenant users see the suggestions of their own hosts only.
- A confirmed mapping can be removed again on the "Software" tab of the host page.

With `update_check = true`, PatchSight reads for each mapped repository (from config or confirmed) the latest release. The release must be neither a draft nor a prerelease. PatchSight takes the highest such version. Without releases, it takes the highest stable version-like tag.

- Each update has one category:
  - **Security release**: a release after the installed version fixes a known advisory of the application. The CVE scanner owns the alert. The notice only labels the release.
  - **Feature release**: the major or minor part of the version goes up. A calendar version such as `2024.10` counts by its first two parts.
  - **Bug-fix release**: only the patch part goes up.
  - If PatchSight cannot compare the versions, the update has no category.
- The "Software" tab of the host page shows a chip with the category and "Update available: X (installed Y)" with a link to the release page for a feature or security release. A bug-fix release is only a collapsed line. If the version is `unknown`, it shows only "latest: X".
- The page "Application updates" (`/app-updates`) lists the applications with a feature or security release. You can sort each column. Applications that are only behind by bug-fix releases are in a collapsed block.
- These notices cover applications only. They do not cover operating-system packages or language libraries. The main software of a host (next section) uses the same categories and the same filter.
- One chat line goes out for each application and new version, with the number of hosts behind it. It is sent only for a feature or a security release. A bug-fix release is never announced. If a release of the same major and minor version was announced before, a later bug-fix release is silent. It goes to the global targets. It also goes to each tenant's targets, counted from their own hosts only. PatchSight sends it once (it stores the state).
- **Update notices are not security findings.** They are shown apart from findings and coverage. They change neither.

#### Labels from the release notes

The version number is not a good guide. Authors write release notes in their own way. So PatchSight reads the real release notes with the local AI. The local AI is the `[llm]` endpoint. Without `[llm]`, PatchSight uses the version number only.

- A release has **labels** (flags), not one category: *security*, *feature*, *bug fix* and *breaking*. A release can have several labels. A release can be *security* and *feature* at the same time.
- PatchSight reads the notes of **every** release between the installed version and the latest one. It takes them from the GitHub releases list. This is the same request as the release check. A tag without a release has no notes. The page then says "No release notes".
- The AI reads at most 12000 characters of the notes of one release. If notes are longer, the page and the notice say so ("only the first part was read"). The version number labels are added, and the update is not treated as a quiet bug fix release: a security fix further down may be missing.
- For each label the AI gives 1 to 3 quotes. PatchSight checks that each quote is in the notes. Case and spaces do not count. A label **without a verified quote is dropped**. The only exception is *security*. A *security* label without a verified quote stays and is marked "unverified". A false alarm is better than a missed vulnerability.
- Advisory data is a hard signal. If an advisory fix version is between the installed version and the latest one, the label *security* is always set. The AI can add labels. It can never remove this one.
- The notes are untrusted text. PatchSight cuts them to 12000 characters and gives them to the AI as data only. The AI cannot do anything: its text is only shown, and PatchSight escapes it. The AI uses the same budget as all other AI uses (`max_requests_per_hour`, `quiet_hours`).
- PatchSight analyses each release **once**. It stores the labels, the summary, the quotes, the model, the time and a hash of the notes (table `release_notes`, migration `0181`). It analyses the release again only when the hash of the notes changes. New releases wait in a queue. PatchSight works through the queue inside the AI budget.
- While a release is not analysed yet, or when the AI is off or fails, PatchSight shows the old result from the version number. The page says "by version number, notes not analysed yet". The page never shows an empty or "clean" state. If the AI budget is used up, the chat notice waits for the analysis. If the analysis fails, the notice uses the version number.
- The Software tab and the page "Application updates" show a chip for each label, a summary of at most 2 lines about the new features, and a closed block "Why". The block shows the quotes and where each label comes from: advisory data, AI (release notes) or version number.
- The announce rule did not change: PatchSight announces when *security* **or** *feature* is set. A release with only *bug fix* (with or without *breaking*) is quiet. It is shown on the host page only. *Breaking* is shown as a chip and in the notice. The chat notice has the labels in the title and the summary in the text.
- The code uses a small interface (`llm.NotesAnalyzer`: notes text in, labels, quotes and summary out). Only the LLM backend exists now. Another backend, for example a small local classifier, can replace it later.
- Each check is bounded. There is a cap for each round. GitHub rate limits pause the round. A token raises the limit.

### Main software of a host

The update notices above cover PHP applications. The release check also covers the **main software** of a host: the application that the host is for. Some software is detected automatically. For all other software, an admin decides. This needs `update_check = true`.

Five cases exist. All cases use the same categories (security, feature, bug-fix release) and the same filter. Only a feature or a security release is announced.

| Case | Candidate found from | Installed version | Release source |
|------|----------------------|-------------------|----------------|
| PHP application (composer) | the PHP inventory | the composer version | the confirmed GitHub repository (see above) |
| Git checkout (for example `/opt/mailcow-dockerized`) | the Zabbix item `patchsight.git.checkouts` | the tag from `git describe --tags` | the GitHub repository of the remote. Automatic for a public `https://github.com/` origin |
| Container image | the container list (`patchsight.docker.containers`) | the image tag, if it is a version | a GitHub repository. Automatic from the image source label. A guess from the image name needs an admin |
| Vendor package (for example `graylog-server`) | the packages that do not come from the distribution archive | the package version, without epoch and distribution revision | the candidate of the package manager. An admin can add a GitHub repository |
| Binary or archive (for example AdGuardHome in `/opt`) | none: no detection | the version that the admin types | the GitHub repository that the admin types |

How an admin works with it:

- Open the "Software" tab of the host page. The section "Main software of this host and its new releases" lists the detected candidates. It also lists the confirmed entries.
- Two kinds of candidate count automatically, when they have a version: a git checkout with a public `https://github.com/<owner>/<repo>` origin, and a container image with the label `org.opencontainers.image.source` on GitHub. They show "detected automatically". A global admin can confirm the entry, change the repository, or reject it. A rejected or removed item does not count automatically again. A later confirmation ends the rejection.
- Every other candidate counts for nothing until a global admin presses "This is the main software". The admin can change the suggested repository before. The entry and the confirmation are audited.
- Confirmed and automatic entries are checked. Only a confirmed entry is announced in a notice. PatchSight reads one repository with one request, and it spreads the checks over time, as for the PHP applications. Without a token, GitHub allows 60 requests an hour.
- The decision is global like the repository mappings. So a tenant admin cannot confirm. A tenant user sees only the entries of their own hosts.
- The page "Application updates" (`/app-updates`) lists all cases in one table. The column "Type" tells the case. The page also counts the detected applications that wait for a confirmation, with a link to each host.

Rules for each case:

- **Git checkout.** The agent script `pw-git-checkouts.sh` searches only the directories that the admin set (default `/opt` and `/srv`, at most 3 levels deep, at most 50 results). The remote URL has no user name and no password: the script removes them and PatchSight removes them again. If HEAD is after the tag, the page says so. A tag that is not a version number (for example `2024-12`) is shown, but PatchSight cannot compare it. It gives no notice.
- **Container image.** A tag counts as a version only if it has a major and a minor part (`1.119.0`, `v26.0`). `latest`, `stable`, a branch name, a major-only tag (`16`) and a digest reference do not count. If the tag is not a version, PatchSight uses the image label `org.opencontainers.image.version`. The same rules apply to the label. The "Software" tab of the host shows if the version comes from the image tag or from the image label. An image can get this label from its base image. Then the version is wrong. If the label is newer than the newest release, or PatchSight cannot compare it, the entry is not counted as current. It shows in the group "Version not confirmed" of "Application updates". A global admin can enter the installed version on the host page, or reject the entry. The entered version wins over the label, not over the tag. Change it after you update the container. A build suffix such as `-alpine` or `-bookworm-slim` is removed. A suggested repository comes from the image label `org.opencontainers.image.source`, or from the image name (`ghcr.io/<owner>/<repo>`, `docker.io/<org>/<name>`). A suggestion from the name is a guess. An official image without an organisation gets no suggestion.
- **Vendor package.** The category is *security* if the package has an open finding that a version up to the candidate fixes. Without a repository, PatchSight sets the category from the version number only (major or minor part up = feature, later part up = bug-fix). The page and the notice say "by version number only". With a repository, the latest release of the repository is the base.
- **Binary or archive.** PatchSight does not run the file and does not collect anything for it. The page shows the date on which the admin confirmed the version. Change the version after you update the software.

Limits:

- For a git checkout, a container image and a manual entry, no advisory data exists: the advisory data of a repository is read for PHP applications only. The label *security* for these entries can only come from the release notes (see "Labels from the release notes").
- PatchSight cannot compare a calendar tag with letters (for example `2025-01a`). It shows the entry and gives no notice.
- The read-only rule stays: no button on these pages updates or patches a host.

## Fleet-wide package and container inventory (`/packages`, `/containers`)

Why: you often need to ask "where is this package installed?" or "which hosts run this image?". These two pages answer that.

`/packages` lists every package on the hosts that the user may see. It shows operating-system packages (dpkg, rpm or pacman) and language packages (pypi, npm, composer, cargo, golang, maven). (pypi is the registry of Python. npm is the registry of Node. composer is the package manager of PHP. cargo is the package manager of Rust. golang is the module system of Go. maven is the build tool of Java.)

- You can search by name. The search finds a part of the name and ignores case. For Debian packages it also matches the source package name.
- You can filter by kind.
- Without a search, the page is a paged overview: name, kind, number of versions, number of hosts.
- With a search, each package shows every version in use with its hosts (the first 50 names, then "and N more"). It flags packages that run in more than one version. It links to `/vulns` for that name.
- The name of a package opens its page, `/package?kind=KIND&name=NAME`. The page lists every host that has the package, with the installed version and the day of the last change on that host. The table is sorted and paged on the server (`sort` is `host`, `version` or `updated`). The last change comes from the package change log of the patch history. An empty cell means that no change was seen since PatchSight started to record. It does not mean "never updated". The "Software" tab of a host has the same column, "Last updated".

`/containers` groups the containers:

- First by image (the reference without the tag), then by image reference and digest.
- It shows the hosts and containers that run the image, its scan state and its finding counts for each severity.
- It flags images that run in several digests.
- It shows an image that was not scanned (pending, failed, skipped, limited) as **not scanned**. It never shows it as clean.
- Click a row to see where the image runs.

Both pages count the hosts without a current list (stale, cut off or not delivered). They say these hosts are **not included**. So a missing package or container never reads as "not installed".

Both pages are filtered by scope like every other page. They are bounded: the search text has at most 100 characters, and the output is paged.

## Python, npm, Cargo, Go and Maven packages

Why: dpkg does not know pip (Python), npm (Node), Cargo (Rust), Go and Maven (Java) packages. This includes packages that a user installed in the home folder under `/home`. So PatchSight needs another way to see them.

How: PatchSight puts them in the same CycloneDX SBOM as `pkg:pypi`, `pkg:npm`, `pkg:cargo`, `pkg:golang` and `pkg:maven` components. Trivy matches them against the GitHub advisories in its database. This was verified against Trivy 0.76.2.

### Host side

The files are `lab/agent/pw-lang-scan.sh`, `pw-lang-scan.service`, `pw-lang-scan.timer` and `pw-lang.sh`.

Home directories have the mode 0700. Only their owner can read them. So a job that runs as root reads them. The job is hardened:

- It is a systemd service of type oneshot (runs once, then ends).
- It has only the capability `CAP_DAC_READ_SEARCH`. This capability allows reading files of other users and nothing more.
- It has `ProtectSystem=strict` (the system folders are read only) and `ProtectHome=read-only`.
- It has no network, idle priority and a runtime limit.

How it runs:

- It runs every night with a randomized delay.
- It writes `/var/lib/patchsight/lang.txt` atomically (in one step, so nobody sees a half file).
- The Zabbix UserParameter `patchsight.lang` only prints that file with `cat`.

What it reads: only package metadata (`*.dist-info/METADATA`, `*.egg-info/PKG-INFO`, `node_modules/**/package.json`) and, for the compiled languages, lockfiles and build files: `Cargo.lock`, `go.mod`, `pom.xml`, `gradle.lockfile`, and the Maven `pom.properties` inside jar files. It never runs the code that it finds. The job reads every file with a size limit and a time limit.

Cargo, Go and Maven:

- The ecosystems are `cargo`, `golang` and `maven`. They match the OSV ecosystems crates.io, Go and Maven.
- A file that the job cannot read, or that is not a complete list, becomes one marker row `unparsed-lockfile` (version `unknown`). Examples: a `go.mod` for Go older than 1.17, a `pom.xml` with a version from a parent POM, a jar without Maven metadata, a Spring Boot jar with nested jars.
- PatchSight never sends the marker row to Trivy. It counts as **not covered** on the host, and the "Software" tab shows it. So a lockfile that was not read is never shown as clean.
- `go.sum` is not read. It can list modules that the build does not use.
- Compiled Go programs (Go 1.18 and later) and Rust programs built with cargo-auditable can be read too, without a lockfile. This is off by default: set `PW_LANG_BINARIES=1` in `/etc/patchsight/lang-scan.env` on the host. The Go version becomes the module `stdlib`. A Go or Rust program without a readable dependency list becomes a marker row. See [ZABBIX-KEYS.md](ZABBIX-KEYS.md), section "Compiled Go and Rust programs".
- The details, the limits and the exact rules are in [ZABBIX-KEYS.md](ZABBIX-KEYS.md), section "Cargo, Go and Maven (lockfiles)".

PHP applications from release files (for example GLPI):

- PatchSight finds them through composer metadata. It reads `vendor/composer/installed.json` for the bundled libraries and `installed.php` for the application itself.
- They go in as `pkg:composer` components.
- PatchSight counts the application as **not covered** (once, whatever its version or findings) unless an admin mapped it to its GitHub repository. See "PHP applications and GitHub repository advisories". Without the mapping, PatchSight has no confirmed advisory source for it. So the findings may be incomplete. No findings does not mean clean. The findings stay visible.
- The advisory database knows only registry (Packagist) packages. So the own advisories of GLPI are not in it. PatchSight checks the bundled libraries, and it does not count them as not covered.
- PatchSight skips files that an operating-system package owns. The package scan already covers them.

To enable it on a host, type:

    systemctl enable --now pw-lang-scan.timer

### State

- A missing, invalid or too old list (older than 72 h) is **unknown**. It is never "0 packages".
- The "Software" tab of the host page shows the state and the time of the language inventory (the header of every host page shows its age, with "(old)" after 24 hours; such a list proves no coverage, limit `lang-outdated`) and the path where each package lives. The findings are rows of the "Vulnerabilities" tab with the source "Language package".

### No automatic fix

Language-package findings never become apt or Semaphore proposals. The code excludes them in `SyncProposals`. The UI marks them "manual fix needed".

The format and the limits are in [ZABBIX-KEYS.md](ZABBIX-KEYS.md) (`patchsight.lang`).

## Local AI summary (optional, `[llm]`)

Why: an AI can write a short summary of the findings of a host. This helps a person read faster. The AI never decides anything. Its text is only shown.

The AI is off by default. PatchSight runs fully without it.

With `[llm] enabled = true`, PatchSight can produce a short German summary of the CVE findings of a host. It sends the request to any OpenAI-compatible endpoint. An endpoint is a web address that answers AI requests. "OpenAI-compatible" means it uses the same request format as the OpenAI API. The default is a llama.cpp server on `http://127.0.0.1:8086` with the path `/v1/chat/completions`. (llama.cpp is a program that runs an AI model on your own computer.)

Keys:

| Key | Meaning |
| --- | --- |
| `url` | The address of the endpoint. |
| `model` | The name of the model. |
| `api_key_file` | Optional. A file with the API key. PatchSight never logs it. |
| `timeout` | How long PatchSight waits for an answer. |

### Safety rules

- The text is for display only. The model has no tools. Its output is never an action.
- The field `needs_attention` can only raise attention. It can never lower it and never approve anything. (`llm.Raise` is the code that enforces this.)
- The request asks for structured output (`response_format: json_schema`). A JSON schema is a description of the exact shape of the answer. PatchSight checks the answer again in a strict way: unknown fields, a length cap and a line cap.
- Any error, timeout, redirect, non-200 answer or invalid answer means no summary. PatchSight caches failures for 5 minutes. So there is no retry storm.
- CVE titles are untrusted. PatchSight cleans them and caps them (40 findings). It sends them as JSON lines between nonce-delimited BEGIN and END lines. The system prompt declares these lines as data. A "nonce" is a random value that changes for each request. An attacker cannot guess it.
- PatchSight caches the answer for each (host, database version, sorted finding set). It makes one request at a time. It uses no proxy and follows no redirects.

### Request budget and quiet hours

Why: the AI runs on your own computer. You must keep it free for other work. One gate for the whole process is shared by all clients.

| Setting | Effect |
| --- | --- |
| `max_requests_per_hour` | 1..3600, default 30. A hard sliding cap of one hour on all LLM requests, including interactive ones. |
| `quiet_hours = "HH:MM-HH:MM"` | It may wrap midnight. It uses `time_zone` (default UTC, built-in tzdata). It stops all background requests: precondition extraction, proposal summaries, and the AI fallbacks for repositories and playbooks. |

- A chat bot article read still runs in quiet hours, because a human asked for it.
- A refused request makes no network call. It means "try later" and is not a failure. Nothing is cached as failed. The next pass or tick asks again.
- The log has one INFO line for each transition (budget reached, quiet hours start, quiet hours end).
- The chat bot is a separate process with its own budget counter.

### Live check

This test uses a real server. It is skipped by default. Type, with your values:

    PW_ITEST_LLM_URL=http://127.0.0.1:8086 PW_ITEST_LLM_MODEL=<name> PW_ITEST_LLM_KEY_FILE=<file> go test ./internal/llm -run Live -v

### Open WebUI

Open WebUI (OWUI) works too. Do these steps:

1. Set `url = "http://<owui>/api"`. OWUI serves `/api/v1/chat/completions`.
2. Create a dedicated service account in OWUI with its own API key.
3. Create a workspace model with NO tools and NO capabilities (web search, code interpreter and so on).
4. Give the service account read access to the underlying base model. Without this grant, OWUI answers `400 Model not found`.

This was tested on 2026-11-08 against OWUI and llama.cpp (gemma), including a prompt-injection CVE title.

### Proposal summaries

With `[llm] enabled`, the proposal loop stores a summary of the findings of the host in `proposals.ai_summary`. It does this for every open proposal that has none. See "Proposal notifications". The summary is for display only and changes nothing else.

- A summary belongs to one target set. `proposals.ai_summary_hash` is the `target_hash` for which it was written.
- When the targets of a proposal change, PatchSight removes the summary in the same transaction and asks for a new one. An answer that arrives after another change is refused.
- PatchSight never shows a summary that does not match the current targets. With the LLM disabled (or the new answer still pending), the page shows no summary and not an old one.
- Migration 0011 hid the summaries of already open proposals once, because their source is unknown. A migration is a one-time change of the database. The migration keeps the summaries of proposals that left `open`, because their targets are frozen.

### Precondition extraction and assessment

With `[llm] enabled`, a second background job extracts the preconditions of each current CVE finding. A precondition is a fact that must be true for the CVE to matter (for example "the service is reachable from the network"). This is contextual assessment, part 2. See [ASSESSMENT.md](ASSESSMENT.md), "Part 2 as built".

The output is for display only. It has two forms:

- "probably not affected because of fact X", with a confirm form;
- a question for the admin.

Only a human `POST` to the assess route changes anything.

Contextual assessment also covers container image findings:

- An admin marks a CVE "not affected" for one image repository on one host. The address is `/hosts/{name}/assess?cve=ID&image=REPO`. The container rows link to it.
- This moves the finding of that host to "Assessed not affected" in the host page (Status filter on the "Vulnerabilities" tab, list on the "Facts & assessments" tab), `/vulns`, `/containers` and the status API counts.
- `/vulns/assess?cve=ID` assesses one CVE on many hosts and images in one step. It is all or nothing. It allows at most 200 targets and sends one chat message for each target.
- Both exist in analysis-only mode too. They start nothing.

## Notifications (Rocket.Chat, Matrix)

Why: nobody watches a web page all day. A chat message tells a person that something needs a look.

`internal/notify` sends a short summary and ONE direct link into this web UI (`public_url` plus a path).

The flow:

1. Trivy finds CVEs.
2. A message arrives in the chat.
3. A human opens the link and logs in (oauth2-proxy and MFA, a second login step).
4. The human reads the recommendation. With `semaphore.enabled`, the human can approve in the UI.

A notification never approves anything. It has no buttons, no actions and no tokens in links.

To enable it, set `[notify] enabled = true`. This needs `public_url` (see `config.example.toml`). Links must be absolute https URLs below `public_url`. `allow_http = true` is for a lab only.

Text from Trivy is untrusted:

- Rocket.Chat: PatchSight places the text in a code span or fence. So markdown, autolinks and `@all` or `@here` do not work.
- Matrix: PatchSight sends an `m.notice` with a plain `body` and an HTML-escaped `formatted_body`. The only link is ours. `m.mentions` is `{}`.
- Requests have a timeout, follow no redirects and retry once on 429 or 5xx.
- Error messages never contain the webhook URL or the token.
- A failing target does not block the other target.

### Secrets are files

Secret files have the mode 0600. A secret is never a config value. A bot is a user account that a program uses.

**Rocket.Chat**

1. In Rocket.Chat open Administration, Workspace, Integrations, New, Incoming WebHook.
2. Enable it. Choose the channel and a post-as user. Save.
3. Copy the generated **Webhook URL**. It contains the token.
4. Save it in the file `secrets/rocketchat_webhook`.
5. In `config.toml` set `[notify.rocketchat] webhook_file` to that file.

The payload is `{"text": ...}` only. Unit tests check this.

**Matrix**

1. Create a bot user on your homeserver. A homeserver is the Matrix server that you run.
2. Create a room. Invite the bot. Let the bot join.
3. Get the access token of the bot. A token is a secret text that proves who the bot is. Use one of these ways:
   - Log in with `POST /_matrix/client/v3/login`.
   - Or in Element (a Matrix app) open Settings, Help & About, Access Token. Then do not log that session out.
4. Save the token in the file `secrets/matrix_token`.
5. In `config.toml` set these keys in `[notify.matrix]`:
   - `homeserver`: the address of your homeserver.
   - `room_id`: the internal ID of the room, in the form `!abc:example.org`. In Element open Room settings, Advanced.
   - `token_file`: the path `secrets/matrix_token`.

Real-homeserver test (opt-in, lab, needs docker): `lab/scripts/notify-integration.sh`.

**Email**

Email is optional. It is off until `[notify.email]` has `host`, `from` and `to`. See `docs/CONFIG.md`.

1. Get an SMTP server name, for example `mail.example.org`, and an address to send from.
2. If the server needs a login, save the password in the file `secrets/smtp_password`.
3. If the server certificate comes from an internal CA, save the CA certificate (PEM) in a file and set `ca_file`.
4. Set `host`, `from`, `to` and, if needed, `tls`, `port`, `username` and `password_file` in `[notify.email]`.

Rules:

- The connection is always encrypted: STARTTLS (default) or implicit TLS (port 465). PatchSight does not send when STARTTLS is missing.
- The server certificate is always checked. There is no option to turn this off.
- The sender and the recipients come from the config only. Line breaks in the subject or any header are removed.
- The mail is plain text, UTF-8. Unit tests use a local fake SMTP server with a test CA.

- It starts continuwuity (a small Matrix server) on `127.0.0.1:18448`.
- It registers a bot and a room, and writes the token to `lab/.secrets/matrix.token`.
- It runs `TestIntegrationMatrix`. The test sends a hostile message and reads it back.
- Rocket.Chat needs MongoDB (a database) and is not in the lab.

## Chat questions (Matrix)

Why: a person can ask the bot about a CVE in the chat. The bot answers from the data of PatchSight. This is faster than opening the web UI.

The Matrix bot can also answer. Post a message with a CVE ID in the room of the bot. Examples: `CVE-2026-12345`, or "what about cve-2026-12345?". The bot replies by itself with a notice that answers your message. Nobody must ask it to. A message can hold at most 5 CVE IDs. If it holds more, the reply says how many were looked up.

The reply tells you one of these things:

- Which hosts run a vulnerable version. For each host: the package, the installed version, the fixed version (or "no fix yet"), the tier, host or container, and the link to the open proposal.
- That no visible host runs a vulnerable version.

A not-found answer never says "clean" or "safe". It names the Trivy database version. It always adds the coverage caveat: hosts that are not covered, applications without a CVE source, lockfiles that were not scanned and container packages. A lockfile that was not scanned is the "not scanned" marker row (see "Cargo, Go and Maven"). The caveat lists it as `lockfile not scanned (<ecosystem> <path>)@<host>`, not as an application. In the MCP result, the entries of `coverage.apps` have the field `kind`: `application` or `lockfile-not-scanned`. A marker also has `ecosystem` and `path`.

The lookup uses the same code as the MCP tool `check_vuln` (`internal/vulncheck`).

### CVE without findings

With `[nvd]` configured, the bot asks NVD which software the CVE is about. It matches the product name (plus `lib<name>`, `<name>-common` and source package names) against the package, application and container inventory. The reply is one of these:

- "X is installed on N hosts (versions ...); none is a known vulnerable version per our scanner". This is marked as a name match that may be wrong.
- "X (from NVD) is not installed on any visible host".
- Without NVD data: the bot says it cannot tell which software the CVE is about.

PatchSight caches NVD answers for 24 h. After a failure it waits 30 min.

### Links to articles

A link in a message is never silently ignored. The bot reads at most 2 links for each message. If there are more, the reply says how many were read. A link may start with `HTTPS://` in any case.

- A link to a site on `chatbot.article_domains` is fetched. PatchSight finds the CVE IDs in its text by pattern. It looks them up like any CVE. The reply says: "Article <domain>: read (CVE ids found in the text: N; AI product extraction off)".
- With `[llm]` enabled, the local LLM also extracts product names with affected and fixed versions. The reply then says "from the article (AI-extracted): product X versions ...". It also says what we run: hosts, versions, and whether the installed version lies in the stated range ("possibly affected" when unsure). The CVE IDs that the pattern found are always merged in. If the extraction fails, they are still looked up and the reply says that products were not checked. A version that cannot be compared (a tag such as `latest` or `stable`) is "possibly affected". A leading `v` is ignored (`v1.2.3` is version 1.2.3).
- Other domains and non-https links are not fetched. The reply says "link not fetched: <domain> is not on the article allowlist".
- Short links (`chatbot.redirect_domains`, for example share.google, t.co, bit.ly) are only resolved. PatchSight follows the redirect chain (3xx, or a plain meta refresh, no script) with the same address checks. Every hop must be https and on the redirector or article list. The final target must be on the article allowlist. If not, the reply says "link not fetched: <domain> ... (via <redirector>)" or "could not resolve the short link". PatchSight never reads the page of the redirector as an article.
- The reply notes are given even when the database cannot be read.

### Who and where

- Only messages of `chatbot.allowed_senders` (Matrix user IDs) get an answer. The homeserver authenticates the senders. The bot compares the sender field.
- Only the Matrix notify rooms are used. The first start answers nothing from history. The bot saves its sync position. It uses the position, not the clock, to skip old messages. A message that arrives while the bot is stopped is answered after the restart (the reply links to the question). If the homeserver cuts a long gap (more than 100 messages), the bot reads back at most 3 pages of 100 messages in that run. Older messages are not answered. Ask again.
- The bot ignores edits, notices and its own messages. So it cannot answer itself in a loop.
- The global `[notify.matrix]` room answers about all hosts.
- The Matrix room of a tenant's `[[notify.target]]` answers only about that tenant.
- A room that is both, or is ambiguous, gets no answer.
- The bot cannot read end-to-end encrypted rooms. It logs an error and skips them.
- Rate limit: one reply for each 3 s for each room, and 20 for each minute. A message over the limit gets no answer to its question. The bot sends one short notice ("Rate limited ... ask again in N s") for each sender for each minute, and a log line. Ask again later.
- The homeserver can answer 429 (M_LIMIT_EXCEEDED). The bot waits for `retry_after_ms` or `Retry-After`, at most 60 s, and tries again. A send is tried up to 4 times. A sync call is tried up to 3 times.
- The clock of the bot and the homeserver need not match. The bot does not compare message times with its own clock.

### Run it

Type `patchsight chatbot -config config.toml`, or use `deploy/compose.chatbot.yaml`. The config is the `[chatbot]` section in `config.example.toml`.

### Security model of the bot

The bot is physically unable to change anything. So text that it reads cannot make it change anything.

1. It is a **separate process** (its own container). It is not part of the main PatchSight process. No web UI, collector, notifier, rollout or approval code runs in it.
2. It opens the SQLite database **read-only** (`mode=ro` plus `PRAGMA query_only`). It never migrates the database and never opens a write handle. In the compose file the data volume is mounted `:ro`. Its own state (sync position, NVD cache and article cache) is a separate file in `chatbot.state_dir`.
3. It reads **only three secrets**: the Matrix bot token, the optional LLM API key and the optional NVD key. It never loads the Semaphore, audit, Zabbix, registry or webhook secrets, even if they are in the shared config file (tests check this). The compose file mounts none of them.
4. Article fetching follows strict rules:
   - https only (`allow_http` is for a lab only).
   - No credentials in the URL.
   - A domain allowlist. Each redirect target must match too. At most 3 redirects.
   - The system resolver resolves DNS (the name to address step). PatchSight checks the dialed address. Private, loopback, link-local, ULA and CGNAT addresses are refused, even through DNS rebinding. (These are address ranges that are not on the public internet. "DNS rebinding" is a trick where a name first points to a public address and then to an internal one.)
   - 15 s timeout, 2 MB body, text/html or text/plain only. The text is cut at about 30 KB.
5. The LLM gets the article as nonce-delimited data and has no tools. PatchSight checks its answer in a strict way: patterns, length caps, at most 10 CVE IDs and 10 products. Anything invalid drops the whole answer: then only the CVE IDs that the pattern found count (with none: "could not read the article"). The output is never shown as text and never decides a verdict. It only selects which lookups run. PatchSight escapes, length-caps and defangs messages, advisory titles, package names, NVD text and article text, like notifications. ("Defang" means to make a link or command harmless.) So a hostile article or message can at most cause a wrong lookup. It can never cause an action.

## Proposal notifications (delivery)

Why: a person must hear about a new proposal and about its result. A background loop sends these messages.

If `[notify]` or `[llm]` is enabled, one background loop runs (`internal/proposalnotify`, every 15 s). With both disabled, PatchSight starts nothing and nothing touches the network.

In each tick the loop does two things:

1. It asks the LLM for a summary of at most 3 open proposals that have none. A failure means no summary. PatchSight retries after 5 minutes.
2. It sends one message for each new proposal event: a newly opened proposal (with the summary if there is one), `verified_fixed`, `still_vulnerable`, `failed` and `rescan_stale`.

Each message links to `public_url/proposals/{id}`. It never approves anything.

How delivery works:

- Delivery is **at-least-once**. "At-least-once" means a message is sent one time or more, and never zero times. PatchSight tracks it for each target in the table `notify_cursor`. The cursor is the last `proposal_events.id` that PatchSight handed to Rocket.Chat, Matrix or email.
- PatchSight stores the cursor after the target accepted the message. So a restart does not resend. Only a crash between the send and the store resends one message.
- A failing target is retried with exponential backoff (30 s, then longer, up to 15 min). "Exponential backoff" means the wait time doubles after each failure. The retry neither delays nor repeats messages to the other target.
- PatchSight keeps the backoff (failure count and next attempt) in the table `notify_backoff`. So a restart neither bursts against a down target nor starts the ladder over. A delivered message deletes the row.
- The 5-minute retry of failed AI summaries is not kept in the database. After a restart, one more LLM attempt for each open proposal without a summary is possible.
- At most 20 events for each target for each tick.
- A target that PatchSight sees for the first time starts at the end of the history. PatchSight skips (and logs) events older than 24 h. So enabling notifications never floods the channel.

## Fix proposals (closed loop)

Why: a list of CVEs does not tell a person what to do. A fix proposal says what to do for one host. The loop is closed because PatchSight also checks later that the fix worked.

When a scan finds CVEs that have a fixed version, PatchSight keeps one **fix proposal** for each host. The pages are `/proposals` and `/proposals/{id}`. (The code for the link path is `store.ProposalPath(id)`.) Findings without a fix are only listed on the page. Nothing starts automatically.

The list is in priority order:

1. Open proposals come first. They are ranked by a bucket of exposure and known exploitation (CISA KEV). Then come KEV, tier, host exposure, EPSS, severity, fix certainty and more. Each row has the reason. The KEV and EPSS feeds (`[exploit]`) and the exposure file (`[exposure]`) are optional and off by default. The order is the same as in the MCP API. See [MCP.md](MCP.md).
2. The other states come next, newest first.

### Analysis-only mode (`semaphore.enabled = false`, V1)

In this mode a proposal is a recommendation. The page says that an admin starts the rollout in Semaphore. If `semaphore.url` is set, the page links to it (a plain link, with no parameters).

The only state changes are:

    open -> verified_fixed | superseded | dismissed (host gone)

| State | Meaning |
| --- | --- |
| `open` | The proposal waits for a fix. |
| `verified_fixed` | A clean re-scan proved the fix. |
| `superseded` | The findings went away without a newer package list (for example after a Trivy database change). |
| `dismissed` | The host is gone, so the proposal is closed. |

`open` becomes `verified_fixed` when both are true:

- A successful scan runs on a package list that Zabbix recorded **after** the proposal was created.
- None of the CVEs of the proposal is left.

This is not enough:

- A failed or missing scan.
- A CVE that only lost its fix.
- Findings that disappear without a newer package list. These end as `superseded`.

PatchSight uses `verified_fixed` and not `superseded` for a proven fix. It is the existing final state that means "a clean re-scan proved the fix". Zabbix and the notifications already report it.

### Playbook check

A playbook is a repair script for Ansible. The `[semaphore.templates.*]` entries can declare `fixes`, `semaphore_template_id` and `playbook`. If they do, these places say whether a reviewed Semaphore template fits:

- each proposal page;
- the no-fix table, for mitigation templates;
- the "proposal opened" chat message.

"Fits" means: the template is reviewed and does the repair that the proposal needs. If no template fits, the text says it plainly ("roll out by hand"). The check is read-only. It uses a guest token and runs every 10 minutes. It starts nothing. It never says "fits" for an unknown case. See [PLAYBOOK-CHECK.md](PLAYBOOK-CHECK.md).

### Mode with `semaphore.enabled = true`

An admin presses approve (`POST /proposals/{id}/approve`). The guards are the same as for host approvals: role, CSRF and origin check, kill switch and rate limit. Then the `os_update` template runs for that host.

The states:

    open -> approved -> started -> awaiting_rescan -> verified_fixed | still_vulnerable
                                       \-> rescan_stale (no newer package list in 6h)
    open -> superseded (findings gone) | approved/started -> failed | any active -> dismissed (host gone)

Read the diagram like this:

| Path | Meaning |
| --- | --- |
| open, approved, started, awaiting_rescan | The normal path of a rollout. |
| awaiting_rescan, then verified_fixed | A newer package list shows none of the CVEs. |
| awaiting_rescan, then still_vulnerable | A newer package list still shows a CVE. |
| awaiting_rescan, then rescan_stale | No newer package list came in 6 hours. |
| open, then superseded | The findings are gone. |
| approved or started, then failed | The rollout failed. |
| any active state, then dismissed | The host is gone. |

Rules:

- PatchSight refuses an approval with 503 and records nothing while rollouts are disabled (for example when the audit log failed its check at startup). So no proposal can stay `approved` with no way to start.
- `RecoverInterruptedApprovals` handles an interrupted approval. It runs at startup and every 5 minutes, for approvals older than 10 minutes. It runs if the process dies between the approval and the recorded task start, or if tasks are no longer watched (`semaphore.enabled` was turned off). It does this:
  - The approval becomes `interrupted` (or `unknown` for an unwatched started task).
  - The proposal becomes `failed`, with a reason that tells you to check Semaphore.
  - The host is free for a new proposal.
  - It writes final states only and starts nothing. It never reports success, because PatchSight cannot know whether Semaphore ran the task.
  - What you do: open Semaphore and check what happened to the task. PatchSight needs no other action from you.
- A successful Semaphore task only moves the proposal to `awaiting_rescan`. It becomes `verified_fixed` only when two things are true. First, the scanner sees a package list that Zabbix recorded **after** the task finished (the history timestamp of `patchsight.dpkg`). Second, none of the CVEs of the proposal is left.
- If a CVE is left, the proposal becomes `still_vulnerable` with the CVEs named. PatchSight does not retry silently. A new proposal appears only for different fixable CVEs.
- Every state change is written to the proposal history and the audit log.
- `proposals.ai_summary` is a nullable, display-only column. "Nullable" means it can be empty. PatchSight renders it escaped.

## What is new in PatchSight (`/whats-new`)

The page `/whats-new` shows the change log of the PatchSight build that runs now. Each user with the viewer role can open it. The footer has a link to it.

- The text is `CHANGELOG.md`. The build embeds it, so the page always matches the running binary. The file `changelog.go` in the repository root does this (`go:embed` cannot read a parent folder, so the package next to the file embeds it).
- Newest version first. "In this build" is the `[Unreleased]` part. A long entry shows a fold for the rest. Old versions are folded.
- The page knows a small part of Markdown: headings, list items, `code`, **bold** and links. All other text is escaped. Raw HTML does not pass. A link works only with `http://`, `https://` or a path on the same site.

### The update bar

After an update, a user sees one bar: "PatchSight was updated. See what's new (N changes)".

- N counts the entries "Added" and "Changed" that this browser has not seen. Entries "Fixed" do not show the bar. The page still lists them.
- PatchSight compares a fingerprint of each entry text, not a version number. A new build shows the bar when an entry is new or its text changed. This also works for commit builds.
- The bar goes away when the user opens `/whats-new` or presses "Dismiss". Dismiss is a POST with the CSRF token.
- PatchSight keeps what the browser has seen in the cookie `pw_wn_seen`. There is no per-user table. A new browser, or a browser without the cookie, gets no bar on its first page. Another browser of the same user shows the bar again.
- The bar is only in the HTML pages of the web UI. The API, MCP and Zabbix status requests never get it.

## Security notes

Why: this list shows the safety rules of the running program. Check it before you open PatchSight to a network.

- **Listening address.** PatchSight listens on a unix socket by default. PatchSight refuses a TCP bind for the UI and the MCP listener (loopback too) unless `allow_tcp_listen = true`. A TCP bind that is not loopback also needs `allow_nonloopback = true`.
- **Status listener.** `status_listen` is optional. It serves only `GET /api/v1/status` (numbers for each host, for Zabbix) on its own listener. It has no auth of its own. The reverse proxy must enforce Basic Auth (a user name and a password) and be the only client. See [ZABBIX-KEYS.md](ZABBIX-KEYS.md). A reverse proxy is a server in front of PatchSight that receives the web requests.
- **Routes and roles.** `internal/web/routes.go` declares every route with a role. A test fails if a route has no role or if a non-GET route is not admin.
- **POST requests.** A POST needs all of these:
  - the admin role;
  - a matching Origin or Referer header;
  - a CSRF token bound to the user (CSRF is an attack where another web site makes your browser send a request);
  - a `SameSite=Strict` session cookie (the browser sends this cookie only from the own site).
- **Browser rules.** The page sets four headers. PatchSight uses no JavaScript at all.
  - CSP `default-src 'self'`: the browser loads only things from the own site, with no inline script or style.
  - `frame-ancestors 'none'`: no other site may show the page in a frame.
  - `nosniff`: the browser does not guess file types.
  - `Referrer-Policy: same-origin`: the browser does not tell other sites where you came from. It sends the origin only to PatchSight itself, because the form check needs it.
- **Semaphore.** `internal/semaphore` can only start templates from the config allowlist with exactly the allowed variables. It validates the values before any HTTP call.
- **Kill switch.** While the file `kill_switch_path` exists, no task starts. Type `touch <that path>` to stop rollouts. Remove the file to continue. No restart is needed. `max_tasks_per_hour` limits task starts. The count also holds across restarts.
- **Host names.** They come from the Zabbix technical name. A name that is not a safe name (for example a space, as in the default "Zabbix server") is not skipped. PatchSight collects the host under a derived name (`Zabbix-server`) and shows the original as "Zabbix name". Why: other parts need a name without spaces. The rules are in [ZABBIX-KEYS.md](ZABBIX-KEYS.md), "Host names".
- **Inventory text.** Inventory text from Zabbix is untrusted. See `internal/inventory` (strict parsers with fuzz tests).

### Audit log

Why: after an incident, you must be able to prove what happened. The audit log is a record of all important actions. Nobody must be able to change it in secret.

The audit log in SQLite (the database) is append-only (triggers enforce it) and hash-chained. "Hash-chained" means each row holds a hash (a fingerprint) of the row before it. If someone changes an old row, the chain breaks. PatchSight verifies the chain at startup. If the check fails, task starting is disabled.

The triggers do not stop someone who can write the database file. That person can drop the triggers.

There are two modes:

| Mode | Setting | What it means |
| --- | --- | --- |
| **Unkeyed** | No `audit_key_file` (the default). | The chain is plain SHA-256. A writer can edit a row, recompute every later hash with the public algorithm and still pass the check. PatchSight detects only edits that do not recompute the chain. At every start, PatchSight logs a warning and shows a banner in the UI. |
| **Keyed** | `audit_key_file` with at least 32 random bytes (see `config.example.toml`). | Every new row's hash is HMAC-SHA256 (Go standard library) over the previous hash and the row. HMAC needs a secret key. Without the key, a writer cannot rewrite a keyed row. The first keyed row links to the older rows. So the writer cannot rewrite any row before it either. Existing rows keep verifying. |

How to switch on the key:

1. Create the key file with at least 32 random bytes.
2. Set `audit_key_file` in `config.toml`.
3. If the database is fresh (no audit rows yet), do nothing more. Its first row is already keyed.
4. If the database already has unkeyed rows, PatchSight does **not** key it automatically. With `audit_key_file` set, its chain fails the check. PatchSight can write no audit row until you start it once with `-adopt-audit-key`.
5. That start verifies the old chain. A chain that does not verify is not anchored. It then appends one `system` / `audit_key_enabled` row. Later starts do not need the flag.

This row is the only place where unkeyed rows may turn into keyed ones. All of these fail the check:

- a keyed row after an unkeyed tail, without that row;
- a configured key with no keyed row in a non-empty chain;
- a key that is removed or replaced;
- a chain whose keyed rows were rewritten as unkeyed.

Removal of the key also stops PatchSight from starting, because PatchSight could write no audit row.

A failed check has these effects:

- Task starting is disabled.
- The UI shows a banner.
- The status API sets `health.audit_ok` to `false` (see [ZABBIX-KEYS.md](ZABBIX-KEYS.md)).
- An `-adopt-audit-key` start that fails counts as failed too.

Other rules:

- There is no re-keying. Keep the key as safe as the database backups.
- Still not detected, keyed or not: the removal of the newest rows, and the replacement of the whole file. The old rows are protected only from the moment the key is anchored.
- To cover this gap, send a copy of the log to Graylog (a log server) separately. This is a known gap and is not implemented yet. It is not a step that you must do now.
- The key protects against a database writer. It does not protect against someone who also reads the key file or the process memory.

## For developers

You do not need this part to run PatchSight.

### Vendored frontend asset

The file `internal/web/static/pico.classless.min.css` is Pico CSS v2.0.6 (MIT license), in the classless build. Pico CSS is a small style sheet. "Classless" means it styles plain HTML tags. The source is https://cdn.jsdelivr.net/npm/@picocss/pico@2.0.6/css/pico.classless.min.css

    sha256 c7a78913a0d63bed2ac20bf82573778d7637fc62331d2955a07d2371db0b1c44

`internal/web/static/style.css` holds a few small additions. PatchSight uses no CDN at runtime. (A CDN is a network of servers that deliver files.)

### Layout

These are folders of the source code. You do not need them to run the tool.

    cmd/patchsight     main, wiring
    internal/config     TOML config
    internal/secret     Secret type (redacting)
    internal/inventory  strict parsers + fuzz tests
    internal/zabbix     read-only JSON-RPC client
    internal/collector  Zabbix -> parsers -> store
    internal/vuln       SBOM builder, trivy runner, scan loop
    internal/semaphore  allowlisted task starter
    internal/notify     Rocket.Chat + Matrix + email notifications (link only)
    internal/proposalnotify  AI summary + notification loop for fix proposals
    internal/rollout    kill switch + rate limit around semaphore
    internal/store      SQLite, migrations, audit chain
    internal/web        HTTP UI, route table, CSRF, templates
