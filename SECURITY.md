# Security policy

This page tells you how to report a security problem in PatchSight in private. It also describes how PatchSight
protects itself. It is for security researchers, and for admins who run PatchSight. If a word is new to you, see the
[glossary](docs/GLOSSARY.md).

## Reporting a vulnerability

A vulnerability is a weakness that an attacker can use. Report it in private, so that nobody can attack users before
there is a fix. Do not open a public issue.

Use GitHub private vulnerability reporting on this repository. Follow these steps:

1. Open the repository on GitHub.
2. Open the **Security** tab.
3. Choose **Advisories**.
4. Choose **Report a vulnerability**.

This creates a private security advisory that only the maintainers can read.

Include this information:

- the version or commit (a numbered state of the code) that you tested,
- how you run PatchSight: the compose stack, the reverse proxy and the config sections that are on,
- the steps to reproduce the problem, and what you expected to happen,
- the impact as you see it.

Do not include real secrets, tokens, host names or inventory data. Replace them with placeholders (redact them).

You can expect an answer within a few days.
We agree on a fix and a disclosure date with you. The disclosure date is the day when the problem becomes public.
We publish fixes as a new release with a GitHub security advisory.
We credit reporters unless they ask us not to.

## Supported versions

Only the latest minor release gets security fixes. A minor release changes the middle number of the version.
For example, 1.0.x gets fixes until 1.1.0 is out.
Older minor releases get no patches. Upgrade first (see [docs/INSTALL.md](docs/INSTALL.md), section 10).
Report the problem again if it remains after the upgrade.

## Scope

In scope:

- the PatchSight code in this repository and the image built from it,
- the files in `deploy/` and `docs/` when they lead to an insecure setup if you follow them as written,
- the Zabbix agent scripts in `lab/agent/`. These scripts run on monitored hosts. They are in scope,
  although they are in the `lab/` folder.

Out of scope:

- vulnerabilities in third-party software that PatchSight only shows or integrates with. These are
  Zabbix, Trivy, oauth2-proxy, Traefik, Keycloak, Semaphore, Rocket.Chat and Matrix servers.
  Report them to the projects that make them. Use the security contact on the web site of each project.
- findings that need a setup that the documentation tells you not to use.
  Two examples: you expose the application listener (the network port of PatchSight) directly, or you run
  without the reverse proxy.
- the rest of the lab in `lab/`, except `lab/agent/`. The lab is a local test environment with throwaway secrets.
  It is not for production.
- denial of service (making a service unavailable) by a user who already has the admin role.

## Security model in short

PatchSight handles untrusted data: inventory text from Zabbix, advisory feeds (lists of security notes) and optional
AI output. It is built so that a bad input cannot run code or change your hosts.

- **No built-in login.**
  - PatchSight contains no authentication code. It trusts only the identity headers `X-Forwarded-Email`,
    `X-Forwarded-User` and `X-Forwarded-Groups`.
  - oauth2-proxy (or another proxy that you trust fully) must set these headers in front of it.
  - Anyone who can reach the application listener directly can claim any identity.
  - The recommended setup uses a unix socket (a connection through a file) that only oauth2-proxy can reach.
  - PatchSight refuses a TCP bind (a network port) for the UI and the MCP listener, unless you set `allow_tcp_listen = true`.
    Loopback (`127.0.0.1`) is no protection: every local user can connect to it and set the headers.
    A TCP address that is not loopback also needs `allow_nonloopback = true`.
- **Roles from groups.**
  - Members of the viewer group can read.
  - Members of the admin group can also change assessments.
  - A request with no identity header gets status 401 (not logged in).
  - A user in no matching group gets status 403 (not allowed).
  - A POST request (a request that changes data) needs the admin role, a matching Origin or Referer header and a
    CSRF token. CSRF is an attack in which another web site makes your browser send a change request. The token blocks it.
- **Status API behind Basic Auth.**
  - `status_listen` serves only `GET /api/v1/status` for Zabbix.
  - It has no authentication of its own.
  - Your reverse proxy must enforce HTTP Basic Auth (a user name and password with every request).
    The proxy must be the only client.
  - The optional MCP listener works the same way. It checks no token itself. It must sit behind an oauth2-proxy
    that accepts only bearer tokens (tokens in a request header). MCP is a protocol for AI agents.
- **Analysis only by default.**
  - With `[semaphore] enabled = false` (the default), there is no approve route.
  - PatchSight starts no task and reads no Semaphore secret.
  - PatchSight holds no SSH keys and runs no commands.
  - It never writes to Zabbix.
- **Offline scanning.**
  - Trivy runs with `--skip-db-update --offline-scan` against a local database.
  - A separate job refreshes the database.
  - A scan passes its settings as an argument list (argv) and never through a shell.
  - A scan uses a private temporary folder, a cleared environment, a timeout and capped output.
  - Trivy's offline mode is a promise by Trivy. It is not network isolation.
    Use an egress allowlist for the container as the real barrier.
    An egress allowlist is a firewall rule that lets the container reach only a short list of outside addresses.
- **Secrets are files.**
  - The config holds only the paths of files that contain secrets.
  - PatchSight never reads secrets from the environment. It never logs them.
  - PatchSight does not check file permissions. You must set the file mode to `0600` or `0640`
    (the owner can read and write, and with `0640` the group can read) and set a tight owner (root, or one user).
- **Outbound requests are limited.**
  - Zabbix and Semaphore URLs must be https. PatchSight does not follow redirects.
  - PatchSight contacts feeds and registries only when you configure them.
  - The chat bot reads links only from an allowlist.
- **Audit log.**
  - It is an append-only log in SQLite. Each entry holds a hash (a fingerprint) of the entry before it
    (a hash chain). PatchSight checks the chain at start.
  - Set `audit_key_file` to make it an HMAC chain. An HMAC uses a secret key. A person who can write to the database
    but has no key cannot recompute the chain.
  - [docs/RUNBOOK.md](docs/RUNBOOK.md) says what the log detects and what it does not.
- **Optional AI.**
  - The local AI only adds display text.
  - It can never approve a task or lower the urgency of a finding by itself.
  - PatchSight checks its output and treats it as untrusted.

## Known limits

These limits are known and not fixed in the current release. They are not vulnerabilities in the sense of this policy, but you must know them when you plan a setup.

- **One set of registry credentials for all tenants.**
  - The image scanner pulls every image with the same registry credentials (`[images]` in `config.toml`). The credentials are not per tenant.
  - A host of tenant A can report the exact private image reference of tenant B (`registry/project/repo@sha256:...`). If the scanner credentials can read that project, the scanner pulls and scans the image, and the host of tenant A then sees the findings of that image.
  - The host must know the full private reference with the digest. It cannot list or browse the images of other tenants. A host never sees the results of a digest through the reference of another host ([docs/REFERENCE.md](docs/REFERENCE.md), "Scan references of an image").
  - What to do: give the scanner credentials read access only to the registry projects that all tenants may see. Or run one PatchSight instance per tenant when tenants keep private images in one registry.

## When in doubt, raise the alarm

PatchSight prefers a false alarm to a missed vulnerability.

- If PatchSight cannot be sure that a finding is harmless, it keeps the finding in the open counts.
- It never lowers a finding on unclear data. Examples are an unknown digest, an unparseable image reference or an unknown boot state.
- Only clear evidence lowers a finding, for example a person's assessment or a trusted maintainer statement.
- The rule stops where it becomes absurd: a rule that raises an alarm for every package is not useful.

## Rollout design

A rollout means: start a fix on your hosts. In the default install PatchSight does no rollout.
It does a rollout only if you turn on the experimental setting `[semaphore] enabled = true`.
This section describes how PatchSight limits the damage in that case.

PatchSight is built so that a fully compromised PatchSight cannot run arbitrary code on your servers.
It is not the key to your hosts.

- **Credentials stay elsewhere.**
  - SSH keys and become passwords (the passwords for admin rights on a host) live only in the key store of Semaphore.
  - Playbooks live in a reviewed git repository. A playbook is an Ansible script for one fix.
  - PatchSight holds only these secrets:
    - one HMAC secret per Semaphore integration. Each integration is bound to one template and to declared extract
      values. PatchSight can therefore start exactly that template with exactly those variables.
    - a read-only (guest) Semaphore token,
    - a read-only Zabbix token,
    - a pull-only registry account, if you use one.
- **Parameters are references, not commands.**
  - PatchSight passes only selection values: a host from the inventory, a stack from an allowlist, or an image tag.
  - It never passes commands, paths, URLs or package sources.
  - The playbooks check every value again and refuse anything else.
- **A Semaphore Task Runner token is not a restricted credential.**
  - The test used Semaphore 2.19. `POST /project/N/tasks` accepts any `environment` keys as extra vars
    (extra variables for Ansible). One example is `ansible_ssh_common_args` with a `ProxyCommand`.
    A `ProxyCommand` runs code inside the Semaphore container, and that container holds all SSH keys.
  - The same call honours a different `playbook`.
  - Survey variables do not filter.
  - PatchSight therefore never holds a Task Runner token.
  - Use integrations plus a guest token. Bind the Semaphore project to the repository that holds the reviewed playbooks.
  - Run `lab/scripts/probe-integrations.py` again after every Semaphore update. It tests whether this behaviour changed.
    Run it from the top folder of the repository. The admin of Semaphore owns this check.
- **Limits.**
  - Validate extra vars in PatchSight and again in the playbook.
  - Deploy images by digest only. A digest is a fingerprint of one exact image.
  - Cap the number of tasks per hour and the number of hosts per rollout. Use a canary first.
    A canary is a small first test group.
  - Keep a kill switch. This is a file flag that stops all rollouts. Its path is `kill_switch_path`
    (`/data/KILL` in the container, see [docs/INSTALL.md](docs/INSTALL.md), section 6.2).
    An admin can create it without the UI.
- **Application hardening.**
  - Every route declares its role in one central route table.
    A test fails if a route has no role, or if a route that writes is reachable without `admin`.
  - PatchSight parses all external input into fixed types with length and character limits, and tests the parsers with fuzz tests.
  - Output goes through `html/template`. The UI uses a strict CSP, vendored assets and no CDNs.
  - Secrets come from files. PatchSight never logs them.
- **Operations.**
  - Use a static binary and a `FROM scratch` image (an image with only the program).
    Run it as a non-root user with a read-only root file system, `cap_drop: ALL` (no Linux capabilities) and `no-new-privileges`.
  - Use an egress allowlist. Allow the Zabbix API, the Semaphore API, your registry, your LLM, the chat targets and
    the release sources through a proxy.
  - Run PatchSight on its own VM (virtual machine) or network segment. Give it no access to `docker.sock`.
    `docker.sock` is the Docker control socket. Whoever can use it controls all containers on the host.
  - Encrypt database backups and test the restores.
  - Rotate tokens (replace them with new ones) at least once a year and after any suspicion.
  - On Docker hosts, install the Docker socket proxy with `playbooks/agent-install.yml`. The proxy is the maintained
    container `wollomatic/socket-proxy`, pinned by tag and digest. PatchSight runs no own daemon on the host.
    - It listens only on the unix socket `/run/patchsight-docker/docker.sock` (mode 0660, owner `pw-docker-proxy`,
      group `zabbix`). It has no TCP port and no network.
    - It allows only `GET /containers/json` and `GET /images/json`. It refuses all other paths with 403 (for example
      container inspect, archive, export, image inspect, `/version`, `/info`). It refuses all other methods with 405
      (for example create, exec, delete). So it never gives container environment variables, mounts or files.
    - The container runs as an unprivileged user with a read-only root file system, no Linux capabilities,
      `no-new-privileges`, a memory limit and a read-only mount of `docker.sock`.
    - Residual risk: the proxy does not filter the list output. `GET /containers/json` contains the container
      command, the labels and the mounts. Every member of the `zabbix` group can read this output. The agent script
      `pw-docker-containers.sh` keeps only the fields that PatchSight needs (name, image, image ID, state, the
      compose labels and the RepoDigests). It never sends the command, the environment, the other labels or the
      mounts to Zabbix. Do not put secrets in container commands or labels.
    - Residual risk: the proxy container itself can open `docker.sock`. A defect in the proxy can give it full
      control of Docker. The pin by digest and the hardening above limit this risk. Update the pin when a new
      version of the proxy fixes a security defect.
    - Rootful Podman hosts (`pw_podman_proxy=true`, off by default) run the same proxy with the same two calls.
      The proxy process is in the group of the Podman socket (`root`), and SELinux separation is off for this one
      container. The residual risks are the same as for Docker (see [INSTALL.md](docs/INSTALL.md), "Podman hosts").
    - The agent scripts still read `/etc/patchsight/docker-host` (`tcp://` or `unix://` only) when the proxy socket is
      missing. They warn on stderr. Treat that path as insecure and remove it.
    The UserParameter scripts must be read-only. Distribute them with your configuration management tool
    (for example Ansible), and review them in git.
- **Incident procedure.** An incident is a suspected compromise. Do these steps in this order:
  1. Set the kill switch. Create the file `/data/KILL` in the data volume. Example: `docker run --rm -v <project>_pw-data:/data busybox:1.38.0 touch /data/KILL`. `<project>` is the compose project name.
  2. Delete the Semaphore integrations and create them again.
  3. Revoke the guest token and the Zabbix token.
  4. Compare the audit log with any off-host copy.
  5. Review the latest Semaphore tasks.
  6. Rebuild PatchSight from a trusted image with new tokens.

  Tell the owner of the PatchSight install (your security contact) after step 1.

More detail: the "Security notes" section of [docs/RUNBOOK.md](docs/RUNBOOK.md) and
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
