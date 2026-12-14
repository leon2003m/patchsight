# Playbook check: can this fix be rolled out through Semaphore?

This page explains how PatchSight tells you which ready-made update script can fix a problem. It also explains how
to set the feature up. Read it if you run Semaphore or if you write update scripts for PatchSight.

Words in this page have short meanings:

| Word | Meaning |
|---|---|
| [Semaphore](GLOSSARY.md#semaphore) | A web tool that runs Ansible playbooks on servers. An admin starts a job there. |
| [playbook](GLOSSARY.md#playbook) | An Ansible file (`.yml`) that lists the steps to change a server, for example "install all updates". |
| template | A saved job in Semaphore. It says which playbook to run. A template has a numeric ID. |
| roll out | Run a fix on a server. |
| [proposal](GLOSSARY.md#proposal) | A fix plan that PatchSight makes for one host that has findings with a fixed version. |
| [finding](GLOSSARY.md#finding) | One security hole (CVE) that PatchSight found on one host. |
| fix kind | The type of a fix. See the table in "Fix kinds". |
| catalog | The list of templates that you write in the TOML config file. |
| check | A test that PatchSight runs to see if a catalog template exists in Semaphore and runs the right playbook. |

Status: built (2026-11-11). See "As built" for what differs from the design.

## What PatchSight does and does not do

Why: PatchSight must never get the power to run unknown code on your servers.

- PatchSight is in V1 (version 1, "analysis only"). It starts nothing.
- For every fix, PatchSight says one of two things. Either a reviewed playbook in the Semaphore project fits, and
  PatchSight names it. Or PatchSight says plainly that no playbook fits.
- The admin then starts the template in Semaphore.
- Only existing, reviewed playbooks run. They pull their files from trusted sources. This was the first idea of the
  project.
- PatchSight never writes or edits a playbook.

## Fix kinds

Why: PatchSight matches a problem to a playbook by the kind of fix. Each playbook says which kind it does.

| Fix kind | What the playbook does |
|---|---|
| `os_update` | Installs operating system updates. |
| `stack_update` | Updates an application stack, for example pulls new container images and restarts them. |
| `disable_service` | Stops a service. This is a mitigation, because no fixed version exists. |
| `ip_limit` | Limits which IP addresses can reach a service. This is a mitigation. |
| `reboot` | Restarts the host. |
| `package_remove` | Removes a package. |

## Config

Why: PatchSight must know which Semaphore template does which kind of fix.

Put these lines in the TOML config file. See [CONFIG.md](CONFIG.md) for the file location. Each
`[semaphore.templates.<name>]` entry gets three fields:

```toml
[semaphore.templates.os_update]
fixes                 = "os_update"         # os_update | stack_update | disable_service | ip_limit | reboot | package_remove
semaphore_template_id = 12                  # the template's id in the Semaphore project
playbook              = "system-update.yml" # the playbook path the template must run
# alias, hmac_secret_file, allowed_vars: only needed when semaphore.enabled = true
```

- Analysis-only mode means `semaphore.enabled = false`. In this mode, a template entry is a catalog entry. `alias` and
  `hmac_secret_file` are not required and are not read.
- `allowed_vars` is still a valid key. It lists the variables that PatchSight may send to a template. It is needed only
  with `semaphore.enabled = true`. Allowed values are `target_host`, `image_tag` and `stack`. See `config.example.toml`.
- `status_token_file` is the file with a Semaphore token for a user with the role "guest". A guest can only read. You can
  set it in analysis-only mode.
  - If it is set, the check runs.
  - If it is not set, every verdict is "not checked".

## The check

Why: a template can be deleted or changed in Semaphore. PatchSight must not name a template that no longer fits.

1. Every 10 minutes, and once at start, PatchSight reads the template list of the Semaphore project. It uses the guest
   token. The request is `GET /api/project/{project_id}/templates`. `project_id` is the number of your Semaphore
   project. It is set in the config.
2. PatchSight does not trust the answer, because a wrong answer could make it name a wrong template.
   - It limits the size of the body.
   - It decodes only the needed fields: `id`, `name` and `playbook`.
   - It validates them before it shows them.
3. For each configured template, the result is one of these:

| Verdict | Meaning |
|---|---|
| **ok** | The ID exists in the project and runs the configured playbook. |
| **missing** | The ID does not exist in the project. |
| **playbook mismatch** | The template runs a different playbook. PatchSight shows the real path and does not suggest the template. |
| **not checked** | There is no token, Semaphore is not reachable, or the answer is bad. PatchSight shows the time of the last success and the error. |

4. PatchSight holds the results in memory. It lists them in the diagnostics, a debug view of internal state.
5. The global [status API](GLOSSARY.md#status-api) carries `health.playbook_check` with the fields `checked_at`, `ok`
   and `problems`. The tenant endpoint does not carry it, because the template config is install-wide. It is the same
   for all tenants.

### Without Semaphore: the check reads the Git repository

Why: Semaphore can run in a management network that PatchSight cannot reach. PatchSight must not start jobs there,
and it does not need to.

If `[semaphore]` has no url, project id and status token, and `[playbook_repo] enabled = true`, the check reads the
playbook files of the Git repository instead of the template list. PatchSight only reads. It does not connect to Semaphore.

- Catalog entries do not need `semaphore_template_id` in this mode. They need `fixes` and `playbook`.
- Once a minute (the check uses only memory), each entry gets one result:

| Verdict | Meaning |
|---|---|
| **ok** | The playbook file of the entry is in the repository directory (`[playbook_repo] dir`). |
| **missing** | The repository was read, and the playbook file is not in it. |
| **not checked** | The repository was not read yet, or the last read failed. PatchSight shows the reason. It never shows "ok" in this case. |

- The proposal page says "in the Git repository" and "PatchSight does not start it". There is no link to Semaphore.
- If neither Semaphore nor the repository is configured, every entry is "not checked" with the reason "no status token configured and no playbook repository configured". The page never shows an empty list that looks like "nothing needed".
- If a status token and a Semaphore url are set, the Semaphore check is used, as before.

## Matching a fix to a playbook

Why: the right playbook depends on whether a fixed version of the software exists.

- **Proposal.** A proposal exists when a fixed version exists. The proposal has a kind. Today it is always `os_update`.
  PatchSight selects the templates with the same `fixes` value. "Fits" means that the check says ok.
- **Finding without a fixed version.** PatchSight offers mitigations. A mitigation reduces the risk without a fix:
  disable the service, or limit exposure by IP address. It offers every template with `fixes = disable_service`
  or `fixes = ip_limit`. One of the two is enough. If there are none, PatchSight says: "No mitigation playbook in the
  Semaphore project. A playbook must be written, reviewed and merged into the playbook repo first." The playbook repo is
  the Git repository that holds the playbooks. To merge means to add a reviewed change to the main branch of that
  repository.
- **Not checked.** PatchSight shows "not checked". It never shows it as fitting.
- A later feature may add a workaround that the AI drafts as a merge request in Git. The design document calls it
  "section 8a, option 3". It is not built.

## Where it shows

- **Proposal page.** One line, for example: "Roll out via Semaphore template `os_update` (#12, playbook
  `system-update.yml`), checked 4 min ago". The line has a link to `{url}/project/{project_id}/templates/{id}`.
  `{url}` is the Semaphore address from the config. PatchSight builds the link only from the config and numeric IDs.
  The other lines are:
  - "No fitting playbook: roll out by hand";
  - "Configured template is missing in Semaphore";
  - "Not checked since ...".
- **The no-fix table** on the proposal page lists findings that have no fixed version. It gets the same line for the
  mitigation options.
- **Chat message.** The chat programs are Rocket.Chat and Matrix. The message goes to global and tenant targets. It has
  one extra line: either "Semaphore: template os_update fits" or "Semaphore: no fitting playbook".

## Not in scope

- There is no execute button. The approve path for `semaphore.enabled = true` stays as it is.
- The configured catalog does not read the playbook repo. The optional "Repo recommendations" below do read it, read
  only. Semaphore's template is the source of truth for what would run.
- A forge check (does the file exist on the `main` branch of the Git server?) can come later.
- PatchSight does not check if the host is in the Semaphore inventory. The inventory is the list of hosts that Semaphore
  may change. The playbook asserts this itself, before it touches the host.

## Repo recommendations (optional, `[playbook_repo] enabled = true`)

Why: the catalog above only knows templates that somebody wrote into the config. This feature finds more playbooks by
itself.

With `[playbook_repo]` on, PatchSight reads the playbook repository. This is a Forgejo or Gitea repository (Git
servers). PatchSight reads it only. It suggests up to three playbooks for every kind of problem it shows. Each
suggestion has a short description.

- Admins can add their own playbooks, also for custom applications, for example "update nextcloud". PatchSight suggests
  them without a config change.
- V1 stays analysis only. PatchSight never starts, writes or edits a playbook.
- The suggestions come in addition to the catalog.

Put this in the TOML config file:

```toml
[playbook_repo]
enabled    = true
api_url    = "https://git.example.org"     # Forgejo/Gitea base URL; https (http only with allow_http, lab)
repo       = "org/playbooks"               # owner/name
branch     = "main"                        # default main
dir        = "playbooks"                   # default playbooks; only *.yml and *.yaml in it, not recursive
# token_file = "secrets/playbook_read_token"  # optional read token, sent as "Authorization: token ..."
refresh    = "1h"                          # 5m..24h
```

### How a playbook says what it is for

Why: PatchSight needs a label on each playbook. A human reviews the label together with the playbook.

Add one comment line in the first 30 lines of the playbook. This is the preferred way.

```yaml
# patchsight: fixes=stack_update; apps=nextcloud,collabora; description=Pull and restart the nextcloud compose stack
```

The word "compose" means Docker Compose, a tool that starts several containers together. `nextcloud` and `collabora`
are names of applications.

PatchSight was called PatchWarden before. Playbooks that were written before the rename may start with the old header
`# patchwarden: ...`. PatchSight still accepts it. It is a legacy name. Remove it after you move to the new name. A
playbook must not carry both headers.

The header has three keys:

| Key | Rule |
|---|---|
| `fixes` | Required. A comma separated list of fix kinds: `os_update`, `stack_update`, `disable_service`, `ip_limit`, `reboot`, `package_remove`. |
| `apps` | Optional. At most 20 short names of applications, packages or container images. Use lower case and the characters `a-z 0-9 . _ + -`. A `stack_update` playbook without `apps` is a generic fallback. PatchSight ranks it after application-specific ones. |
| `description` | Optional. At most 200 printable characters, to the end of the line. It may contain `;`. PatchSight shows it as escaped text, never as markup. |

A header that is present but wrong makes the playbook "header invalid". A header is wrong if it has an unknown key, an
unknown fix kind, a bad app name, a value that is too long, or a key given twice. The reason is listed in the
diagnostics. PatchSight does not suggest that playbook.

### AI fallback (only with `[llm] enabled = true`)

Why: some playbooks have no header. A local AI can describe them, but PatchSight must not trust the AI.

A playbook without a header is described by the local AI. "llm" means large language model, the kind of AI that reads
text. The playbook text is untrusted, because anyone who can commit to the repository wrote it. PatchSight protects
itself in these ways:

- It sends the text as JSON-escaped data. The text sits between BEGIN and END lines that carry a random nonce (a
  one-time random string). This stops the text from acting as an instruction.
- The model must answer with a strict JSON schema.
- PatchSight validates every field again, against the same lists, characters and limits as a header.
- It drops anything invalid. It drops a description that has a link. It does not use a playbook that has no valid fix
  kind.

Other facts:

- PatchSight always shows the result as "AI suggestion, not reviewed".
- PatchSight ranks it below every match that comes from a header.
- Cost is bounded. At most 20 new or changed playbooks are described per refresh.
- PatchSight caches results in memory by the blob sha of the file (the Git hash of its content). It neither fetches nor
  describes an unchanged file again.
- With `[llm]` off, playbooks without a header are not used.

### Reading and refreshing

Why: PatchSight must read the repository without leaking its token and without slowing down page loads.

- `GET {api_url}/api/v1/repos/{owner}/{repo}/contents/{dir}?ref={branch}` lists the directory. Then PatchSight fetches
  each new or changed file with the `raw` endpoint.
- Limits: 500 files, 256 KiB per file, 4 MiB for the listing.
- PatchSight does not follow redirects. So the token never leaves the configured host.
- Errors carry no URL and no token. HTTP 401 or 403 means that the repository needs a read token. Set `token_file`.
- Reading runs in the background, at start and every `refresh`. A page load never does network I/O.
- A failed refresh keeps the last good list. PatchSight says why under the suggestions.
- PatchSight reads the Semaphore template list in the same refresh. It uses the same status token as the catalog.
  It joins the templates to the playbooks by playbook path. This also works when the template names the path relative to
  the playbook directory. A relative path does not start at the root of the file system.

### Matching

Why: each problem on a host needs a fix kind. This table shows which one.

PatchSight shows up to three playbooks per problem. The order is:

1. Catalog entries that fit come first. PatchSight does not list the same playbook twice.
2. Matches from a header.
3. AI suggestions.
4. For `stack_update` with an application: application-specific before generic. Ties go by file name.

| Problem on the host | Fix kind |
|---|---|
| fixable critical OS vulnerabilities, a proposal | `os_update` |
| fixed kernel installed, reboot pending | `reboot` |
| orphaned packages (no archive carries the installed version) | `package_remove` |
| findings without a fix | `disable_service`, `ip_limit` |
| findings in a detected application, a Python, npm or composer package, or a container image | `stack_update` where `apps` contains the short name, else the generic ones |

Example for the last row: the image `registry.example.org/x/nextcloud:29` has the short name `nextcloud`. The match
ignores case. (npm and composer are package managers for JavaScript and PHP.)

### Update coverage from the same repository

The update coverage check can read its inventory files from this repository too. Set `[update_coverage] git_inventories`
and, if the update playbook uses a limit, `git_limit`. It needs no Semaphore and no new token. See
[CONFIG.md](CONFIG.md#update_coverage-does-the-update-job-reach-each-host).

### Where it shows

- **Host page.** The "Overview" has a "Suggested playbooks" section with one sortable table. The columns are: problem, playbook, source
  badge, description and Semaphore line. The source badge is "header (reviewed)" or "AI suggestion, not reviewed". Only
  problems of findings that the viewer can see appear (tenant scope). The playbook list itself is install-wide.
- **Proposal page.** "Playbooks from the repository" under the existing playbook line. The no-fix table gets it too.
- **The Semaphore line** has three forms:
  - "Semaphore template <name> (#id)" with a link. The link uses the configured URL and numeric IDs only.
  - "no Semaphore template yet", when PatchSight read the list and no template runs the playbook.
  - "template not checked", when the list is not available.

  PatchSight never claims a template without having read it.
- With the feature off, none of this appears.

### Diagnostics

With diagnostics on, one `diag.playbook_repo` record has these counts: `files`, `with_header`, `invalid_header`,
`ai_described`, `no_description`, `errors`, `ai_on`, `truncated`, `templates_known`, `last_ok` and `error`. One
`diag.playbook_repo_problem` record exists per invalid header or unreadable file, at most 40. PatchSight also logs a
refresh as one line with the same counts. The status API has no field for this.

### Not done

- Template changes in Semaphore show up after the next refresh (up to `refresh`), not at once.
- PatchSight reads only one directory level. It ignores subdirectories.

## For developers: as built

- **Code:** `internal/playbook` (catalog, checker, matching, page view), `semaphore.Client.ListTemplates`
  (`internal/semaphore/templates.go`), and the wiring in `cmd/patchsight/main.go`. There is no migration and no new
  table.
- **Config:** `fixes`, `semaphore_template_id` and `playbook` are optional per template, but you set all three or none.
  - A template without them is not in the catalog. So existing configs load unchanged.
  - `alias` and `hmac_secret_file` are required (and read) only with `semaphore.enabled = true`.
  - In analysis-only mode, an entry without an alias is not given to the task starter at all.
  - `playbook` must be a relative path. Allowed characters are letters, digits and `. _ - /`. The maximum length is 200.
    `..` and `//` are not allowed. The reason: the path must stay inside the playbook directory.
- **Untrusted answer:**
  - PatchSight reads the body with a 1 MiB limit.
  - It decodes only `id`, `name` and `playbook`.
  - It does not follow redirects.
  - It drops entries with `id <= 0`.
  - A name or playbook outside the strict character set marks that template as unreadable. PatchSight clears its values.
  - Only a template that the catalog points at matters. If that one is unreadable, the whole check is "not checked", with
    a fixed reason text.
  - An odd name on an unrelated template in the project does not break the check. An example is a name with umlauts
    (letters such as ä, ö and ü).
- **Verdicts and state:** results are held in memory and are thread safe. `checked_at` is the last success.
  - A failed check turns every verdict into "not checked" and keeps the time of the last success. So PatchSight never
    shows a stale "fits".
  - Before the first check, everything is "not checked".
  - PatchSight logs verdict changes and the first failure once.
- **Matching:** a proposal uses its template kind (`os_update`). A finding without a fixed version uses
  `playbook.MitigationFixes`: `disable_service` and `ip_limit`. A template with either value is a candidate
  (`Checker.Advise` takes a list of kinds). Only an ok result fits. With several candidates, the page lists the ok
  ones. If none is ok, it shows why (missing, other playbook with the real path) or "not checked".
- **Page:** the line shows on the proposal page also with `semaphore.enabled = true`. It sits under the approve form.
  The form and the approve path are untouched. The no-fix table gets the mitigation line, or "No mitigation playbook in
  the Semaphore project. A playbook must be written, reviewed and merged into the playbook repo first." Without any
  matching template, the proposal says "No fitting playbook: roll out by hand".
- **Chat:** one line on the "proposal opened" message only. It goes to global and tenant targets, in Rocket.Chat and
  Matrix, through the same code path. The three lines are:
  - `Semaphore: template <name> fits`;
  - `Semaphore: no fitting playbook`;
  - `Semaphore: playbook not checked`. This one goes beyond the design. PatchSight uses it when the state is unknown. It
    is never worded as a fit.
- **Status API:** the global endpoint always has `health.playbook_check` = `{checked_at, ok, problems}`. With no
  catalog it is `{null, true, 0}`. The golden fixture `internal/statusapi/testdata/status_global.golden.json` was
  updated for this field on purpose. A golden fixture is a stored expected output that a test compares. The tenant
  endpoint has no such field (tested). The Zabbix template has no item for it yet. No owner or date is set for that
  item.
- **Diagnostics:** `diag.playbook` records (one per template) are in the snapshot when diagnostics are on.
- **Not done:** the forge check (file exists on `main`), the per-host inventory check, and any execute button.
