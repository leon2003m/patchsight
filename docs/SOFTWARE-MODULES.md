# Software modules

A software module is a program that PatchSight finds on a host by itself. The program is outside the package manager.
It has a product identity and a version of its own. PatchSight needs no manual entry for it.

## What is a module

There are five kinds of module today:

| Source | What is read | Identity | Version |
|---|---|---|---|
| `golang-main` | The build info of a compiled Go program (needs `PW_LANG_BINARIES=1`, see `docs/ZABBIX-KEYS.md`) | Go module path of the program | Release version, linker flag `-X ...version`, or a pseudo version from the VCS revision |
| `composer-root` | The file `vendor/composer/installed.php` of a PHP application | Composer package name | Version of the root package |
| `gem-wrapper` | A RubyGems wrapper script (for example `/usr/local/bin/wayback_machine_downloader`) and the gemspec of the gem | Gem name | Version of the installed gem (the highest one, or the pinned one) |
| `version-file` | A version file or header of a known program: GLPI Agent, GLPI, a local Apache build, WebDAV CGI; or a `VERSION` file next to an executable of the same name as its directory | Probe id (`glpi-agent`, `glpi`, `apache-httpd`, `webdavcgi`, `file-<name>`) | The dotted version in the file |
| `git-checkout` | A git checkout with a GitHub origin (`patchsight.git.checkouts`) | `owner/name` of the origin repository | The tag at HEAD, else the date of the HEAD commit |

The libraries and dependencies of a program are not modules. A Go program that was built with 40 dependencies is one module
and 40 plain packages.

All data comes from the Zabbix items `patchsight.lang` and `patchsight.git.checkouts`. PatchSight never connects to a host. The scanner only reads files.

## Data model

A module is a row of the table `lang_packages` with `role = 'app'`. All other rows have `role = ''`.

| Column | Meaning |
|---|---|
| `host`, `ecosystem`, `name`, `version`, `path`, `count` | As for every language package. `path` is the program (Go) or the metadata file (PHP). |
| `role` | `app` for a module, empty for a dependency or library |
| `cpe_vendor`, `cpe_product` | The NVD product of a Go module or a probe. Empty when none is known, or when the version is not a release. |

The purl, the evidence text and the coverage are computed when the page is built. They are not stored. The role is a column and not a new table because
the module must also be an ordinary package. The vulnerability scan then matches it like the dependencies (purl
`pkg:golang/<module path>@<version>`), and the package pages, history and fix lists need no change.

## CPE names

PatchSight does not guess a product from a name. The file `internal/knownmod/known_modules.toml` maps a Go module path
to an NVD CPE vendor and product. Every entry was checked against the NVD CPE dictionary. A module that has no product in the
dictionary is left out. Today the list has `github.com/AdguardTeam/AdGuardHome`, `github.com/openbao/openbao` and
`github.com/hashicorp/vault`. The modules `github.com/mikefarah/yq`, `go.etcd.io/bbolt` and
`github.com/ngoduykhanh/wireguard-ui` have no NVD product, so they are not in the list.

A major version suffix (`/v2`) and the case of the path are ignored in the lookup.

Ruby gems and Perl distributions are plain library rows (`gem`, `cpan`). A gem with an executable has a second row with the role
`app`. Its path is the wrapper script. The probes are rows of the ecosystem `probe` with the role `app`. Their path is the install
directory, so the directory is explained in "Unknown software" (see below). The row types and their rules are in
`docs/ZABBIX-KEYS.md` ("Ruby gems, Perl distributions and version-file probes").

## Probes and their CPE names

The file `internal/knownmod/known_probes.toml` maps a probe id to a product name, the file that is read, and an NVD CPE vendor and
product. Every vendor and product was checked against the NVD CPE dictionary on 2026-12-20:

| Probe id | Product | NVD product |
|---|---|---|
| `glpi-agent` | GLPI Agent | `glpi-project:glpi_agent` |
| `glpi` | GLPI | `glpi-project:glpi` |
| `apache-httpd` | Apache HTTP Server (local build) | `apache:http_server` |
| `webdavcgi` | WebDAV CGI | none: the dictionary has no product, so it is "detected, not covered" |

A probe row that has an NVD product is mirrored as an asset (see "Matching"). A generic `file-` row has no product.

## Matching

1. The vulnerability scan (Trivy) gets the module as the component `pkg:golang/<module>@<version>`. A pseudo version
   or `unknown` is not sent: it names no release. Findings carry the path of the program.
2. A module with a CPE is mirrored as an asset of the kind `swmodule`: one asset for each tenant, CPE and version, with the id
   `swmod:<tenant>/a:<vendor>:<product>@<version without v>`. The NVD matcher of external assets, confirmed software and firmware
   matches it. The runner updates the mirror every round. When the program is gone, the asset and its findings are removed.
3. The page of a module lists the findings of both ways. They all say that they come from the binary at its path.

## Coverage

A Go module is **covered** only when all of these are true:

- its module path is in the list of known modules,
- its version is a release (not a pseudo version, not `unknown`),
- the NVD data of its CPE was fetched at least once.

Otherwise it is **detected, not covered**, and the reason is shown. "No finding" never means "clean" for such a module.
The Trivy findings of the module are still shown, but they do not make it covered: PatchSight cannot know
whether an advisory database has an entry for the identity.

A **probe** module follows the same three conditions: its id has an NVD product in `known_probes.toml`, its version is a dotted
number, and the NVD data of its CPE was fetched.

A **gem** program is covered when its version is known and the host has a successful vulnerability scan of the last 24 hours: Trivy matches `pkg:gem/<name>@<version>` against the Ruby
advisories. A gem whose wrapper names the gem but has no gemspec has the version `unknown` and is not covered.

**Perl distributions** (`cpan`) are never covered. Trivy has no Perl advisory source, so PatchSight sends no `cpan` row to it.
They are listed in the Software tab as "not scanned". Together they count as one not covered item for the host. A `cpan` row never means
"clean".

A PHP application keeps its existing rule (a confirmed advisory repository, see `docs/REFERENCE.md`).

A host with no current language list (state unknown) has no modules in the list. It is counted as "unknown", not as "none".

Open CVEs of covered modules and confirmed software count in the fleet numbers. The host list and the host page show
them as a separate part ("in detected programs"). `/vulns` names their number in a note. The status API adds them to
`findings` and shows the part in `program_findings` (see `docs/ZABBIX-KEYS.md`). The overview charts and the sort order
of the host list do not include them.

The host list counts modules that are not covered in its "applications not covered" number. The Perl distributions of a host add one.

On the Software tab of a host, a row without a finding is clean only when its source is current: a vulnerability scan of
the last 24 hours for packages and dependencies, fresh and matched NVD data for a confirmed program, and for a PHP
application the coverage of that installed version. A CVE that a valid asset review silences counts in neither table.

## Git checkouts

A git checkout is a module when its origin is a GitHub repository (`github.com/<owner>/<repo>`, as `https`, `ssh` or `git` URL) and it
has a tag (`git describe --tags`) or a commit date. No confirmation is needed. Example: `/opt/mailcow-dockerized` with the origin
`github.com/mailcow/mailcow-dockerized` and the tag `2026-11b` is the module `mailcow/mailcow-dockerized`, version `2026-11b`, purl
`pkg:github/mailcow/mailcow-dockerized@2026-11b`.

- The version is the tag. When HEAD is commits after the tag (`describe` ends in `-<n>-g<hash>`), the version is still the tag, and the
  evidence says how many commits follow. Without a tag, the version is the date of the HEAD commit. A checkout without an origin
  on GitHub, or without tag and commit date, is no module. It stays in the list of git checkouts (main software).
- The data model has no new table: the table `git_checkouts` has the columns `commit_date` and `module_repo` (migration
  `0193`). `module_repo` is set when PatchSight stores the list.
- **Privacy.** PatchSight names a repository to `api.github.com` only when `[advisories] enabled` is on and the origin is
  `https://github.com/<owner>/<repo>` (optional `.git`) without a user name or password. Other origins (`ssh`, `git@host:path`,
  `git`, another server, a token in the URL) are never sent; such a module is not covered, unless the same repository is
  also fetched for another reason. A private repository that is cloned with a plain `https` URL and a credential helper looks
  the same as a public one: its name is sent. The repository of an old agent (four columns) is never sent: update the agent
  scripts to get coverage for such a module.
- **Age.** A checkout list that is older than 7 days covers nothing and explains no path. The module stays in the list as
  "detected, not covered". With `[mainsoftware] git_checkouts = false` no checkout is a module.
- **Gaps.** A git module that is not covered counts in the "applications not covered" number of its host.
- **Coverage** comes only from the GitHub security advisories of the origin repository (`internal/advisory`). The repository is the
  identity, so no mapping is confirmed. The advisory fetch loop adds the repositories of the git modules to its list; the source must be on
  (`[advisories] enabled`). A git module is covered when all of these are true: HEAD is exactly at the tag, the advisories of the
  repository were fetched lately, the language inventory of the host is current, and no advisory is left in review. A version
  scheme that the range check cannot compare (a month tag such as `2026-11b`) leaves every advisory in review, so such a module is
  **detected, not covered** and the page says why. A checkout after a tag, or without a tag, is never covered: no range can be
  compared with it.
- Matched advisories are findings of the ecosystem `github-repo` with the repository as package name, like the findings of a PHP
  application. The page of the module lists them.
- The root folder of the checkout is explained by the module, so it is not "Unknown software".

## Own projects in private repositories

With `[project_repos]` (off by default, [CONFIG.md](CONFIG.md)) a project from a private Forgejo or Gitea repository is a module
of the source "private repository". The lock files give its dependencies (ecosystem, name, version). The vulnerability scan of the
host gets them together with the language packages of the host, so the findings are normal language findings of the host. The
package path is `<project path>/<lock file>`. The module counts the findings of its dependencies.

Only repositories that `[project_repos]` names for a host are read. It is covered when the version that runs is known,
the lock files were read completely in the last 26 hours and the last successful scan of the host included them. In all other cases
it is "detected, not covered" with the reason, and it counts in the "applications not covered" number of the host.

## Classes of known paths

Some paths outside the package manager are not third-party software: a script that an admin wrote, a Compose project, a data folder.
The agent classifies a path by file properties (see `docs/ZABBIX-KEYS.md`, `patchsight.unmanaged.files`, "Classes"):
`own-script`, `compose-stack` and `data-dir`. PatchSight stores the class in the column `class` of the table `unmanaged` (migration
`0193`; empty = unknown).

- A classified file stays in the data. It is **not** counted as unknown software: not in the host count, not in the list "Found outside
  the package manager", not in the filter "Unknown software" of the Software tab.
- The page "Unknown software" has a second list, "Recognised, not counted as unknown". It shows the class, the number of hosts and the hosts
  (at most 200 rows). The Software tab of a host has the origin chip "Own scripts, Compose, data" with the class as text.
- A class is not a statement that the content is safe, and it is not a vulnerability finding. The containers of a Compose project
  are scanned by the Docker items. A path that the agent cannot look at has no class and stays unknown.

## Root discovery

The agent finds more paths when the root job `pw-discover-scan.service` runs: programs in `/root` and the home folders, programs
that systemd units start (`ExecStart=` and the other `Exec` lines) and programs that cron jobs start. The result goes through
the same item `patchsight.unmanaged.files`. See `docs/ZABBIX-KEYS.md`. A program that is found there and has a version
(for example a Go binary below `/opt`) becomes a module as above.

## Unknown software

A path in the lists of unmanaged files and programs is **explained** by a module only when the path **is** the module: the program or
wrapper script of the module, the install folder of a version-file probe, the root folder of a PHP application, or the root
folder of a git checkout. A module somewhere below a folder does not explain the folder, because the folder can hold other
software. Example: the program `/opt/AdGuardHome/AdGuardHome` leaves the list of programs, but the folder `/opt/AdGuardHome`
stays in the list of files. An explained path is not shown on the page "Unknown software", not in the Software tab of the host
with the filter "Unknown software", and not in the unknown count of the host. The module shows it with its own coverage. A
host without a current language list explains nothing.

## Pages

- `/modules`: all modules of the hosts you can see, with product, version, host, path, source, coverage and open CVEs. The list is
  not paged, and the browser sorts the headers.
- `/module?host=<host>&path=<path>`: one module with its facts, evidence, coverage reason and findings.
- The Software tab of a host has the section "Software modules" (`#modules`).

## What a rollout changes on a host

The agent script `pw-lang-scan.sh` must be new, and `PW_LANG_BINARIES=1` must be set. After the next nightly run, a Go program
in `/opt` shows as a module. Example: `/opt/AdGuardHome/AdGuardHome` on a host shows as "AdGuard Home", with the version from the
linker flag of the build, the source "Go program" and the coverage "Covered" once the NVD data of `adguard:adguardhome` was
fetched.
