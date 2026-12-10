# Contributing to PatchSight

This page says how to build PatchSight, test it and send a change. It is for developers who want to change the code.
It assumes that you know a little Go and git. If a word is new to you, see the [glossary](docs/GLOSSARY.md).

## Where to send changes

Use the GitHub repository of PatchSight (the same repository that holds this file):

- Open an **issue** (a written bug report or proposal) in the Issues tab.
- Open a **pull request** (a request to merge your branch) in the Pull requests tab.

## Build and test

You need these tools:

| Tool | Why | How to check |
|---|---|---|
| Go 1.27 (the version in `go.mod`) | PatchSight is written in Go. | `go version` |
| `make` | It runs the build commands. | `make --version` |

You need no C compiler. PatchSight builds with `CGO_ENABLED=0` (no C code).
The dependencies are vendored. This means that a copy of them is in the folder `vendor/`.
You do not need network access to build.

| Command | Effect |
|---|---|
| `make build` | Builds `bin/patchsight`, a static binary. |
| `make test` | Runs `go test -race ./...`. |
| `make check` | Runs vet + test + lint + sec. This is the gate: every change must pass it. |
| `make vendor-check` | Runs `go mod verify` and `go mod vendor`. Fails when `vendor/` is not the same as `go.mod` and `go.sum` make it. Needs network access or a filled module cache. The CI runs it before `make check`. |
| `make fuzz-short` | Runs every fuzz target for 10 seconds. Set `FUZZTIME=30s` to change the time. |

A fuzz target feeds random input to a parser to find crashes.

What `make check` does:

1. `go vet` finds common mistakes in the code.
2. The tests run with the race detector. The race detector finds unsafe use of shared data.
3. `staticcheck` is a code linter (a style and bug checker). `make check` skips it with a hint if it is not installed.
4. The security scans `gosec` (finds unsafe code patterns) and `govulncheck` (finds known holes in your dependencies) run.
   `make check` fails if they are missing. This is because `make check` runs `make sec`.
5. `make dupl` runs the clone gate. It uses `dupl` to find copy-paste in product Go code (files that are not `_test.go`, under `cmd/` and `internal/`, but not the test-only helpers in `internal/testsupport/`).
   A clone is a run of 50 or more tokens that appears again with the same shape. A new clone group fails the gate.
   Merge the copies into one helper. The known groups are in `ci/dupl.baseline`. The baseline does not hold line numbers, so an unrelated edit does not change it.
   If you have to keep a clone, run `sh scripts/dupl-check.sh --update` and explain the reason in the commit message.

Install the scan tools (`gosec`, `govulncheck`, `deadcode`, `dupl`) with `make sec-tools`. This command needs network access, because it downloads them with `go install`.

If your system temp directory is small or read-only, point Go at another folder. Make the folder first:

    mkdir -p $HOME/.cache/tmp
    env TMPDIR=$HOME/.cache/tmp GOTMPDIR=$HOME/.cache/tmp make check

`TMPDIR` and `GOTMPDIR` are the variables that name the temp folder. `$HOME` is your home folder.

### Update a dependency

A dependency is code from another project that PatchSight uses. Updating one is a manual, reviewed step.
Include the vendor diff in your pull request. The vendor diff is the change in the folder `vendor/`.
`git diff vendor/` shows it, and `git add vendor` includes it.

    go get -u ./... && go mod tidy && go mod vendor && make check

Do not edit files in `vendor/` by hand. The CI runs `make vendor-check` and fails on such a change.

Do not add dependencies without a good reason. The project prefers the Go standard library (the code that comes with
Go) and a few vendored modules. Use no Node.js. Use no CDN at runtime. A CDN is a public server that delivers files to the browser.
Runtime means: while PatchSight runs.

## Local lab

The folder `lab/` holds a Docker-based test environment (Zabbix, targets, Keycloak, oauth2-proxy).
See [docs/QUICKSTART.md](docs/QUICKSTART.md). It is opt-in (you start it yourself). It is not part of `make check`.

## Send a change

1. Open an issue first for anything bigger than a small fix, so that we can agree on the approach.
   A small fix is, for example, a typo or a one-line bug fix.
2. Make a branch from `main`. A branch is your own line of changes. Keep the change focused.
3. Write tests for new behaviour. Parsers of untrusted data need fuzz tests.
4. Run `make check`. It must pass.
5. Open a pull request. Say what changed and why.

### Rules that are easy to break

- All data about a host comes from Zabbix. PatchSight does not scan hosts and does not manage hosts.
  To get new data from a host, add an item to the Zabbix template (an agent item or a `UserParameter`).
  Do not add network probes or other collectors in PatchSight that connect to hosts. Changes on hosts
  (updates, fixes) go through Ansible, not through PatchSight.
- Every web route is declared in `internal/web/routes.go` with a role (a route is a web address that PatchSight serves,
  and a role is `viewer` or `admin`). A test fails if a route has no role. Run it with `make test`.
- Every table in the UI must be sortable.
- Charts must be readable without colour. Do not use red/green palettes.
- Unknown config keys are an error. A new config key needs four things:
  1. an entry in `config.example.toml`,
  2. validation in `internal/config` (a check that rejects bad values),
  3. a test,
  4. a row in `docs/CONFIG.md`.
- Anything new that uses the network is off by default. It needs an explicit URL or allowlist in the config.
  An allowlist is a list of the only allowed addresses.
- Secrets are files. Never read them from the environment. Never log them.
- Prefer a false alarm over a missed vulnerability. A finding is one CVE on one package on one host.
  Do not hide findings silently.

## Commit style

- Make small commits. One logical change in each.
- Write a short subject in the imperative mood. Imperative means a command, for example "park" and not "parked".
  The subject has at most about 72 characters. Example: `vuln: park findings without a fix`.
  A prefix with the package or area helps. Add a body (more lines below the subject) when the reason is not obvious.
- Do not mix formatting changes with behaviour changes.
- A sign-off is not required. A sign-off (DCO) is a line in the commit message that says you wrote the code.

## Issues and secrets

- Never post secrets, tokens, passwords, internal host names or real inventory data in an issue, a pull request or a
  log excerpt (a few lines copied from a log). Replace them with placeholders (redact them) first.
- Do not report security problems in public. See [SECURITY.md](SECURITY.md).
- For bugs, include this information:
  - the version (the image tag or the git commit that you run),
  - how you run PatchSight,
  - the relevant config sections, without secrets,
  - the log lines.

## License

PatchSight uses the GNU Affero General Public License v3.0 only (`AGPL-3.0-only`, see `LICENSE`).
By sending a contribution you agree that it uses the same license. You must have the right to do so.
Do not submit code that you copied from a source with an incompatible license (a license that does not allow
this one).

The AGPL also applies to modified versions that you run as a network service.
You must offer the source of your modified version to its users.
Vendored modules keep their own licenses.
