GO ?= go
BIN := bin/patchsight
FUZZTIME ?= 10s

.PHONY: build test vet lint sec sec-tools vendor-check deadcode dupl export-check config-keys zabbix70 zabbix70-check init-test agent-shell-test fuzz-short check public-export

build:
	CGO_ENABLED=0 $(GO) build -mod=vendor -trimpath -o $(BIN) ./cmd/patchsight

# RACE is the race detector flag. Local default: on. The race detector needs cgo, and the race
# build is many times slower. The GitHub job runs with CGO_ENABLED=0 and sets RACE= (empty), so it
# tests without the race detector. Run `make test` locally to get race testing.
RACE ?= -race

test:
	$(GO) test $(RACE) -timeout 180m ./...

vet: fmt-check
	$(GO) vet ./...

# fmt-check fails when a Go file is not formatted by the toolchain's own gofmt.
fmt-check:
	@out=$$("$$($(GO) env GOROOT)/bin/gofmt" -l cmd internal); \
	if test -n "$$out"; then echo "not gofmt-formatted:"; echo "$$out"; exit 1; fi

lint:
	@if test -x $(GOBIN_DIR)/staticcheck; then $(GOBIN_DIR)/staticcheck ./...; \
	elif command -v staticcheck >/dev/null 2>&1; then staticcheck ./...; \
	else echo "staticcheck not installed: make sec-tools"; fi

GOBIN_DIR    := $(shell $(GO) env GOPATH)/bin
GOSEC        := $(GOBIN_DIR)/gosec
GOVULNCHECK  := $(GOBIN_DIR)/govulncheck
GOSEC_VER    := v2.30.0
GOVULN_VER   := v1.9.0
DEADCODE_VER := v0.53.0
DUPL_VER     := v1.1.0
STATICCHECK_VER := v0.8.2

# Blocking: a missing tool fails the target (install with `make sec-tools`).
sec:
	@test -x $(GOSEC) || { echo "gosec missing: make sec-tools"; exit 1; }
	@test -x $(GOVULNCHECK) || { echo "govulncheck missing: make sec-tools"; exit 1; }
	$(GOSEC) -quiet -exclude-dir=vendor -exclude-dir=lab -exclude-dir=.claude -exclude-dir=.review-ladder ./...
	$(GOVULNCHECK) ./...

# GOFLAGS is empty here: `go install pkg@version` fails with -mod=vendor, which the CI job sets.
sec-tools:
	GOFLAGS= go install github.com/securego/gosec/v2/cmd/gosec@$(GOSEC_VER)
	GOFLAGS= go install golang.org/x/vuln/cmd/govulncheck@$(GOVULN_VER)
	GOFLAGS= go install golang.org/x/tools/cmd/deadcode@$(DEADCODE_VER)
	GOFLAGS= go install github.com/mibk/dupl@$(DUPL_VER)
	GOFLAGS= go install honnef.co/go/tools/cmd/staticcheck@$(STATICCHECK_VER)

# vendor/ must be exactly what `go mod vendor` makes from go.mod and go.sum. -mod=vendor compares only
# vendor/modules.txt, so a changed file in vendor/ would build without a warning. Needs the module
# download (network or module cache), so the CI runs it and `make check` does not.
vendor-check:
	GOFLAGS= $(GO) mod verify
	GOFLAGS= $(GO) mod vendor
	@out=$$(git status --porcelain --untracked-files=all -- vendor go.mod go.sum); \
	  if [ -n "$$out" ]; then echo "vendor/ does not match go.mod and go.sum (run go mod vendor):" >&2; echo "$$out" >&2; exit 1; fi

# Blocking: functions unreachable from cmd/... must match ci/deadcode.baseline; a new one fails.
deadcode:
	DEADCODE=$(GOBIN_DIR)/deadcode sh scripts/deadcode-check.sh

# Blocking: clones in product Go (non-test, cmd/ and internal/) must match ci/dupl.baseline; a new one fails.
dupl:
	DUPL=$(GOBIN_DIR)/dupl sh scripts/dupl-check.sh

fuzz-short:
	@set -e; for pkg in $$($(GO) list ./...); do \
	  for f in $$($(GO) test -list 'Fuzz.*' $$pkg | grep '^Fuzz' || true); do \
	    echo "== $$pkg $$f"; $(GO) test $$pkg -run '^$$' -fuzz "^$$f$$" -fuzztime $(FUZZTIME); \
	  done; \
	done

check: vet test lint sec deadcode dupl export-check config-keys zabbix70-check init-test agent-shell-test

# lab/zabbix/7.0 holds the Zabbix 7.0 exports. They are generated from the 8.0 files in lab/zabbix.
zabbix70:
	PW_UPDATE_ZBX70=1 $(GO) test -count=1 ./internal/zabbixsetup -run TestShippedTemplates70

# internal/agentbundle/expected.go holds the fingerprint of lab/agent. The test fails when the file is old.
agentbundle:
	PW_UPDATE_AGENTBUNDLE=1 $(GO) test -count=1 ./internal/agentbundle -run TestExpectedMatchesLab

zabbix70-check:
	$(GO) test -count=1 ./internal/zabbixsetup -run TestShippedTemplates70

# Self-test of deploy/init.sh (URL normalisation, profiles, permissions, CA wiring). Fake curl and docker, no network.
init-test:
	sh deploy/test-init.sh

# Agent script tests that need only a shell and awk (lab/scripts).
agent-shell-test:
	bash lab/scripts/test-pw-apt-upgradable.sh
	bash lab/scripts/test-pw-update-rows.sh

# Every config key and PW_* name in the templates and the runbook must exist (deploy/check-config-keys.py).
config-keys:
	python3 -I deploy/check-config-keys.py

# Proof checks for the export and the default binary. The check script is internal: the public tree skips it.
export-check:
	@if [ -f scripts/export-check.sh ]; then sh scripts/export-check.sh; else echo "export-check: skipped (internal check)"; fi

# Blocking CI gate for lab/playbooks (yamllint, ansible-lint production, syntax-check, policy
# script + self-tests, gitleaks). Image build needs network; the checks run with --network none and
# the repo mounted read-only. Needs docker (or CONTAINER=podman).
CONTAINER ?= docker
PLAYBOOK_CI_IMAGE ?= patchsight-playbook-lint:local

.PHONY: playbook-ci
playbook-ci:
	$(CONTAINER) build -q -t $(PLAYBOOK_CI_IMAGE) ci/playbook-lint
	$(CONTAINER) run --rm --network none --read-only --tmpfs /tmp --cap-drop ALL --user $(shell id -u):$(shell id -g) \
	  --security-opt no-new-privileges -v "$(CURDIR):/repo:ro" $(PLAYBOOK_CI_IMAGE)

# Distro integration test for playbooks/ (NOT part of check): runs os-update.yml, reboot.yml and
# package-remove.yml against official distro containers (pinned tags) with the docker connection
# plugin from a pinned ansible runner. Needs docker, network and the docker socket; heavy.
# The socket is root on the host: manual target only, never on a shared CI runner.
# Run one distro: make playbook-distro-test DISTROS="debian-trixie alpine-324". See docs/PLAYBOOKS.md.
DISTROS ?=
.PHONY: playbook-distro-test
playbook-distro-test:
	CONTAINER=$(CONTAINER) sh ci/playbook-distro/run.sh $(DISTROS)

# Public source tree without internal notes: make public-export DIR=/path/to/empty/dir
# (git archive of HEAD, minus .public-exclude, then a leak and dangling-link scan).
public-export:
	@test -n "$(DIR)" || { echo "usage: make public-export DIR=/path/to/empty/dir"; exit 2; }
	sh scripts/public-export.sh "$(DIR)"

# Scale benchmark (not part of check): builds synthetic fleets of 60k/300k/1.5M findings
# (cached in SCALE_DIR) and times the web pages and write paths. See docs/SCALE.md.
SCALE      ?= 60k 300k 1500k
SCALE_DIR  ?= $(or $(XDG_CACHE_HOME),$(HOME)/.cache)/patchsight-scale
SCALE_RUNS ?= 7

.PHONY: scalebench
scalebench:
	@mkdir -p $(SCALE_DIR)
	$(GO) build -mod=vendor -o $(SCALE_DIR)/pw-scalegen ./cmd/pw-scalegen
	@set -e; for s in $(SCALE); do \
	  test -f $(SCALE_DIR)/$$s.db.snap.json || { rm -f $(SCALE_DIR)/$$s.db*; echo "== building $$s"; $(SCALE_DIR)/pw-scalegen -scale $$s -db $(SCALE_DIR)/$$s.db; }; \
	  echo "== benchmarking $$s"; \
	  PW_SCALE_DB=$(SCALE_DIR)/$$s.db PW_SCALE_RUNS=$(SCALE_RUNS) PW_SCALE_OUT=$(SCALE_DIR)/result-$$s.md \
	    $(GO) test -mod=vendor -tags scalebench -count=1 -timeout 60m -run TestScaleBench ./internal/web; \
	  cat $(SCALE_DIR)/result-$$s.md; \
	done
