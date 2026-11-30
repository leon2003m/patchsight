# PatchSight auth + app layer (Keycloak, oauth2-proxy, PatchSight). Needs `make -C lab up` first.
COMPOSE := docker compose -f compose.yaml --env-file .secrets/auth.env
.DEFAULT_GOAL := help
.PHONY: help init up down reset e2e logs status tenants tenants-on tenants-off assess-notify mcp-e2e tenants-assets-e2e

help:
	@echo "make -C lab/auth init|up|down|reset|e2e|status|logs|tenants|tenants-on|tenants-off|assess-notify|mcp-e2e|tenants-assets-e2e"

init:
	python3 -I scripts/init.py

up: init
	$(COMPOSE) build patchsight
	$(COMPOSE) up -d --wait --wait-timeout 300 keycloak oauth2-proxy patchsight traefik status-bridge
	@echo; echo "up: app http://127.0.0.1:18100  status API (basic auth) http://127.0.0.1:18105/api/v1/status  keycloak http://keycloak.localhost:18110  (credentials in lab/auth/.secrets/)"

down:
	$(COMPOSE) down --remove-orphans

# destroys the Keycloak, DB and secret state of pwauth only (never touches pwlab), then recreates it
reset:
	-test -f .secrets/auth.env && $(COMPOSE) down -v --remove-orphans
	rm -rf .secrets
	$(MAKE) up

status:
	$(COMPOSE) ps

logs:
	$(COMPOSE) logs -f --tail=50

e2e:
	python3 -I e2e.py

# multi-tenancy lab: converge the test groups/users in the RUNNING Keycloak and the Zabbix tenant host groups (idempotent)
tenants: init
	python3 -I scripts/tenants.py
	python3 -I ../scripts/bootstrap.py tenants

# run the app with the [[tenant]] blocks (patchsight.toml + patchsight-tenants.toml); only recreates the patchsight container
tenants-on:
	cat patchsight.toml patchsight-tenants.toml > .secrets/patchsight-with-tenants.toml
	PW_CONFIG=./.secrets/patchsight-with-tenants.toml $(COMPOSE) up -d --force-recreate --no-deps patchsight

tenants-off:
	$(COMPOSE) up -d --force-recreate --no-deps patchsight

# opt-in: assessment chat confirmations in the real Rocket.Chat and Matrix rooms (docs/ASSESSMENT.md). Recreates only the
# patchsight container with a generated notify config and restores the tenants-on config at the end (also on failure)
assess-notify:
	scripts/assess-notify.sh

# opt-in: the MCP agent API (docs/MCP.md) through a bearer-only oauth2-proxy with real Keycloak client-credentials tokens.
# Converges the MCP clients in the running Keycloak, recreates only the patchsight container with the [mcp] overlay, starts the
# opt-in oauth2-proxy-mcp, and restores the tenants-on config and removes the MCP proxy at the end (also on failure)
mcp-e2e:
	scripts/mcp-e2e.sh

# opt-in: multi-tenancy + external assets (docs/TENANTS.md, docs/EXTERNAL-ASSETS.md step 7) with fixture NVD/KEV feeds
# (feedfix/) and the real Rocket.Chat/Matrix. Recreates only the patchsight container (+ a throwaway feedfix) with a
# generated config and restores the tenants-on config at the end (also on failure). ~6 minutes, exits 1 on a leak or failure.
tenants-assets-e2e:
	scripts/tenants-assets.sh
