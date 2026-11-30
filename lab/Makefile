# PatchSight local lab. All services bind to 127.0.0.1. See README.md.
COMPOSE := docker compose -f compose.yaml --env-file .secrets/lab.env
.DEFAULT_GOAL := help
.PHONY: help init up down reset clean status verify logs verify-notify verify-notify-e2e verify-notify-tenants upgrade-e2e

help:
	@echo "make -C lab up|down|reset|status|verify|logs|clean"
	@echo "opt-in chat checks (start Matrix / Rocket.Chat, not part of verify): verify-notify, verify-notify-e2e"

init:
	@scripts/gen-secrets.sh

up: init
	$(COMPOSE) build
	$(COMPOSE) up -d --wait --wait-timeout 600 postgres zabbix-server zabbix-web aptrepo registry registry-auth semaphore
	scripts/push-demo-images.sh
	$(COMPOSE) up -d --wait --wait-timeout 600
	python3 scripts/bootstrap.py
	@echo; echo "lab is up: Zabbix http://127.0.0.1:18180  Semaphore http://127.0.0.1:18130  (credentials in lab/.secrets/)"

down:
	$(COMPOSE) down --remove-orphans

# destroys all volumes (Zabbix DB, Semaphore, registry) and tokens, then recreates
reset: init
	-$(COMPOSE) down -v --remove-orphans
	rm -f .secrets/*.token .secrets/semaphore-hmac-* .secrets/semaphore-alias-* .secrets/semaphore-project.id
	$(MAKE) up

status:
	$(COMPOSE) ps

verify:
	scripts/verify.sh

# opt-in (not part of `verify`): internal/notify against the real Matrix homeserver and the real Rocket.Chat
verify-notify:
	scripts/notify-integration.sh
	scripts/notify-rocketchat.sh

# opt-in: throwaway app -> real proposal -> message in both real chat servers (needs make -C lab/auth up once for the image)
verify-notify-e2e:
	scripts/verify-notify-e2e.sh

# opt-in: tenant variant (two tenants with their own rooms + the global ones); needs `make -C lab/auth tenants` once
verify-notify-tenants:
	scripts/verify-notify-tenants.sh

# update + backup + rollback + schema guard with real binaries (old build vs HEAD), see README
upgrade-e2e:
	./upgrade-e2e.sh

logs:
	$(COMPOSE) logs -f --tail=50

# remove everything including generated secrets and built images
clean:
	-$(COMPOSE) down -v --remove-orphans --rmi local
	rm -rf .secrets
