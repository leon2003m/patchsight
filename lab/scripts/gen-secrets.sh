#!/bin/bash
# Creates lab/.secrets/ (gitignored): SSH keypair for the targets and lab.env
# with random passwords. Idempotent: never overwrites existing files.
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
mkdir -p .secrets
[ -f .secrets/lab_ed25519 ] || ssh-keygen -q -t ed25519 -N '' -C 'patchsight-lab' -f .secrets/lab_ed25519
chmod 644 .secrets/lab_ed25519.pub     # bind-mounted into the targets
if [ ! -f .secrets/lab.env ]; then
  {
    echo "PG_PASSWORD=$(openssl rand -hex 16)"
    echo "ZBX_ADMIN_PASSWORD=$(openssl rand -hex 16)"
    echo "SEMAPHORE_ADMIN_PASSWORD=$(openssl rand -hex 16)"
    echo "SEMAPHORE_ACCESS_KEY_ENCRYPTION=$(openssl rand -base64 32)"
    echo "SEMAPHORE_COOKIE_HASH=$(openssl rand -base64 32)"
    echo "SEMAPHORE_COOKIE_ENCRYPTION=$(openssl rand -base64 32)"
  } > .secrets/lab.env
fi
# added later: only the opt-in Matrix test server (notify-integration.sh) uses it
grep -q '^MATRIX_REG_TOKEN=' .secrets/lab.env || echo "MATRIX_REG_TOKEN=$(openssl rand -hex 16)" >> .secrets/lab.env
# added later: only the opt-in Rocket.Chat test server (notify-rocketchat.sh) uses it
grep -q '^ROCKETCHAT_ADMIN_PASSWORD=' .secrets/lab.env || echo "ROCKETCHAT_ADMIN_PASSWORD=$(openssl rand -hex 16)" >> .secrets/lab.env

# Lab registry with htpasswd auth + TLS (scripts/verify-registry-auth.sh). Throwaway lab CA, server cert
# for registry-auth, pull account. Each piece is created only if missing (nothing existing is regenerated).
mkdir -p .secrets/lab-ca .secrets/registry-auth
if [ ! -f .secrets/lab-ca/ca.crt ] || [ ! -f .secrets/lab-ca/ca.key ]; then
  openssl req -x509 -newkey rsa:3072 -sha256 -days 825 -nodes -subj '/CN=patchsight lab CA (throwaway)' \
    -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' \
    -keyout .secrets/lab-ca/ca.key -out .secrets/lab-ca/ca.crt 2>/dev/null
  rm -f .secrets/registry-auth/server.crt .secrets/registry-auth/server.key   # signed by the old CA
fi
if [ ! -f .secrets/registry-auth/server.crt ] || [ ! -f .secrets/registry-auth/server.key ]; then
  openssl req -newkey rsa:3072 -nodes -subj '/CN=registry-auth' -keyout .secrets/registry-auth/server.key \
    -out .secrets/registry-auth/server.csr 2>/dev/null
  printf 'subjectAltName=DNS:registry-auth,DNS:localhost,IP:127.0.0.1\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n' > .secrets/registry-auth/ext.cnf
  openssl x509 -req -in .secrets/registry-auth/server.csr -CA .secrets/lab-ca/ca.crt -CAkey .secrets/lab-ca/ca.key \
    -CAcreateserial -sha256 -days 825 -extfile .secrets/registry-auth/ext.cnf -out .secrets/registry-auth/server.crt 2>/dev/null
  rm -f .secrets/registry-auth/server.csr .secrets/registry-auth/ext.cnf .secrets/lab-ca/ca.srl
fi
[ -f .secrets/registry-pull.password ] || openssl rand -hex 16 > .secrets/registry-pull.password
if [ ! -f .secrets/registry-auth/htpasswd ]; then       # bcrypt (the only scheme the registry accepts); password via stdin
  docker run --rm -i httpd:2.4.66-alpine htpasswd -niB pwpull < .secrets/registry-pull.password > .secrets/registry-auth/htpasswd
fi
chmod 644 .secrets/registry-auth/* .secrets/lab-ca/ca.crt   # read by the registry container (root) and bind-mounted
chmod 600 .secrets/lab-ca/ca.key
