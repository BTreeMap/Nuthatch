#!/usr/bin/env bash
# smoke-test.sh <image>: starts it as README does, invites, takes backup, restores it.
set -euo pipefail
cd "$(dirname "$0")/.."
docker tag "$1" ghcr.io/btreemap/nuthatch:latest
work=$(mktemp -d)
cp docker-compose.yml "$work"
cd "$work"
cat >.env <<EOF
NUTHATCH_ORIGIN=https://vault.example.org
NUTHATCH_SERVER_SECRET=$(openssl rand -hex 32)
EOF
trap 'docker compose logs nuthatch; docker compose down --volumes; rm -r "$work"' EXIT
answers() { curl -fsS --compressed --retry 30 --retry-all-errors --retry-delay 1 "http://127.0.0.1:8080$1"; }
# Docker Hub fails now and then.
for _ in 1 2 3; do docker compose pull --quiet postgres && break; sleep 5; done
docker compose up --detach
answers /api/config
answers / | grep '<script'
docker compose exec -T nuthatch /nuthatch invite joe@example.org | grep https://vault.example.org
docker compose exec -T postgres pg_dump -U nuthatch -Fc nuthatch >nuthatch.dump
docker compose stop nuthatch
docker compose exec -T postgres pg_restore -U nuthatch -d nuthatch --clean --if-exists <nuthatch.dump
docker compose start nuthatch
answers /api/config
