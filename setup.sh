#!/bin/sh
set -eu

root=$(cd "$(dirname "$0")" && pwd)
cd "$root"

random_path() {
  prefix=$1
  body=$(head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 16)
  printf '/%s%s\n' "$prefix" "$body"
}

if [ ! -f .env ]; then
  umask 077
  master=$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')
  token=$(head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 40)
  provision=$(head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 40)
  admin=$(random_path "console")
  cat > .env <<EOF
NYAMI_MASTER_KEY=$master
NYAMI_ADMIN_TOKEN=$token
NYAMI_PROVISION_SECRET=$provision
NYAMI_ENROLL_PATH=/v1/enroll
NYAMI_ADMIN_PATH=$admin
NYAMI_DOMAIN=${NYAMI_DOMAIN:-localhost}
EOF
  chmod 600 .env
  echo "wrote .env with fresh keys; back it up, losing the master key invalidates every endpoint"
else
  echo ".env already exists; leaving it alone"
fi

master=$(sed -n 's/^NYAMI_MASTER_KEY=//p' .env)
token=$(sed -n 's/^NYAMI_ADMIN_TOKEN=//p' .env)
provision=$(sed -n 's/^NYAMI_PROVISION_SECRET=//p' .env)
admin=$(sed -n 's/^NYAMI_ADMIN_PATH=//p' .env)
domain=$(sed -n 's/^NYAMI_DOMAIN=//p' .env)
domain=${domain:-localhost}

case "$master" in
  ""|*[!0-9a-fA-F]*) echo "NYAMI_MASTER_KEY must be 64 hex characters in .env" >&2; exit 1 ;;
esac
[ "${#master}" -eq 64 ] || { echo "NYAMI_MASTER_KEY is ${#master} characters; it must be 64 hex characters" >&2; exit 1; }
[ "${#token}" -ge 16 ] || { echo "NYAMI_ADMIN_TOKEN must be at least 16 characters in .env" >&2; exit 1; }
[ "${#provision}" -ge 32 ] || { echo "NYAMI_PROVISION_SECRET must be at least 32 characters in .env" >&2; exit 1; }
[ "${#admin}" -ge 9 ] || { echo "NYAMI_ADMIN_PATH is missing or too short in .env" >&2; exit 1; }

if [ "$domain" = "localhost" ]; then
  echo "NYAMI_DOMAIN is localhost: Caddy issues a local certificate only."
  echo "Set NYAMI_DOMAIN to your real hostname in .env before pointing clients at it."
fi

echo "admin path    $admin"
echo "console token $token"
echo "provision secret $provision"

profile="${1:-}"
case "$profile" in
  node|php) ;;
  "")
    echo "usage: setup.sh [node|php]" >&2
    echo "configuration written; pass a backend name to start it" >&2
    exit 0
    ;;
  *)
    echo "unknown backend '$profile'; expected node or php" >&2
    exit 1
    ;;
esac

if ! command -v docker >/dev/null 2>&1; then
  echo "docker is not on PATH; install Docker Engine and the compose plugin, then run setup.sh $profile again" >&2
  exit 1
fi

docker compose --profile "$profile" up -d --build
docker compose --profile "$profile" ps
echo "console: https://$domain$admin/"
if [ "$domain" = "localhost" ]; then
  echo "console (local): https://localhost$admin/"
fi
