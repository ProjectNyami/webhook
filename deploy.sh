#!/bin/sh
set -eu

root=$(cd "$(dirname "$0")" && pwd)
cd "$root"

domain="${1:-}"
if [ -z "$domain" ]; then
  printf 'Domain clients will report to (for example reports.example.com): '
  read -r domain
fi

case "$domain" in
  ""|*" "*|*"/"*)
    echo "domain must be a bare hostname with no scheme, path or spaces; got '$domain'" >&2
    exit 1
    ;;
  localhost|127.0.0.1)
    echo "set a real public hostname whose DNS points at this VPS; '$domain' cannot get a public certificate" >&2
    exit 1
    ;;
esac

if [ ! -f .env ]; then
  umask 077
  master=$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')
  token=$(head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 40)
  provision=$(head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 40)
  admin=$(head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 20)
  cat > .env <<EOF
NYAMI_MASTER_KEY=$master
NYAMI_ADMIN_TOKEN=$token
NYAMI_PROVISION_SECRET=$provision
NYAMI_ENROLL_PATH=/v1/enroll
NYAMI_ADMIN_PATH=/$admin
NYAMI_CONSOLE_OPEN=1
NYAMI_DOMAIN=$domain
EOF
  chmod 600 .env
  echo "wrote .env with fresh keys; back it up, losing the master key invalidates every endpoint"
else
  echo ".env already exists; leaving it alone (set NYAMI_DOMAIN=$domain by hand if it changed)"
fi

if ! command -v docker >/dev/null 2>&1; then
  echo "docker is not installed; installing it now" >&2
  if command -v apt-get >/dev/null 2>&1; then
    if [ "$(id -u)" = "0" ]; then
      sh -c "$(curl -fsSL https://get.docker.com)" || { echo "docker install failed; run the curl | sh installer yourself" >&2; exit 1; }
    elif command -v sudo >/dev/null 2>&1; then
      curl -fsSL https://get.docker.com -o /tmp/get-docker.sh
      sudo sh /tmp/get-docker.sh || { echo "docker install failed; run /tmp/get-docker.sh with sudo yourself" >&2; exit 1; }
    else
      echo "docker is missing and there is no sudo; install Docker Engine manually, then rerun deploy.sh $domain" >&2
      exit 1
    fi
  else
    echo "docker is missing and apt-get is not available; install Docker Engine from docs.docker.com, then rerun" >&2
    exit 1
  fi
fi

echo "starting the receiver for $domain (ports 80 and 443 must be open)"
docker compose --profile node up -d --build

attempt=0
until docker compose ps --status running --services 2>/dev/null | grep -q '^node$'; do
  attempt=$((attempt + 1))
  if [ "$attempt" -ge 30 ]; then
    echo "container did not come up; inspect with: docker compose logs" >&2
    exit 1
  fi
  sleep 2
done

admin_path=$(sed -n 's/^NYAMI_ADMIN_PATH=//p' .env)
admin_token=$(sed -n 's/^NYAMI_ADMIN_TOKEN=//p' .env)
provision=$(sed -n 's/^NYAMI_PROVISION_SECRET=//p' .env)

cat <<EOF

Receiver is running.

  Console   https://$domain$admin_path
  Token     $admin_token
  Enroll    https://$domain/v1/enroll
  Provision $provision

Next:

  1. Open the console, paste the token, click Create.
  2. Each endpoint shows a URL. Copy it.
  3. Point your failure reporter at that URL.

  A sealed client also needs the provision secret below to enroll. The Nyami
  obfuscator gets it at build time with --webhook-provision-secret; the bundled
  client takes it with --provision-secret. The server stores every report
  encrypted at rest under NYAMI_MASTER_KEY.

Back up .env. Keep port 443 open. To rotate, revoke the endpoint in the console.
EOF
