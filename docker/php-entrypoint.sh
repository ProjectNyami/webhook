#!/bin/sh
set -eu

data_dir="${NYAMI_DATA_DIR:-/srv/data}"
export NYAMI_DATA_DIR="$data_dir"
mkdir -p "$data_dir"
chown -R www-data:www-data "$data_dir"

if [ "$(id -u)" = "0" ]; then
  chown www-data:www-data /srv/php /srv/admin.html
fi

exec "$@"
