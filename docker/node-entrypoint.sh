#!/bin/sh
set -eu

data_dir="${NYAMI_DATA_DIR:-/srv/data}"
export NYAMI_DATA_DIR="$data_dir"
mkdir -p "$data_dir"
chown node:node "$data_dir"
exec su-exec node:node "$@"
