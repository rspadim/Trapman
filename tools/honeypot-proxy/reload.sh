#!/usr/bin/env bash
# Safely reload the generated frontend nginx with a candidate config.
#
# The bundle mounts ./nginx.conf into the frontend container read-only, so
# "candidate" means: overwrite that mounted file first, then run this
# script. It tests the config inside the running container and only
# reloads when `nginx -t` passes — a broken config is never loaded.
#
# Usage:
#   ./reload.sh [frontend-container]
#   FRONTEND=<container> ./reload.sh
#
# With no argument it asks docker compose (run from the bundle's compose
# directory) for the frontend container id.
set -euo pipefail

FRONTEND="${1:-${FRONTEND:-}}"
if [[ -z "${FRONTEND}" ]]; then
  FRONTEND="$(docker compose ps -q frontend 2>/dev/null | head -n 1 || true)"
fi
if [[ -z "${FRONTEND}" ]]; then
  echo "reload.sh: frontend container not found; pass its name/id or run from the bundle directory" >&2
  exit 1
fi

if ! docker exec "${FRONTEND}" nginx -t; then
  echo "reload.sh: nginx -t failed; NOT reloading (previous config still running)" >&2
  exit 1
fi

docker exec "${FRONTEND}" nginx -s reload
echo "reload.sh: config valid, ${FRONTEND} reloaded"
