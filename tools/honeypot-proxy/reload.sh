#!/usr/bin/env bash
# Safely reload the generated frontend nginx with the mounted candidate config.
#
# The bundle mounts ./nginx.conf into the frontend container read-only, so
# "candidate" means: overwrite that mounted file first, then run this script.
# It verifies exactly one frontend container from THIS compose project,
# tests the config inside it, re-checks the file did not change during the
# test, and only then reloads — a broken config is never loaded.
#
# Usage:
#   ./reload.sh [frontend-container]
#   FRONTEND=<container> ./reload.sh
#   COMPOSE_FILE=/path/to/compose.yml ./reload.sh
#
# With no argument it asks docker compose (run from the bundle directory,
# or COMPOSE_FILE) for the frontend service container.
set -euo pipefail

COMPOSE_FILE="${COMPOSE_FILE:-compose.yml}"
FRONTEND="${1:-${FRONTEND:-frontend}}"
if ! [[ "${FRONTEND}" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*$ ]]; then
  echo "reload.sh: invalid frontend container name: ${FRONTEND}" >&2
  exit 2
fi

IDS="$(docker compose -f "${COMPOSE_FILE}" ps -q "${FRONTEND}" 2>/dev/null || true)"
COUNT="$(printf '%s\n' "${IDS}" | grep -c . || true)"
if [[ "${COUNT}" != "1" ]]; then
  echo "reload.sh: expected exactly one '${FRONTEND}' container from ${COMPOSE_FILE}, found ${COUNT}" >&2
  exit 1
fi
CID="$(printf '%s\n' "${IDS}" | head -n 1)"
SVC="$(docker inspect -f '{{index .Config.Labels "com.docker.compose.service"}}' "${CID}")"
if [[ "${SVC}" != "${FRONTEND}" ]]; then
  echo "reload.sh: container ${CID} is service '${SVC}', not '${FRONTEND}' — refusing" >&2
  exit 1
fi

SHA_BEFORE="$(docker exec "${CID}" sha256sum /etc/nginx/nginx.conf | awk '{print $1}')"
if ! docker exec "${CID}" nginx -t; then
  echo "reload.sh: nginx -t failed; NOT reloading (previous config still running)" >&2
  exit 1
fi
SHA_AFTER="$(docker exec "${CID}" sha256sum /etc/nginx/nginx.conf | awk '{print $1}')"
if [[ "${SHA_BEFORE}" != "${SHA_AFTER}" ]]; then
  echo "reload.sh: config changed during validation; re-run reload.sh" >&2
  exit 1
fi

docker exec "${CID}" nginx -s reload
echo "reload.sh: config valid and unchanged during test, ${FRONTEND} reloaded"
