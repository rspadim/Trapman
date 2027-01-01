#!/usr/bin/env bash
# Safely reload the generated frontend nginx with the mounted candidate config.
#
# The bundle mounts ./nginx.conf into the frontend container read-only, so
# "candidate" means: overwrite that mounted file first, then run this script.
# It verifies exactly one frontend container from THIS compose project (or a
# directly named container), tests the config inside it, re-checks that the
# file did not change during the test, and only then reloads.
#
# Usage:
#   ./reload.sh                    # discover via compose (bundle directory)
#   ./reload.sh <container>        # a specific container id/name (must be the frontend service)
#   FRONTEND=<container> ./reload.sh
#   COMPOSE_FILE=/path/to/compose.yml ./reload.sh
set -euo pipefail

COMPOSE_FILE="${COMPOSE_FILE:-compose.yml}"
FRONTEND="${1:-${FRONTEND:-}}"
if [[ -n "${FRONTEND}" && ! "${FRONTEND}" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*$ ]]; then
  echo "reload.sh: invalid frontend container name: ${FRONTEND}" >&2
  exit 2
fi

if [[ -n "${FRONTEND}" ]] && docker inspect "${FRONTEND}" >/dev/null 2>&1; then
  CID="${FRONTEND}"
else
  SERVICE="${FRONTEND:-frontend}"
  IDS="$(docker compose -f "${COMPOSE_FILE}" ps -q "${SERVICE}" 2>/dev/null || true)"
  COUNT="$(printf '%s\n' "${IDS}" | grep -c . || true)"
  if [[ "${COUNT}" != "1" ]]; then
    echo "reload.sh: expected exactly one '${SERVICE}' container from ${COMPOSE_FILE}, found ${COUNT}" >&2
    exit 1
  fi
  CID="$(printf '%s\n' "${IDS}" | head -n 1)"
fi

SVC="$(docker inspect -f '{{index .Config.Labels "com.docker.compose.service"}}' "${CID}" 2>/dev/null || true)"
if [[ -n "${SVC}" && "${SVC}" != "frontend" ]]; then
  echo "reload.sh: container ${CID} is service '${SVC}', not 'frontend' — refusing" >&2
  exit 1
fi
PROJ="$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project"}}' "${CID}" 2>/dev/null || true)"
if [[ -n "${PROJ}" && "${PROJ}" != "honeypot-proxy" ]]; then
  echo "reload.sh: container ${CID} belongs to compose project '${PROJ}', not 'honeypot-proxy' — refusing" >&2
  exit 1
fi

SHA_BEFORE="$(docker exec "${CID}" sha256sum /etc/nginx/nginx.conf | awk '{print $1}')"
if ! docker exec "${CID}" nginx -t; then
  echo "reload.sh: nginx -t failed; NOT reloading (previous config still running)" >&2
  exit 1
fi
SHA_AFTER="$(docker exec "${CID}" sha256sum /etc/nginx/nginx.conf | awk '{print $1}')"
if [[ "${SHA_BEFORE}" != "${SHA_AFTER}" ]]; then
  echo "reload.sh: config changed during validation; NOT reloading (re-run reload.sh)" >&2
  exit 1
fi

docker exec "${CID}" nginx -s reload
echo "reload.sh: config valid and unchanged during test, ${CID} reloaded"
