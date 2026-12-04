#!/usr/bin/env bash
set -euo pipefail

if [ ! -f .env ]; then
  echo "ERROR: .env not found." >&2
  exit 1
fi

set -a
source .env
set +a

TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_FILE="database/backups/${POSTGRES_DB}_${TIMESTAMP}.dump"

echo "Creating PostgreSQL custom-format backup: ${OUT_FILE}"
docker compose exec -T postgres pg_dump \
  -U "${POSTGRES_USER}" \
  -d "${POSTGRES_DB}" \
  --format=custom \
  --no-owner \
  --no-acl > "${OUT_FILE}"

chmod 600 "${OUT_FILE}"
sha256sum "${OUT_FILE}" > "${OUT_FILE}.sha256"
echo "Backup complete: ${OUT_FILE} ($(du -h "${OUT_FILE}" | cut -f1))"
