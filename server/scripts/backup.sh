#!/usr/bin/env bash
set -euo pipefail

# Consistent online SQLite backup via `pass-sync backup` (VACUUM INTO).
# Example cron (daily at 03:30):
#   30 3 * * * /opt/pass-sync/scripts/backup.sh

CONTAINER="${PASS_SYNC_CONTAINER:-pass-sync}"
HOST_BACKUP_DIR="${PASS_SYNC_BACKUP_DIR:-$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)/backups}"
KEEP_DAYS="${PASS_SYNC_BACKUP_KEEP_DAYS:-14}"

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
FILENAME="pass-sync-${STAMP}.db"

mkdir -p "$HOST_BACKUP_DIR"
chmod 0700 "$HOST_BACKUP_DIR"

docker exec "$CONTAINER" /pass-sync backup "/backups/${FILENAME}"

if [ -f "${HOST_BACKUP_DIR}/${FILENAME}" ]; then
    chmod 0600 "${HOST_BACKUP_DIR}/${FILENAME}"
fi

find "$HOST_BACKUP_DIR" -maxdepth 1 -type f -name 'pass-sync-*.db' -mtime "+${KEEP_DAYS}" -delete
echo "Backup complete: ${HOST_BACKUP_DIR}/${FILENAME}"
