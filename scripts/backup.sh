#!/usr/bin/env bash
# Create a consistent SQLite backup set. Run from the repository root.
set -euo pipefail

timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
destination="${1:-backups/$timestamp}"
mkdir -p "$destination"

backup_one() {
  local source="$1"
  local name="$2"
  if [[ -f "$source" ]]; then
    sqlite3 "$source" ".backup '$destination/$name'"
    echo "backed up $source -> $destination/$name"
  else
    echo "skip missing $source"
  fi
}

backup_one "${REDTEAM_DB_PATH:-redteam/api/redteam.db}" "redteam.db"
backup_one "${FSOCIETY_EVENT_DB_PATH:-data/events.db}" "events.db"
backup_one "${FSOCIETY_EVIDENCE_DB_PATH:-data/evidence.db}" "evidence.db"
backup_one "${FSOCIETY_AUDIT_DB_PATH:-data/audit.db}" "audit.db"

if command -v sha256sum >/dev/null 2>&1; then
  (cd "$destination" && sha256sum ./* 2>/dev/null > SHA256SUMS || true)
fi
echo "backup complete: $destination"
