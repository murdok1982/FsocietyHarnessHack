#!/usr/bin/env bash
# Restore a SQLite backup set produced by scripts/backup.sh.
# This is intentionally explicit: stop the service first and verify the backup.
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "usage: $0 <backup-directory>" >&2
  exit 2
fi
source_dir="$1"
if [[ ! -d "$source_dir" ]]; then
  echo "backup directory not found: $source_dir" >&2
  exit 2
fi

if [[ -f "$source_dir/SHA256SUMS" ]] && command -v sha256sum >/dev/null 2>&1; then
  (cd "$source_dir" && sha256sum -c SHA256SUMS)
fi

restore_one() {
  local name="$1"
  local target="$2"
  if [[ -f "$source_dir/$name" ]]; then
    mkdir -p "$(dirname "$target")"
    cp -a "$source_dir/$name" "$target"
    echo "restored $name -> $target"
  else
    echo "skip missing $source_dir/$name"
  fi
}

restore_one redteam.db "${REDTEAM_DB_PATH:-redteam/api/redteam.db}"
restore_one events.db "${FSOCIETY_EVENT_DB_PATH:-data/events.db}"
restore_one evidence.db "${FSOCIETY_EVIDENCE_DB_PATH:-data/evidence.db}"
restore_one audit.db "${FSOCIETY_AUDIT_DB_PATH:-data/audit.db}"

echo "restore complete. Run: python -m fsociety.cli status"
