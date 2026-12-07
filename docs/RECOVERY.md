# RECOVERY MANUAL

## Principles

- Events and evidence are persisted before they are acknowledged; process
  memory is not the source of truth.
- Hash chains and signed checkpoints are verified before trusting restored data.
- Do not restore an older database over a newer one without preserving the
  newer audit chain.

## 1. Process crash during a mission

1. Restart the API/process.
2. Inspect the mission status in `redteam/api/redteam.db` (legacy path) or the
   durable event stream.
3. Recover undelivered events by starting `DurableEventBus`; it scans
   `event_deliveries` for `pending`/`failed` rows and re-enqueues them.
4. Mark the mission failed/cancelled if it cannot be resumed; record the reason.
5. Verify `EventStore.verify_chain()` and `AuditLog.verify_chain()`.

Legacy `/api/v1` missions use the in-memory bus and may remain `running` after a
crash; mark them failed via the API/database and document the gap. Migrating
this path is a P1 task.

## 2. Corrupted SQLite database

1. Stop the service.
2. Copy the database files (`*.db`, `-wal`, `-shm`) to an evidence-preserving
   location before any repair.
3. Try `sqlite3 file.db "PRAGMA integrity_check;"`.
4. Restore the newest verified backup; replay the audit/event logs if possible.
5. Verify hash chains and evidence checkpoints after restore.
6. Never silently discard a corrupt chain; document the incident.

## 3. Evidence integrity failure

1. Stop using the affected evidence/finding.
2. Recompute SHA-256 and compare with the manifest/checkpoint.
3. If content differs, treat it as a custody incident: preserve the database,
   logs and backups, and do not overwrite the evidence.
4. Recover the original from backups or the source if authorized; annotate the
   incident append-only.
5. Re-sign a new checkpoint only after review.

## 4. Lost signing key

- Authorization: existing documents cannot be verified without the secret.
  Revoke the engagement, issue new documents with a new key, and record the
  incident. Do not disable signature verification.
- Evidence: Ed25519 public keys are stored with checkpoints; verification does
  not need the private key. Losing the private key prevents new checkpoints but
  does not invalidate old signatures. Generate a new key and document the
  rotation.

## 5. Restore procedure

```bash
systemctl stop fsociety   # or stop the container/process
cp -a data data.incident-$(date +%F)
sqlite3 data/events.db ".restore 'backups/events-YYYY-MM-DD.db'"
sqlite3 data/evidence.db ".restore 'backups/evidence-YYYY-MM-DD.db'"
sqlite3 data/audit.db ".restore 'backups/audit-YYYY-MM-DD.db'"
python -m fsociety.cli status
```

`status` must report `event_chain_valid: true` and `audit_chain_valid: true`
before restarting missions.

## 6. Upgrade

1. Back up every database.
2. Install the new version.
3. Start once to apply additive migrations.
4. Run `python -m pytest -q` in a staging copy and `fsociety.cli status`.
5. Roll back by restoring the backup if verification fails.

## 7. Secure deletion of an engagement

1. Revoke the engagement and keys.
2. Export the evidence manifest and required audit records.
3. Purge evidence with actor/reason; record the tombstone.
4. Run `VACUUM` on SQLite and rotate backups according to policy.
5. Document that SQLite deletion is best-effort; use full-disk encryption and
   backup expiry for defense in depth.
