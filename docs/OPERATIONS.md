# OPERATIONS MANUAL

## Daily checks

1. `python -m fsociety.cli status` — event count, chain validity, dead letters,
   audit chain validity.
2. `GET /api/v1/readiness` — database and scope state.
3. Review `dead_letters` and audit denials for unexpected scope attempts.
4. Verify disk space for `data/` and `reports/`.
5. Confirm the scope expiry and engagement authorization are current.

## Logs

- JSON logs to stderr with `request_id`, `correlation_id` and redacted context.
- Do not enable DEBUG in production unless required and time-boxed.
- Never paste API keys, signing secrets or evidence content into tickets.

## Scope lifecycle

1. Obtain written authorization.
2. Create the scope document with the minimum operations, targets, ports and
   agents.
3. Sign it with the environment secret.
4. Verify the signature and expiry.
5. Store the document outside the repository; `data/` is gitignored.
6. Revoke on completion or incident: `engine.revoke_engagement(...)` or the
   legacy `authorized_until` expiry.

## Key management

- Admin key: provided by environment or generated once into
  `data/admin_api_key.txt` (0600). Move it to a secret manager and delete the
  file.
- User keys: rotate through `/api/v1/users/{id}/rotate`; revoke through
  `/api/v1/users/{id}/revoke`.
- A rotated/revoked key stops working immediately.
- The last administrator cannot be revoked; create a replacement admin first.
- Rotate the authorization and evidence signing keys on a documented schedule;
  re-sign active documents/checkpoints as needed.

## Incident response

1. Revoke the engagement document and any suspect API keys.
2. Preserve `data/audit.db`, `data/events.db`, `data/evidence.db` and logs.
3. Verify audit/event hash chains and evidence checkpoints.
4. Identify the decision ids and network audit records involved.
5. Notify the engagement owner and follow contractual/legal obligations.
6. Do not delete evidence before a custody decision.

## Performance tuning

- Reduce `FSOCIETY_NETWORK_MAX_CONCURRENT` and rate limits under load.
- Increase `REDTEAM_MAX_CONCURRENT_MISSIONS` only with measured capacity.
- Do not increase response caps without a memory budget.
- SQLite is a single-writer design; do not run multiple writer processes.

## Backup

```bash
sqlite3 data/events.db ".backup 'backups/events-$(date +%F).db'"
sqlite3 data/evidence.db ".backup 'backups/evidence-$(date +%F).db'"
sqlite3 data/audit.db ".backup 'backups/audit-$(date +%F).db'"
sqlite3 redteam/api/redteam.db ".backup 'backups/api-$(date +%F).db'"
```

Encrypt backups, restrict access, and record hashes. Include the evidence
manifest/checkpoint hashes in the backup record.

## Health commands

```bash
curl -fsS http://127.0.0.1:8000/health
curl -fsS -H "Authorization: Bearer $KEY" http://127.0.0.1:8000/api/v1/readiness
python -m fsociety.cli status
```

## Alert thresholds

- Any dead letter or audit chain failure: investigate immediately.
- Readiness failure: stop new missions.
- Disk > 85% or SQLite busy errors: scale/clean up before continuing.
- Rate-limit 429 spikes: possible abuse or misconfigured client.
