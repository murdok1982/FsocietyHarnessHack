# MIGRATION PLAN

## Principle

Do not delete the legacy `redteam/` implementation until the replacement passes
equivalent tests. Compatibility adapters are preferred over a flag day.

## Current state

- New platform code lives in `fsociety/`.
- Legacy `redteam/` remains: API, signed YAML scope, agents, kill chain,
  memory, dashboard.
- Legacy live path still uses direct httpx/nmap; this is the main migration
  debt.

## Phases

### M1 — Authorization adapter (done)

- New signed document format and policy engine.
- Legacy `ScopePolicy` still works for the existing CLI/API.
- Both have tests; no legacy behavior removed.

### M2 — Network adapter (in progress)

1. Implement connectors against `NetworkGateway`:
   - Certificate Transparency (`crt.sh`) as `PASSIVE_OSINT`.
   - HTTP metadata/headers as `PASSIVE_OSINT`.
   - NVD lookup as `PASSIVE_OSINT`.
   - nmap as `ACTIVE_SCAN` with explicit approval and resolved-IP checks.
2. Make `OSINTAgent`/`VulnAgent` accept an injected connector interface.
3. Run the legacy and new paths against the same fixtures and compare outputs.
4. Delete direct httpx/socket/subprocess calls from skills only after parity.

### M3 — Event adapter

- Replace the legacy in-memory `EventBus` in `MissionService` with
  `DurableEventBus`, mapping `redteam.core.engine.Event` to `EventEnvelope`.
- Keep `/api/v1/missions/{id}/events` shape; back it with the durable store.
- Verify cancellation, timeout and report generation.

### M4 — API v2

- Add tenant/engagement to users and missions (or a mapping table).
- Expose authorization documents, decisions, evidence, findings, agents,
  replay and reports under `/api/v2`.
- Keep `/api/v1` as a compatibility facade until clients migrate.

### M5 — Memory

- Keep `HashingEmbeddingBackend` for offline/deterministic fallback.
- Add SQLite FTS5 + vector tables and retention/tenant filters.
- Chroma stays optional; do not enable network model downloads by default.

### M6 — Retirement

For every removed module document reason, replacement, compatibility impact,
migration instructions and test evidence. Delete only with a green suite.

## Database migrations

- Legacy `users` table: additive columns (`expires_at`, `revoked_at`,
  `rotated_at`, `last_used_at`), applied automatically at startup.
- Event/evidence/audit databases are new; no legacy data migration required.
- Back up `redteam/api/redteam.db` before upgrading.
- Rollback: restore the backup; the additive columns are ignored by older code.

## Compatibility guarantees

Preserved: CLI entry points, `/api/v1` routes, signed YAML scope format, mission
event shape, report path behavior, benchmark functionality. New behavior is
additive unless a security fix requires stricter defaults (documented in
`SECURITY_AUDIT.md`).
