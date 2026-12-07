# SPEC 004 — Durable Event System

**Status:** P0 implemented; legacy API migration pending

## 1. Business objective
Guarantee mission events survive crashes and can be replayed as evidence.

## 2. Technical objective
Implement SQLite WAL event storage and a durable bus with idempotency, retries, DLQ and checkpoints.

## 3. Functional requirements
- Full envelope: event/correlation/causation/mission/engagement/agent ids, type, schema version, UTC time, source, payload, execution context.
- Idempotent append, ordered reads and filtered replay.
- Per-subscription delivery state, bounded queues, backoff, DLQ and checkpoint.
- Graceful shutdown and recovery of undelivered events.

## 4. Non-functional requirements
- Local-first; no mandatory cloud, broker or LLM.
- Deterministic tests and additive, reversible migrations.
- Errors are structured, explainable and sanitized.

## 5. Architectural decisions
- Modular monolith with ports/adapters at external boundaries.
- Default deny and explicit authorization for external operations.
- Evidence and provenance are first-class; simulation is labelled.

## 6. Interfaces and contracts
- Follow `.factory/API_CONTRACTS.md` and `.factory/AGENT_CONTRACTS.md`.
- External inputs are validated at the boundary; domain models are immutable where practical.

## 7. Data structures
- Follow `.factory/DATA_MODEL.md`; new tables use additive migrations and explicit indexes.
- Every durable record carries tenant/engagement context where applicable.

## 8. Security requirements
- Hash chain detects tampering.
- No broker until measured need.
- Single-writer assumption documented.

## 9. Failure scenarios
- Missing/invalid configuration fails closed.
- External source outage, malformed data, timeout and rate limit are reported, not fabricated.
- Partial results are labelled; no synthetic data is presented as real.

## 10. Test cases
- Idempotency/order/replay/tamper tests.
- Retry/DLQ/recovery/graceful-stop tests.

## 11. Acceptance criteria
See [`ACCEPTANCE.md`](ACCEPTANCE.md). Tests must be executable; manual checks must be documented.

## 12. Dependencies
Spec 019 observability.

## 13. Migration requirements
Map legacy Event to EventEnvelope; back /api/v1 events with the durable store.

## 14. Documentation requirements
Update this spec, `ACCEPTANCE.md`, `.factory/ARCHITECTURE.md`, `README.md` and `CHANGELOG.md`. Never describe planned work as implemented.
