# SPEC 014 — Evidence Custody Engine

**Status:** P0 implemented

## 1. Business objective
Make every finding traceable to immutable, integrity-checked evidence.

## 2. Technical objective
Implement content hashing, append-only annotations, manifests, signed checkpoints and access history.

## 3. Functional requirements
- Evidence id/source/method/timestamps/SHA-256/type/confidence/state/agent/engagement/access history.
- Immutable bytes and hash-chained annotations.
- Canonical manifest and Ed25519 checkpoint with explicit HMAC fallback.
- Purge with actor/reason and tombstone.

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
- Tampering and checkpoint modification are detected.
- No silent integrity downgrade.
- Tenant/engagement isolation.

## 9. Failure scenarios
- Missing/invalid configuration fails closed.
- External source outage, malformed data, timeout and rate limit are reported, not fabricated.
- Partial results are labelled; no synthetic data is presented as real.

## 10. Test cases
- Integrity/tamper/annotation/checkpoint/purge/manifest tests.

## 11. Acceptance criteria
See [`ACCEPTANCE.md`](ACCEPTANCE.md). Tests must be executable; manual checks must be documented.

## 12. Dependencies
Specs 004, 015.

## 13. Migration requirements
Legacy reports must adopt evidence ids; no destructive migration.

## 14. Documentation requirements
Update this spec, `ACCEPTANCE.md`, `.factory/ARCHITECTURE.md`, `README.md` and `CHANGELOG.md`. Never describe planned work as implemented.
