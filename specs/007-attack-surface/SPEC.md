# SPEC 007 — Attack Surface Engine

**Status:** P1 implemented

## 1. Business objective
Maintain an authorized asset inventory and exposure history without uncontrolled scanning.

## 2. Technical objective
Implement asset/service/technology models, passive discovery and authorized active checks.

## 3. Functional requirements
- Asset ownership, relationships, services, technologies and exposure history.
- Change detection and risk classification with confidence and evidence.
- Passive default; active checks require scope and approval.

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
- Tenant isolation and evidence links.
- No decorative metrics.
- Deterministic incremental collection.

## 9. Failure scenarios
- Missing/invalid configuration fails closed.
- External source outage, malformed data, timeout and rate limit are reported, not fabricated.
- Partial results are labelled; no synthetic data is presented as real.

## 10. Test cases
- Fixture discovery/change/isolation tests (planned).

## 11. Acceptance criteria
See [`ACCEPTANCE.md`](ACCEPTANCE.md). Tests must be executable; manual checks must be documented.

## 12. Dependencies
Specs 002, 003, 004, 014.

## 13. Migration requirements
No legacy component to migrate; new tables and APIs.

## 14. Documentation requirements
Update this spec, `ACCEPTANCE.md`, `.factory/ARCHITECTURE.md`, `README.md` and `CHANGELOG.md`. Never describe planned work as implemented.
