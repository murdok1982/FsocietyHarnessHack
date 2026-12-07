# SPEC 005 — Unified Agent Runtime

**Status:** P0 implemented

## 1. Business objective
Run agents with explicit identity, capabilities, permissions, budgets and health.

## 2. Technical objective
Implement Pydantic manifests, trusted registry, authorized runtime, budgets, timeouts and schema validation.

## 3. Functional requirements
- Manifest id/version/capabilities/permissions/budget/timeout.
- Registry resolves highest version; duplicates rejected.
- Runtime authorizes AGENT_EXECUTE, checks permissions, validates input/output, enforces budget/timeout.
- Structured ok/error/blocked/timeout/cancelled statuses and health metrics.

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
- No dynamic import of untrusted plugin code.
- Agent failures cannot crash the runtime.
- Errors are sanitized.

## 9. Failure scenarios
- Missing/invalid configuration fails closed.
- External source outage, malformed data, timeout and rate limit are reported, not fabricated.
- Partial results are labelled; no synthetic data is presented as real.

## 10. Test cases
- Permission/timeout/budget/duplicate/version/schema tests.

## 11. Acceptance criteria
See [`ACCEPTANCE.md`](ACCEPTANCE.md). Tests must be executable; manual checks must be documented.

## 12. Dependencies
Specs 002, 004, 013.

## 13. Migration requirements
Trusted factories only; plugin manifests are metadata, never code.

## 14. Documentation requirements
Update this spec, `ACCEPTANCE.md`, `.factory/ARCHITECTURE.md`, `README.md` and `CHANGELOG.md`. Never describe planned work as implemented.
