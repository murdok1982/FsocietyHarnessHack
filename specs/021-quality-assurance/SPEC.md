# SPEC 021 — Quality Assurance

**Status:** P0 suite implemented; P1 expanded to 264 tests

## 1. Business objective
Prove behavior with deterministic unit/integration/security tests and explicit traceability.

## 2. Technical objective
Maintain a fast suite covering authorization, network, events, agents, evidence, reporting, API and regressions.

## 3. Functional requirements
- Unit/integration/security tests with deterministic doubles.
- No real third-party targets; no skipped tests to force green.
- Acceptance criteria map to tests; CI runs lint/tests/audit/build.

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
- Fast local suite and CI parity.
- Coverage is diagnostic, not a release claim.
- Fixtures are synthetic.

## 9. Failure scenarios
- Missing/invalid configuration fails closed.
- External source outage, malformed data, timeout and rate limit are reported, not fabricated.
- Partial results are labelled; no synthetic data is presented as real.

## 10. Test cases
- 201 passing tests; regression test per fixed finding.
- CI workflow added; first green run pending.

## 11. Acceptance criteria
See [`ACCEPTANCE.md`](ACCEPTANCE.md). Tests must be executable; manual checks must be documented.

## 12. Dependencies
All specs.

## 13. Migration requirements
Expand with property-based/load/e2e suites; keep existing tests.

## 14. Documentation requirements
Update this spec, `ACCEPTANCE.md`, `.factory/ARCHITECTURE.md`, `README.md` and `CHANGELOG.md`. Never describe planned work as implemented.
