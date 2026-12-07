# SPEC 001 — Core Architecture

**Status:** P0 implemented

## 1. Business objective
Create a modular monolith with explicit boundaries and a stable local-first distribution.

## 2. Technical objective
Provide dependency-inverted packages, compatibility adapters and typed configuration.

## 3. Functional requirements
- Domain/security code independent of web, DB, network and LLM SDKs.
- Legacy redteam modules remain importable during migration.
- Operator CLI, packaging and additive migrations.
- Production configuration fails closed.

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
- No import cycles; compileall passes.
- No secrets in config repr/logs.
- Wheel contains fsociety, redteam and harness2.

## 9. Failure scenarios
- Missing/invalid configuration fails closed.
- External source outage, malformed data, timeout and rate limit are reported, not fabricated.
- Partial results are labelled; no synthetic data is presented as real.

## 10. Test cases
- Import boundary tests.
- CLI and compile checks.
- Wheel inspection.

## 11. Acceptance criteria
See [`ACCEPTANCE.md`](ACCEPTANCE.md). Tests must be executable; manual checks must be documented.

## 12. Dependencies
Specs 002-021, legacy redteam package.

## 13. Migration requirements
Keep redteam entry points until parity; document every removal.

## 14. Documentation requirements
Update this spec, `ACCEPTANCE.md`, `.factory/ARCHITECTURE.md`, `README.md` and `CHANGELOG.md`. Never describe planned work as implemented.
