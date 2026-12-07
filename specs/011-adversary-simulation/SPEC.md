# SPEC 011 — Defensive Adversary Simulation

**Status:** P1 implemented: defensive synthetic engine; SIEM adapters pending

## 1. Business objective
Validate defensive controls with controlled synthetic scenarios without offensive capability.

## 2. Technical objective
Implement versioned scenario manifests, synthetic telemetry, detection evaluation and coverage reports.

## 3. Functional requirements
- Scenario techniques/telemetry/detection objectives/controls.
- Deterministic replay and explicitly labelled synthetic events.
- Detection evaluation and coverage analytics.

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
- No real payloads, exploitation, persistence, C2 or exfiltration.
- Simulated state is terminal and labelled.

## 9. Failure scenarios
- Missing/invalid configuration fails closed.
- External source outage, malformed data, timeout and rate limit are reported, not fabricated.
- Partial results are labelled; no synthetic data is presented as real.

## 10. Test cases
- Label enforcement and deterministic replay tests.
- Safety source scan (legacy stubs).

## 11. Acceptance criteria
See [`ACCEPTANCE.md`](ACCEPTANCE.md). Tests must be executable; manual checks must be documented.

## 12. Dependencies
Specs 010, 018.

## 13. Migration requirements
Legacy seven-phase stubs remain simulation-only; new engine is additive.

## 14. Documentation requirements
Update this spec, `ACCEPTANCE.md`, `.factory/ARCHITECTURE.md`, `README.md` and `CHANGELOG.md`. Never describe planned work as implemented.
