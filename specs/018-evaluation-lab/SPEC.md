# SPEC 018 — Evaluation Lab

**Status:** P1 implemented: evaluation lab and regression comparison

## 1. Business objective
Measure detection, analysis and agent quality with reproducible synthetic benchmarks.

## 2. Technical objective
Implement fixtures, replay, scoring, regression thresholds and reports.

## 3. Functional requirements
- Synthetic targets/fixtures and deterministic tasks.
- Scoring for detection/analysis/agents and cross-version comparison.
- No live third-party targets in CI.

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
- Reproducible runs and pinned fixture hashes.
- No fabricated scores.
- Local execution.

## 9. Failure scenarios
- Missing/invalid configuration fails closed.
- External source outage, malformed data, timeout and rate limit are reported, not fabricated.
- Partial results are labelled; no synthetic data is presented as real.

## 10. Test cases
- Deterministic scoring/regression/label tests (planned).

## 11. Acceptance criteria
See [`ACCEPTANCE.md`](ACCEPTANCE.md). Tests must be executable; manual checks must be documented.

## 12. Dependencies
Specs 011, 021.

## 13. Migration requirements
New subsystem; separate from production data.

## 14. Documentation requirements
Update this spec, `ACCEPTANCE.md`, `.factory/ARCHITECTURE.md`, `README.md` and `CHANGELOG.md`. Never describe planned work as implemented.
