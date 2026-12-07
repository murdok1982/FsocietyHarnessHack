# SPEC 019 — Observability and Reliability

**Status:** P1 implemented: bounded metrics and tracing interface; OTel exporters pending

## 1. Business objective
Make the platform diagnosable without leaking secrets or losing mission state.

## 2. Technical objective
Implement structured logs, correlation IDs, metrics/traces, health/readiness and lifecycle management.

## 3. Functional requirements
- JSON logs with request/correlation ids and redaction.
- Health/readiness; queue/DLQ/agent/budget/mission metrics.
- Graceful shutdown and recovery.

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
- No secrets/high-cardinality labels.
- OTel-compatible interfaces.
- Liveness vs readiness.

## 9. Failure scenarios
- Missing/invalid configuration fails closed.
- External source outage, malformed data, timeout and rate limit are reported, not fabricated.
- Partial results are labelled; no synthetic data is presented as real.

## 10. Test cases
- Log redaction/health/readiness/queue-metrics tests.

## 11. Acceptance criteria
See [`ACCEPTANCE.md`](ACCEPTANCE.md). Tests must be executable; manual checks must be documented.

## 12. Dependencies
Specs 004, 005, 016.

## 13. Migration requirements
Add OTel exporters and dashboards; no breaking log removal.

## 14. Documentation requirements
Update this spec, `ACCEPTANCE.md`, `.factory/ARCHITECTURE.md`, `README.md` and `CHANGELOG.md`. Never describe planned work as implemented.
