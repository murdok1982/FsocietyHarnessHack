# SPEC 015 — Reporting Engine

**Status:** P1 implemented: MD/HTML/JSON/CSV/PDF; workbench export pending

## 1. Business objective
Produce deterministic, evidence-backed reports for technical and executive audiences.

## 2. Technical objective
Implement renderers that never invent findings and label simulation/inference.

## 3. Functional requirements
- Report metadata/scope/authorization/findings with severity/state/confidence/evidence/source/impact/remediation/references.
- Markdown, HTML, JSON, CSV; PDF planned.
- Deterministic ordering and escaping.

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
- Simulated label and validated evidence gate.
- HTML escaping and CSV quoting.
- No secrets in reports.

## 9. Failure scenarios
- Missing/invalid configuration fails closed.
- External source outage, malformed data, timeout and rate limit are reported, not fabricated.
- Partial results are labelled; no synthetic data is presented as real.

## 10. Test cases
- Markdown/HTML/JSON/CSV/escaping/simulation/determinism tests.

## 11. Acceptance criteria
See [`ACCEPTANCE.md`](ACCEPTANCE.md). Tests must be executable; manual checks must be documented.

## 12. Dependencies
Spec 014.

## 13. Migration requirements
Legacy Markdown report remains; new renderers are additive.

## 14. Documentation requirements
Update this spec, `ACCEPTANCE.md`, `.factory/ARCHITECTURE.md`, `README.md` and `CHANGELOG.md`. Never describe planned work as implemented.
