# SPEC 006 — OSINT Engine

**Status:** Partial: core adapters implemented; more sources pending

## 1. Business objective
Collect public information with provenance, reliability and explicit source state.

## 2. Technical objective
Provide adapter interfaces routed through the gateway, passive by default.

## 3. Functional requirements
- Adapters expose availability/config/rate limits/timestamp/source/quality/errors.
- Passive collection is default; active collection requires scope and approval.
- Never fabricate missing data.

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
- Third-party data is untrusted.
- No evasion/anti-bot bypass.
- Per-source rate limits.

## 9. Failure scenarios
- Missing/invalid configuration fails closed.
- External source outage, malformed data, timeout and rate limit are reported, not fabricated.
- Partial results are labelled; no synthetic data is presented as real.

## 10. Test cases
- Adapter contract fixtures.
- Gateway integration and empty/error states.

## 11. Acceptance criteria
See [`ACCEPTANCE.md`](ACCEPTANCE.md). Tests must be executable; manual checks must be documented.

## 12. Dependencies
Specs 003, 014.

## 13. Migration requirements
Legacy crt.sh/headers/robots path is temporary; migrate to adapters.

## 14. Documentation requirements
Update this spec, `ACCEPTANCE.md`, `.factory/ARCHITECTURE.md`, `README.md` and `CHANGELOG.md`. Never describe planned work as implemented.
