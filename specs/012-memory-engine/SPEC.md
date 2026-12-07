# SPEC 012 — Memory and Knowledge Engine

**Status:** P1 implemented: FTS5 + hashing hybrid; external vectors/retention pending

## 1. Business objective
Provide durable, evidence-linked retrieval without mixing tenants or engagements.

## 2. Technical objective
Implement SQLite FTS5, vector adapters, hybrid retrieval, filters, reranking and retention.

## 3. Functional requirements
- Separate mission/engagement/intelligence/knowledge/agent memory.
- Hybrid lexical+vector retrieval with deterministic fallback.
- Tenant isolation, retention and deletion.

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
- No cross-tenant retrieval.
- Offline embeddings by default.
- No secret retention.

## 9. Failure scenarios
- Missing/invalid configuration fails closed.
- External source outage, malformed data, timeout and rate limit are reported, not fabricated.
- Partial results are labelled; no synthetic data is presented as real.

## 10. Test cases
- Retrieval/isolation/deletion/fallback tests (planned).

## 11. Acceptance criteria
See [`ACCEPTANCE.md`](ACCEPTANCE.md). Tests must be executable; manual checks must be documented.

## 12. Dependencies
Specs 014, 019.

## 13. Migration requirements
Legacy hashing backend remains as deterministic fallback; add FTS5/vector tables.

## 14. Documentation requirements
Update this spec, `ACCEPTANCE.md`, `.factory/ARCHITECTURE.md`, `README.md` and `CHANGELOG.md`. Never describe planned work as implemented.
