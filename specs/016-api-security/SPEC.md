# SPEC 016 — API and Identity Security

**Status:** P0 implemented; API v2 tenant isolation pending

## 1. Business objective
Expose the platform over a hardened API with strong identity lifecycle and secure defaults.

## 2. Technical objective
Harden v1, add request correlation, consistent errors, RBAC, key lifecycle, bounded rate limits and headers.

## 3. Functional requirements
- Bearer/X-API-Key with PBKDF2, expiry/rotation/revocation and last-admin protection.
- Owner-scoped missions; admin visibility; readiness/health.
- Strict CSP, security headers, docs disabled by default, restricted CORS.
- Request IDs and sanitized errors.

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
- No default production credentials or credential logging.
- Bounded rate limiter.
- Tenant isolation in v2.

## 9. Failure scenarios
- Missing/invalid configuration fails closed.
- External source outage, malformed data, timeout and rate limit are reported, not fabricated.
- Partial results are labelled; no synthetic data is presented as real.

## 10. Test cases
- Auth/isolation/rotation/revocation/expiry/rate-limit/CSP/request-id tests.

## 11. Acceptance criteria
See [`ACCEPTANCE.md`](ACCEPTANCE.md). Tests must be executable; manual checks must be documented.

## 12. Dependencies
Specs 002, 019.

## 13. Migration requirements
Legacy v1 remains single-tenant; add v2 tenant-aware endpoints.

## 14. Documentation requirements
Update this spec, `ACCEPTANCE.md`, `.factory/ARCHITECTURE.md`, `README.md` and `CHANGELOG.md`. Never describe planned work as implemented.
