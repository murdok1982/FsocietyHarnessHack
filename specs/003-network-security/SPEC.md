# SPEC 003 — Network Security Gateway

**Status:** P0 implemented; legacy migration pending

## 1. Business objective
Centralise outbound HTTP(S) so no agent can bypass scope, DNS or limits.

## 2. Technical objective
Implement URL validation, DNS pinning, redirect re-auth, TLS/SNI, size/time limits and bounded rate limits.

## 3. Functional requirements
- Only http/https; reject credentials/control chars/bad ports.
- Resolve once, reject non-public addresses, pin IP, preserve Host/SNI.
- Re-authorize redirects; strip credentials cross-origin; cap redirects.
- Enforce request/response caps, timeouts, concurrency and rate limits.
- Audit every request with redacted headers.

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
- SSRF, rebinding, redirect escape, header injection and response flooding are denied.
- TLS verification on; insecure TLS forbidden in production.

## 9. Failure scenarios
- Missing/invalid configuration fails closed.
- External source outage, malformed data, timeout and rate limit are reported, not fabricated.
- Partial results are labelled; no synthetic data is presented as real.

## 10. Test cases
- Private/rebinding tests.
- Local HTTP pinning/redirect/size/header/revocation/rate tests.

## 11. Acceptance criteria
See [`ACCEPTANCE.md`](ACCEPTANCE.md). Tests must be executable; manual checks must be documented.

## 12. Dependencies
Spec 002 authorization, Spec 019 observability.

## 13. Migration requirements
Migrate legacy OSINT/nmap skills to the gateway; delete direct HTTP calls after parity.

## 14. Documentation requirements
Update this spec, `ACCEPTANCE.md`, `.factory/ARCHITECTURE.md`, `README.md` and `CHANGELOG.md`. Never describe planned work as implemented.
