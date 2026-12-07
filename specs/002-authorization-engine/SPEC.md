# SPEC 002 — Authorization Policy Engine

**Status:** P0 implemented

## 1. Business objective
Make every external operation default-deny, explainable, scoped and revocable.

## 2. Technical objective
Implement signed documents, tenant isolation, scope matching, approvals and hash-chained decisions.

## 3. Functional requirements
- HMAC-SHA256 canonical signed, versioned documents with key id.
- Operations, targets, ports, agents and approvals are explicit.
- Expiry, not-before, engagement/document revocation, emergency cancel.
- Active scan requires approval; ADMIN cannot be delegated.
- Every decision is audited with a reason code.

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
- Tampered/expired/cross-tenant/out-of-scope/unauthorized-agent requests deny.
- Constant-time signature comparison.
- Revocation is checked again before a side effect.

## 9. Failure scenarios
- Missing/invalid configuration fails closed.
- External source outage, malformed data, timeout and rate limit are reported, not fabricated.
- Partial results are labelled; no synthetic data is presented as real.

## 10. Test cases
- Signing/tamper/wrong-key tests.
- Expiry/tenant/operation/port/agent/approval tests.
- Audit chain test.

## 11. Acceptance criteria
See [`ACCEPTANCE.md`](ACCEPTANCE.md). Tests must be executable; manual checks must be documented.

## 12. Dependencies
Spec 004 audit persistence, Spec 016 identity.

## 13. Migration requirements
Legacy YAML scope stays for compatibility; new documents are additive.

## 14. Documentation requirements
Update this spec, `ACCEPTANCE.md`, `.factory/ARCHITECTURE.md`, `README.md` and `CHANGELOG.md`. Never describe planned work as implemented.
