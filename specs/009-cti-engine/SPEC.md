# SPEC 009 — CTI Engine

**Status:** Partial: IOC/STIX/repository implemented; TAXII/MISP clients pending

## 1. Business objective
Normalise and contextualise threat intelligence with provenance and sharing controls.

## 2. Technical objective
Implement IOC normalization, STIX 2.1, TAXII/MISP adapters, TLP and ATT&CK links.

## 3. Functional requirements
- IOC normalization for hashes/domains/IPs/URLs/emails.
- STIX 2.1 import/export; optional TAXII/MISP; TLP enforcement.
- Threat actor/campaign relationships and ATT&CK mapping.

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
- Offline-first and schema validated.
- No automatic blocking actions.
- Tenant isolation.

## 9. Failure scenarios
- Missing/invalid configuration fails closed.
- External source outage, malformed data, timeout and rate limit are reported, not fabricated.
- Partial results are labelled; no synthetic data is presented as real.

## 10. Test cases
- Fixture STIX/TAXII/MISP and TLP tests (planned).

## 11. Acceptance criteria
See [`ACCEPTANCE.md`](ACCEPTANCE.md). Tests must be executable; manual checks must be documented.

## 12. Dependencies
Specs 004, 010, 014.

## 13. Migration requirements
New subsystem; no legacy data migration.

## 14. Documentation requirements
Update this spec, `ACCEPTANCE.md`, `.factory/ARCHITECTURE.md`, `README.md` and `CHANGELOG.md`. Never describe planned work as implemented.
