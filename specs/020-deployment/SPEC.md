# SPEC 020 — Configuration and Deployment

**Status:** Partial: CLI/Docker; recovery verification pending

## 1. Business objective
Run locally on Linux and Windows with secure, reproducible configuration.

## 2. Technical objective
Implement typed config, migrations, backups, recovery and optional least-privilege Docker.

## 3. Functional requirements
- Python 3.12+, local SQLite, optional Qdrant/Ollama, FastAPI, Linux/Windows.
- Local/offline/simulation/authorized modes.
- Env example, validation, health, backup/restore/upgrade.
- Docker optional and least privilege.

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
- No mandatory cloud/Docker.
- Production fails closed.
- Secrets only via environment.

## 9. Failure scenarios
- Missing/invalid configuration fails closed.
- External source outage, malformed data, timeout and rate limit are reported, not fabricated.
- Partial results are labelled; no synthetic data is presented as real.

## 10. Test cases
- Config/CLI/container smoke tests; recovery drill (planned).

## 11. Acceptance criteria
See [`ACCEPTANCE.md`](ACCEPTANCE.md). Tests must be executable; manual checks must be documented.

## 12. Dependencies
Specs 004, 014, 016.

## 13. Migration requirements
Hardened legacy Docker; add install/upgrade/recovery verification.

## 14. Documentation requirements
Update this spec, `ACCEPTANCE.md`, `.factory/ARCHITECTURE.md`, `README.md` and `CHANGELOG.md`. Never describe planned work as implemented.
