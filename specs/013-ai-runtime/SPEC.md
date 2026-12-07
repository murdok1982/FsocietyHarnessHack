# SPEC 013 — AI Runtime and Multi-Agent Intelligence

**Status:** P1 implemented: runtime, providers, evidence gate; specialist agents pending

## 1. Business objective
Improve analysis and prioritisation without making AI an execution or evidence authority.

## 2. Technical objective
Implement provider abstraction, routing, structured output, budgets and prompt-injection isolation.

## 3. Functional requirements
- Ollama/OpenAI-compatible providers, task routing, token budgets, timeouts and health.
- Structured output validation and evidence/hypothesis labels.
- External content is data, never instructions.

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
- Core works without an LLM.
- No unauthorized tools/network/secrets.
- Every conclusion is evidence-linked or a hypothesis.

## 9. Failure scenarios
- Missing/invalid configuration fails closed.
- External source outage, malformed data, timeout and rate limit are reported, not fabricated.
- Partial results are labelled; no synthetic data is presented as real.

## 10. Test cases
- Mock provider/schema/injection/budget tests (planned).

## 11. Acceptance criteria
See [`ACCEPTANCE.md`](ACCEPTANCE.md). Tests must be executable; manual checks must be documented.

## 12. Dependencies
Specs 005, 012, 014.

## 13. Migration requirements
New optional subsystem; disabled by default.

## 14. Documentation requirements
Update this spec, `ACCEPTANCE.md`, `.factory/ARCHITECTURE.md`, `README.md` and `CHANGELOG.md`. Never describe planned work as implemented.
