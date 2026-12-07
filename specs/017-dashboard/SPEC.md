# SPEC 017 — Professional Dashboard

**Status:** Partial: platform v2 workbench implemented; 14 workbenches pending

## 1. Business objective
Give operators a dense, accessible command center for missions, evidence and policy.

## 2. Technical objective
Evolve the console or add a React/TS/Vite frontend with the documented design system and 14 workbenches.

## 3. Functional requirements
- Command Center, Mission Control, OSINT, Attack Surface, Vulnerability, CTI, MITRE, Simulation, Agents, Evidence, Reports, Policy, Settings, Evaluation.
- Real-time state, search/filter, evidence exploration, history.
- Loading/empty/error states; responsive 375/768/1440.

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
- WCAG AA contrast and keyboard navigation.
- No fake metrics or simulated operational status.

## 9. Failure scenarios
- Missing/invalid configuration fails closed.
- External source outage, malformed data, timeout and rate limit are reported, not fabricated.
- Partial results are labelled; no synthetic data is presented as real.

## 10. Test cases
- Component/a11y/responsive/visual tests (planned).

## 11. Acceptance criteria
See [`ACCEPTANCE.md`](ACCEPTANCE.md). Tests must be executable; manual checks must be documented.

## 12. Dependencies
Specs 016, 019.

## 13. Migration requirements
Existing static console is maintained and CSP-compatible; new frontend is optional.

## 14. Documentation requirements
Update this spec, `ACCEPTANCE.md`, `.factory/ARCHITECTURE.md`, `README.md` and `CHANGELOG.md`. Never describe planned work as implemented.
