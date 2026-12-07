# FSOCIETY // MASTER SPECIFICATION

**Status:** P0 implemented and verified; P1/P2 planned. This document is the
single source of truth for scope and completion. It does not claim features
that are not implemented.

**Product:** local-first, evidence-first security operations platform for
authorized assessment, cyber intelligence, attack-surface management,
defensive adversary simulation, evidence custody and explainable reporting.

**Repository:** `https://github.com/murdok1982/FsocietyHarnessHack`

## 1. Mission

Turn collected information into explainable, evidence-backed security
decisions. The platform must be usable without an LLM, without cloud
connectivity and without mandatory external APIs. AI, when enabled, improves
analysis but is never an execution authority or an evidence source.

## 2. Hard constraints

1. Every externally visible operation is authorized before any side effect.
2. Authorization is default-deny, signed, versioned, expiring and revocable.
3. Hostname authorization does not blindly trust DNS; resolved addresses are
   validated and pinned before connection.
4. Network access is centralised in one gateway with redirect re-authorization.
5. Findings distinguish `OBSERVED`, `INFERRED`, `VALIDATED`, `SIMULATED`,
   `NOT_TESTED`, `INCONCLUSIVE` and `BLOCKED`.
6. No fabricated findings. No simulation presented as a real result.
7. LLM output is never authoritative evidence.
8. Every durable operation is recorded and replayable.
9. The platform does not implement malware, exploitation, C2, exfiltration,
   credential theft or anti-forensics.
10. Upstream attribution, licenses and third-party notices are preserved.

## 3. Delivered in P0 (verified)

| Capability | Implementation | Verification |
|---|---|---|
| Signed, versioned authorization documents | `fsociety/security/authorization/` | `tests/fsociety_platform/test_authorization_*.py` |
| Default-deny policy engine, tenant/engagement isolation, approvals, revocation | `authorization/engine.py`, `models.py` | engine tests |
| Scope matching with IPv4/IPv6/CIDR and safe subdomain boundaries | `authorization/models.py`, `scope.py` | signing/engine tests |
| DNS resolution, private-address rejection and IP pinning | `authorization/validator.py`, `resolver.py` | network authorization tests |
| Central network gateway with redirect re-auth, size/time limits, rate limits, redaction | `infrastructure/network/gateway.py` | `test_network_gateway.py` |
| Durable event store (WAL, hash chain, idempotency, replay, checkpoints) | `infrastructure/persistence/event_store.py` | `test_event_store.py` |
| Durable bus with bounded queues, retries, DLQ, recovery | `orchestration/events/bus.py` | `test_event_bus.py` |
| Agent manifests, registry, runtime, budgets, health | `fsociety/agents/` | `test_agent_runtime.py` |
| Evidence custody, SHA-256 integrity, append-only annotations, Ed25519 checkpoints | `infrastructure/persistence/evidence_store.py` | `test_evidence_custody.py` |
| Findings with validation states and evidence requirements | `domain/findings.py` | reporting/evidence tests |
| Deterministic reports (Markdown/HTML/JSON/CSV) | `reporting/renderers.py` | `test_reporting.py` |
| Hardened API (strict CSP, no docs by default, key lifecycle, bounded rate limiter, request IDs) | `redteam/api/`, `fsociety/api/security.py` | `redteam/tests/test_api_hardening.py` |
| Legacy security regressions fixed | `guardrails.py`, `port_profiler.py`, `secret_scanner.py`, `metadata_harvester.py` | `test_security_regressions.py` |
| Typed configuration with production fail-closed validation | `fsociety/config.py` | `test_config.py` |
| Operator CLI | `fsociety/cli.py` | `python -m fsociety.cli --help` |
| OSINT adapters + evidence links | `fsociety/intelligence/osint/` | `test_osint_engine.py` |
| Attack-surface inventory + change detection | `fsociety/assessment/` | `test_attack_surface.py` |
| Vulnerability correlation + NVD adapter | `fsociety/intelligence/vulnerability/` | `test_vulnerability_intelligence.py`, `test_nvd_adapter.py` |
| CTI normalization/STIX/repository | `fsociety/intelligence/cti/` | `test_cti_engine.py` |
| MITRE catalogue/coverage | `fsociety/intelligence/mitre/` | `test_mitre.py` |
| Defensive simulation | `fsociety/simulation/` | `test_simulation.py` |
| Hybrid memory | `fsociety/memory/` | `test_memory.py` |
| Optional AI runtime + providers | `fsociety/ai/` | `test_ai_runtime.py` |
| PDF reporting | `fsociety/reporting/pdf.py` | `test_pdf_reporting.py` |
| Tenant-scoped API v2 | `redteam/api/v2.py`, `fsociety/api/platform.py` | `test_api_v2.py` |
| Metrics/tracing | `fsociety/observability/` | `test_observability.py` |
| Evaluation lab | `fsociety/evaluation/` | `test_evaluation_lab.py` |

## 4. Not yet delivered (planned)

- Concrete TAXII/MISP clients and full ATT&CK/EPSS/KEV dataset ingestion.
- Full 14-workbench dashboard (platform v2 workbench exists).
- OpenTelemetry exporters and production dashboards.
- OIDC and specialized AI agents/multi-agent review.
- Retention policies and multi-process storage.
- Removal of the legacy live path once the new gateway-based connectors pass
  equivalent tests.
- SBOM/release automation, independent penetration test and legal review.

## 5. Acceptance criteria

The canonical criteria are in `.factory/ACCEPTANCE_CRITERIA.md` and mapped to
code/tests in `.factory/AC_TRACEABILITY.md`. P0 criteria are marked `[x]`;
planned criteria remain `[ ]` and must not be reported as complete.

## 6. Definition of done for a module

Specification, architecture note, implementation, unit/integration/security
tests, error handling, structured logging, documentation, acceptance criteria
and traceability. A release additionally requires dependency and license
audits, SBOM, installation/upgrade/recovery verification and a security review.

## 7. Current release position

P0 is a verified engineering foundation, not a production release. The
security gate is **not approved** because the legacy live path, legacy
multi-tenant API and the WorkBuddy license restriction remain open. See
`.factory/SECURITY_AUDIT.md`, `.factory/LICENSE_AUDIT.md` and
`.factory/RELEASE_CHECKLIST.md`.
