# ROADMAP

## P0 — Security and foundations (delivered, verified)

- Repository audit and license report.
- Signed authorization engine with default deny, tenant/engagement isolation,
  expiry, revocation, approvals and audit.
- DNS resolution, public-address validation, IP pinning and redirect
  re-authorization.
- Central network gateway with limits and bounded rate limiting.
- Durable event store/bus with idempotency, retries, DLQ, checkpoints, recovery.
- Agent contracts, registry, runtime, budgets and health.
- Evidence custody with SHA-256, append-only annotations and Ed25519 checkpoints.
- Finding state machine and deterministic reports.
- API hardening, key lifecycle, CSP, request IDs.
- Regression fixes for redirects, nmap option injection, IPv6 CIDR and secret
  scanning.
- 201 passing tests; production-fail-closed configuration.

## P1 — Product capabilities (next)

1. **Finish the security migration.** Route every legacy live connector through
   the gateway and delete direct HTTP/nmap calls. Remove the legacy unsigned
   path. Add tenant-aware API v2.
2. **OSINT engine.** Adapters with availability/quality/rate-limit metadata and
   provenance. Passive by default.
3. **Attack surface.** Asset inventory, relationships, service/technology
   history, change detection, risk classification.
4. **Vulnerability intelligence.** NVD/CVE/CPE/CVSS/EPSS/KEV, version-aware
   correlation, confidence and remediation. Never auto-confirm a finding from a
   product/version match.
5. **CTI.** IOC normalization, hashes/domains/IPs/URLs, STIX 2.1, TAXII, MISP,
   TLP and ATT&CK mapping.
6. **MITRE + simulation.** Versioned scenarios, synthetic telemetry, detection
   objectives, SIEM adapters, coverage reports. Defensive only.
7. **Memory.** SQLite FTS5 + vector retrieval, metadata filters, reranking,
   deduplication, evidence-linked retrieval, retention.
8. **AI runtime (optional).** Provider abstraction (Ollama/OpenAI-compatible),
   task routing, structured output, token budgets, prompt-injection isolation,
   contradiction detection, confidence calibration. Core features never depend
   on it.
9. **Evidence + reporting.** PDF, evidence annex, reproducible exports.
10. **Dashboard.** Command Center, Mission Control, OSINT, Attack Surface,
    Vulnerability, CTI, MITRE, Simulation, Agents, Evidence Vault, Reports,
    Policy Center, Settings, Evaluation Lab.
11. **Observability.** OpenTelemetry, metrics, queue/budget dashboards, health.
12. **Release engineering.** SBOM, pip-audit, SAST, secret scanning, signed
    artifacts, installation/upgrade/recovery docs.

## P2 — Maturity

OIDC, multi-process architecture, Windows packaging, backups/restore automation,
performance lab at scale, external audit and community governance.

## Sequencing rule

No visual or AI feature is prioritized over an unresolved critical or high
security issue. The security gate must be green before P1 feature work is
declared release-ready.
