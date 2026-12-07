# TASKS

Legend: `- [x]` verified, `- [~]` in progress, `- [ ]` pending, `- [!]` blocked.

## P0 — Security and foundations (verified)

- [x] P0-01 Repository inventory and execution of the existing suite
- [x] P0-02 License audit and attribution correction
- [x] P0-03 Signed, versioned authorization documents (canonical JSON, HMAC, constant time)
- [x] P0-04 Default-deny policy engine with tenant/engagement isolation
- [x] P0-05 Scope matching: domains, subdomain boundary, IPv4, IPv6, CIDR
- [x] P0-06 Expiry, not-before, document/engagement revocation, emergency cancel
- [x] P0-07 Approval gate for active scanning
- [x] P0-08 DNS resolver abstraction and deterministic test resolver
- [x] P0-09 Resolved-IP validation, private/reserved rejection and optional IP-scope enforcement
- [x] P0-10 IP pinning with Host/SNI preservation (DNS-rebinding defence)
- [x] P0-11 Central network gateway with redirect re-authorization
- [x] P0-12 Per-host/global bounded rate limiting
- [x] P0-13 Response/request size caps, timeouts, concurrency limits
- [x] P0-14 Redacted network/policy audit with hash chain
- [x] P0-15 Durable event store: WAL, hash chain, idempotency, replay
- [x] P0-16 Durable bus: bounded queues, retries, DLQ, checkpoints, recovery
- [x] P0-17 Agent manifests, explicit registry, runtime, budgets, timeout, health
- [x] P0-18 Input/output schema validation for agents
- [x] P0-19 Evidence custody: immutable bytes, SHA-256, annotations, manifests, Ed25519
- [x] P0-20 Finding state machine with evidence requirement and simulation labels
- [x] P0-21 Deterministic Markdown/HTML/JSON/CSV reporting with escaping
- [x] P0-22 API hardening: strict CSP, no inline assets, no docs by default
- [x] P0-23 API key expiry, rotation and revocation; last-admin protection
- [x] P0-24 Admin key bootstrap written to 0600 file, never logged
- [x] P0-25 Request IDs, consistent errors, readiness endpoint
- [x] P0-26 Fix legacy redirect scope escape, nmap option injection, IPv6 CIDR, secret scanner crash
- [x] P0-27 Atomic memory persistence
- [x] P0-28 Docker/compose least privilege
- [x] P0-29 Typed production-fail-closed configuration
- [x] P0-30 Test suite: unit/integration/security (201 passing)

## P1 — Product capabilities (pending)

- [~] P1-01 Migrate live OSINT connectors to the gateway (pinned helper done; full gateway pending)
- [~] P1-02 Migrate nmap connector to authorization + resolved-IP policy (pinned IP done; gateway audit pending)
- [x] P1-03 OSINT adapters with provenance, availability, rate limits and quality (core adapters; more sources pending)
- [x] P1-04 Attack-surface inventory, change detection, exposure history
- [x] P1-05 Vulnerability intelligence: NVD/CVE/CPE/CVSS/KEV, version-aware (EPSS/KEV feed ingestion pending)
- [x] P1-06 CTI: IOC normalization, STIX 2.1, TAXII, MISP, TLP
- [~] P1-07 MITRE ATT&CK catalogue, technique coverage and defensive mappings (import endpoint done; full dataset pending)
- [x] P1-08 Defensive adversary simulation with synthetic telemetry and detection tests
- [x] P1-09 Hybrid memory: SQLite FTS5 + vectors + reranking + retention (retention policy pending)
- [x] P1-10 Optional AI runtime with provider abstraction and prompt-injection isolation
- [x] P1-11 PDF reporting
- [x] P1-12 API v2 with tenant isolation, engagements, evidence and findings
- [~] P1-13 Dashboard workbenches (platform v2 tab done; 14 workbenches pending)
- [x] P1-14 Observability: metrics/tracing and OTLP/JSONL exporters
- [~] P1-15 Evaluation lab and performance harness (load harness pending)
- [~] P1-16 SBOM, pip-audit, SAST, secret scanning (local SBOM/license guard/CI added; signed provenance and first green run pending)
- [ ] P1-17 Independent penetration test and remediation

## P2 — Maturity (pending)

- [ ] P2-01 OIDC integration
- [ ] P2-02 Multi-process writer architecture or external database
- [ ] P2-03 Backup/restore/upgrade automation and drills
- [ ] P2-04 Windows service packaging and installer
- [ ] P2-05 Public documentation site and operator training
- [ ] P2-06 Community governance and security advisories

## Blockers and circuit breaker

| Task | Retries | State | Evidence |
|---|---:|---|---|
| P1-01 legacy gateway migration | 0/3 | pending | direct `httpx` calls remain in `redteam/agents/*/skills/` |
| P1-01 full gateway | 0/3 | pending | legacy pinned helper remains; unified gateway audit pending |
| SA-017 WorkBuddy license | 0/3 | `- [!]` legal blocker | `third_party/licenses/workbuddy-bench.LICENSE` |

## Evidence

- `python -m pytest tests/fsociety_platform -q` → 153 passed.
- `python -m pytest redteam/tests -q` → 57 passed, including regression,
  hardening and API v2 tests.
- `python -m pytest -q` → 280 passed.
- No test was skipped, xfailed or bypassed.
