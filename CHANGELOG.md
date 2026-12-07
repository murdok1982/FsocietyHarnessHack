# CHANGELOG

All notable changes are documented here. Format: Keep a Changelog; versioning:
SemVer. This project is pre-1.0 and the API may change with explicit migration
notes.

## [0.4.0] — 2026-12-07

### Added

- OSINT engine with provenance-aware observations, CT/HTTP/DNS adapters through
  the authorized gateway, evidence linking, adapter timeout/error isolation and
  tenant/engagement-scoped collection.
- Attack-surface inventory: assets, services, technologies, snapshots,
  deterministic fingerprints, baseline and change detection.
- Version-aware vulnerability intelligence: CPE matching, version ranges,
  deduplication, KEV/EPSS-aware ranking, `INFERRED`-only findings and a
  gateway-backed NVD 2.0 adapter/parser.
- CTI: IOC normalization/defanging, TLP sharing policy, tenant-scoped durable
  repository, safe STIX 2.1 indicator parsing and TAXII/MISP feed interfaces.
- MITRE ATT&CK: versioned catalogue validation, fingerprints, tactic/technique
  lookup and defensive coverage analytics with unknown-technique reporting.
- Defensive adversary simulation: synthetic, always-labelled events, scenario
  validation, detection objectives, coverage evaluation and source safety test.
- Hybrid memory: SQLite FTS5 lexical retrieval + deterministic hashing vectors,
  tenant/namespace isolation, deletion and query-safety handling.
- Optional AI runtime: provider abstraction, gateway-backed OpenAI/Ollama
  adapters, token budgets/timeouts, prompt-injection assessment/isolation,
  strict JSON output and evidence-or-hypothesis enforcement.
- Offline PDF reporting with pagination, text escaping, simulation labels and
  optional Poppler extraction test.
- Tenant-scoped API v2: engagements, signed document issuance/revocation,
  durable events, evidence metadata/content, health and metrics; v1 users now
  carry tenant ids.
- Observability: bounded/redacted metrics registry and a tracing interface with
  an in-memory tracer.
- Evaluation lab: deterministic cases, exact/containment scoring, per-case
  failure isolation and baseline/current regression comparison.
- Dashboard platform/intelligence tabs: tenant, engagement issuance, durable
  events, evidence, health, attack surface, CTI, agents, policy, settings and
  metrics with loading/empty/error states.
- Legacy live connectors now use a pinned IP helper with Host/SNI preservation,
  public-address validation and redirect refusal (OSINT, crt.sh, NVD, nmap).
- Concrete TAXII 2.1 and MISP clients over the gateway.
- EPSS CSV and CISA KEV JSON ingestion/enrichment.
- Twelve specialist AI analyst agents with evidence contracts.
- JSONL and OTLP/HTTP metrics exporters.
- Local SBOM generator, license/artifact guard and SQLite backup/restore
  scripts.

### Changed

- Version 0.4.0; 280 tests passing (153 platform, 57 redteam).
- Authorization adds the `ai_inference` operation.
- README, specs, factory docs and CI counts updated for P1.

### Still open

- Legacy connectors pin IPs but still use the compatibility helper rather than
  the full gateway (rate limiting/audit unification pending).
- Full ATT&CK dataset import, 14-workbench dashboard, multi-process storage,
  signed release provenance and independent penetration test remain pending.
- WorkBuddy territorial restriction remains a legal blocker.

## [0.3.0] — 2026-12-07

### Added

- New `fsociety/` security core:
  - signed, versioned authorization documents with canonical JSON, HMAC-SHA256,
    constant-time comparison, expiry, not-before, approval gates and revocation;
  - default-deny policy engine with tenant/engagement isolation and a
    hash-chained decision audit;
  - DNS resolver abstraction, public-address validation, optional strict
    IP-scope enforcement and IP pinning to prevent DNS rebinding;
  - central network gateway with redirect re-authorization, credential
    stripping, TLS/SNI preservation, size/time/concurrency limits, per-host and
    global bounded rate limits, and redacted network audit;
  - SQLite WAL event store with hash chain, idempotency, replay, delivery
    tracking, checkpoints, dead-letter queue and a durable bus;
  - Pydantic agent manifests/contracts, explicit registry, runtime
    authorization, budgets, timeout, health and input/output schema validation;
  - evidence custody with immutable bytes, SHA-256, append-only hash-chained
    annotations, canonical manifests, Ed25519 checkpoints, access history and
    audited purge;
  - finding state machine with evidence requirements and terminal simulation
    labels;
  - deterministic Markdown/HTML/JSON/CSV reporting;
  - reusable API security middleware (strict CSP, request IDs, security headers,
    CORS validation);
  - typed configuration with production fail-closed validation and an operator
    CLI.
- 80 new platform tests and 11 legacy regression/hardening tests.
- Documentation: `.factory/` specifications, 21 feature specs, install/
  operations/recovery manuals, threat model, security model, data model, API
  and agent contracts, license and dependency audits.

### Security

- **Fixed:** legacy metadata harvester followed cross-origin redirects.
- **Fixed:** generated admin API key was logged in plaintext; now written once
  to a 0600 file and never logged.
- **Fixed:** API defaulted to unsigned scope, demo scope fallback and public
  docs; now default-deny and docs disabled.
- **Fixed:** CSP allowed inline scripts/styles; dashboard assets externalised
  and strict CSP enforced.
- **Fixed:** API keys had no expiry/rotation/revocation; full lifecycle added.
- **Fixed:** rate limiter grew without bound; bounded with idle/LRU eviction.
- **Fixed:** secret scanner crashed on slotted dataclasses; now serialises with
  `dataclasses.asdict` and caps file size.
- **Fixed:** nmap port/target option injection; strict validation.
- **Fixed:** IPv6 CIDR scope was not recognised.
- **Fixed:** subdomain suffix matching could accept `eviltarget.com`.
- **Fixed:** memory persistence was non-atomic; now temp + fsync + replace.
- **Fixed:** unsigned live CLI required an explicit environment escape hatch.
- **Hardened:** Docker compose with read-only root, capability drop, non-root,
  tmpfs and resource limits.

### Changed

- Package metadata: fork contributors are the authors; Google LLC is credited as
  upstream, not as an author. `NOTICE` added.
- `MANIFEST.in` and `.dockerignore` exclude restricted `third_party/wb_runner`
  material.
- API version string is now `0.3.0`; API docs and example-scope fallback are
  opt-in.
- `pyproject.toml` adds the `platform` extra, the `fsociety` CLI and dev audit
  tools; package finder includes `fsociety*`.

### Deprecated

- The legacy `redteam/` live connector path (direct httpx/nmap) is deprecated
  for production. Use the gateway; migration is tracked in `TASKS.md`.

### Not yet available

- PDF reports, full 14-workbench dashboard, AI runtime, CTI/MITRE/simulation
  engine, hybrid memory, OTel metrics/traces, API v2 tenant isolation, SBOM and
  external penetration test. See `.factory/ROADMAP.md`.

## [0.2.0] — prior state

- Harness² benchmark fork plus `redteam/` simulation, signed YAML scope,
  hashing/Chroma memory, passive OSINT, nmap/NVD, FastAPI, dashboard, Docker and
  CI (WIP).
