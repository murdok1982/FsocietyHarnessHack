# CHANGELOG

All notable changes are documented here. Format: Keep a Changelog; versioning:
SemVer. This project is pre-1.0 and the API may change with explicit migration
notes.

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
