# ACCEPTANCE CRITERIA

Status is verified only by executable evidence. Planned criteria remain `[ ]`.

## Authorization

- [x] AC-01 Unsigned authorization documents are rejected.
- [x] AC-02 A tampered document is rejected.
- [x] AC-03 A document signed with another key is rejected.
- [x] AC-04 Expired and not-yet-valid documents deny.
- [x] AC-05 Tenant mismatch denies.
- [x] AC-06 Operation not granted denies.
- [x] AC-07 Port not granted denies.
- [x] AC-08 Subdomain boundary cannot escape scope.
- [x] AC-09 IPv6 CIDR scope matches correctly.
- [x] AC-10 Engagement and document revocation deny and block pre-connect recheck.
- [x] AC-11 Active scan requires a valid approval.
- [x] AC-12 Agent execution requires an agent allowlist and required permissions.
- [x] AC-13 Decisions are audited with allow/deny and a valid hash chain.
- [x] AC-14 `ADMIN` cannot be delegated through an engagement document.

## Network

- [x] AC-15 Authorization resolves DNS and pins a validated public IP.
- [x] AC-16 Private/loopback/link-local/reserved resolution is rejected.
- [x] AC-17 DNS rebinding is detected on the next request.
- [x] AC-18 Optional strict mode requires every resolved IP to be explicitly scoped.
- [x] AC-19 Redirects are re-authorized and cross-origin credential headers stripped.
- [x] AC-20 Response size limits abort oversized bodies.
- [x] AC-21 Header injection and gateway-controlled headers are rejected.
- [x] AC-22 Per-host rate limiting rejects excess requests.
- [x] AC-23 Network audit redacts credentials and records pinned IP/status.
- [x] AC-24 Revocation between decision and connection is blocked.

## Events

- [x] AC-25 Event append is idempotent by `event_id`.
- [x] AC-26 Event ordering and replay by correlation are deterministic.
- [x] AC-27 Event hash chain detects tampering.
- [x] AC-28 Handler failure retries and then enters the DLQ.
- [x] AC-29 Persisted events are recovered by a new bus instance.
- [x] AC-30 Graceful stop does not duplicate delivered events.

## Agents

- [x] AC-31 Duplicate agent version and capability names are rejected.
- [x] AC-32 Registry resolves the highest capability version.
- [x] AC-33 Missing permission denies.
- [x] AC-34 Timeout produces a structured `TIMEOUT` response.
- [x] AC-35 Per-mission budget rejects over-budget execution.
- [x] AC-36 Input/output schema validation rejects malformed payloads.

## Evidence and findings

- [x] AC-37 Evidence content hash is verified and tampering is detected.
- [x] AC-38 Annotations are append-only and hash-chained.
- [x] AC-39 Ed25519 checkpoints verify and detect content changes.
- [x] AC-40 Purge tombstones content and records actor/reason.
- [x] AC-41 `VALIDATED` requires evidence; `SIMULATED` requires a label and cannot validate.
- [x] AC-42 Reports include evidence, state, confidence and a simulation warning.

## API

- [x] AC-43 API docs are disabled by default and the strict CSP has no inline script/style.
- [x] AC-44 Dashboard assets are external and contain no inline style/script.
- [x] AC-45 Admin bootstrap key is written 0600 and not logged.
- [x] AC-46 Key rotation invalidates the old key.
- [x] AC-47 Revocation blocks the key and the last admin cannot be revoked.
- [x] AC-48 Expired keys are rejected.
- [x] AC-49 Request IDs are returned and preserved when safe.
- [x] AC-50 Validation errors include a code and request id.
- [x] AC-51 Rate-limiter bucket map is bounded.
- [x] AC-52 Readiness reports database and scope health.

## Legacy regressions

- [x] AC-53 Legacy metadata harvester refuses redirects.
- [x] AC-54 Legacy IPv6 CIDR scope works.
- [x] AC-55 Legacy subdomain suffix cannot escape scope.
- [x] AC-56 Legacy secret scanner returns serializable findings.
- [x] AC-57 nmap port/target option injection is rejected.

## Configuration and supply chain

- [x] AC-58 Production requires a ≥32-byte authorization secret.
- [x] AC-59 Wildcard CORS with credentials is rejected.
- [x] AC-60 Secrets are redacted from configuration representations.
- [x] AC-61 Docker compose drops capabilities, uses a non-root user and read-only root.
- [ ] AC-62 SBOM, pip-audit, SAST and secret scanning run in CI (workflow added; first green run pending).
- [ ] AC-63 WorkBuddy restricted material excluded from all publishable artifacts (excluded from wheel/sdist/Docker; public Git tree still contains it).
- [ ] AC-64 Independent penetration test completed.
- [ ] AC-65 Legacy live connectors fully migrated to the gateway.
- [ ] AC-66 API v2 tenant isolation verified.
- [ ] AC-67 PDF report generation.
- [ ] AC-68 Full 14-workbench dashboard.
- [ ] AC-69 OpenTelemetry metrics/traces.
- [ ] AC-70 Evaluation lab and load tests.

## P1 — Intelligence and product capabilities (0.4.0)

- [x] AC-71 OSINT adapters use the gateway and link observations to evidence.
- [x] AC-72 OSINT adapter failures/timeouts are isolated and reported without fabricated data.
- [x] AC-73 Attack-surface ingestion produces a deterministic baseline snapshot.
- [x] AC-74 Added/removed assets and technologies are detected on the next ingest.
- [x] AC-75 Vulnerability CPE/version matches are `INFERRED`, never auto-validated.
- [x] AC-76 KEV/EPSS/CVSS ranking and duplicate CVE deduplication work.
- [x] AC-77 NVD 2.0 parsing uses the gateway with the passive operation.
- [x] AC-78 IOC normalization/defanging and TLP sharing policy are enforced.
- [x] AC-79 STIX 2.1 supported indicators parse; unsupported patterns are reported.
- [x] AC-80 CTI repository is tenant-scoped and TLP-filtered.
- [x] AC-81 ATT&CK catalogue validates tactics/techniques and reports unknown ids.
- [x] AC-82 Coverage analytics report covered, missing and unknown techniques.
- [x] AC-83 Simulation events are always labelled and detection coverage is deterministic.
- [x] AC-84 Simulation source has no execution/network/offensive primitives.
- [x] AC-85 Hybrid memory retrieves with FTS5 + vectors and isolates tenant/namespace.
- [x] AC-86 Memory deletion and hostile query strings are handled safely.
- [x] AC-87 AI claims require evidence or an explicit hypothesis label.
- [x] AC-88 Prompt injection is flagged and untrusted content is wrapped as data.
- [x] AC-89 AI budgets/timeouts/model allowlists are enforced.
- [x] AC-90 PDF reports are valid, paginated, escaped and simulation-labelled.
- [x] AC-91 API v2 scopes engagements/events/evidence by tenant.
- [x] AC-92 API v2 exposes signed document issuance and revocation.
- [x] AC-93 Metrics are bounded/redacted and tracing records success/errors.
- [x] AC-94 Evaluation lab isolates case failures and detects regressions.
- [x] AC-95 Dashboard platform tab exposes v2 tenant/engagement/evidence/health states.
- [x] AC-96 Concrete TAXII/MISP clients.
- [ ] AC-97 Full ATT&CK/EPSS/KEV dataset ingestion.
- [ ] AC-98 14-workbench dashboard and accessibility audit.
- [x] AC-99 OTLP/JSONL metrics exporters.
- [x] AC-100 Specialist AI agents (12) with evidence contracts.
