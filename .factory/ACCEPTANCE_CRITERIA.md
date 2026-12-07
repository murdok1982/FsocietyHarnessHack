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
