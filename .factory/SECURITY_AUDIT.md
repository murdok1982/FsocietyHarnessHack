# SECURITY AUDIT — PHASE 0 + P0 REMEDIATION

**Date:** 2026-12-07
**Scope:** `redteam/`, `harness2/`, `dependencies/`, `third_party/`,
`.github/workflows/`, `pyproject.toml`, Docker assets and CI.
**Method:** source review, execution of the existing suite, targeted
reproduction tests, threat modelling. Findings below were verified against the
code; no speculative vulnerabilities are listed as confirmed.

**Overall status:** `Ready for Production Delivery: NOT APPROVED`.
Critical residual issues exist in the legacy live path and the legacy
single-tenant API, and the WorkBuddy license is a legal blocker.

## Findings

### SA-001 — Legacy OSINT followed cross-origin redirects (CRITICAL, fixed)

- **Evidence:** `redteam/agents/osint_agent/skills/metadata_harvester.py` used
  `httpx.AsyncClient(follow_redirects=True)`. A target authorized as
  `example.com` could redirect to any internal or third-party host; the scope
  check applied only to the initial hostname.
- **Impact:** scope escape, SSRF, internal metadata access.
- **Fix:** `follow_redirects=False`; redirects raise a policy error.
- **Residual:** the legacy live path still does not pin DNS; migrate to the
  gateway.
- **Regression:** `test_security_regressions.py::test_metadata_harvester_refuses_redirect`.

### SA-002 — Admin API key printed to logs (CRITICAL, fixed)

- **Evidence:** `redteam/api/app.py` logged the generated admin key in plaintext.
- **Impact:** credential disclosure via logs/log aggregation.
- **Fix:** write once to `admin_api_key.txt` with mode 0600; log only the path.
- **Regression:** `test_api_hardening.py::test_admin_key_is_written_to_private_file_not_logs`.

### SA-003 — Hostname authorization without resolved-IP validation (HIGH, fixed)

- **Evidence:** `redteam/core/guardrails.py` matched strings only. Skills then
  made their own DNS/HTTP calls, so a rebinding answer could reach a private
  address and redirects were not constrained.
- **Impact:** SSRF, DNS rebinding, private-network access.
- **Fix:** new `TargetValidator` + `NetworkGateway` resolve once, reject
  non-public addresses, pin the IP, preserve SNI/Host and re-authorize redirects.
- **Residual:** legacy connectors now use `redteam/core/network.py` (pinned IP, no redirects, public-address validation); they should still migrate to the full gateway for rate limits and audit.
- **Regression:** `test_authorization_network.py` (private address, rebinding,
  IP-scope), `test_network_gateway.py` (redirects, pinning).

### SA-004 — Permissive API defaults (HIGH, fixed)

- **Evidence:** `Settings` defaulted to unsigned scope, docs enabled and fell
  back to the example scope.
- **Impact:** accidental live operation with an unsigned/demo scope; public
  attack surface via docs.
- **Fix:** signed scope required by default, example fallback disabled, docs
  disabled by default and forbidden in production.
- **Regression:** `test_api_hardening.py`, `test_config.py`.

### SA-005 — CSP allowed inline script/style (HIGH, fixed)

- **Evidence:** `redteam/api/app.py` emitted `script-src 'self' 'unsafe-inline'`
  and `style-src 'self' 'unsafe-inline'` while the dashboard used inline assets.
- **Impact:** XSS payload execution if any injection point appears.
- **Fix:** externalised `styles.css`/`app.js`, removed inline styles, strict CSP
  (`script-src 'self'; style-src 'self'`).
- **Regression:** `test_api_hardening.py::test_api_docs_disabled_by_default_and_strict_csp`.

### SA-006 — API key lifecycle missing (HIGH, fixed)

- **Evidence:** keys had no expiry, rotation or revocation.
- **Impact:** stolen keys valid forever; no incident response.
- **Fix:** `expires_at`, `rotated_at`, `revoked_at`, `last_used_at`; rotate/revoke
  endpoints; last-admin protection; startup migration.
- **Regression:** `test_api_hardening.py::test_key_rotation_invalidates_old_key`,
  `test_revocation_blocks_key_and_protects_last_admin`,
  `test_expired_api_key_is_rejected`.

### SA-007 — Unbounded rate-limiter memory (HIGH, fixed)

- **Evidence:** `redteam/api/rate_limit.py` stored one bucket per key forever.
- **Impact:** unauthenticated memory exhaustion.
- **Fix:** bounded bucket map with idle TTL and LRU eviction; configurable cap.
- **Regression:** `test_api_security.py::test_rate_limiter_evicts_idle_buckets`.

### SA-008 — `secret_scanner` crash and unrestricted local reads (HIGH/MEDIUM)

- **Evidence:** `f.__dict__` on a `slots=True` dataclass raises `AttributeError`.
  The skill also reads any local git repo.
- **Impact:** broken secret scanning; local data exposure if invoked by a
  compromised agent.
- **Fix:** `dataclasses.asdict`; file-size cap and error handling. Path
  authorization remains a MEDIUM open issue (agent workspace policy planned).
- **Regression:** `test_security_regressions.py::test_secret_scanner_returns_serialisable_findings`.

### SA-009 — nmap port/target option injection (HIGH, fixed)

- **Evidence:** `port_profiler` passed the user-controlled `ports` string to
  `nmap -p` and the target as the final argument.
- **Impact:** option injection, unintended scans/DoS.
- **Fix:** strict port-spec regex, range checks, reject targets starting with
  `-` or containing whitespace; no shell.
- **Regression:** `test_security_regressions.py::test_port_profiler_rejects_injected_port_spec`.

### SA-010 — IPv6 CIDR not recognised (MEDIUM, fixed)

- **Evidence:** `_is_cidr` used a digit/dot heuristic that rejects IPv6.
- **Impact:** IPv6 scopes silently failed to match.
- **Fix:** `ipaddress.ip_network` validation.
- **Regression:** `test_security_regressions.py::test_ipv6_cidr_scope_is_supported`.

### SA-011 — Subdomain suffix matching (MEDIUM, fixed)

- **Evidence:** `subdomain_enum` used `name.endswith(target)`, accepting
  `eviltarget.com` for target `target.com`.
- **Fix:** dot-boundary matching.
- **Regression:** `test_security_regressions.py::test_hostname_suffix_cannot_escape_scope`.

### SA-012 — Volatile event history (MEDIUM, fixed in platform; legacy pending)

- **Evidence:** `redteam/core/engine.py` kept history in a list with no
  durability, delivery tracking, retry or DLQ.
- **Impact:** mission evidence lost on crash; no replay.
- **Fix:** `EventStore` + `DurableEventBus` with WAL, hash chain, idempotency,
  retries, DLQ, checkpoints and recovery.
- **Residual:** `/api/v1` missions still use the legacy in-memory bus.
- **Regression:** `test_event_store.py`, `test_event_bus.py`.

### SA-013 — Non-atomic memory persistence (MEDIUM, fixed)

- **Evidence:** `MemoryManager.persist` wrote directly to the target JSON.
- **Impact:** truncated/corrupt memory after a crash.
- **Fix:** temp file + fsync + atomic replace.

### SA-014 — No tenant isolation in legacy API (MEDIUM, mitigated by v2)

- **Evidence:** the legacy API uses one global scope file and one SQLite DB;
  users share the engagement. Mission ownership is enforced, but tenant
  separation is absent.
- **Impact:** cross-customer data exposure in a multi-tenant deployment.
- **Status:** new engine and tenant-scoped API v2 implemented (`redteam/api/v2.py`), with v1 users carrying `tenant_id`. The legacy v1 endpoints remain single-tenant; do not deploy v1 for multiple customers.

### SA-015 — Legacy event payloads not redacted (MEDIUM, open)

- **Evidence:** `EventRecorder` stores raw payloads; skills could include
  sensitive response data. New gateway audit redacts credentials.
- **Impact:** secret leakage into the mission event stream.
- **Status:** gateway path redacts; legacy path migration pending.

### SA-016 — Container hardening (MEDIUM, fixed)

- **Evidence:** compose had `no-new-privileges` only.
- **Fix:** `cap_drop: ALL`, read-only root, tmpfs, non-root user, pids/memory
  limits.

### SA-017 — WorkBuddy EU territorial restriction (MEDIUM, legal, open)

- **Evidence:** `third_party/licenses/workbuddy-bench.LICENSE` states the
  material is not intended for use within the EU.
- **Impact:** redistribution/deployment liability.
- **Fix:** runtime excluded from wheels, sdist and Docker; `scripts/check_licenses.py` blocks restricted runtime paths in artifacts. Adapter code is Apache-2.0. Legal review is still required before using WorkBuddy data.

### SA-018 — Upstream attribution in package metadata (LOW, fixed)

- **Evidence:** `pyproject.toml` listed Google LLC as a project author.
- **Fix:** fork contributors as authors; upstream credit in README/NOTICE.

### SA-019 — Missing request correlation/consistent errors (LOW, fixed)

- **Evidence:** no request id, ad-hoc errors.
- **Fix:** `RequestContextMiddleware`, `X-Request-ID`, error envelope with code
  and request id; 5xx sanitized.

### SA-020 — Incomplete observability (INFORMATIONAL, partial)

- **Evidence:** no metrics/tracing; only ad-hoc logging.
- **Status:** JSON logging, request ids, health/readiness and audit records
  added; OpenTelemetry and metrics are planned.

### SA-021 — PDF reporting absent (INFORMATIONAL, open)

- **Evidence:** renderers support Markdown/HTML/JSON/CSV only.
- **Status:** explicitly documented as planned; not claimed.

### SA-022 — Unsigned live mode via CLI flag (MEDIUM, mitigated)

- **Evidence:** `main.py --allow-unsigned` could run live without a signature.
- **Fix:** requires `REDTEAM_ALLOW_UNSIGNED_LIVE=1`; explicitly an escape hatch
  for isolated labs.

### SA-023 — Missing tests for some legacy paths (MEDIUM, partial)

- **Evidence:** the legacy API and agents had limited security tests.
- **Fix:** added 77 platform tests and 11 regression/hardening tests (counts
  vary with selection); coverage percentage is not claimed.

## Verification evidence

Commands executed:

```bash
python -m pytest redteam/tests -q          # 57 passed
python -m pytest tests/fsociety_platform -q # 153 passed
python -m pytest -q                         # 280 passed
```

No test was skipped, xfailed or bypassed to obtain these results.

## Remediation priority

P0 fixed: SA-001, SA-002, SA-004..SA-013, SA-016..SA-019, SA-022.
P1 required before production: SA-003 legacy migration, SA-008 path policy,
SA-014 tenant API, SA-015 redaction, SA-020 metrics, independent pen test.
Legal blocker: SA-017.
