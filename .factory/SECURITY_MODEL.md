# SECURITY MODEL

## 1. Authorization

**Model:** default deny, capability-based, per engagement, with optional
approval gates.

An `AuthorizationDocument` contains:

- `doc_id`, `schema_version`, `tenant_id`, `engagement_id`, `issuer`;
- `issued_at`, `not_before`, `expires_at` (timezone-aware);
- allowed `operations` (`passive_osint`, `active_scan`, `http_request`,
  `dns_resolve`, `agent_execute`, `evidence_read`, `report_generate`,
  `ai_inference`, `telemetry_export`, `simulation_run`);
- `targets` (domain, IPv4, IPv6, CIDR; optional subdomains);
- `allowed_ports`, `allowed_agents`, `approvals`;
- `key_id` and an HMAC-SHA256 signature over canonical JSON.

**Verification:** canonical JSON, domain-separated HMAC, constant-time compare.
The key identifier is covered by the signature. Unsigned or tampered documents
are rejected before registration.

**Revocation:** engagement-level and document-level, recorded with actor,
reason and timestamp. The gateway re-checks activity immediately before
connecting, narrowing the authorization-to-connection window.

**Approvals:** `active_scan` requires an unexpired approval from a named
approver. `ADMIN` cannot be delegated through an engagement document.

**Tenant isolation:** documents and decisions carry tenant and engagement IDs.
A request from another tenant is denied even if the engagement ID matches.

## 2. Target validation and DNS

- Hostnames are normalised (IDNA, lowercase, no trailing dot, label checks).
- Subdomains match only on a dot boundary: `example.com` covers
  `api.example.com`, not `badexample.com`.
- IPv4/IPv6 literals and CIDR networks are supported.
- DNS is resolved through an injected resolver with timeout.
- **Every** resolved address must be globally routable; private, loopback,
  link-local, multicast, reserved, CGNAT, documentation and IPv4-mapped ranges
  are rejected.
- The connection uses the first validated address (pinned) with the original
  `Host` header and TLS SNI. A second DNS answer cannot redirect the connection.
- Optional `require_resolved_ip_scope` demands that every resolved IP also match
  an explicit IP/CIDR grant.

Residual: the legacy `redteam/` live skills still perform their own HTTP/nmap
calls and do not use the gateway. They are not production-approved.

## 3. Network gateway

- Only `http`/`https`; no credentials, fragments or control characters in URLs.
- Header injection (CRLF) and gateway-controlled headers (`Host`,
  `Content-Length`, `Connection`) are rejected.
- Redirects are followed up to a small limit; each hop is re-authorized and
  re-resolved; sensitive headers are stripped cross-origin.
- TLS verification is on by default; insecure TLS is forbidden in production.
- Response/request size caps, connect/read/total timeouts, bounded concurrency.
- Per-host and global token buckets; bucket maps are bounded and idle-evicted.
- Audit records redact `Authorization`, `Cookie`, `X-API-Key` and similar keys.

## 4. Identity and API

- API keys use the format `rt_<key_id>_<secret>`; secrets are PBKDF2-HMAC-SHA256
  with per-key salt and 200k iterations.
- Keys have `active`, `expires_at`, `revoked_at`, `rotated_at`, `last_used_at`.
- Rotation replaces the key id and hash; the old key stops working immediately.
- Revocation disables the key; the last administrator cannot be revoked.
- Authentication uses constant-time comparison and returns a single generic 401.
- RBAC: `admin` and `user`; mission ownership is enforced for users; admins may
  see all.
- Rate limits are keyed by hashed API key or client IP; health/readiness are
  exempt.
- Security headers: strict CSP (`script-src 'self'`, `style-src 'self'`),
  `nosniff`, `DENY`, no-referrer, Permissions-Policy, COOP/CORP, HSTS on TLS.
- CORS is empty by default; wildcard + credentials is rejected.
- API docs are disabled unless explicitly enabled (and forbidden in production).

## 5. Secrets

- Secrets come from environment variables; they are excluded from dataclass
  representations and redacted in logs/audit.
- The first-boot admin key is written once to `admin_api_key.txt` with mode 0600
  and never logged.
- Authorization and evidence signing keys are not stored in source control.
- `.env` and runtime databases are gitignored.

## 6. Evidence integrity

- Content is stored as immutable bytes with SHA-256 and size.
- Annotations are append-only and hash-chained per evidence item.
- Manifests are canonical JSON with a manifest hash.
- Checkpoints use Ed25519 when available; the HMAC fallback is explicitly
  labelled `hmac-sha256-fallback` and never silently substituted.
- Purge tombstones the content, records actor/reason, and is best-effort at the
  filesystem level. Operators must follow the recovery manual for backups.

## 7. Application security posture

- No `eval`/`exec` of external content; agent plugins are trusted factories.
- No dynamic import from untrusted manifest directories.
- SQL uses parameters; report HTML escapes all values; CSV uses the csv module.
- External content is data, never instructions (prompt-injection isolation
  applies to the optional AI layer).
- Errors returned to clients are sanitized; stack traces stay in logs.

## 8. Residual risks

1. Legacy live OSINT/nmap path lacks gateway pinning.
2. Legacy API is single-tenant with a global scope.
3. WorkBuddy Bench has an EU territorial restriction and must not be
   redistributed or deployed without legal review.
4. Single-process SQLite writer assumption; multi-process requires redesign.
5. No independent penetration test or external audit yet.
