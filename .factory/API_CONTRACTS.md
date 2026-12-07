# API CONTRACTS

Base: `/api/v1`. All JSON. Authentication: `Authorization: Bearer
rt_<key_id>_<secret>` or `X-API-Key`. Keys have expiry/rotation/revocation.

## Error envelope

Every error includes a stable code and request id. `detail` is retained for
backwards compatibility with the legacy dashboard.

```json
{
  "detail": "human readable message",
  "code": "http_403",
  "request_id": "req_..."
}
```

Validation errors use `code="validation_error"` and `detail` = Pydantic errors.
5xx responses never include stack traces.

## Headers

| Header | Direction | Meaning |
|---|---|---|
| `X-Request-ID` | both | correlation id; safe values are preserved |
| `X-RateLimit-Limit` / `X-RateLimit-Remaining` | response | bucket state |
| `Retry-After` | 429 | seconds |
| `Content-Security-Policy` | response | strict, no inline script/style |
| `Strict-Transport-Security` | HTTPS response | 1 year, includeSubDomains |

## Endpoints

| Method | Path | Auth | Description |
|---|---|---|---|
| GET | `/health`, `/api/v1/health` | none | liveness |
| GET | `/api/v1/readiness` | user | ready + store/scope checks |
| GET | `/api/v1/scope` | user | engagement, expiry, targets, signed |
| GET | `/api/v1/users/me` | user | current identity |
| POST | `/api/v1/users/me/rotate` | user | rotate own key; returns new key once |
| GET | `/api/v1/users` | admin | list users |
| POST | `/api/v1/users` | admin | create user (`username`, `role`, optional `expires_at`) |
| POST | `/api/v1/users/{id}/rotate` | admin | rotate a user's key |
| POST | `/api/v1/users/{id}/revoke` | admin | revoke; last admin protected |
| POST | `/api/v1/missions` | user | create mission |
| GET | `/api/v1/missions?limit&offset` | user | list owned missions (admin: all) |
| GET | `/api/v1/missions/{id}` | owner/admin | mission detail |
| GET | `/api/v1/missions/{id}/events?after&limit` | owner/admin | event stream |
| GET | `/api/v1/missions/{id}/report` | owner/admin | Markdown report |
| POST | `/api/v1/missions/{id}/cancel` | owner/admin | cancel |

## Mission creation

```json
{
  "target": "example.com",
  "mode": "simulation",
  "attack_profile": "full_kill_chain",
  "ports": "top-1000"
}
```

- `target` must be covered by the signed scope.
- `live` requires a signed scope and (legacy path) a valid engagement date.
- `ports` accepts `top-1000` or a validated list/range (`22,80,443`, `1-1024`).
- Errors: 400 invalid input, 403 out of scope/unsigned, 422 schema.

## Mission object

```json
{
  "id": "uuid", "owner_id": "uuid", "target": "example.com",
  "mode": "simulation", "profile": "full_kill_chain",
  "status": "queued|running|completed|failed|cancelled",
  "report_path": "reports/<id>.md", "result": {}, "error": null,
  "created_at": "ISO", "updated_at": "ISO"
}
```

## Platform v2 (planned)

`/api/v2` will expose engagements, signed scope documents, authorization
decisions, evidence, findings, agent manifests/health, event replay and reports
with tenant isolation. The v2 contract will be additive and documented in
`specs/016-api-security/`.

## Security defaults

- API docs/OpenAPI disabled unless `REDTEAM_API_DOCS=1` (forbidden in
  production).
- CORS empty unless configured; wildcard + credentials rejected.
- Health endpoints are rate-limit exempt; all other `/api/` paths are limited.
- SQLite errors and internal exceptions are never returned to clients.

## API v2 (implemented)

All v2 resources are scoped by the authenticated user's `tenant_id`.

| Method | Path | Auth | Description |
|---|---|---|---|
| GET | `/api/v2/health` | user | platform store/chain health |
| GET | `/api/v2/engagements` | user | tenant-visible signed documents |
| POST | `/api/v2/engagements` | admin | issue a signed engagement document |
| POST | `/api/v2/engagements/{id}/revoke` | admin | revoke an engagement |
| GET | `/api/v2/engagements/{id}/events` | user | durable event stream |
| GET | `/api/v2/engagements/{id}/evidence` | user | evidence metadata |
| GET | `/api/v2/evidence/{id}` | user | evidence metadata + access log |
| GET | `/api/v2/engagements/{id}/attack-surface` | user | assets/technologies |
| GET/POST | `/api/v2/engagements/{id}/cti` | user/admin | list/add IOCs |
| POST | `/api/v2/engagements/{id}/osint` | admin | authorized passive collection |
| POST | `/api/v2/engagements/{id}/vulnerabilities` | admin | NVD/CPE correlation (inferred) |
| POST | `/api/v2/engagements/{id}/simulation` | admin | defensive synthetic scenario |
| GET/POST | `/api/v2/engagements/{id}/memory` | user/admin | hybrid memory search/add |
| GET | `/api/v2/agents` | admin | registered agent manifests |
| POST | `/api/v2/mitre/coverage` | admin | validate an imported catalogue and compute coverage |
| POST | `/api/v2/engagements/{id}/reports` | user | deterministic MD/HTML/JSON/CSV/PDF report |
| POST | `/api/v2/evaluation` | admin | deterministic evaluation and regression scoring |
| GET | `/api/v2/policy/decisions` | admin | authorization decision audit |
| GET | `/api/v2/settings` | admin | redacted platform settings |
| GET | `/api/v2/metrics` | admin | bounded metrics snapshot |

Document persistence across process restarts is still in-memory for v2
authorization documents; the audit log records registration. This is a known
limitation tracked in `TASKS.md`.
