# ARCHITECTURE

## Deployment model

A **modular monolith** with explicit boundaries. No microservices, broker or
cloud dependency is justified at the current scale. SQLite WAL is the default
store; optional Qdrant/Ollama adapters are planned behind interfaces.

## Package layout

```
fsociety/
├── shared/                 canonical JSON, hashing, ids, clock, structured logging
├── domain/                 findings, states, severity, collections
├── security/
│   └── authorization/      documents, signing, scope, resolver, validator, engine, audit
├── infrastructure/
│   ├── persistence/        SQLite helper, event store, evidence store
│   └── network/            gateway, bounded rate limiter
├── orchestration/events/   durable bus (retry, DLQ, checkpoint, recovery)
├── agents/                 Pydantic contracts, registry, runtime, budgets, health
├── evidence/               custody façade
├── reporting/              deterministic Markdown/HTML/JSON/CSV renderers
├── api/                    reusable security middleware
└── config.py, cli.py
```

The historical `redteam/` package remains a compatibility layer. Its
guardrails, API and agents are being migrated incrementally. No legacy module
is deleted before its replacement passes equivalent tests.

## Dependency rule

```
interfaces / api ──▶ application services ──▶ domain
                          │
                          ├──▶ security policies
                          └──▶ infrastructure ports ◀── adapters
```

Domain and authorization code never import FastAPI, httpx, SQLite or an LLM
provider. Infrastructure implements ports (`Resolver`, `AuditLog`); tests
substitute deterministic adapters.

## Control flow: network request

1. Caller builds an `AuthorizationContext` (tenant, engagement, principal,
   operation, target, port, mission, permissions).
2. `NetworkGateway` parses and normalises the URL, rejects credentials,
   fragments and control characters.
3. `AuthorizationPolicyEngine` evaluates signed documents: engagement active,
   tenant, operation, target, port, agent, approval.
4. `TargetValidator` resolves DNS once, rejects non-public addresses and
   optionally requires every resolved IP to match an explicit IP/CIDR scope.
5. The gateway re-checks that the document is still active, then connects to
   the **pinned IP** with the original `Host` header and, for TLS, the original
   SNI hostname. The original hostname is never re-resolved for that hop.
6. Redirects are re-authorized as new requests; credential headers are stripped
   on cross-origin hops. Response bytes are capped.
7. The decision and a redacted request record are appended to the hash-chained
   audit log.

## Control flow: agent execution

1. `AgentRegistry` resolves an explicit manifest + trusted factory. No dynamic
   import from untrusted directories.
2. Runtime authorizes `AGENT_EXECUTE` against the document's agent allowlist and
   the principal's required permissions.
3. Input is validated against the capability JSON schema.
4. A per-mission budget lease enforces execution seconds, token budget and
   concurrency.
5. Execution is bounded by `asyncio.wait_for`; output is validated against the
   capability schema and the agent identity is checked.
6. Health, latency and outcome are recorded; errors are returned as structured
   responses, never as stack traces.

## Control flow: durable events

`publish → EventStore.append (hash-chained, idempotent) → bounded queue →
handler → retry/backoff → delivered or DLQ`. Deliveries are tracked per
subscription in SQLite, so a restart does not silently lose or duplicate work.
Checkpoints and replay support incident analysis.

## Control flow: evidence

`content → SHA-256 → immutable row → append-only annotations → manifest →
Ed25519 checkpoint`. Checkpoints bind content hashes and annotation chains.
Purge tombstones the row and records the actor/reason; physical secure deletion
of SQLite pages is documented as best-effort and requires VACUUM/backup hygiene.

## Trust boundaries

| Boundary | Control |
|---|---|
| Operator → API | API key (PBKDF2), expiration, rotation, revocation, RBAC, rate limit |
| API → policy engine | same-process call, signed document verification |
| Policy engine → DNS | injected resolver, public-address policy, pinning |
| Gateway → Internet | scheme allowlist, pinned IP, TLS/SNI, size/time caps, redirect re-auth |
| Agent → platform | manifest, allowlist, permissions, budget, timeout, schema validation |
| External content → report | treated as data, escaped, never executed; AI optional and isolated |
| Evidence → consumer | SHA-256, append-only annotations, signed manifests |

## Technology choices

- Python 3.12+; standard library for core primitives.
- SQLite WAL; no broker until measured need.
- FastAPI/Pydantic at the interface boundary.
- httpx/httpcore with pinned IP + `sni_hostname`.
- Ed25519 via `cryptography` for evidence checkpoints; explicit HMAC fallback.
- No mandatory Docker, cloud, LLM or external intelligence API.

## Known architectural debt

The legacy `redteam/` live kill chain still calls OSINT/nmapping skills without
the new gateway. It is retained for compatibility and must be migrated or
disabled for production. The legacy API is single-tenant. Both are tracked in
`TASKS.md` and block the security gate.
