# SYSTEM DESIGN

## Runtime components

| Component | Responsibility | Lifecycle |
|---|---|---|
| `AuthorizationPolicyEngine` | register/revoke signed docs; evaluate decisions; audit | process lifetime |
| `TargetValidator` | DNS resolution, public-address checks, optional IP-scope enforcement | per request |
| `NetworkGateway` | URL/redirect policy, TLS, limits, rate limits, audit | one per platform |
| `EventStore` | durable event log, deliveries, DLQ, checkpoints | process lifetime |
| `DurableEventBus` | subscribers, bounded queues, retries, graceful stop | start/stop |
| `AgentRegistry` | explicit manifests + factories | startup |
| `AgentRuntime` | authorization, budgets, timeout, health | process lifetime |
| `EvidenceStore` | immutable bytes, annotations, manifests, checkpoints | process lifetime |
| `SqliteAuditLog` | hash-chained policy/network audit | process lifetime |
| FastAPI app | v1 compatibility API + dashboard | uvicorn lifespan |

## Startup sequence

1. Load and validate `PlatformSettings` (production fails closed).
2. Create data directories with restrictive permissions.
3. Open SQLite stores; run schema migrations; enable WAL.
4. Load the authorization signing key from the environment.
5. Load scope documents (legacy API) or issue new signed documents (platform).
6. Register explicit agent manifests.
7. Start the durable bus (recovery scans undelivered events).
8. Expose readiness only after stores and scope are valid.

## Shutdown sequence

1. Stop accepting new API work.
2. Cancel or drain mission tasks; persist terminal status.
3. `DurableEventBus.stop(graceful_timeout)` waits for queues, then cancels
   workers. Persisted events remain available for recovery.
4. Close shared SQLite resources. No mission state depends on process memory.

## Mission lifecycle (legacy compatibility path)

`queued → running → completed | failed | cancelled`

- Creation authorizes the target and, for `live`, requires a signed scope.
- A bounded semaphore limits concurrent missions.
- Events are persisted by `EventRecorder`.
- Cancellation cancels the asyncio task and records the operator reason.
- A mission timeout marks the mission failed with a structured error.

## Mission lifecycle (platform target)

`authorized → planned → collecting → analyzing → validating → reported`

Each transition produces an `EventEnvelope` with `correlation_id`, `causation_id`,
`mission_id`, `engagement_id`, `agent_id`, `schema_version` and
`execution_context`. Evidence is linked before a finding can be `VALIDATED`.

## Error model

- Expected domain errors derive from `FsocietyError` and carry a stable `code`.
- Authorization failures carry the full `PolicyDecision` (reason, document,
  resolved IPs) but never secrets.
- Agent failures return `AgentStatus.ERROR/TIMEOUT` with a sanitized message.
- API errors return `{detail, code, request_id}`; 5xx never exposes stack traces.
- Event handler failures retry, then enter the DLQ; the bus never crashes the
  publisher.

## Storage design

- One SQLite database per concern: events, evidence, audit.
- WAL + `synchronous=NORMAL` + busy timeout.
- Append-only hash chains for events, audit and annotations.
- One connection per operation; a lock serialises writes within a process.
- Cross-process concurrency assumes a single writer process; multi-process
  deployments must move to a dedicated writer or external database.

## Backpressure and limits

- Per-subscription bounded queues (default 1000).
- Connection semaphore (default 16).
- Response cap (default 2 MB) and request cap (default 1 MB).
- Per-host and global token buckets with bounded bucket maps.
- Per-mission execution/token budgets and a concurrency semaphore.

## Extension points

- `Resolver` for DNS.
- `AuditLog` for storage.
- `EvidenceSigner` for Ed25519/HMAC.
- `AgentFactory` for trusted plugins (manifests only from disk).
- Report renderers by format.
- Future connectors must accept the `NetworkGateway` and an operation class.
