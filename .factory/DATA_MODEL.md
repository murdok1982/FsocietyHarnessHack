# DATA MODEL

All durable stores are SQLite (WAL) by default. Every table has an explicit
schema in code; migrations are additive and checked at startup.

## 1. Authorization documents

Authorization documents are immutable signed values. They are held in memory
by the policy engine and persisted for audit as public JSON (no secrets) in the
audit log (`authorization_document_registered`). A future `authorization_documents`
table will add indexed historical queries.

Key fields:

| Field | Type | Notes |
|---|---|---|
| doc_id | text | unique, `authz_<uuid>` |
| schema_version | text | `"1"` |
| tenant_id / engagement_id | text | isolation |
| issuer | text | principal that issued it |
| issued_at / not_before / expires_at | ISO-8601 UTC | timezone-aware |
| operations | set | explicit grants |
| targets | list | domain/IPv4/IPv6/CIDR + subdomain flag |
| allowed_ports | list[int] | 1..65535 |
| allowed_agents | list[text] | agent allowlist |
| approvals | list | operation, approver, window |
| key_id / signature | text | HMAC-SHA256 |

## 2. Audit log (`audit.db`)

```sql
audit_log(
  id INTEGER PRIMARY KEY,
  category TEXT,           -- authorization_decision | network_request | agent_execution ...
  created_at TEXT,
  payload_json TEXT,
  prev_hash TEXT,
  entry_hash TEXT UNIQUE
)
```

Hash chain: `entry_hash = SHA256(canonical_json({prev_hash, category,
created_at, payload_sha256}))`. `verify_chain()` recomputes it. Categories
include authorization decisions, document registration, revocation, network
requests and agent executions.

## 3. Events (`events.db`)

```sql
events(
  global_seq INTEGER PRIMARY KEY AUTOINCREMENT,
  event_id TEXT UNIQUE, correlation_id TEXT, causation_id TEXT,
  mission_id TEXT, engagement_id TEXT, agent_id TEXT,
  event_type TEXT, schema_version INTEGER, timestamp_utc TEXT,
  source TEXT, payload_json TEXT, execution_context_json TEXT,
  recorded_at TEXT, prev_hash TEXT, entry_hash TEXT
)
event_deliveries(subscription_id, event_id, status, attempts, last_error, updated_at,
                 PRIMARY KEY(subscription_id, event_id))
dead_letters(id, subscription_id, event_id, attempts, error, payload_json, created_at)
event_checkpoints(subscription_id PRIMARY KEY, last_global_seq, updated_at)
```

- Idempotency: `event_id` unique; duplicate append returns the original sequence.
- Integrity: per-event hash chain.
- Delivery: `pending|delivered|failed|dead`; recovery reads undelivered rows.
- Replay: ordered by `global_seq`, filterable by correlation/mission/engagement.

## 4. Evidence (`evidence.db`)

```sql
evidence(evidence_id PK, engagement_id, mission_id, kind, source,
         collection_method, collected_at, observed_at, sha256, size,
         media_type, content BLOB, validation_state, confidence, agent_id,
         metadata_json, tombstoned, created_at)
evidence_annotations(id PK, evidence_id FK, author, text, created_at,
                     prev_hash, entry_hash)
evidence_access(id PK, evidence_id, actor, action, purpose, created_at)
evidence_checkpoints(checkpoint_id PK, engagement_id, manifest_json,
                     manifest_sha256, signature_b64, algorithm, public_key, created_at)
```

- Original content is immutable; only purge sets `content=NULL` and
  `tombstoned=1`, with an access record.
- Annotations are append-only and hash-chained per evidence item.
- Manifests sort entries by `evidence_id`; the manifest hash is computed over
  the canonical object without its own `manifest_sha256` field.
- Ed25519 signature covers the full manifest; the algorithm is stored.

## 5. Legacy API (`redteam/api/redteam.db`)

`users`, `missions`, `events` remain for compatibility. `users` now includes
`expires_at`, `revoked_at`, `rotated_at`, `last_used_at`; startup adds these
columns to existing databases.

API keys are never stored in plaintext: `key_salt`, `key_hash` (PBKDF2-HMAC-
SHA256, 200k iterations), `key_id` is the lookup handle.

## 6. Finding states

```
NOT_TESTED ──▶ OBSERVED ──▶ INFERRED ──▶ VALIDATED (evidence required)
     │             │             │
     ├────────────▶INCONCLUSIVE──┘
     └────────────▶BLOCKED
SIMULATED is terminal and requires metadata.simulated = true.
```

`VALIDATED` is terminal; new evidence must be recorded as annotations or a new
finding. `SIMULATED` can never transition to `VALIDATED`.

## 7. Retention and deletion

- Evidence retention is per engagement (policy planned); purge requires an
  actor and reason and is access-logged.
- SQLite does not guarantee physical erasure after `DELETE`/`UPDATE`; run
  `VACUUM` and rotate backups according to the recovery manual.
- Audit/events are append-only; retention must preserve the hash chain or
  archive a signed checkpoint before pruning.
