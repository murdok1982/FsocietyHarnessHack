# PERFORMANCE STRATEGY

## Budgets (defaults; configurable)

| Resource | Limit |
|---|---|
| Network response | 2,000,000 bytes |
| Network request body | 1,000,000 bytes |
| Connect/read/total timeout | 5s / 20s / 30s |
| Concurrent network connections | 16 |
| Per-host rate | 20 burst, 2 req/s |
| Global rate | 100 burst, 10 req/s |
| Event queue | 1,000 events per subscription |
| Event attempts | 3 with exponential backoff (50ms → 2s cap) |
| Agent execution | manifest budget, default 30s |
| Mission execution | default 300s total; concurrency 2 |
| Rate-limit buckets | 10,000 API / 5,000 network |
| Evidence content | 50 MB per item |

## Backpressure

- Network: semaphore + token buckets + streaming abort on size.
- Events: bounded per-subscription queues; publisher awaits `put` rather than
  dropping; persisted events survive shutdown.
- Agents: per-mission semaphore and budget lease.
- API: token bucket by hashed key/IP with bounded map.

## SQLite

- WAL, `synchronous=NORMAL`, 30s busy timeout.
- One connection per operation; a process-local write lock.
- Indexes on correlation/mission/type, delivery status, evidence engagement/hash.
- Single-writer process assumption; multi-process requires an external writer.

## Measurement plan

- Add synthetic load tests for event throughput, concurrent missions, gateway
  latency and retrieval. Not yet implemented; see `TASKS.md` P1-15.
- Track p50/p95 latency, queue depth, DLQ rate, budget exhaustion and memory.
- Do not publish performance claims without measurements.

## Known limits

- PBKDF2 200k iterations per API request is intentionally expensive; cache or
  use a faster KDF only with a documented threat-model change.
- SQLite hash chains add a write per event; acceptable for local single-node
  workloads, not for high-throughput distributed ingestion.
- The legacy in-memory bus remains in `/api/v1`; migrate to the durable bus.
