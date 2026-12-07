# DECISIONS (ADRs)

## ADR-001 — Modular monolith, not microservices

**Decision:** one deployable process with explicit package boundaries and ports.
**Why:** local-first, single-team product; no measured need for a broker or
distributed tracing. Microservices would add operational and security surface.
**Revisit when:** measured ingestion/concurrency exceeds a single writer.

## ADR-002 — SQLite WAL as the default durable store

**Decision:** events, evidence and audit use SQLite with WAL, hash chains and
additive migrations.
**Why:** zero external infrastructure, crash recovery, easy backup, sufficient
for local/team workloads.
**Trade-off:** single-writer assumption; documented.

## ADR-003 — HMAC for authorization documents, Ed25519 for evidence

**Decision:** authorization is a same-trust-domain local concern and uses
HMAC-SHA256 with a shared environment secret. Evidence checkpoints use Ed25519
so a verifier can validate without the signing secret.
**Fallback:** HMAC-SHA256 for evidence only when `cryptography` is unavailable,
explicitly labelled in the checkpoint.

## ADR-004 — Resolve once, pin the IP, preserve Host/SNI

**Decision:** network connections use a validated IP with the original Host
header and TLS SNI, rather than re-resolving the hostname.
**Why:** closes the DNS-rebinding TOCTOU window. Redirects are new requests and
are re-authorized.
**Trade-off:** multi-A-record load balancing/failover is not automatic; the
first validated address is used.

## ADR-005 — Default deny and no implicit scope

**Decision:** absence of a matching signed document denies. Hostname scope does
not imply IP scope unless strict mode is enabled.
**Why:** fail closed; make authorization explainable.

## ADR-006 — Finding state machine with evidence gate

**Decision:** `VALIDATED` requires at least one evidence id; `SIMULATED` is
terminal and labelled.
**Why:** prevent AI/operator overstatement and simulation leakage into reports.

## ADR-007 — No LLM in the core path

**Decision:** AI is optional, behind interfaces, with budgets and prompt-
injection isolation. Core functionality must work offline.
**Why:** reliability, privacy, cost control and non-determinism.

## ADR-008 — Explicit agent manifests, no dynamic imports

**Decision:** trusted code registers a manifest + factory; disk manifests are
metadata only.
**Why:** avoid remote code execution through plugin directories.

## ADR-009 — Bounded memory everywhere

**Decision:** bounded queues, response caps, bucket caps, budgets, concurrency
limits and timeouts.
**Why:** unauthenticated/external input must not exhaust the process.

## ADR-010 — Preserve legacy and migrate behind adapters

**Decision:** keep `redteam/` until parity tests exist; document every removal.
**Why:** do not silently break existing CLI/API/benchmark functionality.
