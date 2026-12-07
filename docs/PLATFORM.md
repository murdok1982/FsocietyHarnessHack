# Fsociety Platform

This document describes the new `fsociety/` security core delivered in P0 and
how it relates to the legacy `redteam/` extension.

## What is implemented

| Area | Module | Notes |
|---|---|---|
| Signed authorization | `fsociety.security.authorization` | HMAC-SHA256, canonical JSON, default deny, expiry, revocation, approvals |
| DNS/IP validation | `authorization.validator`, `resolver` | public-address policy, optional strict IP scope, IP pinning |
| Network gateway | `infrastructure.network.gateway` | redirect re-auth, TLS/SNI, size/time/concurrency/rate limits, redacted audit |
| Durable events | `infrastructure.persistence.event_store`, `orchestration.events` | WAL, hash chain, idempotency, retries, DLQ, replay, recovery |
| Agent runtime | `fsociety.agents` | manifests, registry, permissions, budgets, timeout, health, schema validation |
| Evidence custody | `infrastructure.persistence.evidence_store`, `evidence` | SHA-256, append-only annotations, manifests, Ed25519 checkpoints, purge audit |
| Findings | `fsociety.domain.findings` | states, confidence, evidence gate, simulation terminal state |
| Reporting | `fsociety.reporting` | deterministic Markdown/HTML/JSON/CSV |
| API security | `fsociety.api.security`, hardened `redteam.api` | strict CSP, request ids, key lifecycle, bounded rate limit |
| Config/CLI | `fsociety.config`, `fsociety.cli` | typed settings, production fail-closed, issue/verify scope, store status |
| OSINT/attack surface | `fsociety.intelligence.osint`, `fsociety.assessment` | gateway adapters, evidence, inventory/change detection |
| Vulnerability/CTI/MITRE/simulation | `fsociety.intelligence.*`, `fsociety.simulation` | CPE/CVE/NVD, IOC/STIX/TLP, coverage, defensive telemetry |
| Memory/AI/evaluation | `fsociety.memory`, `fsociety.ai`, `fsociety.evaluation` | FTS5+vectors, optional evidence-gated AI, regression lab |
| API v2/observability | `redteam.api.v2`, `fsociety.observability` | tenant reads, engagements, evidence, metrics/tracing |
| PDF/dashboard | `fsociety.reporting.pdf`, dashboard platform/intelligence tabs | offline PDF, engagement/evidence/OSINT/CVE/simulation/memory workbenches |

## What is not implemented

Concrete TAXII/MISP clients, full ATT&CK/EPSS/KEV dataset ingestion, the 14
workbenches, OTel exporters, specialist AI agents, multi-process storage and
release automation. See `.factory/ROADMAP.md` and `specs/`.

## Quick start

```bash
python -m pip install -e ".[platform,redteam,dev]"

export FSOCIETY_AUTHORIZATION_SECRET="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
python -m fsociety.cli init-db
python -m fsociety.cli issue-scope \
  --tenant local --engagement lab --target example.com \
  --operation passive_osint --operation http_request \
  --hours 24 --output data/authorization.yaml
python -m fsociety.cli verify-scope data/authorization.yaml
python -m fsociety.cli status
```

The legacy API still uses the signed YAML scope:

```bash
cp redteam/authorized_scope.example.yaml redteam/authorized_scope.yaml
export REDTEAM_SCOPE_SECRET="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
python -m redteam.scope_cli sign redteam/authorized_scope.yaml
python -m redteam.api.server
```

## Programmatic example

```python
from fsociety.infrastructure.network.gateway import NetworkGateway
from fsociety.security.authorization import (
    AuthorizationContext, AuthorizationPolicyEngine, Operation, SigningKey,
)

key = SigningKey.from_text(secret, key_id="local-v1")
engine = AuthorizationPolicyEngine(signing_key=key)
doc = engine.issue_document(
    tenant_id="acme", engagement_id="eng-1", issuer="operator",
    operations=[Operation.HTTP_REQUEST], targets=["example.com"],
)

context = AuthorizationContext.create(
    tenant_id="acme", engagement_id="eng-1",
    principal_id="analyst", operation=Operation.HTTP_REQUEST,
)
response = await NetworkGateway(engine).get(
    "https://example.com/", context=context
)
```

The gateway resolves once, validates the address, pins it, preserves Host/SNI and
audits the request. It does not expose a generic fetch primitive to agents.

## Extension rules

1. New network connectors must use `NetworkGateway` with an explicit operation.
2. New agents must register a manifest and a trusted factory.
3. New findings must use the state machine; `VALIDATED` requires evidence.
4. New durable data must be additive and tenant/engagement scoped.
5. No LLM output becomes evidence without an explicit evidence link.
