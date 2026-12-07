# ACCEPTANCE TRACEABILITY

| AC | Implementation | Test |
|---|---|---|
| AC-01..03 | `security/authorization/signing.py`, `models.py` | `test_authorization_signing.py` |
| AC-04..07 | `security/authorization/engine.py` | `test_authorization_engine.py` |
| AC-08..09 | `models.ScopeTarget`, `scope.py` | signing/engine/regression tests |
| AC-10..11 | engine revocation/approvals | engine tests |
| AC-12..13 | engine agent/permission checks, audit | engine tests |
| AC-14 | `models.AuthorizationDocument.__post_init__` | signing test |
| AC-15..18 | `validator.py`, `resolver.py`, `scope.py` | `test_authorization_network.py` |
| AC-19..24 | `infrastructure/network/gateway.py` | `test_network_gateway.py` |
| AC-25..27 | `event_store.py` | `test_event_store.py` |
| AC-28..30 | `orchestration/events/bus.py` | `test_event_bus.py` |
| AC-31..32 | `agents/registry.py` | `test_agent_runtime.py` |
| AC-33..35 | `agents/runtime.py`, engine | `test_agent_runtime.py` |
| AC-36 | `agents/contracts.py` | `test_agent_runtime.py` |
| AC-37..40 | `evidence_store.py` | `test_evidence_custody.py` |
| AC-41 | `domain/findings.py` | reporting/evidence tests |
| AC-42 | `reporting/renderers.py` | `test_reporting.py` |
| AC-43..44 | `api/security.py`, `redteam/api/app.py`, static assets | `test_api_hardening.py` |
| AC-45..48 | `redteam/api/store.py`, `app.py` | `test_api_hardening.py` |
| AC-49..50 | `api/security.py`, `app.py` | `test_api_hardening.py`, `test_api_security.py` |
| AC-51 | bounded limiter | `test_api_security.py` |
| AC-52 | `/api/v1/readiness` | `test_api_hardening.py` |
| AC-53..57 | legacy skill fixes | `test_security_regressions.py` |
| AC-58..60 | `fsociety/config.py` | `test_config.py` |
| AC-61 | `docker-compose.yml` | manual review; Docker build pending |
| AC-62 | `.github/workflows/` | CI workflow; first run pending |
| AC-63 | `MANIFEST.in`, `.dockerignore`, `NOTICE` | manual review |
| AC-64..70 | not implemented | — |

## Verification commands

```bash
python -m pytest tests/fsociety_platform -q
python -m pytest redteam/tests -q
python -m pytest -q
python -m compileall -q fsociety redteam
python -m fsociety.cli --help
```

No acceptance criterion above is marked complete without a passing test or a
documented manual review. Criteria AC-62 onwards are explicitly open.

## P1 traceability (0.4.0)

| AC | Implementation | Test |
|---|---|---|
| AC-71..72 | `fsociety/intelligence/osint/` | `test_osint_engine.py` |
| AC-73..74 | `fsociety/assessment/attack_surface.py` | `test_attack_surface.py` |
| AC-75..77 | `fsociety/intelligence/vulnerability/` | `test_vulnerability_intelligence.py`, `test_nvd_adapter.py` |
| AC-78..80 | `fsociety/intelligence/cti/` | `test_cti_engine.py` |
| AC-81..82 | `fsociety/intelligence/mitre/` | `test_mitre.py` |
| AC-83..84 | `fsociety/simulation/` | `test_simulation.py` |
| AC-85..86 | `fsociety/memory/` | `test_memory.py` |
| AC-87..89 | `fsociety/ai/` | `test_ai_runtime.py` |
| AC-90 | `fsociety/reporting/pdf.py` | `test_pdf_reporting.py` |
| AC-91..92 | `redteam/api/v2.py`, `fsociety/api/platform.py` | `test_api_v2.py` |
| AC-93 | `fsociety/observability/` | `test_observability.py` |
| AC-94 | `fsociety/evaluation/` | `test_evaluation_lab.py` |
| AC-95 | dashboard platform tab | `test_api_hardening.py` (assets/CSP) |
| AC-96 | `cti/taxii.py`, `cti/misp.py` | `test_cti_feeds.py` |
| AC-97 | EPSS/KEV feeds done; full ATT&CK dataset import pending | `test_vulnerability_feeds.py` |
| AC-98 | platform/intelligence tabs done; 14 workbenches pending | `test_api_hardening.py` |
| AC-99 | `observability/exporters.py` | `test_observability_exporters.py` |
| AC-100 | `ai/agents.py` | `test_ai_agents.py` |
