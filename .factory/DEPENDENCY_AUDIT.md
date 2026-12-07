# DEPENDENCY AUDIT

## Runtime (core)

| Dependency | Constraint | License | Notes |
|---|---|---|---|
| httpx | >=0.27,<1 | BSD-3-Clause | gateway, legacy connectors |
| PyYAML | >=6,<7 | MIT | scope/manifest docs |
| pydantic | >=2,<3 (platform extra) | MIT | API/agent contracts |
| fastapi | >=0.115,<1 (platform/redteam) | MIT | API |
| uvicorn | >=0.30,<1 (platform/redteam) | BSD-3-Clause | server |
| cryptography | >=42,<47 (platform extra) | Apache-2.0/BSD | Ed25519 evidence checkpoints |

## Optional

| Dependency | Extra | License | Risk |
|---|---|---|---|
| chromadb | chroma | Apache-2.0 | downloads embeddings; optional |
| openpyxl / python-pptx | render | MIT | table/PPT rendering |
| litellm[proxy] | bridge | MIT | pinned 1.95.0; external model routing |

## Development

pytest, pytest-asyncio, ruff, pip-audit, bandit, build. Used in CI only.

## Findings and actions

- No dependency is imported with `eval`/`exec` or executes remote code at
  import time.
- Chroma is optional and must not be enabled by default; its default embedding
  function may download a model, violating offline mode.
- `litellm` is pinned but external providers introduce data-egress and
  supply-chain risk; keep the AI layer optional and disabled by default.
- Run `pip-audit` and generate an SBOM (CycloneDX) before release.
- Pin GitHub Actions by commit SHA before a production release (current tags
  are floating major versions).

## Commands

```bash
python -m pip install -e ".[redteam,platform,dev]"
pip-audit
bandit -r fsociety redteam -x tests
python -m build
```

## SBOM

Not yet generated. Add `cyclonedx-py` or `syft` in CI and attach the SBOM to
release artifacts. Until then, release status is blocked by
`RELEASE_CHECKLIST.md`.
