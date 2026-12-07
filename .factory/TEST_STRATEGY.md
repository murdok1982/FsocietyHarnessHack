# TEST STRATEGY

## Principles

- Deterministic tests: injected clocks, static resolvers, local HTTP fixtures,
  temporary SQLite databases. No third-party targets.
- Security tests are first-class, not an afterthought.
- A test must fail if a control regresses; no skipping/xfail to make a suite
  green.
- Coverage percentage is not a release criterion; verified behavior is.

## Layers

| Layer | Location | What it proves |
|---|---|---|
| Unit | `tests/fsociety_platform/` | signing, scope, state machines, renderers, config |
| Security | `tests/fsociety_platform/`, `redteam/tests/` | tampering, expiry, DNS rebinding, SSRF, injection, key lifecycle, CSP |
| Integration | `tests/fsociety_platform/` | gateway + policy + local HTTP server; bus + store; evidence + checkpoint |
| Legacy regression | `redteam/tests/` | existing behavior plus fixed vulnerabilities |
| API | `redteam/tests/test_api*.py` | auth, isolation, rate limit, mission lifecycle, hardening |

## Commands

```bash
python -m compileall -q fsociety redteam
python -m pytest tests/fsociety_platform -q
python -m pytest redteam/tests -q
python -m pytest -q
python -m pytest -q --cov=fsociety --cov=redteam   # if pytest-cov installed
```

## Security cases required before release

- Expired/invalid/tampered scope; tenant/engagement mismatch.
- Private/reserved IP, mixed public/private DNS answers, rebinding.
- Redirect to unauthorized host/scheme; credential stripping.
- Response size/timeout/concurrency limits.
- API key expiry/rotation/revocation; last-admin protection.
- Rate-limiter memory bound.
- SQL injection attempts on IDs; path traversal on report paths.
- Evidence hash/annotation/checkpoint tampering; purge audit.
- Finding state transitions and invalid evidence.
- Agent permission/budget/timeout/schema violations.
- Event retry/DLQ/recovery/duplicate delivery.

## Out of scope for automated tests

No automated test contacts a real third-party target. Live connector tests use
mocked transports or local servers. Manual engagement validation requires
written authorization and is never part of CI.

## CI

`.github/workflows/platform-ci.yml` runs compile, ruff, pytest, pip-audit,
bandit, build and a Docker build. The first green CI run and the SBOM/secret
scans are pending; see `RELEASE_CHECKLIST.md`.
