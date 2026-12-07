# RELEASE CHECKLIST

A release is not approved until every checked item has evidence. Current state:
**NOT APPROVED** (P0 engineering foundation only).

## Engineering

- [x] Core tests pass (`python -m pytest -q` → 201 passed).
- [x] Authorization, DNS pinning, event durability, evidence and agent runtime implemented.
- [x] API hardening and key lifecycle implemented.
- [x] Legacy critical regressions fixed with tests.
- [x] Compile check (`python -m compileall -q fsociety redteam`).
- [x] Documentation: architecture, security model, threat model, API/agent contracts, migration, roadmap, tasks, AC traceability.
- [ ] Legacy live connectors migrated to the gateway.
- [ ] API v2 tenant isolation implemented and tested.
- [ ] No direct httpx/nmap calls outside connectors.
- [ ] Independent penetration test completed and findings remediated.

## Security

- [x] Default deny; signed, expiring, revocable authorization.
- [x] DNS rebinding/private-address controls in the new gateway.
- [x] Strict CSP, no inline assets; no docs by default; no default production credentials.
- [x] API key rotation/revocation/expiry.
- [x] Bounded rate limiter and request/response limits.
- [~] Secret scanning guard added in CI; first green run pending.
- [ ] `pip-audit` clean (or documented exceptions).
- [ ] SAST (bandit) clean (or documented exceptions).
- [x] Local SBOM generator and CI artifact (`scripts/generate_sbom.py`).
- [ ] WorkBuddy material removed from any public release archive.

## Quality

- [x] Finding state machine with evidence gate and simulation labels.
- [x] Deterministic reports with HTML escaping.
- [x] Evidence integrity and signed checkpoints.
- [ ] PDF report.
- [ ] Dashboard workbenches and accessibility review.
- [ ] Performance/load tests with published numbers.
- [ ] Windows smoke test.

## Operations

- [x] `.env.example` with secure defaults.
- [x] Dockerfile/compose least privilege (read-only root, cap drop, non-root).
- [ ] Installation verified on a clean Linux host.
- [ ] Upgrade from the previous DB verified.
- [~] Backup/restore scripts added; drill pending.
- [ ] Recovery after process kill during a mission verified.
- [ ] Health/readiness and log rotation documented and tested.

## Legal and attribution

- [x] Apache-2.0 LICENSE preserved.
- [x] NOTICE with upstream and third-party attribution.
- [x] Fork authors corrected in package metadata.
- [x] WorkBuddy restriction documented and excluded from wheels/sdist/Docker.
- [ ] Legal approval for any WorkBuddy distribution/deployment.
- [ ] Third-party fixture licenses re-verified.

## Release artifacts

- [ ] Version bumped and CHANGELOG updated.
- [ ] Reproducible wheel/sdist built.
- [ ] SHA-256 hashes and provenance published.
- [ ] Release notes approved.
- [ ] Rollback plan tested.
