# Project Agent Instructions

This repository uses the Fsociety security-first workflow. Read these files
before changing behavior:

1. `.factory/MASTER_SPEC.md` — scope and what is actually delivered.
2. `.factory/ARCHITECTURE.md` — boundaries and dependency rules.
3. `.factory/SECURITY_MODEL.md` and `.factory/THREAT_MODEL.md`.
4. `.factory/TASKS.md` — current backlog and blockers.
5. `specs/<feature>/SPEC.md` — feature contract.

## Non-negotiable rules

- Authorization before side effects. Default deny. Signed, expiring, revocable.
- Network access goes through `fsociety.infrastructure.network.gateway`.
- New agents register an explicit manifest and trusted factory.
- Findings use the state machine; `VALIDATED` requires evidence; simulation is
  terminal and labelled.
- Never log secrets, API keys, authorization secrets or raw evidence.
- Never claim a feature is complete without a passing test or documented manual
  verification.
- Do not add offensive capabilities (malware, exploitation, C2, exfiltration,
  anti-forensics). Defensive simulation only.
- Preserve upstream attribution and third-party notices. Do not redistribute
  WorkBuddy material without legal approval.
- Update `.factory/` docs, the feature spec, `README.md` and `CHANGELOG.md` when
  behavior changes.

## Required verification

```bash
python -m compileall -q fsociety redteam
python -m pytest tests/fsociety_platform -q
python -m pytest redteam/tests -q
python -m pytest -q
```

Do not skip, xfail or delete a test to make the suite pass. If a task is
blocked, mark it in `.factory/TASKS.md` with the reason and evidence.

## Deployment stance

The project is pre-production. The legacy live path and single-tenant API are
migration debt. Do not describe the platform as production-ready or as a
complete vulnerability/CTI product.
