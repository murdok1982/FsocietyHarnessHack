# RISK REGISTER

| ID | Risk | Likelihood | Impact | Mitigation | Owner | Status |
|---|---|---|---|---|---|---|
| R-01 | Legacy live connector escapes gateway policy | Medium | Critical | Migrate to `NetworkGateway`; disable live in production until then | Security | Open |
| R-02 | Legacy API used for multiple customers | Medium | High | Deploy single-tenant only; API v2 tenant isolation | Platform | Open |
| R-03 | WorkBuddy restricted material redistributed | Low | High (legal) | Excluded from artifacts; legal review; remove from public archive | Legal | Open |
| R-04 | DNS rebinding in a new connector bypasses validator | Low | High | Mandatory gateway use; code review; tests | Security | Mitigated |
| R-05 | Secret appears in logs/events | Medium | High | Redaction, no key logging, event payload review | Security | Partial |
| R-06 | Evidence is tampered with at rest | Low | High | SHA-256, hash chains, signed checkpoints, backups | Platform | Mitigated |
| R-07 | AI hallucination becomes a finding | Medium | High | AI optional, state machine, evidence gate, review | AI | Planned |
| R-08 | SQLite writer contention/corruption | Medium | Medium | Single writer, WAL, busy timeout, backups | Platform | Accepted |
| R-09 | Dependency supply chain compromise | Medium | High | Pinning, pip-audit, SBOM, CI review | DevSecOps | Partial |
| R-10 | Rate-limit memory exhaustion | Low | Medium | Bounded maps, eviction | Platform | Mitigated |
| R-11 | Simulated results mistaken for real | Low | High | Mandatory labels, terminal SIMULATED state | Product | Mitigated |
| R-12 | Unsigned live mode enabled accidentally | Low | Critical | Env gate + warning + docs | Security | Mitigated |
| R-13 | No independent penetration test | High | Medium | Schedule external audit before production | Security | Open |
| R-14 | Backup/restore untested | Medium | High | Recovery drills, documented procedure | Ops | Open |
| R-15 | Windows compatibility not verified | Medium | Medium | CI matrix + manual smoke test | Platform | Open |

## Review cadence

Re-review after every security finding, before each release, and whenever a new
connector or agent is added.
