# THREAT MODEL

Method: STRIDE + OWASP Top 10 + abuse cases specific to authorized security
tooling. Assets: engagement scope, target safety, credentials, evidence,
reports, tenant data, platform availability.

## Threat actors

| Actor | Capability | Goal |
|---|---|---|
| External unauthenticated | Internet access | bypass auth, SSRF, DoS |
| Authenticated low-privilege user | valid API key | access other tenants/missions, escalate |
| Malicious engagement operator | can create scope/docs | over-broad scope, hide activity |
| Compromised dependency | supply chain | code execution, data theft |
| Curious analyst | normal access | see out-of-engagement data |
| LLM prompt attacker | controls external content | tool abuse, secret disclosure |

## Threats and controls

| ID | Threat | STRIDE | Control | Status |
|---|---|---|---|---|
| T-01 | Forge or edit authorization scope | Tampering | HMAC canonical signing, constant-time compare, key id | Mitigated |
| T-02 | Use expired/revoked engagement | Elevation | expiry, not_before, revocation, pre-connect recheck | Mitigated |
| T-03 | Cross-tenant access | Information disclosure | tenant/engagement match; v2 target | New engine mitigated; legacy API open |
| T-04 | DNS rebinding to internal service | Spoofing/SSRF | resolve once, public-IP policy, pin IP, SNI, redirect re-auth | Mitigated in gateway; legacy path open |
| T-05 | Redirect to unauthorized host | SSRF | re-authorize each hop, strip credentials cross-origin | Mitigated |
| T-06 | Secret leakage in logs/audit | Information disclosure | redaction, no key logging, 0600 bootstrap file | Mitigated |
| T-07 | API key theft/indefinite use | Spoofing | PBKDF2, expiry, rotation, revocation, rate limit | Mitigated |
| T-08 | Rate-limiter memory exhaustion | DoS | bounded buckets, idle/LRU eviction | Mitigated |
| T-09 | Command/option injection into nmap | Tampering | port-spec regex, target validation, no shell | Mitigated |
| T-10 | Path traversal in report serving | Information disclosure | resolve + base-directory check | Mitigated |
| T-11 | XSS in dashboard/report | XSS | strict CSP, external assets, textContent, HTML escaping | Mitigated |
| T-12 | SQL injection | Tampering | parameterised queries throughout | Mitigated |
| T-13 | Evidence tampering | Tampering | SHA-256, immutable rows, annotation chain, signed checkpoints | Mitigated |
| T-14 | Fabricated/overstated findings | Integrity | finding state machine, evidence requirement, simulation label | Mitigated |
| T-15 | Agent escapes permission/budget | Elevation/DoS | manifest allowlist, required permissions, budget, timeout, schema | Mitigated |
| T-16 | Event loss on crash | Availability/Integrity | durable store before enqueue, delivery table, DLQ, recovery | Mitigated |
| T-17 | Unbounded response/body memory | DoS | request/response caps, streaming abort, concurrency semaphore | Mitigated |
| T-18 | Supply-chain compromise | Tampering | pinned deps (partial), audits, SBOM plan, license review | Partial |
| T-19 | Prompt injection via collected content | Elevation | AI optional; external data separated; tool allowlist; output validation | Planned (AI not enabled) |
| T-20 | Restricted WorkBuddy material distributed | Legal | excluded from wheels/docker; documented; legal review required | Open (legal) |
| T-21 | Unsigned live scope via CLI flag | Policy bypass | env gate `REDTEAM_ALLOW_UNSIGNED_LIVE=1`, warning | Mitigated (explicit escape hatch) |
| T-22 | Multi-process SQLite writer corruption | Integrity | documented single-writer assumption; redesign for scale | Accepted risk |

## Abuse cases explicitly out of scope

The platform must not become a generic offensive framework. It must not
implement malware, exploitation, C2, credential theft, exfiltration,
anti-forensics or unrestricted HTTP proxying for agents. Requests for those
capabilities are rejected by design, not hidden behind flags.

## Assumptions

- The operator has written authorization for every scope document.
- The host running the platform is trusted and patched.
- Secrets are provided through the environment, not source control.
- External intelligence sources are untrusted data.
- A single process writes to each SQLite database.

## Verification

Security tests live in `tests/fsociety_platform/` and
`redteam/tests/test_security_regressions.py`, `test_api_hardening.py`. This is
not a substitute for an independent penetration test.
