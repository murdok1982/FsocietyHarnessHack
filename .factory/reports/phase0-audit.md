# PHASE 0 AUDIT REPORT

## Executive summary

The repository contains two products: the preserved Harness² benchmark and a
WIP security extension (`redteam/`). The extension had a reasonable simulation
model and some good controls (HMAC scope, PBKDF2 keys, owner-scoped missions),
but its **live path** trusted hostnames without validating resolved addresses,
followed redirects, and exposed permissive API defaults. The first-boot admin
key was logged in plaintext. Several small but real defects (slots crash,
IPv6 CIDR, nmap option injection, unbounded rate limiter) were also confirmed.

P0 replaces the security-critical foundation with a default-deny authorization
engine, a DNS-pinning network gateway, a durable event system, explicit agent
contracts, evidence custody and hardened API defaults. The legacy live path and
single-tenant API remain migration debt and are explicitly not production-ready.

## Verified findings

See `.factory/SECURITY_AUDIT.md` for the full table with evidence, fixes and
regression tests. Summary:

| Severity | Count | Fixed/Mitigated | Open |
|---|---:|---:|---:|
| CRITICAL | 2 | 2 | 0 |
| HIGH | 7 | 6 | 1 (legacy migration) |
| MEDIUM | 12 | 9 | 3 |
| LOW | 2 | 2 | 0 |
| INFORMATIONAL | 2 | 0 | 2 (planned) |

## What works now

- Signed scope verification and mission simulation/live flow (existing).
- Default-deny authorization with approvals and revocation.
- Network authorization with DNS rebinding protection and redirect re-auth.
- Durable events with DLQ/replay.
- Agent runtime with permissions, budgets and timeouts.
- Evidence hashing, annotation chains and Ed25519 checkpoints.
- Deterministic reports with simulation labels.
- Secure API defaults and key lifecycle.
- 201 passing tests.

## What does not work yet

- Legacy live connectors still bypass the new gateway.
- Multi-tenant API v2 is not implemented.
- PDF, full dashboard, AI runtime, CTI/MITRE/simulation lab, observability
  metrics and evaluation lab are planned.
- WorkBuddy material must not be redistributed/deployed in the EU without legal
  approval.

## Recommendation

Use the platform for local/authorized lab work and continue P1 migration. Do not
market it as production-ready or as a complete vulnerability/CTI platform. Do
not deploy the legacy API for multiple customers.
