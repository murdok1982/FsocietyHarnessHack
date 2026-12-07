# SECURITY POLICY

## Supported versions

Pre-1.0: only the latest `main`/release is supported. Security fixes are not
backported to older WIP snapshots.

## Reporting a vulnerability

Do not open a public issue with exploit details. Use GitHub private
vulnerability reporting on the repository, or contact the maintainers privately.
Include:

- affected version/commit;
- a minimal reproduction;
- impact and affected trust boundary;
- whether credentials, evidence or tenant data are involved;
- suggested mitigation (optional).

We will acknowledge, triage and coordinate disclosure. Do not test against
systems you do not own or have written authorization to assess.

## Scope

In scope: authorization bypass, scope escape, DNS rebinding/SSRF, credential
exposure, key lifecycle, tenant isolation, evidence integrity, event loss,
agent sandbox/permission bypass, injection, path traversal, XSS/CSP, rate-limit
exhaustion, insecure defaults, supply chain and license issues.

Out of scope: requests for real offensive capabilities, malware, exploitation,
C2, exfiltration or anti-forensics. The platform intentionally does not provide
them.

## Safe harbor

Good-faith research on your own deployment, with no data destruction and no
third-party targeting, is welcome. Never use real customer data or public
targets in a report.

## Security defaults

- Signed scope required; example fallback disabled.
- Default deny; no implicit permissions.
- Private/reserved network addresses rejected.
- TLS verification on; API docs off; CORS empty.
- Credentials never logged; admin bootstrap key written 0600.
- Strict CSP; no inline script/style.
- Rate/size/time/concurrency limits.

## Known open issues

See `.factory/SECURITY_AUDIT.md` and `.factory/RELEASE_CHECKLIST.md`. The
project is **not production-approved** until the legacy live connector
migration, tenant-aware API v2, external penetration test and legal review of
restricted third-party material are complete.
