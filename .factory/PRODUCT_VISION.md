# PRODUCT VISION

## The problem

Security teams accumulate tool output faster than they can turn it into
decisions. Findings are often copied without provenance, simulation is mixed
with reality, and authorization is enforced by scattered checks that are easy
to bypass.

## The product

Fsociety is a local-first security operations workbench that:

1. **Authorizes before acting.** Signed engagement documents define tenant,
   engagement, targets, operations, ports, agents and approvals. Absence of a
   grant denies.
2. **Collects with provenance.** Every URL, command and intelligence source has
   an explicit operation class and an audit record.
3. **Pins network destinations.** DNS is resolved once per request, validated
   against public-address rules, and the connection uses the pinned IP with the
   original Host/SNI. Redirects are re-authorized.
4. **Separates fact from inference.** Findings have a state machine and
   confidence. Validation requires evidence. Simulation is labelled forever.
5. **Preserves evidence.** Original bytes are immutable, hashed with SHA-256,
   annotated append-only and checkpointed with Ed25519.
6. **Reports deterministically.** Templates render from evidence-backed data;
   AI may improve prose but cannot invent findings.
7. **Works offline.** The core platform has no LLM, cloud or broker dependency.
   SQLite WAL is the default durable store.

## Differentiator

Not the number of connectors. The ability to explain **why** an operation was
allowed, **what** was observed, **how** it was validated and **which evidence**
supports the conclusion.

## Non-goals

The platform will not implement generic weaponization, malware, exploitation,
persistence, credential theft, C2, exfiltration or anti-forensics. Adversary
simulation is defensive: synthetic telemetry, detection objectives and control
coverage validation.

## Product principles

- Evidence first.
- Authorization always.
- Intelligence engineered, not improvised.
- Local-first and reproducible.
- Boring, inspectable infrastructure over fashionable complexity.
- Fail closed, explain denials, never silently downgrade integrity.
