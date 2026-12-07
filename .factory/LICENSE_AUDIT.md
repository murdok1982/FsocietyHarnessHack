# LICENSE AUDIT

## Result

The wheel/sdist produced by this repository can be Apache-2.0. However, the
repository tree contains **WorkBuddy Bench** material with a territorial
restriction, and several bundled benchmark assets have their own licenses. A
release that includes those files must not be distributed or deployed without
legal review.

**Distribution status:** blocked for any artifact containing
`third_party/wb_runner/` or derived WorkBuddy assets. The Python packages
(`harness2*`, `redteam*`, `fsociety*`) exclude it, and `MANIFEST.in`/Docker
context exclude it.

## Components

| Component / path | License | Attribution | Redistribution notes |
|---|---|---|---|
| Harness² upstream (`README.upstream.md`, benchmark code) | Apache-2.0 | Google LLC | Preserve LICENSE/NOTICE; fork is unofficial |
| `redteam/`, `fsociety/` original code | Apache-2.0 | FsocietyHarnessHack contributors | New code, same license |
| `third_party/licenses/opencode.LICENSE` | MIT | opencode | Include notice |
| `third_party/licenses/harvey-labs.LICENSE` | MIT | Harvey AI | Include notice |
| `third_party/licenses/job-bench-eval.LICENSE` | Apache-2.0 | Job Bench Eval | Include notice |
| `third_party/licenses/workbuddy-bench.LICENSE` | Custom, **EU territorial restriction** | Tencent | **Do not redistribute or use in the EU without legal permission** |
| Python dependencies | See dependency audit | respective authors | `pip-audit`/SBOM in CI |

## WorkBuddy restriction

The license text states:

> WorkBuddy Bench IS NOT INTENDED FOR USE WITHIN THE EUROPEAN UNION.

and that this clause prevails in case of conflict. The material is present in
`third_party/wb_runner/`. It is not part of the Python package or Docker image,
and `MANIFEST.in`, `.dockerignore` and the package finder exclude it. It must
not be re-enabled in release artifacts without a documented legal decision.

## Attribution corrections

- `pyproject.toml` no longer lists Google LLC as a project author; the fork
  contributors are the authors and upstream credit is preserved.
- `NOTICE` lists upstream and third-party components.
- `README.md` explicitly states the fork is unofficial and not endorsed by
  Google, any government or agency.
- `LICENSE` remains Apache-2.0.

## Dependency license review

Core runtime: `httpx` (BSD-3-Clause), `PyYAML` (MIT), optional `pydantic`
(MIT), `fastapi` (MIT), `uvicorn` (BSD-3-Clause), `cryptography`
(Apache-2.0/BSD-3-Clause). All are compatible with Apache-2.0 distribution.
Transitive licenses must be checked with an SBOM before release.

## Required actions before release

1. Remove or relocate `third_party/wb_runner` from any publishable artifact and
   from the public release archive if EU distribution is possible.
2. Generate an SBOM and run `pip-audit` and a license scanner in CI.
3. Keep `NOTICE` and all `third_party/licenses/*` in the sdist.
4. Obtain legal approval for any WorkBuddy deployment.
5. Re-verify that no benchmark fixture embeds third-party assets with
   incompatible terms.
