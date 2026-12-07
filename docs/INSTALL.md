# INSTALLATION

## Requirements

- Python 3.12, 3.13 or 3.14.
- Linux or Windows. macOS is expected to work but is not CI-verified.
- Optional: `nmap` for the legacy live port profiler.
- Optional: Ollama/Qdrant/Chroma for planned features.

## Local install

```bash
python -m venv .venv
# Linux/macOS
source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1

python -m pip install --upgrade pip
python -m pip install -e ".[platform,redteam,dev]"
```

Core-only install (authorization, gateway, events, evidence):

```bash
python -m pip install -e .
```

## Configuration

```bash
cp .env.example .env
# Generate independent secrets:
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Set at least:

- `REDTEAM_SCOPE_SECRET` for the legacy YAML scope.
- `FSOCIETY_AUTHORIZATION_SECRET` for signed documents.
- Optionally `REDTEAM_ADMIN_API_KEY`; if omitted, the first boot writes
  `data/admin_api_key.txt` with mode 0600 and never logs it.

Production must use `FSOCIETY_ENVIRONMENT=production`, a ≥32-byte authorization
secret, API docs disabled, private targets disabled, TLS verification enabled
and no wildcard CORS. Startup refuses unsafe combinations.

## Initialize stores

```bash
python -m fsociety.cli init-db
python -m fsociety.cli status
```

Creates `data/events.db`, `data/evidence.db`, `data/audit.db` and directories.

## Issue and verify a signed scope

```bash
python -m fsociety.cli issue-scope \
  --tenant acme --engagement eng-2026-001 \
  --target example.com --operation passive_osint --operation http_request \
  --hours 24 --output data/authorization.yaml
python -m fsociety.cli verify-scope data/authorization.yaml
```

Legacy YAML scope:

```bash
cp redteam/authorized_scope.example.yaml redteam/authorized_scope.yaml
# edit engagement, authorized_until, targets
export REDTEAM_SCOPE_SECRET="..."
python -m redteam.scope_cli sign redteam/authorized_scope.yaml
python -m redteam.scope_cli verify redteam/authorized_scope.yaml
```

## API v2

Set `FSOCIETY_AUTHORIZATION_SECRET` and initialize the platform stores:

```bash
export FSOCIETY_AUTHORIZATION_SECRET="..."
python -m fsociety.cli init-db
```

The v1 app mounts `/api/v2` when the secret is present:
`GET /api/v2/health`, `GET /api/v2/engagements`, `POST /api/v2/engagements`
(admin), `GET /api/v2/engagements/{id}/events|evidence`, `GET /api/v2/evidence/{id}`,
`GET /api/v2/metrics` (admin). All resources are scoped by the user's tenant.

## Run the API

```bash
export REDTEAM_SCOPE_SECRET="..."
python -m redteam.api.server
```

- Dashboard: `http://127.0.0.1:8000/`
- Health: `/health`, `/api/v1/health`
- Readiness: `/api/v1/readiness`
- OpenAPI: disabled unless `REDTEAM_API_DOCS=1` (forbidden in production).

## Docker (optional)

```bash
mkdir -p data reports redteam/vector_db
# ensure the container user (10001) can write these directories
docker compose up --build
```

The compose file uses a read-only root filesystem, drops all capabilities,
runs as uid 10001 and exposes the port only on loopback.

## Verification

```bash
python -m compileall -q fsociety redteam
python -m pytest -q
python -m fsociety.cli --help
```

## Uninstall

Stop the process, back up `data/` and `reports/`, then remove the virtual
environment. No system-wide files are installed outside the environment.
