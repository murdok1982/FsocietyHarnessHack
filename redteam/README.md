# redteam — suite de reconocimiento autorizado sobre Harness²

> **En pruebas (WIP):** esta no es la versión definitiva. El modo `live`
> ejecuta OSINT pasivo y `nmap` contra targets autorizados; las fases 3–7 son
> simulación. La nueva base de seguridad `fsociety/` está documentada en
> [`../.factory/MASTER_SPEC.md`](../.factory/MASTER_SPEC.md) y
> [`../docs/PLATFORM.md`](../docs/PLATFORM.md). La ruta live legacy todavía no
> usa el gateway con IP pinning y no está aprobada para producción.

Este paquete es un añadido independiente sobre el
[Harness² de Google](../README.upstream.md) (Apache-2.0). No modifica ni
depende del paquete `harness2/` original: vive en su propio namespace
(`redteam/`).

**No es un producto estatal ni está afiliado a ninguna agencia.** Es un fork
independiente para laboratorio y engagements autorizados.

## Qué incluye

| Componente | Fichero | Qué hace |
|---|---|---|
| Bus de eventos | `core/engine.py` | Pub/Sub asíncrono (asyncio), `Agent`, `Orchestrator` |
| Guardrails firmados | `core/guardrails.py` | Verifica HMAC-SHA256, expiración, CIDR y subdominios |
| Memoria vectorial | `core/memory_manager.py` | Embeddings por hashing + Chroma opcional |
| Meta-agente | `core/meta_agent.py` | Ajusta backoff y registra aprendizaje operativo |
| OSINT | `agents/osint_agent/` | Certificate Transparency, cabeceras, robots.txt, secretos locales |
| Vulnerabilidades | `agents/vuln_agent/` | Wrapper de `nmap` + correlación NVD |
| Reporting | `agents/reporting_agent/` | Consolida hallazgos en Markdown |
| Kill chain | `killchain/` | 7 fases; 1–2 reales en `live`, 3–7 simuladas |
| API/UI | `api/` | FastAPI, SQLite, API keys, rate limiting y dashboard |
| CLI de alcance | `scope_cli.py` | Firmar/verificar `authorized_scope.yaml` |

## Instalación

```bash
pip install -e ".[redteam,dev]"
```

Para memoria Chroma opcional:

```bash
pip install -e ".[redteam,chroma]"
```

`nmap` solo es necesario en modo `live`.

## Alcance firmado

```bash
cp redteam/authorized_scope.example.yaml redteam/authorized_scope.yaml
# edita engagement, authorized_until y targets reales
export REDTEAM_SCOPE_SECRET="un-secreto-largo-y-aleatorio"
python -m redteam.scope_cli sign redteam/authorized_scope.yaml
python -m redteam.scope_cli verify redteam/authorized_scope.yaml
```

La firma cubre `engagement`, `authorized_until` y `targets`. Si se edita el
YAML después de firmarlo, la verificación falla. El modo `live` exige firma
válida; el modo `simulation` puede usar un alcance sin firmar de laboratorio.

## Uso

### Simulación (sin red)

```bash
python main.py --mode simulation --report reports/demo.md
```

Recorre las 7 fases, genera informe y no hace peticiones de red.

### Live (reconocimiento autorizado)

```bash
python main.py --mode live \
  --scope redteam/authorized_scope.yaml \
  --target example.com \
  --ports top-1000
```

Requiere alcance firmado, `nmap`, salida a `crt.sh`/NVD y autorización escrita.

### Demo CLI con agentes reales

```bash
python -m redteam.cli --scope redteam/authorized_scope.yaml
```

Por defecto exige firma. Para laboratorio local sin firma:

```bash
python -m redteam.cli --allow-unsigned --scope redteam/authorized_scope.example.yaml
```

### Tests

```bash
pytest redteam/tests -q
ruff check redteam main.py
```

## API y dashboard

```bash
export REDTEAM_ADMIN_API_KEY="rt_admin_cambia-esto"
export REDTEAM_SCOPE_SECRET="un-secreto-largo-y-aleatorio"
python -m redteam.api.server
```

- Dashboard: `http://127.0.0.1:8000`
- OpenAPI: `http://127.0.0.1:8000/api/docs` (si `REDTEAM_API_DOCS=1`)
- Health: `/health`

La autenticación es `Authorization: Bearer rt_<key_id>_<secreto>` o
`X-API-Key`. Las claves se guardan con PBKDF2-HMAC-SHA256. Los endpoints y el
rate limiting están documentados en el README principal.

## Memoria

Por defecto se usa `HashingEmbeddingBackend` y se persiste en
`redteam/vector_db/memory.json` (ignorado por git). Para Chroma:

```python
from redteam.core.memory_manager import ChromaVectorBackend, MemoryManager

memory = MemoryManager(
    backend=ChromaVectorBackend(path="redteam/vector_db/chroma")
)
```

## Banderas de no ejecución

Los stubs de las fases 3–7 publican siempre `simulated: true`,
`attempted: false`, `success: false` y `capability: "not_implemented"`.
Además, sus resultados sensibles quedan en `False` / `not_attempted` y un
test comprueba que su código fuente no usa red, subprocess, sockets ni
escritura de artefactos (`redteam/tests/test_simulated_agents_safety.py`).

## Límites

Siguen **fuera del paquete** las implementaciones reales de:

- generación/ofuscación de payloads ejecutables, anti-debugging;
- phishing o entrega de exploits;
- explotación/persistencia;
- C2 y bypass de EDR;
- exfiltración y borrado de logs/rastros.

Tampoco se implementan evasión de JA3/TLS ni bypass de CAPTCHA/WAF. El
rebranding visual es estético y no reproduce assets de *Mr. Robot*.
