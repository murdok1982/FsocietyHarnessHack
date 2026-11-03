<h1 align="center">
  <code>fsociety<span style="color:#ff4d5e">//</span>HarnessHack</code>
</h1>

<p align="center">
  <strong>CONTROL IS AN ILLUSION. AUTHORIZATION IS NOT.</strong><br>
  Orquestación multiagente para reconocimiento autorizado, simulación de kill chain y reporting.
</p>

<p align="center">
  <img alt="WIP" src="https://img.shields.io/badge/status-WIP-ffcc66">
  <img alt="License" src="https://img.shields.io/badge/license-Apache--2.0-7dff9b">
  <img alt="Python" src="https://img.shields.io/badge/python-3.12%2B-7dff9b">
  <img alt="Uso" src="https://img.shields.io/badge/use-authorized%20only-ff4d5e">
</p>

> **Estado: EN PRUEBAS (WIP).** Esta no es la versión definitiva.
> El modo `live` ejecuta OSINT pasivo y `nmap` contra targets **autorizados**.
> Las fases 3–7 de la kill chain son simulación y no realizan acciones ofensivas.

---

## Aviso de identidad y afiliación

`FsocietyHarnessHack` es un **fork independiente y no oficial** de
[Harness²](https://github.com/harness2/harness2) (Google LLC, Apache-2.0).
No está afiliado, patrocinado ni respaldado por Google, por ningún gobierno,
por ninguna agencia estatal ni por los creadores de *Mr. Robot*.

**No es un producto estatal ni un servicio oficial de hacking.** Es una
herramienta técnica de laboratorio para equipos de seguridad que trabajan
sobre sistemas propios o con autorización escrita. El estilo visual está
inspirado en la estética hacker de la cultura pop; no reproduce assets de
la serie ni reclama ninguna identidad institucional.

El README original del upstream se conserva en
[`README.upstream.md`](README.upstream.md) para preservar su documentación
y atribución. La licencia Apache-2.0 se mantiene en [`LICENSE`](LICENSE).

---

## Qué es esto

`FsocietyHarnessHack` añade un producto de seguridad ofensiva **autorizada**
sobre el harness original:

- bus de eventos asíncrono y orquestador multiagente;
- agentes reales de OSINT pasivo, análisis de vulnerabilidades y reporting;
- alcance firmado con HMAC-SHA256 desde YAML;
- memoria vectorial persistente;
- API FastAPI con autenticación multiusuario por API key;
- dashboard web;
- rate limiting, empaquetado, Docker y CI/CD.

La kill chain completa se ejecuta en dos modos:

| Modo | Fases 1–2 | Fases 3–7 | Uso |
|---|---|---|---|
| `simulation` | datos sintéticos | stubs simulados | demos, tests, desarrollo |
| `live` | OSINT real + `nmap`/NVD | stubs simulados | reconocimiento autorizado |

En ambos modos los payloads de las fases 3–7 incluyen `simulated: True` y los
campos de explotación, C2, exfiltración y borrado de rastros quedan en
`False` / `not_attempted`.

---

## Límites duros

Este repositorio **no implementa** y no aceptará como funcionalidad genérica:

- malware real, payloads ejecutables, ofuscación o anti-debugging;
- phishing, entrega de exploits o ingeniería social contra terceros;
- explotación, persistencia o movimiento lateral;
- infraestructura C2, túneles encubiertos o evasión de EDR;
- exfiltración de datos;
- borrado de logs, timestomping o cualquier técnica anti-forense.

El objetivo es medir y documentar superficie de exposición dentro de un
engagement autorizado, no construir un producto ofensivo descontrolado.
Si necesitas capacidades adicionales, deben vivir en el contrato, el alcance
y el marco legal de ese engagement concreto, no como un botón genérico.

---

## Arquitectura

```text
                 ┌──────────────────────────────────────────┐
                 │              FastAPI / UI                │
                 │  API keys · SQLite · rate limit · JWT*   │
                 └───────────────────┬──────────────────────┘
                                     │
                 ┌───────────────────▼──────────────────────┐
                 │           Orchestrator + EventBus        │
                 │        asyncio pub/sub · correlation     │
                 └───┬───────────┬───────────┬──────────────┘
                     │           │           │
          ┌──────────▼──┐  ┌─────▼─────┐  ┌──▼─────────────┐
          │ OSINTAgent  │  │ VulnAgent │  │ ReportingAgent │
          │ crt.sh      │  │ nmap      │  │ Markdown       │
          │ headers     │  │ NVD/CVE   │  │ findings       │
          └─────────────┘  └───────────┘  └────────────────┘
                     │           │
          ┌──────────▼───────────▼──────────────────────────┐
          │        Signed scope · Guardrails · Memory       │
          │  HMAC-SHA256 YAML · vector recall · SQLite      │
          └─────────────────────────────────────────────────┘
```

\* La autenticación implementada es por API key Bearer / `X-API-Key`; no se
emiten JWT. El diagrama indica el punto de extensión.

### Componentes principales

| Componente | Ruta | Descripción |
|---|---|---|
| Bus y orquestador | `redteam/core/engine.py` | Pub/Sub asíncrono, `Agent`, `Orchestrator` |
| Guardrails | `redteam/core/guardrails.py` | Alcance firmado, expiración, CIDR, subdominios |
| Memoria vectorial | `redteam/core/memory_manager.py` | Embeddings por hashing + backend Chroma opcional |
| Meta-agente | `redteam/core/meta_agent.py` | Backoff y aprendizaje operativo |
| OSINT | `redteam/agents/osint_agent/` | Certificate Transparency, cabeceras, robots.txt, secretos locales |
| Vulnerabilidades | `redteam/agents/vuln_agent/` | `nmap` + correlación NVD |
| Reporting | `redteam/agents/reporting_agent/` | Informe Markdown ordenado por severidad |
| Kill chain | `redteam/killchain/` | 7 fases; 1–2 reales en `live`, 3–7 simuladas |
| API/UI | `redteam/api/` | FastAPI, SQLite, dashboard, auth, rate limiting |
| CLI de alcance | `redteam/scope_cli.py` | Firmar/verificar `authorized_scope.yaml` |
| CI/CD | `.github/workflows/` | Lint, tests, wheel, Docker, GHCR en tags |

---

## Quickstart

### 1. Entorno

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate
pip install -e ".[redteam,dev]"
```

`nmap` solo es necesario para el modo `live`. En Debian/Ubuntu:

```bash
sudo apt-get install nmap
```

### 2. Alcance autorizado

```bash
cp redteam/authorized_scope.example.yaml redteam/authorized_scope.yaml
# edita engagement, authorized_until y targets REALES
```

El fichero `redteam/authorized_scope.yaml` está ignorado por git porque puede
contener información sensible del cliente.

Firma el alcance para el modo `live`:

```bash
export REDTEAM_SCOPE_SECRET="un-secreto-largo-y-aleatorio"
python -m redteam.scope_cli sign redteam/authorized_scope.yaml
python -m redteam.scope_cli verify redteam/authorized_scope.yaml
```

La firma cubre `engagement`, `authorized_until` y `targets`. Si alguien edita
el YAML después de firmarlo, la verificación falla y la misión se bloquea.

### 3. Simulación (sin red)

```bash
python main.py --mode simulation
```

Recorre las 7 fases, genera `reports/<mission_id>.md` y no hace peticiones de
red. Es el modo recomendado para tests y demos.

### 4. Live (reconocimiento autorizado)

```bash
python main.py --mode live --scope redteam/authorized_scope.yaml --target example.com
```

Requisitos:

- alcance firmado y no expirado;
- `REDTEAM_SCOPE_SECRET` disponible;
- `nmap` en `PATH`;
- salida a `crt.sh` y a la API de NVD;
- autorización escrita para el target.

El modo live ejecuta OSINT pasivo y `nmap`; las fases 3–7 siguen siendo
simulación.

### 5. Tests

```bash
pytest redteam/tests -q
ruff check redteam main.py
```

---

## API + dashboard

### Arranque local

```bash
export REDTEAM_SCOPE_SECRET="un-secreto-largo-y-aleatorio"
export REDTEAM_ADMIN_API_KEY="rt_admin_cambia-esto"
python -m redteam.api.server
```

Abre `http://127.0.0.1:8000`. El dashboard pide la API key y la guarda solo en
`sessionStorage`. La documentación OpenAPI está en `/api/docs` si
`REDTEAM_API_DOCS=1`.

Si no defines `REDTEAM_ADMIN_API_KEY`, la primera ejecución genera una y la
escribe en el log de advertencia. En producción define siempre la variable.

### Autenticación

```http
Authorization: Bearer rt_<key_id>_<secreto>
```

o:

```http
X-API-Key: rt_<key_id>_<secreto>
```

Las API keys se almacenan con PBKDF2-HMAC-SHA256 (200 000 iteraciones) y salt
individual. Los usuarios tienen rol `admin` o `user`. Un usuario normal solo
ve sus propias misiones; un admin ve todas.

### Endpoints principales

| Método | Ruta | Descripción |
|---|---|---|
| `GET` | `/health` | Health check |
| `GET` | `/api/v1/scope` | Alcance cargado y estado de firma |
| `GET` | `/api/v1/users/me` | Usuario autenticado |
| `GET` | `/api/v1/users` | Listar usuarios (admin) |
| `POST` | `/api/v1/users` | Crear usuario (admin) |
| `POST` | `/api/v1/missions` | Crear misión |
| `GET` | `/api/v1/missions` | Listar misiones visibles |
| `GET` | `/api/v1/missions/{id}` | Estado y resultado |
| `GET` | `/api/v1/missions/{id}/events` | Stream de eventos persistido |
| `GET` | `/api/v1/missions/{id}/report` | Informe Markdown |
| `POST` | `/api/v1/missions/{id}/cancel` | Cancelar misión |

Ejemplo:

```bash
curl -s -X POST http://127.0.0.1:8000/api/v1/missions \
  -H "Authorization: Bearer $REDTEAM_ADMIN_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"target":"example.com","mode":"simulation"}'
```

### Rate limiting

El middleware aplica un token bucket por API key o IP a todas las rutas
`/api/` (excepto `/api/v1/health`). Configuración:

```bash
REDTEAM_RATE_LIMIT_CAPACITY=60
REDTEAM_RATE_LIMIT_REFILL=1.0
```

Las respuestas incluyen `X-RateLimit-Limit`, `X-RateLimit-Remaining` y, al
limitar, `Retry-After`.

### Multiusuario

El administrador crea usuarios:

```bash
curl -s -X POST http://127.0.0.1:8000/api/v1/users \
  -H "Authorization: Bearer $REDTEAM_ADMIN_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"username":"analista","role":"user"}'
```

La respuesta incluye la API key **una sola vez**. Guárdala de forma segura.

---

## Memoria vectorial

`MemoryManager` usa por defecto `HashingEmbeddingBackend`:

- tokens de palabras y n-gramas;
- proyección determinista con BLAKE2b a 1024 dimensiones;
- similitud coseno;
- persistencia JSON en `redteam/vector_db/memory.json`;
- sin red, sin modelos externos y sin dependencias pesadas.

Backend Chroma opcional:

```bash
pip install -e ".[chroma]"
```

```python
from redteam.core.memory_manager import ChromaVectorBackend, MemoryManager

memory = MemoryManager(
    backend=ChromaVectorBackend(
        path="redteam/vector_db/chroma",
        collection_name="fsociety_memory",
    )
)
```

Si no pasas `embedding_function`, Chroma puede descargar su modelo por
defecto. Para entornos offline, pasa un callable compatible o usa el backend
de hashing.

---

## Firma de alcance

Formato del YAML:

```yaml
engagement: "cliente-2026-q1"
authorized_until: "2026-12-31"
targets:
  - "example.com"
  - "192.0.2.0/24"
signature: "hmac-sha256-hex"
```

Reglas:

- `authorized_until` expirado ⇒ bloqueo;
- target debe coincidir exactamente, ser subdominio de una entrada o caer en
  un CIDR autorizado;
- el modo `live` exige `signature` y secreto válido;
- el modo `simulation` puede usar alcance sin firmar para laboratorio.

CLI:

```bash
python -m redteam.scope_cli sign redteam/authorized_scope.yaml
python -m redteam.scope_cli verify redteam/authorized_scope.yaml
```

El secreto se lee de `REDTEAM_SCOPE_SECRET` por defecto. Nunca lo commitees.

---

## Docker / despliegue

```bash
cp .env.example .env
# edita .env y coloca un alcance firmado en ./data/authorized_scope.yaml

mkdir -p data reports
cp redteam/authorized_scope.example.yaml data/authorized_scope.yaml
# edita data/authorized_scope.yaml y fírmalo con REDTEAM_SCOPE_SECRET

docker compose up --build
```

El contenedor:

- instala `nmap` y `ca-certificates`;
- corre como usuario no root;
- publica solo en `127.0.0.1:8000` por defecto;
- persiste SQLite, memoria y reportes en volúmenes;
- tiene healthcheck en `/health`.

Para producción, coloca delante un reverse proxy con TLS, define
`REDTEAM_ADMIN_API_KEY`, `REDTEAM_SCOPE_SECRET` y limita el acceso por red.

---

## CI/CD

- `.github/workflows/redteam-ci.yml`: lint, tests, wheel y build Docker en
  cada push/PR que toque `redteam/`, `main.py` o `pyproject.toml`.
- `.github/workflows/redteam-release.yml`: en tags `v*`, publica la imagen en
  GHCR (`ghcr.io/<owner>/<repo>`).

Comandos locales equivalentes:

```bash
ruff check redteam main.py
pytest redteam/tests -q
python -m build
docker build -f redteam/Dockerfile -t fsociety-harness-hack:local .
```

---

## Estructura del repositorio

```text
.
├── main.py                     # entrypoint simulación/live
├── redteam/
│   ├── api/                    # FastAPI, SQLite, dashboard
│   ├── agents/                 # OSINT, vulnerabilidades, reporting
│   ├── core/                   # bus, guardrails, memoria, meta-agente
│   ├── killchain/              # fases 1–7, live y simulación
│   ├── theme/                  # banner y efectos de terminal
│   ├── tests/                  # pytest
│   ├── authorized_scope.example.yaml
│   ├── Dockerfile
│   └── requirements.txt
├── .github/workflows/          # CI/CD
├── docker-compose.yml
├── pyproject.toml
├── README.upstream.md          # README original de Harness²
└── LICENSE                     # Apache-2.0
```

---

## Upstream, licencia y atribución

Este proyecto es un fork de **Harness²**:

- Upstream: <https://github.com/harness2/harness2>
- Paper: <https://arxiv.org/pdf/2610.14224>
- Licencia original: Apache-2.0, Copyright Google LLC.
- El código upstream conserva sus avisos de copyright y licencia.
- Los cambios de este fork se distribuyen bajo la misma licencia Apache-2.0.

Consulta [`LICENSE`](LICENSE), [`README.upstream.md`](README.upstream.md) y
[`STATUS.md`](STATUS.md).

---

## Disclaimer

Este software se proporciona **tal cual**, sin garantías. El uso de técnicas
de reconocimiento, escaneo o explotación contra sistemas sin autorización
expresa y por escrito puede ser ilegal. El operador es el único responsable
de cumplir la ley, el contrato y el alcance autorizado.

No es un producto gubernamental, no representa a ningún Estado y no debe
presentarse como una herramienta oficial de ninguna agencia.

> "Hello, friend." — pero con un `authorized_scope.yaml` firmado.
