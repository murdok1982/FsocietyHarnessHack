<!-- MRDK-README-NOTICE -->
> **MuRDoK · Aviso comercial** — Licencia detectada: **Apache-2.0**.  
> Para licencias comerciales, soporte, despliegue privado o autorización: **gustavolobatoclara@gmail.com** · **+34 744 641 369**.  
> Fork: la licencia y los derechos del upstream prevalecen; MuRDoK solo licencia sus aportaciones originales.  
> Este aviso no sustituye la licencia del repositorio ni los derechos de terceros.

---

<h1 align="center">
  <code>fsociety<span style="color:#ff4d5e">//</span>HarnessHack</code>
</h1>

<p align="center">
  <strong>EVIDENCE FIRST · AUTHORIZATION ALWAYS · INTELLIGENCE ENGINEERED</strong><br>
  Plataforma local-first de operaciones de seguridad autorizadas, OSINT,
  inteligencia, custodia de evidencia, simulación defensiva y reporting.
</p>

<p align="center">
  <img alt="Status" src="https://img.shields.io/badge/status-P0%20verified-ffcc66">
  <img alt="License" src="https://img.shields.io/badge/license-Apache--2.0-7dff9b">
  <img alt="Python" src="https://img.shields.io/badge/python-3.12%2B-7dff9b">
  <img alt="Tests" src="https://img.shields.io/badge/tests-280%20passing-7dff9b">
  <img alt="Use" src="https://img.shields.io/badge/use-authorized%20only-ff4d5e">
</p>

> **Estado: pre-producción.** La base P0 está implementada y verificada, pero
> **no** es un producto completo ni production-ready. La ruta live legacy, la
> API multi-tenant v2, el dashboard de 14 workbenches, PDF, CTI/MITRE, runtime
> de IA y observabilidad OTel siguen pendientes. No se presentan como hechos.
> Consulta [`.factory/TASKS.md`](.factory/TASKS.md) y
> [`.factory/RELEASE_CHECKLIST.md`](.factory/RELEASE_CHECKLIST.md).

---

## Aviso de identidad y afiliación

`FsocietyHarnessHack` es un **fork independiente y no oficial** de
[Harness²](https://github.com/harness2/harness2) (Google LLC, Apache-2.0).
No está afiliado, patrocinado ni respaldado por Google, por ningún gobierno,
por ninguna agencia estatal ni por los creadores de *Mr. Robot*.

**No es un producto estatal ni un servicio oficial de hacking.** Es una
herramienta técnica para equipos de seguridad que trabajan sobre sistemas
propios o con autorización escrita. El README original del upstream se conserva
en [`README.upstream.md`](README.upstream.md); la licencia Apache-2.0 se mantiene
en [`LICENSE`](LICENSE) y la atribución de terceros en [`NOTICE`](NOTICE).

---

## Novedades 0.4.0 — ampliación P1

- **OSINT engine**: observaciones con procedencia/calidad, adaptadores CT,
  HTTP y DNS a través del gateway autorizado, timeout/errores por adaptador,
  enlace a evidencia y aislamiento tenant/engagement.
- **Attack Surface**: inventario de activos, servicios y tecnologías,
  snapshots con fingerprint, baseline y detección determinista de cambios
  (altas/bajas de activos y tecnologías).
- **Vulnerability Intelligence**: matching CPE y rangos de versión, dedupe,
  ranking KEV/EPSS/CVSS, hallazgos siempre `INFERRED` y adaptador/parser NVD 2.0
  a través del gateway.
- **CTI**: normalización/defanging de IOCs, política TLP, repositorio durable
  por tenant, parser STIX 2.1 seguro e interfaces TAXII/MISP.
- **MITRE ATT&CK**: catálogo versionado, validación, fingerprint, consultas por
  táctica/técnica y cobertura defensiva con técnicas desconocidas reportadas.
- **Adversary Simulation defensiva**: escenarios versionados, telemetría
  sintética siempre etiquetada, objetivos de detección, evaluación de cobertura
  y test de seguridad del código fuente (sin primitivas ofensivas).
- **Memoria híbrida**: SQLite FTS5 + embeddings deterministas, aislamiento por
  tenant/namespace, borrado y consultas seguras.
- **Runtime de IA opcional**: proveedores enchufables (OpenAI-compatible/Ollama
  vía gateway), presupuesto de tokens, timeout, evaluación de prompt injection,
  aislamiento de contenido no confiable y regla evidencia-o-hipótesis.
- **PDF offline** con paginación, escape, etiquetas de simulación y verificación
  opcional con Poppler.
- **API v2 tenant-scoped**: engagements, emisión/revocación de documentos
  firmados, eventos durables, evidencia, health y métricas; usuarios v1 con
  `tenant_id`.
- **Observabilidad**: métricas acotadas/redactadas y trazabilidad con tracer en
  memoria.
- **Evaluation Lab**: casos deterministas, scoring exacto/containment, fallo
  aislado por caso y comparación de regresiones baseline/current.
- **Dashboard platform e intelligence**: pestañas v2 con tenant, emisión de
  engagement, eventos durables, evidencia, salud, attack surface, CTI, agentes,
  policy, settings y métricas (loading/empty/error, datos reales).
- **Migración live legacy**: `redteam/core/network.py` fija la IP resuelta,
  conserva Host/SNI, rechaza redirects y valida direcciones públicas; OSINT,
  crt.sh, NVD y nmap usan esta ruta.
- **CTI feeds**: clientes TAXII 2.1 y MISP a través del gateway, con parser STIX
  y TLP.
- **EPSS/KEV offline**: parsing de CSV/JSON y enriquecimiento de CVEs.
- **12 agentes IA especialistas** con contratos de evidencia y sin herramientas.
- **Exportadores**: JSONL local y OTLP/HTTP JSON a través del gateway.
- **Release tooling**: SBOM CycloneDX local, guard de licencias/artefactos,
  backup/restore SQLite.
- **API v2 ampliada**: cobertura MITRE desde catálogo importado, generación
  determinista de informes MD/HTML/JSON/CSV/PDF y evaluation lab.

### Estado P1

Implementado y testeado: OSINT core, attack surface, correlación de
vulnerabilidades + NVD, CTI/STIX, MITRE catálogo/cobertura, simulación
defensiva, memoria híbrida, runtime de IA, PDF, API v2, métricas/tracing,
evaluation lab y workbench v2.

Pendiente: importación del dataset ATT&CK completo, 14 workbenches completos,
almacenamiento multiproceso, publicación firmada de artefactos y pentest
independiente. La ruta live legacy ya usa IP pinning; queda migrarla al
gateway completo para rate limiting/auditoría unificada.

## Base 0.3.0 — mejoras y correcciones

### Seguridad y autorización

- **Motor de autorización central, default-deny.** Documentos firmados
  HMAC-SHA256 sobre JSON canónico, versionados, con expiración, `not_before`,
  tenant/engagement, operaciones, puertos, agentes y aprobaciones. Comparación
  de firma en tiempo constante. Revocación de engagement/documento y
  `emergency_cancel`.
- **DNS rebinding y SSRF mitigados en la nueva ruta.** El gateway resuelve DNS
  una vez, rechaza direcciones privadas/loopback/link-local/reservadas/CGNAT,
  conecta a la **IP fijada** conservando `Host` y SNI, y **re-autoriza cada
  redirect**. Cabeceras sensibles se eliminan en saltos cross-origin.
- **Auditoría encadenada.** Decisiones de autorización, peticiones de red y
  ejecuciones de agentes se registran en un log con hash chain y redacción de
  credenciales.
- **Corrección crítica:** `metadata_harvester` seguía redirects fuera del
  alcance. Ahora los rechaza.
- **Corrección crítica:** la API key de administrador se imprimía en logs al
  arrancar. Ahora se escribe una sola vez en `admin_api_key.txt` con permisos
  `0600` y nunca se registra.
- **Corrección alta:** defaults permisivos de la API (scope sin firma, fallback
  al ejemplo, docs públicas). Ahora: firma obligatoria, fallback desactivado,
  docs desactivadas salvo opt-in (y prohibidas en producción).
- **Corrección alta:** CSP permitía `unsafe-inline` en scripts/estilos. El
  dashboard se externalizó a `/static/styles.css` y `/static/app.js` con CSP
  estricta (`script-src 'self'; style-src 'self'`).
- **Corrección alta:** API keys sin ciclo de vida. Ahora expiración, rotación,
  revocación, `last_used_at` y protección del último admin.
- **Corrección alta:** rate limiter con memoria ilimitada. Ahora mapa acotado
  con TTL/LRU.
- **Corrección alta:** `secret_scanner` crasheaba por `__dict__` en dataclasses
  con `slots`; ahora usa `asdict` y limita tamaño de fichero.
- **Corrección alta:** inyección de opciones en `nmap` vía `ports`/`target`;
  ahora regex estricta, rangos válidos y rechazo de targets que empiezan por `-`.
- **Corrección media:** CIDR IPv6 no se reconocía; ahora `ipaddress.ip_network`.
- **Corrección media:** sufijo de subdominio aceptaba `eviltarget.com`; ahora
  solo límites de punto.
- **Corrección media:** persistencia de memoria no atómica; ahora temp + fsync +
  `os.replace`.
- **Endurecimiento:** Docker compose con root filesystem read-only, `cap_drop:
  ALL`, usuario no-root, tmpfs y límites de memoria/PIDs.
- **Gate explícito:** `--allow-unsigned` en modo live exige
  `REDTEAM_ALLOW_UNSIGNED_LIVE=1`; no es un bypass silencioso.

### Plataforma nueva (`fsociety/`)

- **Event store durable** SQLite WAL con hash chain, idempotencia, replay,
  deliveries, checkpoints, dead-letter queue y recuperación tras reinicio.
- **Bus durable** con colas acotadas, backpressure, reintentos con backoff,
  DLQ y parada ordenada.
- **Runtime de agentes** con manifiestos Pydantic, registro explícito (sin
  imports dinámicos), permisos, presupuestos, timeout, salud y validación de
  entrada/salida.
- **Custodia de evidencia** con bytes inmutables, SHA-256, anotaciones
  append-only encadenadas, manifiestos canónicos, checkpoints Ed25519 (fallback
  HMAC explícito), historial de acceso y purga auditada.
- **Estado de hallazgos** `OBSERVED/INFERRED/VALIDATED/SIMULATED/NOT_TESTED/
  INCONCLUSIVE/BLOCKED`. `VALIDATED` exige evidencia; `SIMULATED` es terminal.
- **Reporting determinista** Markdown/HTML/JSON/CSV con escape, confianza,
  evidencia y aviso de simulación.
- **Configuración tipada** con validación fail-closed en producción.
- **CLI de operador** para inicializar stores, emitir/verificar alcance firmado
  y comprobar integridad.

### Documentación y supply chain

- `.factory/` con spec maestra, arquitectura, modelo de seguridad, threat model,
  modelo de datos, contratos de API y agentes, auditorías, roadmap, tareas,
  criterios de aceptación y trazabilidad.
- `specs/001..021` con `SPEC.md` y `ACCEPTANCE.md` por feature.
- `NOTICE`, `SECURITY.md`, `AGENTS.md`, `CHANGELOG.md`, manuales de instalación,
  operaciones y recuperación.
- `pyproject.toml`: autores del fork (no Google), extra `platform`, entry point
  `fsociety`, inclusión de `fsociety*`, dev tools de auditoría.
- CI nuevo con compile, ruff, pytest, pip-audit, bandit, build y Docker.
- `MANIFEST.in`/`.dockerignore` excluyen el material WorkBuddy restringido.

---

## Qué hay implementado (verificado)

| Área | Estado | Evidencia |
|---|---|---|
| Autorización firmada/default-deny/tenant/approvals/revocación | Implementado | `fsociety/security/authorization/`, tests de autorización |
| DNS pinning, IP pública, redirect re-auth, límites de red | Implementado | `infrastructure/network/`, `test_network_gateway.py` |
| Event store/bus durable, DLQ, replay | Implementado | `test_event_store.py`, `test_event_bus.py` |
| Runtime de agentes, presupuestos, salud | Implementado | `test_agent_runtime.py` |
| Custodia de evidencia y checkpoints | Implementado | `test_evidence_custody.py` |
| Hallazgos con estados y evidencia | Implementado | `domain/findings.py`, tests |
| Reporting MD/HTML/JSON/CSV | Implementado | `test_reporting.py` |
| API hardening + ciclo de vida de claves | Implementado | `test_api_hardening.py` |
| Configuración y CLI | Implementado | `test_config.py`, `fsociety.cli` |
| OSINT/attack surface/vuln intel/CTI/MITRE/simulation/memory/AI/PDF/API v2/evaluation | Implementado P1 (ver 0.4.0) | `specs/`, tests P1 |
| 14 workbenches, OTel exporters, TAXII/MISP clients, specialist AI agents | Pendiente | `.factory/ROADMAP.md` |

**Tests:** `280 passed` en la verificación local (`python -m pytest -q`), sin
skips/xfails para forzar el resultado. No se publica un porcentaje de cobertura
porque no se ha medido de forma reproducible.

---

## Arquitectura

```
fsociety/
├── shared/                 canonical JSON, hashes, ids, clock, logging redactado
├── domain/                 hallazgos, estados, severidad
├── security/authorization/ documentos, firma, scope, resolver, validator, engine, audit
├── infrastructure/
│   ├── persistence/        SQLite, event store, evidence store
│   └── network/            gateway + rate limiter acotado
├── orchestration/events/   bus durable (retry, DLQ, checkpoint, recovery)
├── agents/                 contratos Pydantic, registry, runtime, budgets, health
├── evidence/               custodia
├── reporting/              renderers deterministas
├── api/                    middleware de seguridad reutilizable
└── config.py, cli.py
```

La regla de dependencias está en `.factory/ARCHITECTURE.md`: dominio y
seguridad no importan FastAPI, SQLite, httpx ni SDKs de LLM. El paquete legacy
`redteam/` se conserva como capa de compatibilidad y deuda de migración
documentada.

---

## Instalación rápida

Requisitos: Python 3.12+ (probado en 3.14), Linux/Windows. `nmap` solo es
necesario para la ruta live legacy.

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e ".[platform,redteam,dev]"
```

Configura secretos (nunca los commitees):

```bash
cp .env.example .env
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

### Plataforma nueva

```bash
export FSOCIETY_AUTHORIZATION_SECRET="<secreto-de-48-bytes>"
python -m fsociety.cli init-db
python -m fsociety.cli issue-scope \
  --tenant local --engagement lab \
  --target example.com \
  --operation passive_osint --operation http_request \
  --hours 24 --output data/authorization.yaml
python -m fsociety.cli verify-scope data/authorization.yaml
python -m fsociety.cli status
```

### API legacy endurecida

```bash
cp redteam/authorized_scope.example.yaml redteam/authorized_scope.yaml
# edita engagement, authorized_until y targets reales
export REDTEAM_SCOPE_SECRET="<secreto-de-48-bytes>"
python -m redteam.scope_cli sign redteam/authorized_scope.yaml
python -m redteam.api.server
```

- Dashboard: `http://127.0.0.1:8000/`
- Health: `/health`, `/api/v1/health`
- Readiness: `/api/v1/readiness`
- OpenAPI: solo con `REDTEAM_API_DOCS=1` (prohibido en producción).
- Si no defines `REDTEAM_ADMIN_API_KEY`, la primera clave de admin se escribe en
  `data/admin_api_key.txt` con permisos `0600`; no aparece en logs.

### Docker opcional

```bash
mkdir -p data reports redteam/vector_db
docker compose up --build
```

Contenedor no-root, root filesystem read-only, `cap_drop: ALL`, tmpfs y límites.

---

## Modelo de seguridad en una página

1. **Default deny.** Sin documento firmado que cubra tenant, engagement,
   operación, target/puerto/agente y aprobación, se deniega.
2. **DNS pinning.** Se resuelve una vez, se validan todas las IPs y se conecta a
   la IP fijada con Host/SNI original. Autorizar un hostname no autoriza
   implícitamente cualquier IP futura.
3. **Redirects re-autorizados.** Un salto a otro host requiere autorización; las
   credenciales no se reenvían cross-origin.
4. **Evidencia primero.** `VALIDATED` exige evidencia; `SIMULATED` queda marcado
   para siempre. La IA (cuando exista) no es fuente de evidencia.
5. **Secretos fuera de logs.** Redacción y archivos `0600`; sin credenciales por
   defecto en producción.
6. **Límites en todo.** Colas, respuestas, rate limits, concurrencia, timeouts,
   presupuestos de agentes y buckets acotados.

Detalle completo: [`.factory/SECURITY_MODEL.md`](.factory/SECURITY_MODEL.md) y
[`.factory/THREAT_MODEL.md`](.factory/THREAT_MODEL.md).

---

## Tests

```bash
python -m compileall -q fsociety redteam
python -m pytest tests/fsociety_platform -q   # 153 passed
python -m pytest redteam/tests -q             # 57 passed
python -m pytest -q                           # 280 passed
```

Cubren: firma/tamper/expiración/tenant/scope/aprobaciones/revocación, DNS
rebinding, IPs privadas, redirects, límites, headers, rate limit, idempotencia,
replay, DLQ, recuperación, presupuestos, timeouts, evidencia/checkpoints,
estados de hallazgos, reporting, CSP, rotación/revocación/expiración de claves,
request IDs y regresiones legacy. No se usan targets reales de terceros.

---

## Límites duros

Este repositorio **no implementa** y no aceptará como funcionalidad genérica:

- malware real, payloads ejecutables, ofuscación o anti-debugging;
- phishing, entrega de exploits o ingeniería social contra terceros;
- explotación, persistencia o movimiento lateral;
- infraestructura C2, túneles encubiertos o evasión de EDR;
- exfiltración de datos;
- borrado de logs, timestomping o cualquier técnica anti-forense.

La simulación de adversario es **defensiva**: telemetría sintética, objetivos de
detección y validación de controles. Los stubs legacy siguen publicando
`simulated: true`, `attempted: false`, `success: false` y
`capability: "not_implemented"`.

---

## Estado honesto y siguientes pasos

**No aprobado para producción.** Bloqueos abiertos:

1. Migrar los conectores live legacy (httpx/nmap directos) al gateway; eliminar
   la ruta que no fija DNS.
2. Dataset ATT&CK oficial y 14 workbenches completos (platform/intelligence
   ya existen) y almacenamiento multiproceso.
4. SBOM + pip-audit + SAST + escaneo de secretos con primera ejecución verde.
5. Pentest independiente.
6. Revisión legal del material WorkBuddy (restricción territorial UE); excluido
   de wheels/sdist/Docker, pero presente en el árbol Git.

Roadmap y criterios: [`.factory/ROADMAP.md`](.factory/ROADMAP.md),
[`.factory/TASKS.md`](.factory/TASKS.md),
[`.factory/ACCEPTANCE_CRITERIA.md`](.factory/ACCEPTANCE_CRITERIA.md).

---

## Documentación

| Documento | Contenido |
|---|---|
| [`.factory/MASTER_SPEC.md`](.factory/MASTER_SPEC.md) | alcance y estado real |
| [`.factory/ARCHITECTURE.md`](.factory/ARCHITECTURE.md) | arquitectura y límites |
| [`.factory/SECURITY_AUDIT.md`](.factory/SECURITY_AUDIT.md) | hallazgos verificados y remediación |
| [`.factory/LICENSE_AUDIT.md`](.factory/LICENSE_AUDIT.md) | licencias y WorkBuddy |
| [`docs/INSTALL.md`](docs/INSTALL.md) | instalación |
| [`docs/OPERATIONS.md`](docs/OPERATIONS.md) | operación y backup |
| [`docs/RECOVERY.md`](docs/RECOVERY.md) | recuperación y restauración |
| [`CHANGELOG.md`](CHANGELOG.md) | cambios 0.4.0 |
| [`SECURITY.md`](SECURITY.md) | divulgación responsable |
| [`specs/`](specs/README.md) | 21 especificaciones con aceptación |

---

## Licencia y procedencia

Apache-2.0. El benchmark upstream de Google conserva su licencia y atribución.
El fork es independiente y no oficial. `NOTICE` lista los componentes de
terceros. **WorkBuddy Bench tiene una restricción territorial (no destinado a la
UE)** y no debe redistribuirse ni desplegarse sin revisión legal; está excluido
de los artefactos Python y Docker.
