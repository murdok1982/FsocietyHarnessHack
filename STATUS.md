# Estado del proyecto: P0 + P1 core verificados, pre-producción

> **No es un producto listo para producción.** La base de seguridad P0 está
> implementada y con tests, pero la migración live, la API multi-tenant v2, el
> dashboard completo, PDF, CTI/MITRE, IA, memoria híbrida y observabilidad OTel
> siguen pendientes. Consulta `.factory/TASKS.md` y `RELEASE_CHECKLIST.md`.

## Identidad

`FsocietyHarnessHack` es un **fork independiente y no oficial** de Harness²
(Google LLC, Apache-2.0). **No es un producto estatal**, no está afiliado a
ningún gobierno o agencia y no debe presentarse como una herramienta oficial
de hacking gubernamental.

## Qué hay ahora mismo (0.4.0)

- El benchmark original **Harness²** de Google (Apache-2.0), conservado.
- `fsociety/`, núcleo de seguridad nuevo:
  - autorización firmada, default-deny, tenant/engagement, aprobaciones,
    expiración y revocación;
  - validación DNS, rechazo de IPs privadas y **IP pinning** contra rebinding;
  - gateway de red con re-autorización de redirects, límites y auditoría
    redactada;
  - event store/bus durable (WAL, hash chain, idempotencia, retry, DLQ, replay,
    recuperación);
  - runtime de agentes con manifiestos, permisos, presupuestos, timeout y salud;
  - custodia de evidencia con SHA-256, anotaciones append-only y checkpoints
    Ed25519;
  - estados de hallazgos con evidencia obligatoria para `VALIDATED` y
    simulación terminal;
  - reporting determinista MD/HTML/JSON/CSV;
  - configuración tipada y CLI de operador.
- Motores P1: OSINT, attack surface, vulnerabilidad/NVD, CTI/STIX, MITRE,
  simulación defensiva, memoria híbrida, runtime de IA opcional, PDF, API v2
  tenant-scoped, métricas/tracing, evaluation lab y workbench platform.
- `redteam/`, capa legacy conservada:
  - bus de eventos y kill chain simulada;
  - guardrails de alcance con YAML firmado HMAC-SHA256;
  - OSINT pasivo, nmap/NVD, reporting;
  - API FastAPI endurecida, SQLite, rate limiting acotado, dashboard con CSP
    estricta y ciclo de vida de API keys.
- Documentación `.factory/`, 21 specs, auditorías, manuales y CI.

## Qué es simulación y qué no

En modo `simulation`, las 7 fases son sintéticas.

En modo `live` legacy, las fases 1–2 ejecutan OSINT pasivo real y `nmap`/NVD
contra targets autorizados. **Esa ruta legacy todavía no usa el gateway nuevo y
no está aprobada para producción.** Las fases 3–7 siguen siendo simulación.

`redteam/killchain/` **no ejecuta acciones ofensivas reales**. No genera
payloads ejecutables, no envía phishing, no explota sistemas, no abre canales
C2, no evade EDR, no exfiltra datos y no borra logs.

## Cómo probar

```bash
pip install -e ".[platform,redteam,dev]"
python -m pytest -q

export FSOCIETY_AUTHORIZATION_SECRET="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
python -m fsociety.cli init-db
python -m fsociety.cli status
```

API legacy:

```bash
export REDTEAM_ADMIN_API_KEY="rt_admin_cambia-esto"
export REDTEAM_SCOPE_SECRET="un-secreto-largo-y-aleatorio"
python -m redteam.scope_cli sign redteam/authorized_scope.yaml
python -m redteam.api.server
```

Abre `http://127.0.0.1:8000`.

## Bloqueos antes de producción

- Migrar OSINT/nmap legacy al gateway (sin httpx/nmap directos).
- API v2 con aislamiento multi-tenant.
- Pentest independiente.
- SBOM/pip-audit/SAST/secret scan con primera ejecución verde.
- Revisión legal del material WorkBuddy (restricción UE).
- TAXII/MISP concretos, datasets completos, 14 workbenches, exportadores OTel,
  agentes IA especializados, SBOM/pentest y revisión legal.

## Licencia y procedencia

Apache-2.0. Atribución upstream en `LICENSE`, `README.upstream.md`, `NOTICE` y
`third_party/`. WorkBuddy tiene restricción territorial (no UE) y está excluido
de wheels/sdist/Docker; no redistribuir sin revisión legal.
