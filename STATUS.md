# Estado del proyecto: EN PRUEBAS (WIP)

> **Esta versión NO es la definitiva ni un producto listo para producción.**
> Es un entorno de laboratorio en desarrollo. Úsala solo sobre sistemas
> propios o con autorización explícita por escrito.

## Identidad

`FsocietyHarnessHack` es un **fork independiente y no oficial** de Harness²
(Google LLC, Apache-2.0). **No es un producto estatal**, no está afiliado a
ningún gobierno o agencia y no debe presentarse como una herramienta oficial
de hacking gubernamental.

## Qué hay ahora mismo

- El benchmark original **Harness²** de Google (Apache-2.0), conservado.
- Un paquete independiente `redteam/` con:
  - bus de eventos asíncrono (`core/engine.py`);
  - guardrails de alcance con **YAML firmado HMAC-SHA256**
    (`core/guardrails.py`);
  - **memoria vectorial real** con embeddings por hashing y backend Chroma
    opcional (`core/memory_manager.py`);
  - meta-agente (`core/meta_agent.py`);
  - agentes legítimos de OSINT pasivo, análisis de vulnerabilidades y
    reporting;
  - **integración live** de OSINT/Vuln/Reporting en las fases 1–2
    (`killchain/live.py`);
  - **API FastAPI** con autenticación multiusuario por API key, SQLite,
    rate limiting y dashboard (`api/`);
  - CI/CD, Docker, docker-compose y empaquetado (`pyproject.toml`,
    `.github/workflows/`, `redteam/Dockerfile`).

## Qué es simulación y qué no

En modo `simulation`, las 7 fases son sintéticas.

En modo `live`, las fases 1–2 ejecutan OSINT pasivo real (`crt.sh`, cabeceras
HTTP, robots.txt) y `nmap`/NVD contra targets autorizados. Las fases 3–7
siguen siendo **simulación**.

`redteam/killchain/` **no ejecuta acciones ofensivas reales**. No genera
payloads ejecutables, no envía phishing, no explota sistemas, no abre canales
C2, no evade EDR, no exfiltra datos y no borra logs. Todos los resultados de
esas fases llevan `simulated: True`, `attempted: False`, `success: False` y
`capability: "not_implemented"`; los campos sensibles quedan en `False` o
`not_attempted`.

Las implementaciones reales de esas capacidades **no forman parte de este
repositorio** y no se van a añadir como funcionalidad genérica reutilizable.

## Cómo probar

```bash
pip install -e ".[redteam,dev]"
pytest redteam/tests -q
python main.py --mode simulation
```

API:

```bash
export REDTEAM_ADMIN_API_KEY="rt_admin_cambia-esto"
export REDTEAM_SCOPE_SECRET="un-secreto-largo-y-aleatorio"
python -m redteam.api.server
```

Abre `http://127.0.0.1:8000`.

## Siguientes pasos

- Validar el modelo de amenaza con un equipo legal/seguridad antes de un
  engagement real.
- Añadir auditoría inmutable de eventos y retención configurable.
- Añadir autenticación OIDC/JWT y RBAC más fino si se despliega multiusuario.
- Añadir telemetría defensiva y detección para validar que las defensas
  funcionan.
- Documentar el procedimiento de respuesta ante incidentes y el borrado
  seguro de datos del engagement.

## Licencia y procedencia

El benchmark base conserva la licencia Apache-2.0 y la atribución original
de Google LLC. Consulta `LICENSE`, `README.upstream.md`, `third_party/` y
`dependencies/PINNED.md`.
