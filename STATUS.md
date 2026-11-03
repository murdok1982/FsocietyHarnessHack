# Estado del proyecto: EN PRUEBAS (WIP)

> **Esta versión NO es la definitiva ni un producto listo para producción.**
> Es un entorno de laboratorio en desarrollo. Úsala solo sobre sistemas
> propios o con autorización explícita por escrito.

## Qué hay ahora mismo

- El benchmark original **Harness²** de Google (Apache-2.0), sin modificar.
- Un paquete independiente `redteam/` con:
  - bus de eventos asíncrono (`core/engine.py`);
  - guardrails de alcance (`core/guardrails.py`);
  - memoria persistente y meta-agente (`core/memory_manager.py`,
    `core/meta_agent.py`);
  - agentes legítimos de OSINT pasivo, análisis de vulnerabilidades y
    reporting;
  - `killchain/`: una **simulación** de 7 fases para probar la orquestación.

## Qué es simulación y qué no

`redteam/killchain/` **no ejecuta acciones ofensivas reales**. No genera
payloads ejecutables, no envía phishing, no explota sistemas, no abre canales
C2, no evade EDR, no exfiltra datos y no borra logs. Todos sus resultados
llevan `simulated: True` y los campos sensibles quedan en `False` o
`not_attempted`.

Las implementaciones reales de esas capacidades **no forman parte de este
repositorio** y no se van a añadir como funcionalidad genérica reutilizable.

## Cómo probar la simulación

```bash
pip install -r redteam/requirements.txt
python main.py
pytest redteam/tests
```

## Siguientes pasos legítimos

- Integrar el flujo en un engagement autorizado con alcance firmado.
- Añadir validación de alcance más estricta y auditoría de cada evento.
- Mejorar el reporting y la correlación de hallazgos.
- Añadir detección/telemetría defensiva para validar que las defensas
  funcionan.
- Documentar el modelo de amenaza y las limitaciones del laboratorio.

## Licencia y procedencia

El benchmark base conserva la licencia Apache-2.0 y la atribución original
de Google LLC. Consulta `LICENSE`, `third_party/` y `dependencies/PINNED.md`.
