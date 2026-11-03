# redteam — suite de reconocimiento autorizado sobre Harness2

> **En pruebas (WIP):** esta no es la versión definitiva. La kill chain de
> `killchain/` es una simulación; no implementa capacidades ofensivas reales.
> Ver [`../STATUS.md`](../STATUS.md).

Este paquete es un añadido independiente sobre el [Harness² de Google](../README.md)
(benchmark de agentes de código, Apache-2.0). No modifica ni depende del
paquete `harness2/` original: vive en su propio namespace (`redteam/`).

Implementa el núcleo de orquestación multiagente (bus Pub/Sub asíncrono,
guardrails de alcance, memoria, meta-agente de feedback) y tres agentes
legítimos para reconocimiento autorizado: **OSINT pasivo**, **análisis de
vulnerabilidades** y **reporting**.

## Qué incluye

| Componente | Fichero | Qué hace |
|---|---|---|
| Bus de eventos | `core/engine.py` | Pub/Sub asíncrono (asyncio), `Agent` base, `Orchestrator` |
| Guardrails | `core/guardrails.py` | Bloquea cualquier operación fuera de `authorized_scope.yaml` o con engagement caducado |
| Memoria | `core/memory_manager.py` | Persistencia de hallazgos/tácticas, backend por defecto en JSON |
| Meta-agente | `core/meta_agent.py` | Ajusta backoff según tasa de fallos y registra aprendizaje |
| OSINT | `agents/osint_agent/` | Subdominios vía Certificate Transparency, fingerprinting pasivo de cabeceras, escáner de secretos para repos propios |
| Vulnerabilidades | `agents/vuln_agent/` | Wrapper de `nmap`, correlación contra la API pública de NVD |
| Reporting | `agents/reporting_agent/` | Consolida hallazgos en un informe Markdown |
| Kill chain simulada | `killchain/` | Encadena 7 fases con resultados ficticios (`simulated: True`); no ejecuta acciones ofensivas |

## Uso

```bash
pip install -r redteam/requirements.txt
cp redteam/authorized_scope.example.yaml redteam/authorized_scope.yaml
# edita authorized_scope.yaml con el alcance REAL de tu engagement
python -m redteam.cli --scope redteam/authorized_scope.yaml
pytest redteam/tests
```

La kill chain simulada se ejecuta desde la raíz del proyecto:

```bash
python main.py
```

Valida `target.test` contra una allowlist de laboratorio y recorre las siete
fases sobre el `EventBus`. No hay peticiones de red ni artefactos ejecutables:
cada payload incluye `simulated: True` y los campos de explotación, C2,
exfiltración y borrado de logs quedan explícitamente en `False`/
`not_attempted`.

El target de la demo por defecto es `example.com`, dominio reservado por
IANA específicamente para documentación y pruebas (RFC 2606) — no hay
ningún sistema real detrás al que se le esté haciendo recon sin permiso.
`target.test` también es un TLD reservado (RFC 2606).

## Kill chain simulada y qué sigue fuera

`redteam/killchain/` implementa el **flujo de orquestación** de las siete
fases del diseño original (reconocimiento, vulnerabilidades, armado, entrega,
explotación, post-explotación y cierre) para poder probar el bus de eventos,
los guardrails, la memoria y el meta-agente sin riesgo. Los agentes son
stubs: registran metadatos ficticios y nunca construyen ni despliegan nada.

Siguen **fuera del paquete** las implementaciones reales de:

- **generación/ofuscación de payloads ejecutables, anti-debugging** —
  construcción de malware real, dañino independientemente del contexto.
- **phishing o entrega de exploits** — ataque directo contra terceros.
- **explotación/persistencia** — acceso no autorizado a sistemas.
- **C2 y bypass de EDR** — infraestructura de control remoto encubierto y
  evasión de defensas.
- **exfiltración y borrado de logs/rastros** — técnicas anti-forenses.

Tampoco se implementan evasión de JA3/TLS ni bypass de CAPTCHA/WAF en el
scraper OSINT: se usan fuentes pasivas y públicas (Certificate Transparency,
headers HTTP). El rebranding visual de la serie "Mr. Robot" se limita a un
banner ASCII genérico verde-sobre-negro en `cli.py`, sin reproducir assets
reales de la serie.

Si en algún momento quieres ampliar esto dentro de un engagement real con
alcance firmado (pentest autorizado, bug bounty, CTF), lo correcto es añadir
esas capacidades en ese contexto concreto, no como funcionalidad genérica
reutilizable sin control de autorización.
