"""Bus central de eventos (Pub/Sub asíncrono) y motor de orquestación.

Diseño:
    - `Event`: unidad inmutable de datos que circula por el bus. Lleva un
      `topic` jerárquico (ej. "osint.subdomain.found"), un `type` (ej.
      "result", "error", "feedback"), un payload arbitrario, metadatos de
      procedencia y un `correlation_id` para encadenar una misión completa
      a través de varios agentes.
    - `EventBus`: pub/sub asíncrono con soporte de comodines (`*` al final
      de un topic, ej. "osint.*") implementado sobre `asyncio.Queue` por
      suscriptor, de forma que un handler lento no bloquea a los demás.
    - `Agent`: clase base que todo agente del ecosistema extiende. Declara
      los topics a los que se suscribe y expone `handle_event`.
    - `Orchestrator`: registra agentes, arranca sus bucles de consumo y
      publica el evento de arranque de una misión.

No hay ninguna lógica ofensiva aquí: esto es infraestructura de mensajería
genérica, reutilizable para cualquier ecosistema multiagente.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable

logger = logging.getLogger("redteam.engine")

EventHandler = Callable[["Event"], Awaitable[None]]


@dataclass(frozen=True, slots=True)
class Event:
    """Unidad de mensaje que circula por el EventBus.

    Attributes:
        topic: Ruta jerárquica del evento, ej. "vuln.scan.completed".
        type: Categoría del evento ("task", "result", "error", "feedback").
        payload: Datos del evento. Debe ser serializable a JSON.
        source: Nombre del agente/skill que publicó el evento.
        correlation_id: Identificador de la misión completa; permite
            reconstruir la traza de una operación end-to-end.
        timestamp: Momento de creación del evento (UTC).
        event_id: Identificador único de este evento concreto.
    """

    topic: str
    type: str
    payload: dict[str, Any]
    source: str
    correlation_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    event_id: str = field(default_factory=lambda: str(uuid.uuid4()))

    def as_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "topic": self.topic,
            "type": self.type,
            "payload": self.payload,
            "source": self.source,
            "correlation_id": self.correlation_id,
            "timestamp": self.timestamp.isoformat(),
        }


def _topic_matches(pattern: str, topic: str) -> bool:
    """Comprueba si `topic` casa con `pattern`.

    Soporta comodín final de un solo nivel jerárquico: "osint.*" casa con
    "osint.subdomain.found" y con "osint.anything", pero "osint.*.found"
    no está soportado (mantenemos el matching simple a propósito).
    El patrón "*" casa con cualquier topic.
    """
    if pattern == "*" or pattern == topic:
        return True
    if pattern.endswith(".*"):
        prefix = pattern[:-2]
        return topic == prefix or topic.startswith(prefix + ".")
    return False


@dataclass(slots=True)
class _Subscription:
    subscriber: str
    pattern: str
    queue: "asyncio.Queue[Event]"
    handler: EventHandler
    task: asyncio.Task | None = None


class EventBus:
    """Bus de publicación/suscripción asíncrono en memoria.

    Cada suscripción tiene su propia cola y su propia tarea de consumo,
    de modo que un handler bloqueante o lento no retrasa la entrega a
    otros suscriptores. `publish` es no bloqueante salvo backpressure
    cuando una cola individual alcanza `maxsize`.
    """

    def __init__(self, *, queue_maxsize: int = 1000) -> None:
        self._subscriptions: list[_Subscription] = []
        self._queue_maxsize = queue_maxsize
        self._history: list[Event] = []
        self._history_limit = 5000
        self._started = False

    def subscribe(self, subscriber: str, pattern: str, handler: EventHandler) -> None:
        """Registra `handler` para recibir eventos cuyo topic case con `pattern`."""
        sub = _Subscription(
            subscriber=subscriber,
            pattern=pattern,
            queue=asyncio.Queue(maxsize=self._queue_maxsize),
            handler=handler,
        )
        self._subscriptions.append(sub)
        if self._started:
            sub.task = asyncio.create_task(self._consume(sub), name=f"sub:{subscriber}:{pattern}")
        logger.debug("suscripción registrada: %s -> %s", subscriber, pattern)

    async def start(self) -> None:
        """Arranca las tareas de consumo de todas las suscripciones registradas."""
        if self._started:
            return
        self._started = True
        for sub in self._subscriptions:
            if sub.task is None:
                sub.task = asyncio.create_task(
                    self._consume(sub), name=f"sub:{sub.subscriber}:{sub.pattern}"
                )

    async def stop(self) -> None:
        """Cancela todas las tareas de consumo de forma ordenada."""
        self._started = False
        for sub in self._subscriptions:
            if sub.task is not None:
                sub.task.cancel()
        for sub in self._subscriptions:
            if sub.task is not None:
                with contextlib.suppress(asyncio.CancelledError):
                    await sub.task
                sub.task = None

    async def publish(self, event: Event) -> None:
        """Publica `event` a todos los suscriptores cuyo patrón case con el topic."""
        self._history.append(event)
        if len(self._history) > self._history_limit:
            self._history = self._history[-self._history_limit :]

        matched = [s for s in self._subscriptions if _topic_matches(s.pattern, event.topic)]
        if not matched:
            logger.debug("evento sin suscriptores: %s", event.topic)
        for sub in matched:
            await sub.queue.put(event)

    def history(self, correlation_id: str | None = None) -> list[Event]:
        """Devuelve el histórico de eventos, opcionalmente filtrado por misión."""
        if correlation_id is None:
            return list(self._history)
        return [e for e in self._history if e.correlation_id == correlation_id]

    async def _consume(self, sub: _Subscription) -> None:
        while True:
            event = await sub.queue.get()
            try:
                await sub.handler(event)
            except Exception:  # noqa: BLE001 - un handler no debe tumbar el bus
                logger.exception(
                    "error en handler de %s para topic %s", sub.subscriber, event.topic
                )


class Agent:
    """Clase base para todo agente del ecosistema.

    Un agente declara en `subscriptions` los pares (patrón_topic, nombre_de_método)
    a los que quiere reaccionar. El motor conecta automáticamente esos métodos
    al bus al registrar el agente vía `Orchestrator.register`.
    """

    name: str = "agent"
    subscriptions: tuple[tuple[str, str], ...] = ()

    def __init__(self, bus: EventBus) -> None:
        self.bus = bus

    async def emit(
        self,
        topic: str,
        payload: dict[str, Any],
        *,
        type: str = "result",  # noqa: A002 - nombre del dominio, no shadowing real
        correlation_id: str | None = None,
    ) -> None:
        """Azúcar sintáctico para publicar un evento originado por este agente."""
        event = Event(
            topic=topic,
            type=type,
            payload=payload,
            source=self.name,
            correlation_id=correlation_id or str(uuid.uuid4()),
        )
        await self.bus.publish(event)

    def bind(self) -> None:
        """Conecta cada (patrón, método) declarado en `subscriptions` al bus."""
        for pattern, method_name in self.subscriptions:
            handler = getattr(self, method_name)
            self.bus.subscribe(self.name, pattern, handler)


class Orchestrator:
    """Registra agentes sobre un EventBus y arranca/detiene la misión completa."""

    def __init__(self, bus: EventBus | None = None) -> None:
        self.bus = bus or EventBus()
        self.agents: dict[str, Agent] = {}

    def register(self, agent: Agent) -> None:
        if agent.name in self.agents:
            raise ValueError(f"agente duplicado: {agent.name}")
        agent.bind()
        self.agents[agent.name] = agent
        logger.info("agente registrado: %s", agent.name)

    async def start(self) -> None:
        await self.bus.start()

    async def stop(self) -> None:
        await self.bus.stop()

    async def run_mission(
        self, topic: str, payload: dict[str, Any], *, correlation_id: str | None = None
    ) -> str:
        """Publica el evento que arranca una misión y devuelve su correlation_id."""
        cid = correlation_id or str(uuid.uuid4())
        await self.bus.publish(
            Event(
                topic=topic,
                type="task",
                payload=payload,
                source="orchestrator",
                correlation_id=cid,
            )
        )
        return cid

    async def __aenter__(self) -> "Orchestrator":
        await self.start()
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        await self.stop()
