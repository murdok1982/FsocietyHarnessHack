"""Base común de los agentes simulados de la kill chain."""

from __future__ import annotations

import asyncio
import logging
from typing import Any

from redteam.core.engine import Agent, Event, EventBus
from redteam.core.memory_manager import MemoryManager

logger = logging.getLogger("redteam.killchain")


class SimulatedPhaseAgent(Agent):
    """Agente de fase que solo publica resultados ficticios en el bus.

    No realiza llamadas de red, no ejecuta subprocesos y no escribe artefactos
    fuera de ``MemoryManager``. Las subclases deben definir
    ``completed_topic`` y declarar al menos una suscripción en
    ``subscriptions``.
    """

    completed_topic: str = ""
    phase_label: str = ""
    latency_seconds: float = 0.05

    def __init__(self, bus: EventBus, memory: MemoryManager | None = None) -> None:
        super().__init__(bus)
        self.memory = memory

    async def _complete(self, event: Event, results: dict[str, Any], summary: str) -> None:
        """Publica el evento de fase completada con los resultados acumulados."""
        if not self.completed_topic:
            raise RuntimeError(f"{type(self).__name__} no define completed_topic")

        await asyncio.sleep(self.latency_seconds)

        payload = dict(event.payload)
        payload.update(results)
        payload["simulated"] = True
        payload["attempted"] = False
        payload["success"] = False
        payload["capability"] = "not_implemented"
        payload["phase"] = self.phase_label
        payload["agent"] = self.name

        if self.memory is not None:
            self.memory.remember(
                kind="mission_result",
                text=f"[SIMULACIÓN] {summary}",
                metadata={
                    "mission_id": event.correlation_id,
                    "phase": self.phase_label,
                    "agent": self.name,
                    "simulated": True,
                },
            )

        logger.info("[%s] [%s] %s", self.name, event.correlation_id, summary)
        await self.emit(self.completed_topic, payload, correlation_id=event.correlation_id)
