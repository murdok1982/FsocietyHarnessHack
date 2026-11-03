"""Orquestador secuencial de las siete fases de la kill chain simulada.

Las transiciones no usan esperas artificiales: cada agente publica su evento
``*_completed`` cuando termina su trabajo y este orquestador encadena el
``*_started`` de la fase siguiente conservando el payload acumulado y el
``correlation_id`` de la misión.
"""

from __future__ import annotations

import asyncio
import logging
import uuid
from typing import Any, Awaitable, Callable

from redteam.core.engine import Event, EventBus, Orchestrator
from redteam.core.guardrails import HarnessGuardrails, ScopeViolation

logger = logging.getLogger("redteam.killchain.orchestrator")


class FullKillChainOrchestrator:
    """Encadena las fases 1→7 sobre el EventBus y espera su finalización."""

    _TRANSITIONS: dict[str, str] = {
        "phase_1_recon_completed": "phase_2_vuln_started",
        "phase_2_vuln_completed": "phase_3_weaponization_started",
        "phase_3_weaponization_completed": "phase_4_delivery_started",
        "phase_4_delivery_completed": "phase_5_exploitation_started",
        "phase_5_exploitation_completed": "phase_6_post_exploit_started",
        "phase_6_post_exploit_completed": "phase_7_cleanup_started",
    }

    def __init__(self, orchestrator: Orchestrator, guardrails: HarnessGuardrails) -> None:
        self.orchestrator = orchestrator
        self.guardrails = guardrails
        self.bus: EventBus = orchestrator.bus
        self._finished = asyncio.Event()
        self._mission_id: str | None = None

        for completed_topic, started_topic in self._TRANSITIONS.items():
            self.bus.subscribe(
                "killchain_orchestrator",
                completed_topic,
                self._make_forwarder(started_topic),
            )
        self.bus.subscribe(
            "killchain_orchestrator",
            "phase_7_cleanup_completed",
            self._on_finished,
        )

    def _make_forwarder(
        self, next_topic: str
    ) -> Callable[[Event], Awaitable[None]]:
        """Crea el handler que publica el arranque de la fase siguiente."""

        async def forward(event: Event) -> None:
            await self.bus.publish(
                Event(
                    topic=next_topic,
                    type="task",
                    payload=dict(event.payload),
                    source="killchain_orchestrator",
                    correlation_id=event.correlation_id,
                )
            )

        return forward

    async def _on_finished(self, event: Event) -> None:
        mode = event.payload.get("mode", "simulation")
        logger.info(
            "=== Misión %s completada: 7/7 fases (modo %s; fases 3-7 simuladas) ===",
            event.correlation_id,
            mode,
        )
        self._finished.set()

    async def start(
        self,
        target: str,
        *,
        attack_profile: str = "full_kill_chain_simulated",
        mission_id: str | None = None,
    ) -> str:
        """Valida el alcance, arranca la fase 1 y devuelve el ``mission_id``."""
        if not self.guardrails.validate_target(target):
            raise ScopeViolation(
                f"target '{target}' fuera de la allowlist de laboratorio "
                f"{self.guardrails.allowed_scopes!r}"
            )

        self._finished.clear()
        mission_id = mission_id or str(uuid.uuid4())
        self._mission_id = mission_id
        payload: dict[str, Any] = {
            "mission_id": mission_id,
            "target": target,
            "target_scope": [target],
            "attack_profile": attack_profile,
        }
        await self.bus.publish(
            Event(
                topic="phase_1_recon_started",
                type="task",
                payload=payload,
                source="killchain_orchestrator",
                correlation_id=mission_id,
            )
        )
        logger.info("Misión %s iniciada contra %s (modo simulación)", mission_id, target)
        return mission_id

    async def wait_for_completion(self, *, timeout: float = 30.0) -> None:
        """Espera el evento final de la fase 7 o lanza ``TimeoutError``."""
        await asyncio.wait_for(self._finished.wait(), timeout=timeout)
