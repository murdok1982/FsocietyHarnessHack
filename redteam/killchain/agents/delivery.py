"""Fase 4: entrega simulada (no se envía ningún correo ni tráfico)."""

from __future__ import annotations

from typing import Any

from redteam.core.engine import Event
from redteam.killchain.agents.base import SimulatedPhaseAgent


class InitialAccessAgent(SimulatedPhaseAgent):
    """Stub de entrega: documenta el vector sin desplegar nada."""

    name = "delivery_agent"
    phase_label = "phase_4_delivery"
    completed_topic = "phase_4_delivery_completed"
    subscriptions = (("phase_4_delivery_started", "simulate_delivery"),)

    async def simulate_delivery(self, event: Event) -> None:
        delivery: dict[str, Any] = {
            "vector_type": "simulated_spear_phishing",
            "payload_delivered": False,
            "target_acknowledged": False,
            "attempted": False,
            "success": False,
            "capability": "not_implemented",
            "note": "no se envía tráfico real",
        }
        await self._complete(
            event,
            {"delivery": delivery},
            "Vector de entrega simulado registrado.",
        )
