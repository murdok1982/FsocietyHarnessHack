"""Fase 1: reconocimiento pasivo simulado (sin tráfico de red)."""

from __future__ import annotations

from typing import Any

from redteam.core.engine import Event
from redteam.killchain.agents.base import SimulatedPhaseAgent


class OSINTScraperAgent(SimulatedPhaseAgent):
    """Stub de reconocimiento: produce un inventario ficticio del objetivo."""

    name = "osint_sim_agent"
    phase_label = "phase_1_recon"
    completed_topic = "phase_1_recon_completed"
    subscriptions = (("phase_1_recon_started", "run_recon"),)

    async def run_recon(self, event: Event) -> None:
        target = str(event.payload.get("target", "target.test"))
        recon: dict[str, Any] = {
            "target": target,
            "subdomains": [f"www.{target}"],
            "technologies": ["simulated-http-server"],
            "public_services": [],
            "source": "synthetic",
        }
        await self._complete(
            event,
            {"recon": recon},
            "Reconocimiento pasivo simulado completado.",
        )
