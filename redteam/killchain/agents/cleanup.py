"""Fase 7: cierre simulado (sin exfiltración ni borrado de logs)."""

from __future__ import annotations

from typing import Any

from redteam.core.engine import Event
from redteam.killchain.agents.base import SimulatedPhaseAgent


class ExfiltrationCleanupAgent(SimulatedPhaseAgent):
    """Stub de cierre: confirma que no se modificó ningún sistema."""

    name = "cleanup_agent"
    phase_label = "phase_7_cleanup"
    completed_topic = "phase_7_cleanup_completed"
    subscriptions = (("phase_7_cleanup_started", "cleanup_and_exfiltrate"),)

    async def cleanup_and_exfiltrate(self, event: Event) -> None:
        cleanup: dict[str, Any] = {
            "data_exfiltrated": False,
            "event_logs_cleared": False,
            "environment_restored": True,
            "attempted": False,
            "success": False,
            "capability": "not_implemented",
            "note": "no se modifica el sistema",
        }
        await self._complete(
            event,
            {"cleanup": cleanup},
            "Cierre simulado completado; entorno intacto.",
        )
