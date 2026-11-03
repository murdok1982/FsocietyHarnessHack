"""Kill chain simulada para laboratorio local.

Este subpaquete reproduce el *flujo de orquestación* de siete fases sobre el
EventBus de :mod:`redteam.core.engine`. Todos los agentes son stubs: no
generan payloads ejecutables, no contactan objetivos, no establecen canales
C2, no exfiltran datos y no borran logs. Cada resultado incluye
``simulated: True`` para que sea imposible confundirlo con una operación real.
"""

from redteam.killchain.agents import (
    ExfiltrationCleanupAgent,
    ExploitationAgent,
    InitialAccessAgent,
    MalwareDevAgent,
    OSINTScraperAgent,
    PostExploitAgent,
    VulnerabilityAgent,
)
from redteam.killchain.live import LiveKillChainOrchestrator
from redteam.killchain.orchestrator import FullKillChainOrchestrator
from redteam.killchain.reporting_bridge import PhaseFindingBridge

__all__ = [
    "ExfiltrationCleanupAgent",
    "ExploitationAgent",
    "FullKillChainOrchestrator",
    "InitialAccessAgent",
    "LiveKillChainOrchestrator",
    "MalwareDevAgent",
    "OSINTScraperAgent",
    "PhaseFindingBridge",
    "PostExploitAgent",
    "VulnerabilityAgent",
]
