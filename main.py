"""Punto de entrada de la kill chain simulada de FsocietyHarnessHack.

Ejecución:
    python main.py

La demo valida el objetivo contra una allowlist de laboratorio y recorre las
siete fases sobre el EventBus de ``redteam.core.engine``. Ningún agente hace
peticiones de red ni ejecuta acciones ofensivas: todos los resultados son
ficticios y llevan ``simulated: True``.
"""

from __future__ import annotations

import asyncio
import logging
import sys

from redteam.core.engine import Orchestrator
from redteam.core.guardrails import HarnessGuardrails, ScopeViolation
from redteam.core.memory_manager import MemoryManager
from redteam.core.meta_agent import MetaOptimizerAgent
from redteam.killchain.agents import (
    ExfiltrationCleanupAgent,
    ExploitationAgent,
    InitialAccessAgent,
    MalwareDevAgent,
    OSINTScraperAgent,
    PostExploitAgent,
    VulnerabilityAgent,
)
from redteam.killchain.orchestrator import FullKillChainOrchestrator

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] [FsocietyHarness-Main] %(message)s",
)
logger = logging.getLogger("FsocietyMain")

TARGET = "target.test"
ALLOWED_SCOPES = ("target.test", "127.0.0.1", "localhost")
MISSION_TIMEOUT_SECONDS = 30.0


async def main() -> int:
    logger.info(
        "Iniciando FsocietyHarnessHack - orquestación multiagente "
        "(kill chain simulada de laboratorio)"
    )

    guardrails = HarnessGuardrails(allowed_scopes=list(ALLOWED_SCOPES))
    if not guardrails.validate_target(TARGET):
        logger.error(
            "El objetivo %s no está autorizado por los guardrails de seguridad.", TARGET
        )
        return 2

    logger.info(
        "Objetivo verificado y autorizado bajo políticas de laboratorio: %s", TARGET
    )

    orchestrator = Orchestrator()
    memory = MemoryManager()
    meta_agent = MetaOptimizerAgent(orchestrator.bus, memory)

    agents = (
        OSINTScraperAgent(orchestrator.bus, memory),
        VulnerabilityAgent(orchestrator.bus, memory),
        MalwareDevAgent(orchestrator.bus, memory),
        InitialAccessAgent(orchestrator.bus, memory),
        ExploitationAgent(orchestrator.bus, memory),
        PostExploitAgent(orchestrator.bus, memory),
        ExfiltrationCleanupAgent(orchestrator.bus, memory),
    )
    for agent in agents:
        orchestrator.register(agent)
    orchestrator.register(meta_agent)

    kill_chain = FullKillChainOrchestrator(orchestrator, guardrails)

    try:
        async with orchestrator:
            mission_id = await kill_chain.start(TARGET)
            await kill_chain.wait_for_completion(timeout=MISSION_TIMEOUT_SECONDS)
    except ScopeViolation as exc:
        logger.error("Misión bloqueada por guardrails: %s", exc)
        return 2
    except TimeoutError:
        logger.error(
            "La misión no completó las 7 fases en %.1fs.", MISSION_TIMEOUT_SECONDS
        )
        return 1

    logger.info("Misión %s finalizada correctamente (simulación).", mission_id)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(asyncio.run(main()))
    except KeyboardInterrupt:
        logger.info("Ejecución detenida por el operador.")
        sys.exit(130)
