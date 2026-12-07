"""Punto de entrada de FsocietyHarnessHack.

Modos:
    simulation  Kill chain completa con resultados ficticios (por defecto).
    live        Fases 1-2 con OSINT/Vuln reales y 3-7 simuladas.

El modo live exige un YAML de alcance firmado con HMAC-SHA256:

    export REDTEAM_SCOPE_SECRET="secreto-largo-y-aleatorio"
    python -m redteam.scope_cli sign redteam/authorized_scope.yaml
    python main.py --mode live --scope redteam/authorized_scope.yaml
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import os
import sys
from pathlib import Path
from typing import Any

from redteam.agents.osint_agent.agent import OSINTAgent
from redteam.agents.reporting_agent.agent import ReportingAgent
from redteam.agents.vuln_agent.agent import VulnAgent
from redteam.core.engine import Event, Orchestrator
from redteam.core.guardrails import HarnessGuardrails, ScopePolicy, ScopeViolation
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
from redteam.killchain.live import LiveKillChainOrchestrator
from redteam.killchain.orchestrator import FullKillChainOrchestrator
from redteam.killchain.reporting_bridge import PhaseFindingBridge

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] [FsocietyHarness-Main] %(message)s",
)
logger = logging.getLogger("FsocietyMain")

DEFAULT_SCOPE = Path("redteam/authorized_scope.yaml")
EXAMPLE_SCOPE = Path("redteam/authorized_scope.example.yaml")
DEFAULT_REPORT_DIR = Path("reports")


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="FsocietyHarnessHack kill chain")
    parser.add_argument(
        "--mode",
        choices=("simulation", "live"),
        default="simulation",
        help="simulation (por defecto) o live (OSINT/Vuln reales)",
    )
    parser.add_argument(
        "--scope",
        default=str(DEFAULT_SCOPE if DEFAULT_SCOPE.exists() else EXAMPLE_SCOPE),
        help="YAML de alcance autorizado",
    )
    parser.add_argument(
        "--secret-env",
        default="REDTEAM_SCOPE_SECRET",
        help="Variable de entorno con el secreto de firma del alcance",
    )
    parser.add_argument("--target", default=None, help="Target a usar (debe estar en el alcance)")
    parser.add_argument("--ports", default="top-1000", help="Puertos para nmap en modo live")
    parser.add_argument("--report", default=None, help="Ruta del informe Markdown de salida")
    parser.add_argument("--timeout", type=float, default=180.0, help="Timeout total de la misión")
    parser.add_argument(
        "--allow-unsigned",
        action="store_true",
        help="Permite modo live con alcance sin firmar (solo desarrollo local)",
    )
    return parser.parse_args(argv)


def _load_guardrails(args: argparse.Namespace) -> tuple[HarnessGuardrails, str]:
    scope_path = Path(args.scope)
    if not scope_path.exists():
        if args.mode == "live":
            raise ScopeViolation(
                f"no existe el alcance '{scope_path}'. Copia "
                "redteam/authorized_scope.example.yaml y fírmalo."
            )
        logger.warning(
            "No existe %s; usando allowlist de laboratorio para simulación", scope_path
        )
        guardrails = HarnessGuardrails(["target.test", "127.0.0.1", "localhost"])
        return guardrails, args.target or "target.test"

    secret = os.environ.get(args.secret_env)
    require_signature = args.mode == "live" and not args.allow_unsigned
    policy = ScopePolicy.from_yaml(
        scope_path, secret=secret, require_signature=require_signature
    )
    if args.mode == "live" and not policy.signed and args.allow_unsigned:
        logger.warning("Modo live con alcance SIN FIRMAR: solo para desarrollo local")

    guardrails = HarnessGuardrails(policy=policy)
    target = args.target or (policy.targets[0] if policy.targets else "target.test")
    return guardrails, target


def _simulation_agents(bus, memory: MemoryManager) -> list:
    return [
        OSINTScraperAgent(bus, memory),
        VulnerabilityAgent(bus, memory),
        MalwareDevAgent(bus, memory),
        InitialAccessAgent(bus, memory),
        ExploitationAgent(bus, memory),
        PostExploitAgent(bus, memory),
        ExfiltrationCleanupAgent(bus, memory),
        PhaseFindingBridge(bus),
        ReportingAgent(bus),
    ]


async def _generate_simulation_report(
    bus,
    *,
    mission_id: str,
    engagement: str,
    report_path: Path,
    timeout: float = 15.0,
) -> bool:
    done = asyncio.Event()
    generated: dict[str, Any] = {}

    async def on_report(event: Event) -> None:
        generated.update(event.payload)
        done.set()

    bus.subscribe("main_report", "report.generated", on_report)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    await bus.publish(
        Event(
            topic="report.task.generate",
            type="task",
            payload={
                "mission_id": mission_id,
                "engagement": engagement,
                "output_path": str(report_path),
            },
            source="main",
            correlation_id=mission_id,
        )
    )
    try:
        await asyncio.wait_for(done.wait(), timeout=timeout)
    except TimeoutError:
        logger.warning("El informe no se generó en %.1fs", timeout)
        return False
    logger.info("Informe generado en %s (%s hallazgos)", report_path, generated.get("finding_count"))
    return True


async def run(args: argparse.Namespace) -> int:
    if args.mode == "live" and args.allow_unsigned:
        if os.environ.get("REDTEAM_ALLOW_UNSIGNED_LIVE") != "1":
            logger.error(
                "Modo live sin firma bloqueado. Define REDTEAM_ALLOW_UNSIGNED_LIVE=1 "
                "solo para un laboratorio local y aislado."
            )
            return 2

    guardrails, target = _load_guardrails(args)
    if not guardrails.validate_target(target):
        logger.error("El objetivo %s no está autorizado por el alcance.", target)
        return 2

    logger.info(
        "Objetivo autorizado: %s | engagement=%s | firmado=%s | modo=%s",
        target,
        guardrails.engagement,
        guardrails.signed,
        args.mode,
    )

    orchestrator = Orchestrator()
    memory = MemoryManager()
    orchestrator.register(MetaOptimizerAgent(orchestrator.bus, memory))

    if args.mode == "simulation":
        for agent in _simulation_agents(orchestrator.bus, memory):
            orchestrator.register(agent)
        chain: FullKillChainOrchestrator = FullKillChainOrchestrator(
            orchestrator, guardrails
        )
    else:
        orchestrator.register(OSINTAgent(orchestrator.bus, guardrails.policy))
        orchestrator.register(VulnAgent(orchestrator.bus, guardrails.policy))
        orchestrator.register(ReportingAgent(orchestrator.bus))
        for agent in (
            MalwareDevAgent(orchestrator.bus, memory),
            InitialAccessAgent(orchestrator.bus, memory),
            ExploitationAgent(orchestrator.bus, memory),
            PostExploitAgent(orchestrator.bus, memory),
            ExfiltrationCleanupAgent(orchestrator.bus, memory),
        ):
            orchestrator.register(agent)
        chain = LiveKillChainOrchestrator(
            orchestrator,
            guardrails,
            policy=guardrails.policy,
            report_path=Path(args.report) if args.report else None,
        )

    try:
        async with orchestrator:
            if args.mode == "simulation":
                mission_id = await chain.start(target)
            else:
                mission_id = await chain.start(target, ports=args.ports)
            await chain.wait_for_completion(timeout=args.timeout)

            if args.mode == "simulation":
                report_path = (
                    Path(args.report)
                    if args.report
                    else DEFAULT_REPORT_DIR / f"{mission_id}.md"
                )
                await _generate_simulation_report(
                    orchestrator.bus,
                    mission_id=mission_id,
                    engagement=guardrails.engagement,
                    report_path=report_path,
                )
            elif isinstance(chain, LiveKillChainOrchestrator) and chain.report_file:
                logger.info("Informe live en %s", chain.report_file)
    except ScopeViolation as exc:
        logger.error("Misión bloqueada por guardrails: %s", exc)
        return 2
    except TimeoutError:
        logger.error("La misión no terminó en %.1fs.", args.timeout)
        return 1

    logger.info("Misión %s finalizada correctamente.", mission_id)
    return 0


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    try:
        return asyncio.run(run(args))
    except (ScopeViolation, ValueError, OSError) as exc:
        logger.error("Alcance no válido: %s", exc)
        return 2
    except KeyboardInterrupt:
        logger.info("Ejecución detenida por el operador.")
        return 130


if __name__ == "__main__":
    sys.exit(main())
