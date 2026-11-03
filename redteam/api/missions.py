"""Servicio de misiones: ejecuta la kill chain en background y persiste eventos."""

from __future__ import annotations

import asyncio
import logging
from pathlib import Path
from typing import Any
from uuid import uuid4

from redteam.agents.osint_agent.agent import OSINTAgent
from redteam.agents.reporting_agent.agent import ReportingAgent
from redteam.agents.vuln_agent.agent import VulnAgent
from redteam.api.settings import Settings
from redteam.api.store import Database
from redteam.core.engine import Agent, Event, Orchestrator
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
from redteam.killchain.live import LiveKillChainOrchestrator
from redteam.killchain.orchestrator import FullKillChainOrchestrator
from redteam.killchain.reporting_bridge import PhaseFindingBridge

logger = logging.getLogger("redteam.api.missions")


class EventRecorder(Agent):
    """Guarda todos los eventos de la misión en SQLite."""

    name = "event_recorder"
    subscriptions = (("*", "on_event"),)

    def __init__(self, bus, db: Database, mission_id: str) -> None:
        super().__init__(bus)
        self.db = db
        self.mission_id = mission_id
        self.final_payload: dict[str, Any] | None = None

    async def on_event(self, event: Event) -> None:
        self.db.record_event(self.mission_id, event)
        if event.topic == "phase_7_cleanup_completed":
            self.final_payload = dict(event.payload)


async def _generate_report(
    bus,
    *,
    mission_id: str,
    engagement: str,
    report_path: Path,
    timeout: float = 20.0,
) -> dict[str, Any] | None:
    done = asyncio.Event()
    generated: dict[str, Any] = {}

    async def on_report(event: Event) -> None:
        generated.update(event.payload)
        done.set()

    bus.subscribe("mission_report", "report.generated", on_report)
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
            source="mission_service",
            correlation_id=mission_id,
        )
    )
    try:
        await asyncio.wait_for(done.wait(), timeout=timeout)
    except TimeoutError:
        logger.warning("ReportingAgent no respondió en %.1fs", timeout)
        return None
    return generated


class MissionService:
    """Crea misiones, las ejecuta con límite de concurrencia y expone su estado."""

    def __init__(
        self,
        db: Database,
        guardrails: HarnessGuardrails,
        settings: Settings,
    ) -> None:
        self.db = db
        self.guardrails = guardrails
        self.settings = settings
        self._tasks: dict[str, asyncio.Task] = {}
        self._semaphore = asyncio.Semaphore(max(1, settings.max_concurrent_missions))

    async def create(
        self,
        owner_id: str,
        *,
        target: str,
        mode: str,
        profile: str,
        ports: str = "top-1000",
    ) -> dict[str, Any]:
        target = target.strip()
        if not target:
            raise ValueError("target no puede estar vacío")
        self.guardrails.require_target(target)
        if mode == "live" and not self.guardrails.signed:
            raise ScopeViolation(
                "el modo live exige un YAML de alcance firmado "
                "(python -m redteam.scope_cli sign ...)"
            )

        mission_id = str(uuid4())
        report_path = self.settings.report_dir / f"{mission_id}.md"
        self.db.create_mission(
            mission_id=mission_id,
            owner_id=owner_id,
            target=target,
            mode=mode,
            profile=profile,
            report_path=str(report_path),
        )
        task = asyncio.create_task(
            self._run(
                mission_id=mission_id,
                target=target,
                mode=mode,
                profile=profile,
                ports=ports,
                report_path=report_path,
            ),
            name=f"mission:{mission_id}",
        )
        self._tasks[mission_id] = task
        task.add_done_callback(lambda _task: self._tasks.pop(mission_id, None))
        mission = self.db.get_mission(mission_id, owner_id=owner_id)
        if mission is None:
            raise RuntimeError("no se pudo crear la misión")
        return mission

    async def _run(
        self,
        *,
        mission_id: str,
        target: str,
        mode: str,
        profile: str,
        ports: str,
        report_path: Path,
    ) -> None:
        async with self._semaphore:
            self.db.update_status(mission_id, "running")
            orchestrator = Orchestrator()
            memory = MemoryManager(self.settings.memory_path)
            recorder = EventRecorder(orchestrator.bus, self.db, mission_id)
            orchestrator.register(MetaOptimizerAgent(orchestrator.bus, memory))
            orchestrator.register(recorder)

            if mode == "simulation":
                for agent in (
                    OSINTScraperAgent(orchestrator.bus, memory),
                    VulnerabilityAgent(orchestrator.bus, memory),
                    MalwareDevAgent(orchestrator.bus, memory),
                    InitialAccessAgent(orchestrator.bus, memory),
                    ExploitationAgent(orchestrator.bus, memory),
                    PostExploitAgent(orchestrator.bus, memory),
                    ExfiltrationCleanupAgent(orchestrator.bus, memory),
                    PhaseFindingBridge(orchestrator.bus),
                    ReportingAgent(orchestrator.bus),
                ):
                    orchestrator.register(agent)
                chain: FullKillChainOrchestrator | LiveKillChainOrchestrator = (
                    FullKillChainOrchestrator(orchestrator, self.guardrails)
                )
            else:
                orchestrator.register(
                    OSINTAgent(orchestrator.bus, self.guardrails.policy)
                )
                orchestrator.register(
                    VulnAgent(orchestrator.bus, self.guardrails.policy)
                )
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
                    self.guardrails,
                    policy=self.guardrails.policy,
                    report_path=report_path,
                )

            try:
                async with orchestrator:
                    await chain.start(
                        target,
                        attack_profile=profile,
                        mission_id=mission_id,
                        **({"ports": ports} if mode == "live" else {}),
                    )
                    await chain.wait_for_completion(timeout=self.settings.mission_timeout)

                    if mode == "simulation":
                        await _generate_report(
                            orchestrator.bus,
                            mission_id=mission_id,
                            engagement=self.guardrails.engagement,
                            report_path=report_path,
                        )
                    elif isinstance(chain, LiveKillChainOrchestrator):
                        if chain.report_file is not None:
                            report_path = chain.report_file

                    self.db.set_report_path(mission_id, str(report_path))
                    result = dict(recorder.final_payload or {})
                    result.update(
                        {
                            "mission_id": mission_id,
                            "target": target,
                            "mode": mode,
                            "report_path": str(report_path),
                        }
                    )
                    self.db.update_status(mission_id, "completed", result=result)
            except asyncio.CancelledError:
                self.db.update_status(
                    mission_id, "cancelled", error="misión cancelada por el operador"
                )
                raise
            except Exception as exc:  # noqa: BLE001 - se persiste para el dashboard
                logger.exception("Misión %s falló", mission_id)
                self.db.update_status(mission_id, "failed", error=str(exc))

    def list_missions(
        self, *, owner_id: str | None, limit: int = 50, offset: int = 0
    ) -> list[dict[str, Any]]:
        return self.db.list_missions(owner_id=owner_id, limit=limit, offset=offset)

    def get_mission(
        self, mission_id: str, *, owner_id: str | None = None
    ) -> dict[str, Any] | None:
        return self.db.get_mission(mission_id, owner_id=owner_id)

    def list_events(
        self,
        mission_id: str,
        *,
        owner_id: str | None = None,
        after_id: int = 0,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        return self.db.list_events(
            mission_id, owner_id=owner_id, after_id=after_id, limit=limit
        )

    async def cancel(self, mission_id: str, *, owner_id: str) -> dict[str, Any] | None:
        mission = self.db.get_mission(mission_id, owner_id=owner_id)
        if mission is None:
            return None
        task = self._tasks.get(mission_id)
        if task is not None and not task.done():
            task.cancel()
        elif mission["status"] in {"queued", "running"}:
            self.db.update_status(mission_id, "cancelled", error="no hay tarea activa")
        return self.db.get_mission(mission_id, owner_id=owner_id)
