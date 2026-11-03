"""OSINTAgent: coordina los skills pasivos de reconocimiento sobre el EventBus."""

from __future__ import annotations

import logging

from redteam.agents.osint_agent.skills.metadata_harvester import metadata_harvester
from redteam.agents.osint_agent.skills.secret_scanner import secret_scanner
from redteam.agents.osint_agent.skills.subdomain_enum import subdomain_enum
from redteam.core.engine import Agent, Event
from redteam.core.guardrails import ScopePolicy, ScopeViolation, check_target

logger = logging.getLogger("redteam.osint_agent")


class OSINTAgent(Agent):
    name = "osint_agent"
    subscriptions = (
        ("osint.task.subdomain_enum", "on_subdomain_enum"),
        ("osint.task.metadata_harvester", "on_metadata_harvester"),
        ("osint.task.secret_scan", "on_secret_scan"),
    )

    def __init__(self, bus, policy: ScopePolicy) -> None:
        super().__init__(bus)
        self.policy = policy

    async def on_subdomain_enum(self, event: Event) -> None:
        target = event.payload["target"]
        try:
            check_target(self.policy, target)
            result = await subdomain_enum(target=target)
            await self.emit(
                "osint.subdomain.found", result, correlation_id=event.correlation_id
            )
        except (ScopeViolation, Exception) as exc:  # noqa: BLE001
            await self.emit(
                "osint.error",
                {"target": target, "skill": "subdomain_enum", "error": str(exc)},
                type="error",
                correlation_id=event.correlation_id,
            )

    async def on_metadata_harvester(self, event: Event) -> None:
        target = event.payload["target"]
        try:
            check_target(self.policy, target)
            result = await metadata_harvester(target=target)
            await self.emit(
                "osint.metadata.collected", result, correlation_id=event.correlation_id
            )
        except Exception as exc:  # noqa: BLE001
            await self.emit(
                "osint.error",
                {
                    "target": target,
                    "skill": "metadata_harvester",
                    "error": str(exc),
                },
                type="error",
                correlation_id=event.correlation_id,
            )

    async def on_secret_scan(self, event: Event) -> None:
        repo_path = event.payload["repo_path"]
        try:
            result = secret_scanner(repo_path=repo_path)
            await self.emit(
                "osint.secret.detected", result, correlation_id=event.correlation_id
            )
        except Exception as exc:  # noqa: BLE001
            await self.emit(
                "osint.error",
                {"repo_path": repo_path, "error": str(exc)},
                type="error",
                correlation_id=event.correlation_id,
            )
