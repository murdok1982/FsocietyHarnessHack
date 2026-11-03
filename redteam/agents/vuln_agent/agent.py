"""VulnAgent: coordina escaneo de puertos autorizado + correlación CVE sobre el bus."""

from __future__ import annotations

import logging

from redteam.agents.vuln_agent.skills.cve_correlator import cve_correlator
from redteam.agents.vuln_agent.skills.port_profiler import port_profiler
from redteam.core.engine import Agent, Event
from redteam.core.guardrails import ScopePolicy, check_target

logger = logging.getLogger("redteam.vuln_agent")


class VulnAgent(Agent):
    name = "vuln_agent"
    subscriptions = (
        ("vuln.task.port_scan", "on_port_scan"),
        ("vuln.task.cve_lookup", "on_cve_lookup"),
    )

    def __init__(self, bus, policy: ScopePolicy) -> None:
        super().__init__(bus)
        self.policy = policy

    async def on_port_scan(self, event: Event) -> None:
        target = event.payload["target"]
        ports = event.payload.get("ports", "top-1000")
        try:
            check_target(self.policy, target)
            result = await port_profiler(target=target, ports=ports)
            await self.emit("vuln.scan.completed", result, correlation_id=event.correlation_id)

            for svc in result["open_ports"]:
                if svc.get("version"):
                    await self.emit(
                        "vuln.task.cve_lookup",
                        {"product": svc["service"], "version": svc["version"]},
                        type="task",
                        correlation_id=event.correlation_id,
                    )
        except Exception as exc:  # noqa: BLE001
            await self.emit(
                "vuln.error",
                {"target": target, "skill": "port_scan", "error": str(exc)},
                type="error",
                correlation_id=event.correlation_id,
            )

    async def on_cve_lookup(self, event: Event) -> None:
        product = event.payload["product"]
        version = event.payload["version"]
        try:
            result = await cve_correlator(product=product, version=version)
            await self.emit("vuln.cve.correlated", result, correlation_id=event.correlation_id)
        except Exception as exc:  # noqa: BLE001
            await self.emit(
                "vuln.error",
                {
                    "product": product,
                    "version": version,
                    "skill": "cve_lookup",
                    "error": str(exc),
                },
                type="error",
                correlation_id=event.correlation_id,
            )
