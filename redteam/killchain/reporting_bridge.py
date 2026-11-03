"""Puente entre las fases simuladas y los topics que consume ReportingAgent.

En modo simulación no existen los eventos ``osint.*``/``vuln.*`` reales, así
que este agente traduce los payloads de las fases 1-2 a hallazgos estándar.
No ejecuta ninguna skill: solo reemite datos ya calculados.
"""

from __future__ import annotations

from typing import Any

from redteam.core.engine import Agent, Event


class PhaseFindingBridge(Agent):
    """Convierte resultados de fase en eventos de hallazgo para el informe."""

    name = "phase_finding_bridge"
    subscriptions = (
        ("phase_1_recon_completed", "on_recon"),
        ("phase_2_vuln_completed", "on_vuln"),
    )

    async def on_recon(self, event: Event) -> None:
        recon: dict[str, Any] = dict(event.payload.get("recon", {}))
        await self.emit(
            "osint.subdomain.found",
            {
                "target": recon.get("target"),
                "subdomains": recon.get("subdomains", []),
                "source": "simulation",
            },
            correlation_id=event.correlation_id,
        )
        await self.emit(
            "osint.metadata.collected",
            {
                "target": recon.get("target"),
                "headers": recon.get("headers", {}),
                "robots_txt": recon.get("robots_txt"),
                "source": "simulation",
            },
            correlation_id=event.correlation_id,
        )

    async def on_vuln(self, event: Event) -> None:
        vulnerabilities: dict[str, Any] = dict(event.payload.get("vulnerabilities", {}))
        await self.emit(
            "vuln.scan.completed",
            vulnerabilities,
            correlation_id=event.correlation_id,
        )
        for cve in vulnerabilities.get("cves", []):
            await self.emit(
                "vuln.cve.correlated",
                dict(cve),
                correlation_id=event.correlation_id,
            )
