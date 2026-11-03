"""ReportingAgent: consolida hallazgos de la misión en un informe Markdown final."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from redteam.agents.reporting_agent.skills.report_generator import report_generator
from redteam.core.engine import Agent, Event


class ReportingAgent(Agent):
    name = "reporting_agent"
    subscriptions = (
        ("osint.subdomain.found", "on_collect"),
        ("osint.metadata.collected", "on_collect"),
        ("osint.secret.detected", "on_collect"),
        ("vuln.scan.completed", "on_collect"),
        ("vuln.cve.correlated", "on_collect"),
        ("report.task.generate", "on_generate"),
    )

    def __init__(self, bus) -> None:
        super().__init__(bus)
        self._findings_by_mission: dict[str, list[dict[str, Any]]] = {}

    async def on_collect(self, event: Event) -> None:
        bucket = self._findings_by_mission.setdefault(event.correlation_id, [])
        bucket.append(_to_finding(event))

    async def on_generate(self, event: Event) -> None:
        engagement = event.payload.get("engagement", "engagement")
        findings = self._findings_by_mission.get(event.correlation_id, [])
        result = report_generator(engagement=engagement, findings=findings)

        output_path = event.payload.get("output_path")
        if output_path:
            Path(output_path).write_text(result["markdown"], encoding="utf-8")

        await self.emit("report.generated", result, correlation_id=event.correlation_id)


def _to_finding(event: Event) -> dict[str, Any]:
    """Traduce un evento crudo de osint/vuln a un hallazgo apto para el informe."""
    severity_by_topic = {
        "osint.secret.detected": "high",
        "vuln.cve.correlated": "medium",
        "vuln.scan.completed": "info",
        "osint.subdomain.found": "info",
        "osint.metadata.collected": "info",
    }
    return {
        "severity": severity_by_topic.get(event.topic, "info"),
        "title": f"{event.topic} ({event.source})",
        "description": str(event.payload),
        "evidence": None,
    }
