"""Kill chain en modo live: fases 1-2 con agentes reales y 3-7 simuladas.

La fase 1 usa ``OSINTAgent`` (Certificate Transparency + cabeceras HTTP) y la
fase 2 usa ``VulnAgent`` (nmap + correlación NVD). Ambas skills aplican los
guardrails de alcance. Las fases 3-7 siguen siendo stubs de simulación: este
módulo no implementa malware, phishing, explotación, C2, exfiltración ni
borrado de logs.
"""

from __future__ import annotations

import asyncio
import logging
import uuid
from pathlib import Path
from typing import Any

from redteam.core.engine import Event, Orchestrator
from redteam.core.guardrails import HarnessGuardrails, ScopePolicy, ScopeViolation
from redteam.killchain.orchestrator import FullKillChainOrchestrator

logger = logging.getLogger("redteam.killchain.live")


class LiveKillChainOrchestrator(FullKillChainOrchestrator):
    """Encadena OSINT real, vulnerabilidades reales y cierre simulado."""

    def __init__(
        self,
        orchestrator: Orchestrator,
        guardrails: HarnessGuardrails,
        *,
        policy: ScopePolicy,
        report_path: str | Path | None = None,
        engagement: str | None = None,
        osint_timeout: float = 45.0,
        vuln_timeout: float = 60.0,
        cve_grace: float = 2.0,
        report_timeout: float = 10.0,
    ) -> None:
        super().__init__(orchestrator, guardrails)
        self.policy = policy
        self.engagement = engagement or policy.engagement
        self.report_path = Path(report_path) if report_path else None
        self.osint_timeout = osint_timeout
        self.vuln_timeout = vuln_timeout
        self.cve_grace = cve_grace
        self.report_timeout = report_timeout

        self._mission_payload: dict[str, Any] = {}
        self._ports = "top-1000"
        self._recon_pending: set[str] = set()
        self._recon_results: dict[str, dict[str, Any]] = {}
        self._recon_errors: list[dict[str, Any]] = []
        self._recon_done = False
        self._vuln_started = False
        self._vuln_done = False
        self._vuln_result: dict[str, Any] | None = None
        self._cve_results: list[dict[str, Any]] = []
        self._vuln_errors: list[dict[str, Any]] = []
        self._report_event = asyncio.Event()
        self._timeout_tasks: set[asyncio.Task] = set()

        self.bus.subscribe(
            "live_orchestrator", "osint.subdomain.found", self._on_recon_result
        )
        self.bus.subscribe(
            "live_orchestrator", "osint.metadata.collected", self._on_recon_result
        )
        self.bus.subscribe("live_orchestrator", "osint.error", self._on_recon_error)
        self.bus.subscribe(
            "live_orchestrator", "phase_2_vuln_started", self._on_phase2_start
        )
        self.bus.subscribe(
            "live_orchestrator", "vuln.scan.completed", self._on_vuln_scan
        )
        self.bus.subscribe("live_orchestrator", "vuln.cve.correlated", self._on_cve)
        self.bus.subscribe("live_orchestrator", "vuln.error", self._on_vuln_error)
        self.bus.subscribe("live_orchestrator", "report.generated", self._on_report)

    async def start(
        self,
        target: str,
        *,
        attack_profile: str = "full_kill_chain_live",
        ports: str = "top-1000",
        mission_id: str | None = None,
    ) -> str:
        """Arranca OSINT real y devuelve el mission_id."""
        if not self.guardrails.validate_target(target):
            raise ScopeViolation(
                f"target '{target}' fuera del alcance autorizado "
                f"{self.guardrails.allowed_scopes!r}"
            )

        self._finished.clear()
        self._mission_payload = {
            "mission_id": mission_id or str(uuid.uuid4()),
            "target": target,
            "target_scope": [target],
            "attack_profile": attack_profile,
            "mode": "live",
        }
        mission_id = self._mission_payload["mission_id"]
        self._mission_id = mission_id
        self._ports = ports
        self._recon_pending = {"subdomain_enum", "metadata_harvester"}
        self._recon_results = {}
        self._recon_errors = []
        self._recon_done = False
        self._vuln_started = False
        self._vuln_done = False
        self._vuln_result = None
        self._cve_results = []
        self._vuln_errors = []
        self._report_event.clear()

        common = {
            "mission_id": mission_id,
            "target": target,
            "target_scope": [target],
            "attack_profile": attack_profile,
        }
        await self.bus.publish(
            Event(
                topic="osint.task.subdomain_enum",
                type="task",
                payload=dict(common),
                source="live_orchestrator",
                correlation_id=mission_id,
            )
        )
        await self.bus.publish(
            Event(
                topic="osint.task.metadata_harvester",
                type="task",
                payload=dict(common),
                source="live_orchestrator",
                correlation_id=mission_id,
            )
        )
        self._schedule(self._phase1_timeout(mission_id))
        logger.info("Misión live %s iniciada contra %s", mission_id, target)
        return mission_id

    @property
    def report_file(self) -> Path | None:
        return self.report_path

    def _is_current(self, event: Event) -> bool:
        return self._mission_id is not None and event.correlation_id == self._mission_id

    def _schedule(self, coro) -> None:
        task = asyncio.create_task(coro, name="live-killchain-timeout")
        self._timeout_tasks.add(task)
        task.add_done_callback(self._timeout_tasks.discard)

    def _cancel_timeouts(self) -> None:
        for task in list(self._timeout_tasks):
            task.cancel()
        self._timeout_tasks.clear()

    async def _phase1_timeout(self, mission_id: str) -> None:
        await asyncio.sleep(self.osint_timeout)
        if not self._recon_done and self._mission_id == mission_id:
            self._recon_errors.append(
                {"skill": "timeout", "error": f"OSINT timeout {self.osint_timeout}s"}
            )
            await self._finish_recon(mission_id)

    async def _on_recon_result(self, event: Event) -> None:
        if not self._is_current(event) or self._recon_done:
            return
        skill = (
            "subdomain_enum"
            if event.topic == "osint.subdomain.found"
            else "metadata_harvester"
        )
        self._recon_results[skill] = dict(event.payload)
        self._recon_pending.discard(skill)
        await self._maybe_finish_recon()

    async def _on_recon_error(self, event: Event) -> None:
        if not self._is_current(event) or self._recon_done:
            return
        skill = str(event.payload.get("skill", ""))
        self._recon_errors.append(
            {
                "skill": skill or "unknown",
                "error": str(event.payload.get("error", "error OSINT")),
            }
        )
        if skill in self._recon_pending:
            self._recon_pending.discard(skill)
        else:
            self._recon_pending.clear()
        await self._maybe_finish_recon()

    async def _maybe_finish_recon(self) -> None:
        if not self._recon_pending and not self._recon_done:
            await self._finish_recon()

    async def _finish_recon(self, mission_id: str | None = None) -> None:
        if self._recon_done:
            return
        self._recon_done = True
        mission_id = mission_id or str(self._mission_payload.get("mission_id", ""))
        subdomain = self._recon_results.get("subdomain_enum", {})
        metadata = self._recon_results.get("metadata_harvester", {})
        recon: dict[str, Any] = {
            "target": self._mission_payload.get("target"),
            "subdomains": subdomain.get("subdomains", []),
            "headers": metadata.get("headers", {}),
            "robots_txt": metadata.get("robots_txt"),
            "sources": ["crt.sh", "http-headers"],
            "errors": list(self._recon_errors),
        }
        payload = dict(self._mission_payload)
        payload.update(
            {
                "recon": recon,
                "simulated": False,
                "phase": "phase_1_recon",
                "agent": "live_orchestrator",
            }
        )
        await self.bus.publish(
            Event(
                topic="phase_1_recon_completed",
                type="result",
                payload=payload,
                source="live_orchestrator",
                correlation_id=mission_id,
            )
        )

    async def _on_phase2_start(self, event: Event) -> None:
        if not self._is_current(event) or self._vuln_started or self._vuln_done:
            return
        self._vuln_started = True
        target = str(event.payload.get("target", self._mission_payload.get("target")))
        ports = str(event.payload.get("ports", self._ports))
        await self.bus.publish(
            Event(
                topic="vuln.task.port_scan",
                type="task",
                payload={
                    "mission_id": event.correlation_id,
                    "target": target,
                    "ports": ports,
                },
                source="live_orchestrator",
                correlation_id=event.correlation_id,
            )
        )
        self._schedule(self._phase2_timeout(event.correlation_id))

    async def _phase2_timeout(self, mission_id: str) -> None:
        await asyncio.sleep(self.vuln_timeout)
        if not self._vuln_done and self._mission_id == mission_id:
            self._vuln_errors.append(
                {"skill": "timeout", "error": f"VULN timeout {self.vuln_timeout}s"}
            )
            await self._finish_vuln(mission_id)

    async def _on_vuln_scan(self, event: Event) -> None:
        if not self._is_current(event) or self._vuln_done:
            return
        self._vuln_result = dict(event.payload)
        if self.cve_grace > 0:
            self._schedule(self._finish_vuln_after_grace(event.correlation_id))
        else:
            await self._finish_vuln(event.correlation_id)

    async def _finish_vuln_after_grace(self, mission_id: str) -> None:
        await asyncio.sleep(self.cve_grace)
        if self._mission_id == mission_id:
            await self._finish_vuln(mission_id)

    async def _on_cve(self, event: Event) -> None:
        if self._is_current(event) and not self._vuln_done:
            self._cve_results.append(dict(event.payload))

    async def _on_vuln_error(self, event: Event) -> None:
        if not self._is_current(event) or self._vuln_done:
            return
        skill = str(event.payload.get("skill", ""))
        self._vuln_errors.append(
            {
                "skill": skill or "unknown",
                "error": str(event.payload.get("error", "error VULN")),
            }
        )
        if skill != "cve_lookup":
            await self._finish_vuln(event.correlation_id)

    async def _finish_vuln(self, mission_id: str | None = None) -> None:
        if self._vuln_done:
            return
        self._vuln_done = True
        mission_id = mission_id or str(self._mission_payload.get("mission_id", ""))
        scan = self._vuln_result or {}
        vulnerabilities: dict[str, Any] = {
            "target": self._mission_payload.get("target"),
            "open_ports": scan.get("open_ports", []),
            "cves": list(self._cve_results),
            "errors": list(self._vuln_errors),
            "source": "nmap+nvd",
        }
        payload = dict(self._mission_payload)
        payload.update(
            {
                "vulnerabilities": vulnerabilities,
                "simulated": False,
                "phase": "phase_2_vuln",
                "agent": "live_orchestrator",
            }
        )
        await self.bus.publish(
            Event(
                topic="phase_2_vuln_completed",
                type="result",
                payload=payload,
                source="live_orchestrator",
                correlation_id=mission_id,
            )
        )

    async def _on_finished(self, event: Event) -> None:
        await self._generate_report(event)
        await super()._on_finished(event)
        self._cancel_timeouts()

    async def _generate_report(self, event: Event) -> None:
        if self.report_path is None:
            self.report_path = Path("reports") / f"{event.correlation_id}.md"
        self.report_path.parent.mkdir(parents=True, exist_ok=True)
        self._report_event.clear()
        await self.bus.publish(
            Event(
                topic="report.task.generate",
                type="task",
                payload={
                    "mission_id": event.correlation_id,
                    "engagement": self.engagement,
                    "output_path": str(self.report_path),
                },
                source="live_orchestrator",
                correlation_id=event.correlation_id,
            )
        )
        try:
            await asyncio.wait_for(self._report_event.wait(), timeout=self.report_timeout)
        except TimeoutError:
            logger.warning(
                "La fase de reporting no respondió en %.1fs; informe no generado",
                self.report_timeout,
            )

    async def _on_report(self, event: Event) -> None:
        if self._is_current(event):
            self._report_event.set()
