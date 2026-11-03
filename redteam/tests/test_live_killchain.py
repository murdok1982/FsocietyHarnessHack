from __future__ import annotations

from datetime import date
from pathlib import Path
from typing import Any

import pytest

from redteam.agents.osint_agent.agent import OSINTAgent
from redteam.agents.reporting_agent.agent import ReportingAgent
from redteam.agents.vuln_agent.agent import VulnAgent
from redteam.core.engine import Orchestrator
from redteam.core.guardrails import HarnessGuardrails, ScopePolicy
from redteam.core.memory_manager import MemoryManager
from redteam.killchain.agents import (
    ExfiltrationCleanupAgent,
    ExploitationAgent,
    InitialAccessAgent,
    MalwareDevAgent,
    PostExploitAgent,
)
from redteam.killchain.live import LiveKillChainOrchestrator


@pytest.mark.asyncio
async def test_live_killchain_invokes_real_agents_with_mocked_skills(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def fake_subdomain_enum(*, target: str, timeout: float = 15.0) -> dict[str, Any]:
        return {"target": target, "subdomains": ["www.target.test"], "source": "crt.sh"}

    async def fake_metadata_harvester(
        *, target: str, timeout: float = 10.0
    ) -> dict[str, Any]:
        return {
            "target": target,
            "headers": {"server": "nginx"},
            "robots_txt": None,
        }

    async def fake_port_profiler(
        *, target: str, ports: str = "top-1000"
    ) -> dict[str, Any]:
        return {
            "target": target,
            "open_ports": [
                {
                    "port": 22,
                    "protocol": "tcp",
                    "service": "ssh",
                    "version": "OpenSSH 9.0",
                }
            ],
            "scanned_ports": [22],
            "source": "nmap",
        }

    async def fake_cve_correlator(
        *, product: str, version: str, timeout: float = 15.0
    ) -> dict[str, Any]:
        return {
            "product": product,
            "version": version,
            "cves": [{"id": "CVE-2024-0001", "cvss": 7.5, "summary": "test"}],
            "source": "nvd",
        }

    monkeypatch.setattr(
        "redteam.agents.osint_agent.agent.subdomain_enum", fake_subdomain_enum
    )
    monkeypatch.setattr(
        "redteam.agents.osint_agent.agent.metadata_harvester",
        fake_metadata_harvester,
    )
    monkeypatch.setattr(
        "redteam.agents.vuln_agent.agent.port_profiler", fake_port_profiler
    )
    monkeypatch.setattr(
        "redteam.agents.vuln_agent.agent.cve_correlator", fake_cve_correlator
    )

    policy = ScopePolicy(
        engagement="test-live",
        authorized_until=date(2030, 12, 31),
        targets=("target.test",),
    )
    guardrails = HarnessGuardrails(policy=policy)
    orchestrator = Orchestrator()
    memory = MemoryManager(tmp_path / "memory.json")

    orchestrator.register(OSINTAgent(orchestrator.bus, policy))
    orchestrator.register(VulnAgent(orchestrator.bus, policy))
    orchestrator.register(ReportingAgent(orchestrator.bus))
    for agent in (
        MalwareDevAgent(orchestrator.bus, memory),
        InitialAccessAgent(orchestrator.bus, memory),
        ExploitationAgent(orchestrator.bus, memory),
        PostExploitAgent(orchestrator.bus, memory),
        ExfiltrationCleanupAgent(orchestrator.bus, memory),
    ):
        orchestrator.register(agent)

    report_path = tmp_path / "live-report.md"
    chain = LiveKillChainOrchestrator(
        orchestrator,
        guardrails,
        policy=policy,
        report_path=report_path,
        osint_timeout=2.0,
        vuln_timeout=2.0,
        cve_grace=0.05,
        report_timeout=2.0,
    )

    async with orchestrator:
        mission_id = await chain.start(
            "target.test", ports="22", mission_id="mission-live-test"
        )
        await chain.wait_for_completion(timeout=5.0)

    topics = [event.topic for event in orchestrator.bus.history(mission_id)]
    assert "phase_1_recon_completed" in topics
    assert "phase_2_vuln_completed" in topics
    assert "report.generated" in topics
    assert report_path.exists()
    report = report_path.read_text(encoding="utf-8")
    assert "target.test" in report
    assert "CVE-2024-0001" in report or "ssh" in report.lower()
