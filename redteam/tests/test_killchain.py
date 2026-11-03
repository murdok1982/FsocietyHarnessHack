from __future__ import annotations

import pytest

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


def _build_chain(tmp_path, target: str = "target.test"):
    guardrails = HarnessGuardrails(allowed_scopes=[target])
    orchestrator = Orchestrator()
    memory = MemoryManager(storage_path=tmp_path / "memory.json")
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
    orchestrator.register(MetaOptimizerAgent(orchestrator.bus, memory))
    return orchestrator, FullKillChainOrchestrator(orchestrator, guardrails)


@pytest.mark.asyncio
async def test_full_kill_chain_runs_all_phases_in_order(tmp_path) -> None:
    orchestrator, chain = _build_chain(tmp_path)

    async with orchestrator:
        mission_id = await chain.start("target.test")
        await chain.wait_for_completion(timeout=10)

    history = orchestrator.bus.history(mission_id)
    topics = [event.topic for event in history]

    expected_order = [
        "phase_1_recon_started",
        "phase_1_recon_completed",
        "phase_2_vuln_started",
        "phase_2_vuln_completed",
        "phase_3_weaponization_started",
        "phase_3_weaponization_completed",
        "phase_4_delivery_started",
        "phase_4_delivery_completed",
        "phase_5_exploitation_started",
        "phase_5_exploitation_completed",
        "phase_6_post_exploit_started",
        "phase_6_post_exploit_completed",
        "phase_7_cleanup_started",
        "phase_7_cleanup_completed",
    ]
    assert topics == expected_order

    for event in history:
        assert event.correlation_id == mission_id

    final = history[-1]
    assert final.payload["simulated"] is True
    assert set(
        ("recon", "vulnerabilities", "payload_artifact", "delivery", "exploitation")
    ).issubset(final.payload)
    assert "post_exploit" in final.payload
    assert final.payload["cleanup"]["data_exfiltrated"] is False
    assert final.payload["cleanup"]["event_logs_cleared"] is False


@pytest.mark.asyncio
async def test_out_of_scope_target_is_rejected_before_publishing(tmp_path) -> None:
    orchestrator, chain = _build_chain(tmp_path)

    async with orchestrator:
        with pytest.raises(ScopeViolation):
            await chain.start("evil.example")

    assert orchestrator.bus.history() == []


def test_guardrails_allowlist_and_subdomains() -> None:
    guardrails = HarnessGuardrails(allowed_scopes=["target.test", "127.0.0.1"])

    assert guardrails.validate_target("target.test") is True
    assert guardrails.validate_target("api.target.test") is True
    assert guardrails.validate_target("127.0.0.1") is True
    assert guardrails.validate_target("evil.example") is False
