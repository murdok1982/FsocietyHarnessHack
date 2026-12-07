from __future__ import annotations

import json

import pytest

from fsociety.agents.contracts import AgentRequest, AgentStatus
from fsociety.agents.registry import AgentRegistry
from fsociety.ai.agents import SPECIALISTS, AiAnalystAgent, build_manifest, register_ai_agents
from fsociety.ai.providers import EchoProvider
from fsociety.ai.runtime import AiRuntime


def runtime(output: str) -> AiRuntime:
    return AiRuntime({"echo": EchoProvider(lambda request: output)})


def request() -> AgentRequest:
    return AgentRequest(
        mission_id="mission-1",
        engagement_id="engagement-1",
        capability="analysis.recon",
        input={"content": "Synthetic observation", "evidence_ids": ["evidence_1"]},
    )


def output(evidence: bool = True) -> str:
    return json.dumps(
        {
            "summary": "summary",
            "claims": [
                {
                    "text": "claim",
                    "confidence": 0.7,
                    "evidence_refs": ["evidence_1"] if evidence else [],
                    "hypothesis": not evidence,
                }
            ],
        }
    )


@pytest.mark.asyncio
async def test_analyst_agent_returns_evidence_backed_output() -> None:
    manifest = build_manifest("recon", "analysis.recon", "Recon analysis")
    agent = AiAnalystAgent(manifest, runtime(output()))
    response = await agent.execute(request(), context=None)
    assert response.status is AgentStatus.OK
    assert response.output["claims"][0]["evidence_refs"] == ["evidence_1"]
    assert response.metadata["tokens_used"] > 0


@pytest.mark.asyncio
async def test_analyst_agent_rejects_unbacked_material_claim() -> None:
    manifest = build_manifest("recon", "analysis.recon", "Recon analysis")
    agent = AiAnalystAgent(manifest, runtime(output(evidence=False)))
    # evidence=False makes it a hypothesis, which is allowed; force an invalid claim.
    bad = json.dumps(
        {
            "summary": "x",
            "claims": [
                {"text": "x", "confidence": 0.9, "evidence_refs": [], "hypothesis": False}
            ],
        }
    )
    agent = AiAnalystAgent(manifest, runtime(bad))
    response = await agent.execute(request(), context=None)
    assert response.status is AgentStatus.ERROR
    assert "evidence" in (response.error or "").lower()


@pytest.mark.asyncio
async def test_register_all_specialists() -> None:
    registry = AgentRegistry()
    manifests = register_ai_agents(registry, runtime(output()))
    assert len(manifests) == len(SPECIALISTS) == 12
    resolved = registry.resolve("ai.recon", "analysis.recon")
    assert resolved.manifest.agent_id == "ai.recon"
