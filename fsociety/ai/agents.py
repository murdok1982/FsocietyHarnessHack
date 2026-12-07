"""Specialist AI analyst agents with explicit evidence contracts.

These agents are optional and run through ``AgentRuntime``/``AiRuntime``.  They
never receive tools, secrets or unrestricted network access; every material
claim must reference evidence or be marked as a hypothesis.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fsociety.agents.contracts import (
    AgentManifest,
    AgentRequest,
    AgentResponse,
    AgentStatus,
    Capability,
    ExecutionBudget,
)
from fsociety.agents.registry import AgentRegistry
from fsociety.ai.runtime import AiRuntime, AiTaskContract

SPECIALISTS: tuple[tuple[str, str, str], ...] = (
    ("supervisor", "analysis.supervisor", "Coordinate specialist analysis and identify contradictions."),
    ("recon", "analysis.recon", "Analyze passive reconnaissance observations."),
    ("osint", "analysis.osint", "Assess OSINT provenance, quality and coverage."),
    ("cti", "analysis.cti", "Correlate threat intelligence and TLP constraints."),
    ("vuln", "analysis.vulnerability", "Prioritize inferred vulnerabilities without overstating confidence."),
    ("asset", "analysis.asset", "Analyze attack-surface inventory and changes."),
    ("risk", "analysis.risk", "Assess business and technical risk from evidence."),
    ("mitre", "analysis.mitre", "Map evidence to ATT&CK techniques and defensive coverage."),
    ("evidence", "analysis.evidence", "Verify evidence sufficiency and contradictions."),
    ("reporting", "analysis.reporting", "Draft report prose from evidence without inventing findings."),
    ("compliance", "analysis.compliance", "Check authorization, TLP and retention constraints."),
    ("qa", "analysis.quality", "Review conclusions for unsupported claims and uncertainty."),
)

_INPUT_SCHEMA = {
    "type": "object",
    "required": ["content"],
    "properties": {
        "content": {"type": "string"},
        "evidence_ids": {"type": "array", "items": {"type": "string"}},
    },
    "additionalProperties": False,
}
_OUTPUT_SCHEMA = {
    "type": "object",
    "required": ["summary", "claims"],
    "properties": {
        "summary": {"type": "string"},
        "claims": {"type": "array"},
    },
}


def build_manifest(agent_id: str, capability: str, description: str) -> AgentManifest:
    return AgentManifest(
        agent_id=f"ai.{agent_id}",
        version="1.0.0",
        name=f"AI {agent_id} analyst",
        description=description,
        capabilities=(
            Capability(
                name=capability,
                description=description,
                input_schema=_INPUT_SCHEMA,
                output_schema=_OUTPUT_SCHEMA,
            ),
        ),
        required_permissions=("ai.analyze",),
        budget=ExecutionBudget(max_seconds=60, max_tokens=4000, max_concurrency=1),
        timeout_seconds=60,
    )


class AiAnalystAgent:
    def __init__(
        self,
        manifest: AgentManifest,
        runtime: AiRuntime,
        *,
        model: str = "echo:specialist",
        system_prompt: str = "You are a defensive security analyst.",
    ) -> None:
        self.manifest = manifest
        self.runtime = runtime
        self.task = AiTaskContract(
            task_id=manifest.agent_id,
            description=manifest.description,
            model=model,
            system_prompt=system_prompt,
            max_tokens=manifest.budget.max_tokens,
            timeout_seconds=manifest.timeout_seconds,
        )

    async def execute(self, request: AgentRequest, context: Any) -> AgentResponse:
        started = datetime.now(timezone.utc)
        content = str(request.input.get("content", ""))
        evidence_ids = tuple(
            str(item) for item in request.input.get("evidence_ids", []) or []
        )
        try:
            conclusion = await self.runtime.run(
                self.task,
                untrusted_content=content,
                evidence_ids=evidence_ids,
            )
        except Exception as exc:  # noqa: BLE001 - agent boundary
            return AgentResponse(
                request_id=request.request_id,
                agent_id=self.manifest.agent_id,
                agent_version=self.manifest.version,
                status=AgentStatus.ERROR,
                error=f"{type(exc).__name__}: {exc}",
                started_at=started,
                finished_at=datetime.now(timezone.utc),
            )
        return AgentResponse(
            request_id=request.request_id,
            agent_id=self.manifest.agent_id,
            agent_version=self.manifest.version,
            status=AgentStatus.OK,
            output=conclusion.to_dict(),
            started_at=started,
            finished_at=datetime.now(timezone.utc),
            metadata={"tokens_used": conclusion.tokens_used},
        )


def register_ai_agents(
    registry: AgentRegistry,
    runtime: AiRuntime,
    *,
    model: str = "echo:specialist",
) -> list[AgentManifest]:
    manifests: list[AgentManifest] = []
    for agent_id, capability, description in SPECIALISTS:
        manifest = build_manifest(agent_id, capability, description)
        registry.register(
            manifest,
            lambda item, manifest=manifest: AiAnalystAgent(
                manifest, runtime, model=model
            ),
        )
        manifests.append(manifest)
    return manifests


__all__ = [
    "AiAnalystAgent",
    "SPECIALISTS",
    "build_manifest",
    "register_ai_agents",
]
