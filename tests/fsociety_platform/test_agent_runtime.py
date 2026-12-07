from __future__ import annotations

import asyncio

import pytest

from fsociety.agents.contracts import (
    AgentManifest,
    AgentRequest,
    AgentResponse,
    AgentStatus,
    Capability,
    ExecutionBudget,
    validate_payload,
)
from fsociety.agents.registry import AgentRegistry
from fsociety.agents.runtime import (
    AgentRuntime,
    BudgetExceeded,
    BudgetManager,
)
from fsociety.security.authorization.engine import AuthorizationPolicyEngine
from fsociety.security.authorization.models import AuthorizationContext, Operation
from fsociety.shared.errors import AuthorizationDenied, ConflictError, ValidationFailure
from fsociety.shared.ids import new_id

from .conftest import ENGAGEMENT, TENANT, issue


class EchoAgent:
    manifest: AgentManifest

    def __init__(self, manifest: AgentManifest, *, delay: float = 0.0) -> None:
        self.manifest = manifest
        self.delay = delay

    async def execute(self, request: AgentRequest, context: AuthorizationContext) -> AgentResponse:
        from datetime import datetime, timezone

        started = datetime.now(timezone.utc)
        await asyncio.sleep(self.delay)
        return AgentResponse(
            request_id=request.request_id,
            agent_id=self.manifest.agent_id,
            agent_version=self.manifest.version,
            status=AgentStatus.OK,
            output={"echo": request.input},
            started_at=started,
            finished_at=datetime.now(timezone.utc),
        )


def manifest(*, version: str = "1.0.0", timeout: float = 1.0) -> AgentManifest:
    return AgentManifest(
        agent_id="recon.agent",
        version=version,
        name="Recon agent",
        description="Deterministic test agent",
        capabilities=(
            Capability(
                name="recon.echo",
                description="Echo the input",
                input_schema={"type": "object", "required": ["value"], "properties": {"value": {"type": "string"}}},
                output_schema={"type": "object", "required": ["echo"]},
            ),
        ),
        required_permissions=("recon.passive",),
        budget=ExecutionBudget(max_seconds=timeout, max_concurrency=1),
        timeout_seconds=timeout,
    )


def runtime(engine: AuthorizationPolicyEngine, agent_manifest: AgentManifest, **kwargs) -> AgentRuntime:
    registry = AgentRegistry()
    registry.register(agent_manifest, lambda item: EchoAgent(item, **kwargs))
    return AgentRuntime(registry, engine)


def auth_context(*, permissions=("recon.passive",), mission_id="mission-1") -> AuthorizationContext:
    return AuthorizationContext.create(
        tenant_id=TENANT,
        engagement_id=ENGAGEMENT,
        principal_id="principal-1",
        operation=Operation.AGENT_EXECUTE,
        target="recon.agent",
        mission_id=mission_id,
        permissions=permissions,
    )


@pytest.mark.asyncio
async def test_agent_executes_with_authorization_and_budget(engine: AuthorizationPolicyEngine) -> None:
    issue(
        engine,
        operations=(Operation.AGENT_EXECUTE,),
        allowed_agents=("recon.agent",),
    )
    agent_runtime = runtime(engine, manifest())
    response = await agent_runtime.execute(
        agent_id="recon.agent",
        capability="recon.echo",
        payload={"value": "hello"},
        context=auth_context(),
    )
    assert response.status is AgentStatus.OK
    assert response.output == {"echo": {"value": "hello"}}
    assert agent_runtime.health.snapshot()["recon.agent@1.0.0"]["status"] == "healthy"


@pytest.mark.asyncio
async def test_agent_requires_permission(engine: AuthorizationPolicyEngine) -> None:
    issue(
        engine,
        operations=(Operation.AGENT_EXECUTE,),
        allowed_agents=("recon.agent",),
    )
    with pytest.raises(AuthorizationDenied, match="permissions"):
        await runtime(engine, manifest()).execute(
            agent_id="recon.agent",
            capability="recon.echo",
            payload={"value": "hello"},
            context=auth_context(permissions=()),
        )


@pytest.mark.asyncio
async def test_agent_timeout_becomes_structured_response(engine: AuthorizationPolicyEngine) -> None:
    issue(
        engine,
        operations=(Operation.AGENT_EXECUTE,),
        allowed_agents=("recon.agent",),
    )
    agent_runtime = runtime(engine, manifest(timeout=0.05), delay=1.0)
    response = await agent_runtime.execute(
        agent_id="recon.agent",
        capability="recon.echo",
        payload={"value": "slow"},
        context=auth_context(),
    )
    assert response.status is AgentStatus.TIMEOUT
    assert response.error


@pytest.mark.asyncio
async def test_budget_is_enforced(engine: AuthorizationPolicyEngine) -> None:
    issue(
        engine,
        operations=(Operation.AGENT_EXECUTE,),
        allowed_agents=("recon.agent",),
    )
    agent_runtime = runtime(engine, manifest(timeout=2.0))
    agent_runtime.budgets = BudgetManager(default_seconds=0.1)
    with pytest.raises(BudgetExceeded):
        await agent_runtime.execute(
            agent_id="recon.agent",
            capability="recon.echo",
            payload={"value": "too-big"},
            context=auth_context(),
        )


def test_registry_rejects_duplicate_and_resolves_highest_version() -> None:
    registry = AgentRegistry()
    registry.register(manifest(version="1.0.0"), lambda item: EchoAgent(item))
    with pytest.raises(ConflictError):
        registry.register(manifest(version="1.0.0"), lambda item: EchoAgent(item))
    registry.register(manifest(version="1.2.0"), lambda item: EchoAgent(item))
    resolved = registry.resolve("recon.agent", "recon.echo")
    assert resolved.manifest.version == "1.2.0"


def test_manifest_validation_and_payload_validation() -> None:
    schema = {
        "type": "object",
        "required": ["value"],
        "properties": {"value": {"type": "string"}},
        "additionalProperties": False,
    }
    validate_payload(schema, {"value": "ok"})
    with pytest.raises(ValidationFailure):
        validate_payload(schema, {})
    with pytest.raises(ValidationFailure):
        validate_payload(schema, {"value": 1})
    with pytest.raises(ValidationFailure):
        validate_payload(schema, {"value": "ok", "extra": True})
