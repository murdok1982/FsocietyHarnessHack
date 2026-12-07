"""Agent runtime with authorization, budgets, timeouts and health tracking."""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from typing import Any

from fsociety.agents.contracts import (
    AgentManifest,
    AgentRequest,
    AgentResponse,
    AgentStatus,
    ExecutionBudget,
    validate_payload,
)
from fsociety.agents.registry import AgentRegistry
from fsociety.security.authorization.audit import AuditLog, InMemoryAuditLog
from fsociety.security.authorization.engine import AuthorizationPolicyEngine
from fsociety.security.authorization.models import AuthorizationContext, Operation
from fsociety.shared.errors import AuthorizationDenied, FsocietyError, ValidationFailure
from fsociety.shared.ids import new_id

logger = logging.getLogger("fsociety.agents")


class BudgetExceeded(FsocietyError):
    code = "budget_exceeded"


@dataclass(slots=True)
class _MissionBudget:
    max_seconds: float
    max_tokens: int
    seconds_used: float = 0.0
    tokens_used: int = 0
    semaphore: asyncio.Semaphore = field(default_factory=lambda: asyncio.Semaphore(1))


class BudgetLease:
    def __init__(
        self,
        manager: "BudgetManager",
        mission_id: str,
        *,
        reserved_seconds: float,
        max_tokens: int,
    ) -> None:
        self.manager = manager
        self.mission_id = mission_id
        self.reserved_seconds = reserved_seconds
        self.max_tokens = max_tokens
        self.started = time.monotonic()
        self.tokens_used = 0
        self._released = False

    def record_tokens(self, tokens: int) -> None:
        self.tokens_used = max(self.tokens_used, int(tokens))

    async def __aenter__(self) -> "BudgetLease":
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        self.release()

    def release(self) -> None:
        if self._released:
            return
        self._released = True
        self.manager._finish(
            self.mission_id,
            reserved_seconds=self.reserved_seconds,
            actual_seconds=time.monotonic() - self.started,
            tokens=self.tokens_used,
        )


class BudgetManager:
    """Per-mission execution and token budgets with bounded concurrency."""

    def __init__(
        self,
        *,
        default_seconds: float = 300.0,
        default_tokens: int = 200_000,
        max_concurrency: int = 2,
    ) -> None:
        self.default_seconds = float(default_seconds)
        self.default_tokens = int(default_tokens)
        self.max_concurrency = int(max_concurrency)
        self._missions: dict[str, _MissionBudget] = {}
        self._lock = asyncio.Lock()

    async def _state(self, mission_id: str) -> _MissionBudget:
        async with self._lock:
            state = self._missions.get(mission_id)
            if state is None:
                state = _MissionBudget(
                    max_seconds=self.default_seconds,
                    max_tokens=self.default_tokens,
                    semaphore=asyncio.Semaphore(self.max_concurrency),
                )
                self._missions[mission_id] = state
            return state

    async def lease(
        self,
        mission_id: str,
        *,
        seconds: float,
        max_tokens: int | None = None,
    ) -> BudgetLease:
        state = await self._state(mission_id)
        await state.semaphore.acquire()
        async with self._lock:
            if state.seconds_used + float(seconds) > state.max_seconds:
                state.semaphore.release()
                raise BudgetExceeded(
                    f"mission {mission_id!r} would exceed its execution budget"
                )
            state.seconds_used += float(seconds)
        return BudgetLease(
            self,
            mission_id,
            reserved_seconds=float(seconds),
            max_tokens=int(max_tokens if max_tokens is not None else state.max_tokens),
        )

    def _finish(
        self,
        mission_id: str,
        *,
        reserved_seconds: float,
        actual_seconds: float,
        tokens: int,
    ) -> None:
        state = self._missions.get(mission_id)
        if state is None:
            return
        state.seconds_used = max(0.0, state.seconds_used - reserved_seconds + actual_seconds)
        state.tokens_used += max(0, int(tokens))
        state.semaphore.release()

    def snapshot(self) -> dict[str, Any]:
        return {
            mission_id: {
                "seconds_used": round(state.seconds_used, 3),
                "seconds_limit": state.max_seconds,
                "tokens_used": state.tokens_used,
                "tokens_limit": state.max_tokens,
            }
            for mission_id, state in self._missions.items()
        }


@dataclass(slots=True)
class HealthState:
    status: str = "unknown"
    consecutive_failures: int = 0
    calls: int = 0
    last_success: str | None = None
    last_failure: str | None = None
    last_error: str | None = None
    last_latency_ms: float = 0.0


class HealthMonitor:
    def __init__(self) -> None:
        self._states: dict[str, HealthState] = {}
        self._lock = asyncio.Lock()

    async def record(
        self,
        agent_key: str,
        *,
        ok: bool,
        latency_ms: float,
        error: str | None = None,
    ) -> None:
        async with self._lock:
            state = self._states.setdefault(agent_key, HealthState())
            state.calls += 1
            state.last_latency_ms = round(latency_ms, 2)
            now = datetime.now(timezone.utc).isoformat()
            if ok:
                state.status = "healthy"
                state.consecutive_failures = 0
                state.last_success = now
                state.last_error = None
            else:
                state.status = "degraded" if state.consecutive_failures < 2 else "unhealthy"
                state.consecutive_failures += 1
                state.last_failure = now
                state.last_error = error

    def snapshot(self) -> dict[str, dict[str, Any]]:
        return {
            key: {
                "status": state.status,
                "consecutive_failures": state.consecutive_failures,
                "calls": state.calls,
                "last_success": state.last_success,
                "last_failure": state.last_failure,
                "last_error": state.last_error,
                "last_latency_ms": state.last_latency_ms,
            }
            for key, state in self._states.items()
        }


class AgentRuntime:
    def __init__(
        self,
        registry: AgentRegistry,
        authorization: AuthorizationPolicyEngine,
        *,
        budgets: BudgetManager | None = None,
        health: HealthMonitor | None = None,
        audit_log: AuditLog | None = None,
    ) -> None:
        self.registry = registry
        self.authorization = authorization
        self.budgets = budgets or BudgetManager()
        self.health = health or HealthMonitor()
        self.audit_log = audit_log or authorization.audit_log or InMemoryAuditLog()

    async def execute(
        self,
        *,
        agent_id: str,
        capability: str,
        payload: dict[str, Any] | None,
        context: AuthorizationContext,
        version: str | None = None,
        budget: ExecutionBudget | None = None,
    ) -> AgentResponse:
        registered = self.registry.resolve(agent_id, capability, version=version)
        manifest = registered.manifest
        capability_spec = manifest.capability(capability)
        validate_payload(capability_spec.input_schema, payload or {})

        auth_context = replace(
            context,
            request_id=new_id("req"),
            operation=Operation.AGENT_EXECUTE,
            target=agent_id,
            agent_id=agent_id,
            metadata={
                **dict(context.metadata),
                "required_permissions": list(manifest.required_permissions),
                "capability": capability,
            },
        )
        decision = self.authorization.authorize(auth_context)
        if not decision.allowed:
            raise AuthorizationDenied(decision.explanation, decision=decision)

        request = AgentRequest(
            mission_id=auth_context.mission_id or new_id("mission"),
            engagement_id=auth_context.engagement_id,
            capability=capability,
            input=payload or {},
            budget=budget,
        )
        effective_budget = budget or manifest.budget
        try:
            lease = await self.budgets.lease(
                request.mission_id,
                seconds=min(effective_budget.max_seconds, manifest.timeout_seconds),
                max_tokens=effective_budget.max_tokens,
            )
        except BudgetExceeded as exc:
            self.audit_log.append(
                "agent_execution",
                {
                    "request_id": request.request_id,
                    "agent_id": agent_id,
                    "agent_version": manifest.version,
                    "capability": capability,
                    "status": "budget_exceeded",
                    "error": str(exc),
                },
            )
            raise

        started = datetime.now(timezone.utc)
        start_monotonic = time.monotonic()
        try:
            agent = registered.factory(manifest)
            if getattr(agent, "manifest", None) != manifest:
                raise ValidationFailure("agent factory returned an object with a different manifest")
            output = await asyncio.wait_for(
                agent.execute(request, context),
                timeout=min(effective_budget.max_seconds, manifest.timeout_seconds),
            )
            if not isinstance(output, AgentResponse):
                raise ValidationFailure("agent must return an AgentResponse")
            if (
                output.agent_id != manifest.agent_id
                or output.agent_version != manifest.version
                or output.request_id != request.request_id
            ):
                raise ValidationFailure("agent response identity does not match its manifest")
            validate_payload(capability_spec.output_schema, output.output, path="output")
            response = output
            ok = response.status is AgentStatus.OK
        except TimeoutError:
            response = self._response(
                request, manifest, started, AgentStatus.TIMEOUT, "agent execution timed out"
            )
            ok = False
        except AuthorizationDenied:
            raise
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - isolated agent failure
            logger.exception(
                "agent execution failed",
                extra={
                    "context": {
                        "agent_id": agent_id,
                        "capability": capability,
                        "request_id": request.request_id,
                    }
                },
            )
            response = self._response(
                request,
                manifest,
                started,
                AgentStatus.ERROR,
                f"{type(exc).__name__}: {exc}",
            )
            ok = False
        finally:
            latency_ms = (time.monotonic() - start_monotonic) * 1000.0
            if "response" in locals():
                lease.record_tokens(int(response.metadata.get("tokens_used", 0)))
            lease.release()

        await self.health.record(
            f"{manifest.agent_id}@{manifest.version}",
            ok=ok,
            latency_ms=latency_ms,
            error=response.error,
        )
        self.audit_log.append(
            "agent_execution",
            {
                "request_id": request.request_id,
                "agent_id": manifest.agent_id,
                "agent_version": manifest.version,
                "capability": capability,
                "status": response.status.value,
                "duration_ms": round(latency_ms, 2),
                "error": response.error,
                "document_id": decision.document_id,
            },
        )
        return response

    @staticmethod
    def _response(
        request: AgentRequest,
        manifest: AgentManifest,
        started: datetime,
        status: AgentStatus,
        error: str | None,
    ) -> AgentResponse:
        return AgentResponse(
            request_id=request.request_id,
            agent_id=manifest.agent_id,
            agent_version=manifest.version,
            status=status,
            output={},
            error=error,
            started_at=started,
            finished_at=datetime.now(timezone.utc),
        )
