"""Versioned agent contracts built on Pydantic v2."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Mapping, Protocol

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from fsociety.security.authorization.models import Operation
from fsociety.shared.errors import ValidationFailure
from fsociety.shared.ids import new_id


class ContractModel(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class AgentStatus(str, Enum):
    OK = "ok"
    ERROR = "error"
    BLOCKED = "blocked"
    TIMEOUT = "timeout"
    CANCELLED = "cancelled"


class ExecutionBudget(ContractModel):
    max_seconds: float = Field(default=30.0, gt=0, le=3600)
    max_tokens: int = Field(default=0, ge=0, le=10_000_000)
    max_concurrency: int = Field(default=1, ge=1, le=64)


class Capability(ContractModel):
    name: str = Field(pattern=r"^[a-z][a-z0-9_.-]{1,63}$")
    version: str = Field(default="1.0.0", pattern=r"^\d+\.\d+\.\d+$")
    description: str = Field(min_length=3, max_length=500)
    input_schema: dict[str, Any] = Field(default_factory=dict)
    output_schema: dict[str, Any] = Field(default_factory=dict)
    required_operations: tuple[Operation, ...] = ()
    read_only: bool = False


class AgentManifest(ContractModel):
    agent_id: str = Field(pattern=r"^[a-z][a-z0-9_.-]{1,63}$")
    version: str = Field(pattern=r"^\d+\.\d+\.\d+$")
    name: str = Field(min_length=2, max_length=120)
    description: str = Field(min_length=3, max_length=1000)
    capabilities: tuple[Capability, ...] = Field(min_length=1)
    required_permissions: tuple[str, ...] = ()
    budget: ExecutionBudget = Field(default_factory=ExecutionBudget)
    timeout_seconds: float = Field(default=60.0, gt=0, le=3600)

    @field_validator("capabilities")
    @classmethod
    def _unique_capabilities(cls, value: tuple[Capability, ...]) -> tuple[Capability, ...]:
        names = [capability.name for capability in value]
        if len(names) != len(set(names)):
            raise ValueError("capability names must be unique within an agent manifest")
        for capability in value:
            if capability.required_operations:
                for operation in capability.required_operations:
                    if operation is Operation.ADMIN:
                        raise ValueError("agents cannot require the ADMIN operation")
        return value

    @model_validator(mode="after")
    def _timeout_within_budget(self) -> "AgentManifest":
        if self.timeout_seconds > self.budget.max_seconds:
            raise ValueError("timeout_seconds cannot exceed budget.max_seconds")
        return self

    def capability(self, name: str) -> Capability:
        for capability in self.capabilities:
            if capability.name == name:
                return capability
        raise ValidationFailure(f"agent {self.agent_id!r} has no capability {name!r}")


class AgentRequest(ContractModel):
    request_id: str = Field(default_factory=lambda: new_id("areq"))
    mission_id: str = Field(min_length=1, max_length=128)
    engagement_id: str = Field(min_length=1, max_length=128)
    capability: str = Field(min_length=1, max_length=64)
    input: dict[str, Any] = Field(default_factory=dict)
    budget: ExecutionBudget | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class AgentResponse(ContractModel):
    request_id: str
    agent_id: str
    agent_version: str
    status: AgentStatus
    output: dict[str, Any] = Field(default_factory=dict)
    error: str | None = None
    started_at: datetime
    finished_at: datetime
    metadata: dict[str, Any] = Field(default_factory=dict)

    @property
    def duration_ms(self) -> float:
        return (self.finished_at - self.started_at).total_seconds() * 1000.0


class AgentProtocol(Protocol):
    manifest: AgentManifest

    async def execute(self, request: AgentRequest, context: Any) -> AgentResponse: ...


def validate_payload(schema: Mapping[str, Any], value: Any, *, path: str = "input") -> None:
    """Minimal JSON-Schema subset validator for agent contracts.

    Supported keywords: ``type``, ``required``, ``properties``, ``items``,
    ``enum`` and ``additionalProperties``.  Unsupported keywords are ignored
    rather than silently granting extra trust.
    """

    if not schema:
        return
    expected = schema.get("type")
    if expected:
        if isinstance(expected, list):
            if not any(_matches_type(kind, value) for kind in expected):
                raise ValidationFailure(f"{path} does not match any allowed type")
        elif not _matches_type(str(expected), value):
            raise ValidationFailure(f"{path} must be of type {expected}")
    if "enum" in schema and value not in schema["enum"]:
        raise ValidationFailure(f"{path} must be one of {schema['enum']!r}")
    if isinstance(value, dict):
        required = schema.get("required", ())
        missing = [key for key in required if key not in value]
        if missing:
            raise ValidationFailure(f"{path} is missing required keys: {missing}")
        properties = schema.get("properties", {})
        if properties:
            for key, item in value.items():
                if key in properties:
                    validate_payload(properties[key], item, path=f"{path}.{key}")
                elif schema.get("additionalProperties") is False:
                    raise ValidationFailure(f"{path} contains unexpected key {key!r}")
    if isinstance(value, list) and isinstance(schema.get("items"), Mapping):
        for index, item in enumerate(value):
            validate_payload(schema["items"], item, path=f"{path}[{index}]")


def _matches_type(kind: str, value: Any) -> bool:
    if kind == "object":
        return isinstance(value, dict)
    if kind == "array":
        return isinstance(value, list)
    if kind == "string":
        return isinstance(value, str)
    if kind == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if kind == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if kind == "boolean":
        return isinstance(value, bool)
    if kind == "null":
        return value is None
    return True


def utc_now() -> datetime:
    return datetime.now(timezone.utc)
