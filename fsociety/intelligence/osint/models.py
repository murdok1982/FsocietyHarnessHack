"""OSINT observations, source metadata and collection results."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Mapping, Protocol, runtime_checkable

from fsociety.shared.ids import new_id


class SourceQuality(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    UNKNOWN = "unknown"


class AdapterStatus(str, Enum):
    AVAILABLE = "available"
    UNCONFIGURED = "unconfigured"
    DEGRADED = "degraded"
    UNAVAILABLE = "unavailable"


@dataclass(frozen=True, slots=True)
class SourceInfo:
    name: str
    description: str
    quality: SourceQuality = SourceQuality.UNKNOWN
    status: AdapterStatus = AdapterStatus.AVAILABLE
    rate_limit: str = ""
    configuration: tuple[str, ...] = ()
    url: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "quality": self.quality.value,
            "status": self.status.value,
            "rate_limit": self.rate_limit,
            "configuration": list(self.configuration),
            "url": self.url,
        }


@dataclass(frozen=True, slots=True)
class Observation:
    kind: str
    value: str
    source: str
    quality: SourceQuality
    confidence: float
    collected_at: str
    observed_at: str | None = None
    evidence_id: str | None = None
    metadata: Mapping[str, Any] = field(default_factory=dict)
    observation_id: str = field(default_factory=lambda: new_id("obs"))

    def __post_init__(self) -> None:
        if not self.kind.strip() or not self.value.strip() or not self.source.strip():
            raise ValueError("observation kind, value and source are required")
        if not 0.0 <= float(self.confidence) <= 1.0:
            raise ValueError("observation confidence must be between 0 and 1")

    def to_dict(self) -> dict[str, Any]:
        return {
            "observation_id": self.observation_id,
            "kind": self.kind,
            "value": self.value,
            "source": self.source,
            "quality": self.quality.value,
            "confidence": float(self.confidence),
            "collected_at": self.collected_at,
            "observed_at": self.observed_at,
            "evidence_id": self.evidence_id,
            "metadata": dict(self.metadata),
        }


@dataclass(frozen=True, slots=True)
class AdapterResult:
    source: SourceInfo
    observations: tuple[Observation, ...] = ()
    errors: tuple[str, ...] = ()
    raw_content: bytes | None = None
    collected_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    @property
    def available(self) -> bool:
        return self.source.status is AdapterStatus.AVAILABLE


@dataclass(frozen=True, slots=True)
class CollectionReport:
    target: str
    engagement_id: str
    started_at: str
    finished_at: str
    results: tuple[AdapterResult, ...]
    observations: tuple[Observation, ...]
    errors: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "engagement_id": self.engagement_id,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "results": [
                {
                    "source": result.source.to_dict(),
                    "observations": [item.to_dict() for item in result.observations],
                    "errors": list(result.errors),
                    "collected_at": result.collected_at,
                }
                for result in self.results
            ],
            "observations": [item.to_dict() for item in self.observations],
            "errors": list(self.errors),
        }


@runtime_checkable
class OsintAdapter(Protocol):
    source: SourceInfo

    async def collect(self, target: str, context: Any) -> AdapterResult: ...
