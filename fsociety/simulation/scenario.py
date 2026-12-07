"""Defensive adversary simulation with synthetic, always-labelled telemetry.

This module has no offensive capability.  It generates synthetic events for
detection validation, evaluates supplied detections and reports coverage.  Any
attempt to mark an event as non-synthetic is rejected.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable

from fsociety.shared.ids import new_id

_VERSION_RE = re.compile(r"^\d+\.\d+\.\d+$")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass(frozen=True, slots=True)
class SyntheticEvent:
    technique_id: str
    tactic: str
    description: str
    event_id: str = field(default_factory=lambda: new_id("simevt"))
    timestamp: str = field(default_factory=_now)
    simulated: bool = True
    outcome: str = "simulated"
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.simulated is not True:
            raise ValueError("synthetic events must be explicitly simulated")
        if not self.technique_id.startswith("T"):
            raise ValueError("technique_id must be an ATT&CK id")
        if not self.description.strip():
            raise ValueError("event description is required")

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp,
            "technique_id": self.technique_id,
            "tactic": self.tactic,
            "description": self.description,
            "simulated": True,
            "outcome": self.outcome,
            "metadata": dict(self.metadata),
        }


@dataclass(frozen=True, slots=True)
class DetectionObjective:
    objective_id: str
    description: str
    technique_ids: tuple[str, ...]
    event_ids: tuple[str, ...] = ()
    minimum_detections: int = 1
    source: str = "siem"

    def __post_init__(self) -> None:
        if not self.objective_id.strip() or not self.description.strip():
            raise ValueError("objective id and description are required")
        if self.minimum_detections < 1:
            raise ValueError("minimum_detections must be >= 1")


@dataclass(frozen=True, slots=True)
class Scenario:
    scenario_id: str
    version: str
    name: str
    description: str
    events: tuple[SyntheticEvent, ...]
    objectives: tuple[DetectionObjective, ...]
    techniques: tuple[str, ...] = ()
    controls: tuple[str, ...] = ()
    approval_required: bool = True

    def __post_init__(self) -> None:
        if not _VERSION_RE.fullmatch(self.version):
            raise ValueError("scenario version must be semver")
        if not self.events:
            raise ValueError("scenario requires at least one synthetic event")
        if not self.objectives:
            raise ValueError("scenario requires at least one detection objective")
        if any(not event.simulated for event in self.events):
            raise ValueError("scenario cannot contain non-simulated events")


@dataclass(frozen=True, slots=True)
class Detection:
    detection_id: str
    event_id: str
    technique_id: str
    source: str
    matched: bool = True


@dataclass(frozen=True, slots=True)
class ObjectiveResult:
    objective_id: str
    detected: bool
    detections: int
    required: int
    missing_event_ids: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "objective_id": self.objective_id,
            "detected": self.detected,
            "detections": self.detections,
            "required": self.required,
            "missing_event_ids": list(self.missing_event_ids),
        }


@dataclass(frozen=True, slots=True)
class SimulationReport:
    scenario_id: str
    scenario_version: str
    generated_at: str
    events: tuple[SyntheticEvent, ...]
    objectives: tuple[ObjectiveResult, ...]

    @property
    def coverage_ratio(self) -> float:
        if not self.objectives:
            return 0.0
        return sum(1 for item in self.objectives if item.detected) / len(self.objectives)

    def to_dict(self) -> dict[str, Any]:
        return {
            "scenario_id": self.scenario_id,
            "scenario_version": self.scenario_version,
            "generated_at": self.generated_at,
            "simulated": True,
            "events": [event.to_dict() for event in self.events],
            "objectives": [objective.to_dict() for objective in self.objectives],
            "coverage_ratio": self.coverage_ratio,
        }


class SimulationEngine:
    def run(
        self, scenario: Scenario, detections: Iterable[Detection] = ()
    ) -> SimulationReport:
        detections = tuple(detections)
        results: list[ObjectiveResult] = []
        for objective in scenario.objectives:
            matched = [
                detection
                for detection in detections
                if detection.matched
                and detection.technique_id in objective.technique_ids
                and (
                    not objective.event_ids
                    or detection.event_id in objective.event_ids
                )
            ]
            expected_events = set(objective.event_ids)
            detected_events = {detection.event_id for detection in matched}
            missing = tuple(sorted(expected_events - detected_events))
            results.append(
                ObjectiveResult(
                    objective_id=objective.objective_id,
                    detected=len(matched) >= objective.minimum_detections and not missing,
                    detections=len(matched),
                    required=objective.minimum_detections,
                    missing_event_ids=missing,
                )
            )
        return SimulationReport(
            scenario_id=scenario.scenario_id,
            scenario_version=scenario.version,
            generated_at=_now(),
            events=scenario.events,
            objectives=tuple(results),
        )
