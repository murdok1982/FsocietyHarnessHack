"""Findings, confidence and lifecycle state.

The platform distinguishes observed facts from validated conclusions.
A finding may only enter ``VALIDATED`` when it references at least one
evidence identifier.  ``SIMULATED`` findings are always labelled as
simulation and can never be promoted to ``VALIDATED``.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Iterable

from fsociety.shared.ids import new_id


class FindingState(str, Enum):
    OBSERVED = "observed"
    INFERRED = "inferred"
    VALIDATED = "validated"
    SIMULATED = "simulated"
    NOT_TESTED = "not_tested"
    INCONCLUSIVE = "inconclusive"
    BLOCKED = "blocked"


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


_SEVERITY_RANK = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}

_ALLOWED_TRANSITIONS: dict[FindingState, frozenset[FindingState]] = {
    FindingState.NOT_TESTED: frozenset(
        {
            FindingState.OBSERVED,
            FindingState.INFERRED,
            FindingState.INCONCLUSIVE,
            FindingState.BLOCKED,
        }
    ),
    FindingState.OBSERVED: frozenset(
        {
            FindingState.INFERRED,
            FindingState.VALIDATED,
            FindingState.INCONCLUSIVE,
            FindingState.BLOCKED,
        }
    ),
    FindingState.INFERRED: frozenset(
        {
            FindingState.VALIDATED,
            FindingState.INCONCLUSIVE,
            FindingState.BLOCKED,
        }
    ),
    FindingState.VALIDATED: frozenset(),
    FindingState.SIMULATED: frozenset(),
    FindingState.INCONCLUSIVE: frozenset(
        {FindingState.OBSERVED, FindingState.INFERRED, FindingState.BLOCKED}
    ),
    FindingState.BLOCKED: frozenset(),
}


class FindingError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class Finding:
    finding_id: str
    engagement_id: str
    asset: str
    title: str
    description: str
    severity: Severity
    state: FindingState
    confidence: float
    source: str
    evidence_ids: tuple[str, ...] = ()
    impact: str = ""
    remediation: str = ""
    references: tuple[str, ...] = ()
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    updated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.finding_id:
            raise FindingError("finding_id is required")
        if not self.engagement_id:
            raise FindingError("engagement_id is required")
        if not self.asset.strip():
            raise FindingError("asset is required")
        if not self.title.strip():
            raise FindingError("title is required")
        if not 0.0 <= self.confidence <= 1.0:
            raise FindingError("confidence must be between 0 and 1")
        if self.state is FindingState.VALIDATED and not self.evidence_ids:
            raise FindingError("validated findings require at least one evidence id")
        if self.state is FindingState.SIMULATED and not self.metadata.get("simulated"):
            raise FindingError("simulated findings must set metadata['simulated']=True")

    @classmethod
    def create(
        cls,
        *,
        engagement_id: str,
        asset: str,
        title: str,
        description: str,
        severity: Severity | str,
        state: FindingState | str,
        confidence: float,
        source: str,
        evidence_ids: Iterable[str] = (),
        impact: str = "",
        remediation: str = "",
        references: Iterable[str] = (),
        metadata: dict[str, Any] | None = None,
        finding_id: str | None = None,
    ) -> "Finding":
        return cls(
            finding_id=finding_id or new_id("finding"),
            engagement_id=engagement_id,
            asset=asset.strip(),
            title=title.strip(),
            description=description.strip(),
            severity=Severity(severity),
            state=FindingState(state),
            confidence=float(confidence),
            source=source.strip(),
            evidence_ids=tuple(evidence_ids),
            impact=impact.strip(),
            remediation=remediation.strip(),
            references=tuple(references),
            metadata=dict(metadata or {}),
        )

    @property
    def is_confirmed(self) -> bool:
        return self.state is FindingState.VALIDATED

    def transition(
        self,
        new_state: FindingState | str,
        *,
        evidence_ids: Iterable[str] | None = None,
        reason: str | None = None,
    ) -> "Finding":
        target = FindingState(new_state)
        if target is self.state:
            return self
        if target not in _ALLOWED_TRANSITIONS[self.state]:
            raise FindingError(
                f"illegal finding transition {self.state.value} -> {target.value}"
            )
        if target is FindingState.SIMULATED:
            raise FindingError("a finding cannot be reclassified as simulated after creation")
        merged_evidence = tuple(dict.fromkeys((*self.evidence_ids, *(evidence_ids or ()))))
        if target is FindingState.VALIDATED and not merged_evidence:
            raise FindingError("validated findings require at least one evidence id")
        metadata = dict(self.metadata)
        if reason:
            metadata.setdefault("transitions", []).append(
                {"to": target.value, "reason": reason, "at": _now()}
            )
        return replace(
            self,
            state=target,
            evidence_ids=merged_evidence,
            metadata=metadata,
            updated_at=_now(),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "engagement_id": self.engagement_id,
            "asset": self.asset,
            "title": self.title,
            "description": self.description,
            "severity": self.severity.value,
            "state": self.state.value,
            "confidence": self.confidence,
            "source": self.source,
            "evidence_ids": list(self.evidence_ids),
            "impact": self.impact,
            "remediation": self.remediation,
            "references": list(self.references),
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "metadata": self.metadata,
        }


@dataclass(slots=True)
class FindingCollection:
    """In-memory collection with deterministic ordering and guards."""

    _findings: dict[str, Finding] = field(default_factory=dict)

    def add(self, finding: Finding) -> None:
        if finding.finding_id in self._findings:
            raise FindingError(f"duplicate finding id: {finding.finding_id}")
        self._findings[finding.finding_id] = finding

    def get(self, finding_id: str) -> Finding:
        try:
            return self._findings[finding_id]
        except KeyError as exc:
            raise KeyError(f"unknown finding: {finding_id}") from exc

    def replace(self, finding: Finding) -> None:
        if finding.finding_id not in self._findings:
            raise KeyError(f"unknown finding: {finding.finding_id}")
        self._findings[finding.finding_id] = finding

    def ordered(self) -> list[Finding]:
        return sorted(
            self._findings.values(),
            key=lambda item: (
                _SEVERITY_RANK[item.severity],
                -item.confidence,
                item.finding_id,
            ),
        )

    def by_state(self, state: FindingState) -> list[Finding]:
        return [finding for finding in self.ordered() if finding.state is state]

    def validated(self) -> list[Finding]:
        return self.by_state(FindingState.VALIDATED)

    def simulated(self) -> list[Finding]:
        return self.by_state(FindingState.SIMULATED)

    def __len__(self) -> int:
        return len(self._findings)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()
