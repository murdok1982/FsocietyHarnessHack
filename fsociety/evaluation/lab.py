"""Deterministic evaluation lab for detection, analysis and agent quality."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Iterable, Protocol

from fsociety.shared.ids import new_id


class EvalError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class EvalCase:
    case_id: str
    input: dict[str, Any]
    expected: Any
    tags: tuple[str, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.case_id.strip():
            raise ValueError("case_id is required")


@dataclass(frozen=True, slots=True)
class EvalResult:
    case_id: str
    passed: bool
    score: float
    output: Any = None
    error: str | None = None
    duration_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "passed": self.passed,
            "score": round(self.score, 6),
            "output": self.output,
            "error": self.error,
            "duration_ms": round(self.duration_ms, 3),
        }


@dataclass(frozen=True, slots=True)
class EvalReport:
    run_id: str
    started_at: str
    finished_at: str
    results: tuple[EvalResult, ...]
    threshold: float

    @property
    def score(self) -> float:
        if not self.results:
            return 0.0
        return sum(result.score for result in self.results) / len(self.results)

    @property
    def pass_rate(self) -> float:
        if not self.results:
            return 0.0
        return sum(1 for result in self.results if result.passed) / len(self.results)

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "score": round(self.score, 6),
            "pass_rate": round(self.pass_rate, 6),
            "threshold": self.threshold,
            "results": [result.to_dict() for result in self.results],
        }


class Scorer(Protocol):
    def score(self, expected: Any, actual: Any) -> float: ...


class ExactScorer:
    def score(self, expected: Any, actual: Any) -> float:
        return 1.0 if expected == actual else 0.0


class ContainsScorer:
    def score(self, expected: Any, actual: Any) -> float:
        if isinstance(expected, str) and isinstance(actual, str):
            return 1.0 if expected.lower() in actual.lower() else 0.0
        return 1.0 if expected in actual else 0.0


@dataclass(frozen=True, slots=True)
class Regression:
    case_id: str
    baseline: float
    current: float
    delta: float
    regressed: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "baseline": self.baseline,
            "current": self.current,
            "delta": self.delta,
            "regressed": self.regressed,
        }


class EvaluationLab:
    def __init__(self, scorer: Scorer | None = None, *, threshold: float = 1.0) -> None:
        if not 0.0 <= threshold <= 1.0:
            raise ValueError("threshold must be between 0 and 1")
        self.scorer = scorer or ExactScorer()
        self.threshold = float(threshold)

    def run(
        self,
        cases: Iterable[EvalCase],
        execute: Callable[[EvalCase], Any],
    ) -> EvalReport:
        cases = tuple(cases)
        if not cases:
            raise EvalError("at least one eval case is required")
        started = datetime.now(timezone.utc).isoformat()
        results: list[EvalResult] = []
        for case in cases:
            start = time.monotonic()
            try:
                output = execute(case)
                score = float(self.scorer.score(case.expected, output))
                if not 0.0 <= score <= 1.0:
                    raise EvalError("scorer returned a value outside 0..1")
                results.append(
                    EvalResult(
                        case_id=case.case_id,
                        passed=score >= self.threshold,
                        score=score,
                        output=output,
                        duration_ms=(time.monotonic() - start) * 1000.0,
                    )
                )
            except Exception as exc:  # noqa: BLE001 - isolate case failure
                results.append(
                    EvalResult(
                        case_id=case.case_id,
                        passed=False,
                        score=0.0,
                        error=f"{type(exc).__name__}: {exc}",
                        duration_ms=(time.monotonic() - start) * 1000.0,
                    )
                )
        return EvalReport(
            run_id=new_id("eval"),
            started_at=started,
            finished_at=datetime.now(timezone.utc).isoformat(),
            results=tuple(results),
            threshold=self.threshold,
        )

    @staticmethod
    def compare(
        baseline: EvalReport, current: EvalReport, *, tolerance: float = 0.05
    ) -> list[Regression]:
        baseline_map = {result.case_id: result.score for result in baseline.results}
        current_map = {result.case_id: result.score for result in current.results}
        regressions: list[Regression] = []
        for case_id in sorted(set(baseline_map) | set(current_map)):
            before = baseline_map.get(case_id, 0.0)
            after = current_map.get(case_id, 0.0)
            delta = after - before
            regressions.append(
                Regression(
                    case_id=case_id,
                    baseline=before,
                    current=after,
                    delta=delta,
                    regressed=delta < -abs(tolerance),
                )
            )
        return regressions


__all__ = [
    "ContainsScorer",
    "EvalCase",
    "EvalError",
    "EvalReport",
    "EvalResult",
    "EvaluationLab",
    "ExactScorer",
    "Regression",
    "Scorer",
]
