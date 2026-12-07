from __future__ import annotations

from fsociety.evaluation.lab import (
    EvalCase,
    EvaluationLab,
    ExactScorer,
)


def cases() -> list[EvalCase]:
    return [
        EvalCase("case-1", {"value": 1}, 2),
        EvalCase("case-2", {"value": 2}, 4),
    ]


def test_exact_evaluation_and_report() -> None:
    report = EvaluationLab().run(cases(), lambda case: case.input["value"] * 2)
    assert report.score == 1.0
    assert report.pass_rate == 1.0
    assert [result.passed for result in report.results] == [True, True]


def test_case_failure_is_isolated() -> None:
    def execute(case):
        if case.case_id == "case-2":
            raise RuntimeError("boom")
        return case.input["value"] * 2

    report = EvaluationLab().run(cases(), execute)
    assert report.results[0].passed is True
    assert report.results[1].passed is False
    assert "boom" in report.results[1].error


def test_regression_detection() -> None:
    baseline = EvaluationLab().run(cases(), lambda case: case.input["value"] * 2)
    current = EvaluationLab().run(
        cases(), lambda case: case.input["value"] if case.case_id == "case-2" else 2
    )
    regressions = EvaluationLab.compare(baseline, current)
    assert any(item.regressed for item in regressions)
    assert next(item for item in regressions if item.case_id == "case-2").delta == -1.0


def test_empty_cases_rejected() -> None:
    import pytest

    with pytest.raises(Exception):
        EvaluationLab().run([], lambda case: None)
