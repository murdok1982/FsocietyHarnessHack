from __future__ import annotations

import inspect

import pytest

from fsociety.simulation import scenario as scenario_module
from fsociety.simulation.scenario import (
    Detection,
    DetectionObjective,
    Scenario,
    SimulationEngine,
    SyntheticEvent,
)


def scenario() -> Scenario:
    events = (
        SyntheticEvent(
            technique_id="T1046",
            tactic="discovery",
            description="Synthetic network service discovery telemetry",
        ),
        SyntheticEvent(
            technique_id="T1566",
            tactic="initial-access",
            description="Synthetic phishing delivery telemetry",
        ),
    )
    objectives = (
        DetectionObjective(
            objective_id="OBJ-1",
            description="Detect discovery",
            technique_ids=("T1046",),
            event_ids=(events[0].event_id,),
        ),
        DetectionObjective(
            objective_id="OBJ-2",
            description="Detect phishing",
            technique_ids=("T1566",),
            event_ids=(events[1].event_id,),
        ),
    )
    return Scenario(
        scenario_id="scenario-1",
        version="1.0.0",
        name="Synthetic detection validation",
        description="Defensive-only fixture",
        events=events,
        objectives=objectives,
        techniques=("T1046", "T1566"),
    )


def test_events_are_always_labelled_simulated() -> None:
    report = SimulationEngine().run(scenario())
    assert all(event.simulated for event in report.events)
    assert report.to_dict()["simulated"] is True
    with pytest.raises(ValueError):
        SyntheticEvent(
            technique_id="T1046",
            tactic="discovery",
            description="bad",
            simulated=False,
        )


def test_detection_evaluation_and_coverage() -> None:
    item = scenario()
    detection = Detection(
        detection_id="det-1",
        event_id=item.events[0].event_id,
        technique_id="T1046",
        source="siem",
    )
    report = SimulationEngine().run(item, [detection])
    results = {objective.objective_id: objective for objective in report.objectives}
    assert results["OBJ-1"].detected is True
    assert results["OBJ-2"].detected is False
    assert report.coverage_ratio == 0.5


def test_missing_expected_event_prevents_objective_success() -> None:
    item = scenario()
    detection = Detection(
        detection_id="det-1",
        event_id="other-event",
        technique_id="T1046",
        source="siem",
    )
    report = SimulationEngine().run(item, [detection])
    assert report.objectives[0].detected is False
    assert report.objectives[0].missing_event_ids == (item.events[0].event_id,)


def test_scenario_requires_semver_and_events() -> None:
    with pytest.raises(ValueError):
        Scenario(
            scenario_id="x",
            version="v1",
            name="bad",
            description="bad",
            events=(),
            objectives=(),
        )


def test_simulation_module_has_no_execution_network_or_offensive_primitives() -> None:
    source = inspect.getsource(scenario_module)
    for token in (
        "subprocess",
        "socket",
        "httpx",
        "requests",
        "os.system",
        "eval(",
        "exec(",
        "payload",
        "malware",
        "exfiltrat",
    ):
        assert token not in source, f"forbidden token in simulation module: {token}"
