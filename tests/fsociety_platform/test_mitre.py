from __future__ import annotations

import pytest

from fsociety.intelligence.mitre.catalog import CoverageAnalyzer, MitreCatalog

CATALOG = {
    "version": "15.1-test",
    "tactics": [
        {"id": "TA0001", "name": "Initial Access", "shortname": "initial-access"},
        {"id": "TA0002", "name": "Execution", "shortname": "execution"},
        {"id": "TA0007", "name": "Discovery", "shortname": "discovery"},
    ],
    "techniques": [
        {
            "id": "T1566",
            "name": "Phishing",
            "tactics": ["initial-access"],
            "platforms": ["linux", "windows"],
        },
        {
            "id": "T1059",
            "name": "Command and Scripting Interpreter",
            "tactics": ["execution"],
        },
        {
            "id": "T1046",
            "name": "Network Service Discovery",
            "tactics": ["discovery"],
        },
    ],
}


def test_catalog_parsing_and_fingerprint() -> None:
    catalog = MitreCatalog.from_dict(CATALOG)
    assert catalog.version == "15.1-test"
    assert catalog.technique("T1566").name == "Phishing"
    assert catalog.by_tactic("execution")[0].technique_id == "T1059"
    assert len(catalog.fingerprint()) == 64


def test_unknown_tactic_is_rejected() -> None:
    data = dict(CATALOG)
    data["techniques"] = [
        {"id": "T9999", "name": "Bad", "tactics": ["does-not-exist"]}
    ]
    with pytest.raises(ValueError):
        MitreCatalog.from_dict(data)


def test_coverage_reports_covered_missing_and_unknown() -> None:
    catalog = MitreCatalog.from_dict(CATALOG)
    report = CoverageAnalyzer(catalog).analyze(
        ["T1566", "T9999", "T1566"]
    )
    assert report.covered == ("T1566",)
    assert report.unknown == ("T9999",)
    assert set(report.missing) == {"T1059", "T1046"}
    assert report.tactic_coverage["initial-access"] == 1.0
    assert report.tactic_coverage["execution"] == 0.0
    assert 0.0 < report.coverage_ratio < 1.0
