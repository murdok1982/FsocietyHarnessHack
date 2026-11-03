from __future__ import annotations

from redteam.agents.reporting_agent.skills.report_generator import report_generator


def test_report_orders_by_severity_and_counts_findings() -> None:
    findings = [
        {"severity": "low", "title": "A", "description": "da"},
        {"severity": "critical", "title": "B", "description": "db"},
        {"severity": "medium", "title": "C", "description": "dc"},
    ]
    result = report_generator(engagement="demo", findings=findings)
    assert result["finding_count"] == 3
    # El crítico debe aparecer antes que el medium y el low en el markdown
    md = result["markdown"]
    assert md.index("[CRITICAL] B") < md.index("[MEDIUM] C") < md.index("[LOW] A")
