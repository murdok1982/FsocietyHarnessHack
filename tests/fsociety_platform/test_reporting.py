from __future__ import annotations

import json

import pytest

from fsociety.domain.findings import FindingState
from fsociety.reporting.renderers import (
    ReportError,
    ReportFinding,
    ReportFormat,
    build_report,
    render,
    render_csv,
    render_html,
    render_json,
    render_markdown,
)


def finding(**overrides) -> ReportFinding:
    values = dict(
        finding_id="finding-1",
        asset="example.com",
        title="Exposed service",
        description="A service is exposed.",
        severity="high",
        state="observed",
        confidence=0.8,
        source="nmap",
        evidence_ids=("evidence-1",),
        impact="Increased attack surface.",
        remediation="Restrict access.",
    )
    values.update(overrides)
    return ReportFinding(**values)


def report(findings=None, *, generated_at="2026-01-01T00:00:00+00:00"):
    return build_report(
        report_id="report-1",
        title="Assessment report",
        engagement_id="engagement-1",
        tenant_id="tenant-1",
        report_type="technical",
        findings=findings if findings is not None else [finding()],
        scope=("example.com",),
        authorization_documents=("authz-1",),
        generated_at=generated_at,
    )


def test_markdown_includes_evidence_state_and_simulation_warning() -> None:
    simulated = finding(
        finding_id="finding-2",
        title="<script>alert(1)</script>",
        state="simulated",
        simulated=True,
        severity="info",
    )
    text = render_markdown(report([finding(), simulated]))
    assert "evidence-1" in text
    assert "SIMULATED, NOT A REAL FINDING" in text
    assert "Inferred findings are hypotheses" in text
    assert text.index("Exposed service") < text.index("<script>alert(1)</script>")


def test_html_escapes_untrusted_content() -> None:
    text = render_html(
        report([finding(title="<img src=x onerror=alert(1)>", description="<b>bad</b>")])
    )
    assert "<img src=x" not in text
    assert "&lt;img src=x" in text
    assert "&lt;b&gt;bad&lt;/b&gt;" in text


def test_json_is_deterministic() -> None:
    first = render_json(report(generated_at="2026-01-01T00:00:00+00:00"))
    second = render_json(report(generated_at="2026-01-01T00:00:00+00:00"))
    assert first == second
    payload = json.loads(first)
    assert payload["summary"]["finding_count"] == 1
    assert payload["findings"][0]["evidence_ids"] == ["evidence-1"]


def test_csv_rendering() -> None:
    text = render_csv(report())
    assert text.startswith("finding_id,severity,state")
    assert "Exposed service" in text
    assert ";".join(("evidence-1",)) in text


def test_validated_requires_evidence() -> None:
    with pytest.raises(ReportError):
        finding(state=FindingState.VALIDATED.value, evidence_ids=())


def test_simulated_must_be_labelled() -> None:
    with pytest.raises(ReportError):
        finding(state=FindingState.SIMULATED.value, simulated=False)


def test_duplicate_findings_rejected() -> None:
    with pytest.raises(ReportError):
        report([finding(), finding()])


def test_render_dispatch_and_unknown_format() -> None:
    assert render(report(), ReportFormat.JSON) == render_json(report())
    assert isinstance(render(report(), "pdf"), bytes)
    with pytest.raises(ValueError):
        render(report(), "docx")
