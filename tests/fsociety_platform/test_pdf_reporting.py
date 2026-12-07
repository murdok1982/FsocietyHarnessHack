from __future__ import annotations

import shutil
import subprocess

import pytest

from fsociety.reporting.pdf import render_pdf
from fsociety.reporting.renderers import (
    ReportFormat,
    ReportFinding,
    build_report,
    render,
)


def finding(index: int, *, simulated: bool = False) -> ReportFinding:
    return ReportFinding(
        finding_id=f"finding-{index}",
        asset="example.com",
        title=f"Evidence finding {index}",
        description="A verifiable observation with supporting evidence.",
        severity="medium",
        state="simulated" if simulated else "observed",
        confidence=0.7,
        source="pytest",
        evidence_ids=(f"evidence_{index}",),
        simulated=simulated,
    )


def report(findings=None, *, title="Assessment (draft)"):
    return build_report(
        report_id="report-pdf",
        title=title,
        engagement_id="engagement-1",
        tenant_id="tenant-1",
        report_type="technical",
        findings=findings or [finding(1), finding(2, simulated=True)],
        scope=("example.com",),
        authorization_documents=("authz-1",),
        generated_at="2026-01-01T00:00:00+00:00",
    )


def test_pdf_header_escape_and_simulation_label() -> None:
    data = render_pdf(report())
    assert data.startswith(b"%PDF-1.4")
    assert data.rstrip().endswith(b"%%EOF")
    assert b"/Type /Catalog" in data
    assert b"SIMULATED - NOT A REAL FINDING" in data
    assert b"Assessment \\(draft\\)" in data


def test_pdf_pagination() -> None:
    data = render_pdf(report([finding(index) for index in range(1, 80)]))
    assert b"/Count " in data
    # Each finding produces several lines; 79 findings must span pages.
    assert data.count(b"/Type /Page ") > 1


def test_render_dispatch_returns_bytes_for_pdf() -> None:
    data = render(report(), ReportFormat.PDF)
    assert isinstance(data, bytes)
    assert data.startswith(b"%PDF")


@pytest.mark.skipif(shutil.which("pdftotext") is None, reason="pdftotext not installed")
def test_pdf_is_extractable_by_poppler(tmp_path) -> None:
    path = tmp_path / "report.pdf"
    path.write_bytes(render_pdf(report()))
    result = subprocess.run(
        ["pdftotext", str(path), "-"], capture_output=True, text=True, check=True
    )
    assert "Assessment (draft)" in result.stdout
    assert "Evidence finding 1" in result.stdout
    assert "SIMULATED" in result.stdout
