"""Deterministic, evidence-backed report rendering.

Renderers never invent findings.  Every row carries severity, confidence,
validation state and evidence identifiers, and simulated findings are
explicitly labelled as simulation.
"""

from __future__ import annotations

import csv
import html
import io
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Iterable, Mapping

from fsociety.domain.findings import FindingState, Severity
from fsociety.shared.canonical import canonical_json

_SEVERITY_RANK = {
    Severity.CRITICAL.value: 0,
    Severity.HIGH.value: 1,
    Severity.MEDIUM.value: 2,
    Severity.LOW.value: 3,
    Severity.INFO.value: 4,
}

_REQUIRED_FIELDS = (
    "finding_id",
    "asset",
    "title",
    "severity",
    "state",
    "confidence",
    "source",
)


class ReportFormat(str, Enum):
    MARKDOWN = "markdown"
    HTML = "html"
    JSON = "json"
    CSV = "csv"
    PDF = "pdf"


class ReportError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class ReportMetadata:
    report_id: str
    title: str
    engagement_id: str
    tenant_id: str
    report_type: str
    generated_at: str
    classification: str = "confidential"
    scope: tuple[str, ...] = ()
    authorization_documents: tuple[str, ...] = ()
    tool_version: str = "0.4.0"

    def to_dict(self) -> dict[str, Any]:
        return {
            "report_id": self.report_id,
            "title": self.title,
            "engagement_id": self.engagement_id,
            "tenant_id": self.tenant_id,
            "report_type": self.report_type,
            "generated_at": self.generated_at,
            "classification": self.classification,
            "scope": list(self.scope),
            "authorization_documents": list(self.authorization_documents),
            "tool_version": self.tool_version,
        }


@dataclass(frozen=True, slots=True)
class ReportFinding:
    finding_id: str
    asset: str
    title: str
    description: str
    severity: str
    state: str
    confidence: float
    source: str
    evidence_ids: tuple[str, ...] = ()
    impact: str = ""
    remediation: str = ""
    references: tuple[str, ...] = ()
    simulated: bool = False

    def __post_init__(self) -> None:
        for name in _REQUIRED_FIELDS:
            value = getattr(self, name)
            if value is None or (isinstance(value, str) and not value.strip()):
                raise ReportError(f"finding is missing required field {name!r}")
        if not 0.0 <= float(self.confidence) <= 1.0:
            raise ReportError("confidence must be between 0 and 1")
        if self.state == FindingState.VALIDATED.value and not self.evidence_ids:
            raise ReportError("validated findings require evidence ids")
        if self.state == FindingState.SIMULATED.value and not self.simulated:
            raise ReportError("simulated findings must be labelled simulated=True")
        if self.simulated and self.state == FindingState.VALIDATED.value:
            raise ReportError("a simulated finding cannot be validated")

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "asset": self.asset,
            "title": self.title,
            "description": self.description,
            "severity": self.severity,
            "state": self.state,
            "confidence": float(self.confidence),
            "source": self.source,
            "evidence_ids": list(self.evidence_ids),
            "impact": self.impact,
            "remediation": self.remediation,
            "references": list(self.references),
            "simulated": self.simulated,
        }


@dataclass(frozen=True, slots=True)
class Report:
    metadata: ReportMetadata
    findings: tuple[ReportFinding, ...]
    evidence_manifest: Mapping[str, Any] | None = None

    def __post_init__(self) -> None:
        ids = [finding.finding_id for finding in self.findings]
        if len(ids) != len(set(ids)):
            raise ReportError("duplicate finding ids in report")

    @classmethod
    def create(
        cls,
        *,
        metadata: ReportMetadata,
        findings: Iterable[ReportFinding],
        evidence_manifest: Mapping[str, Any] | None = None,
    ) -> "Report":
        return cls(
            metadata=metadata,
            findings=tuple(sorted(findings, key=_finding_sort_key)),
            evidence_manifest=evidence_manifest,
        )

    def to_dict(self) -> dict[str, Any]:
        counts: dict[str, int] = {}
        for finding in self.findings:
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
        return {
            "metadata": self.metadata.to_dict(),
            "summary": {
                "finding_count": len(self.findings),
                "severity_counts": counts,
                "validated_count": sum(
                    1 for finding in self.findings if finding.state == FindingState.VALIDATED.value
                ),
                "simulated_count": sum(1 for finding in self.findings if finding.simulated),
            },
            "findings": [finding.to_dict() for finding in self.findings],
            "evidence_manifest": dict(self.evidence_manifest) if self.evidence_manifest else None,
        }


def _finding_sort_key(finding: ReportFinding) -> tuple[int, float, str]:
    return (
        _SEVERITY_RANK.get(finding.severity, 99),
        -float(finding.confidence),
        finding.finding_id,
    )


def render_json(report: Report) -> str:
    return json.dumps(report.to_dict(), ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def render_markdown(report: Report) -> str:
    metadata = report.metadata
    lines = [
        f"# {metadata.title}",
        "",
        f"- **Report ID:** `{metadata.report_id}`",
        f"- **Engagement:** `{metadata.engagement_id}`",
        f"- **Tenant:** `{metadata.tenant_id}`",
        f"- **Type:** {metadata.report_type}",
        f"- **Classification:** {metadata.classification}",
        f"- **Generated (UTC):** {metadata.generated_at}",
        f"- **Scope:** {', '.join(metadata.scope) or '—'}",
        f"- **Authorization documents:** {', '.join(metadata.authorization_documents) or '—'}",
        "",
        "> Findings are evidence-backed. `SIMULATED` entries are synthetic and must not be",
        "> interpreted as real vulnerabilities. Inferred findings are hypotheses, not confirmations.",
        "",
        "## Summary",
        "",
        "| Severity | Count |",
        "|---|---:|",
    ]
    for severity in ("critical", "high", "medium", "low", "info"):
        count = sum(1 for finding in report.findings if finding.severity == severity)
        lines.append(f"| {severity.title()} | {count} |")
    lines.append("")
    if not report.findings:
        lines.extend(["## Findings", "", "No findings were recorded for this engagement.", ""])
    for index, finding in enumerate(report.findings, start=1):
        label = " — SIMULATED, NOT A REAL FINDING" if finding.simulated else ""
        lines.extend(
            [
                f"## {index}. [{finding.severity.upper()}] {finding.title}{label}",
                "",
                f"- **Asset:** {finding.asset}",
                f"- **State:** {finding.state}",
                f"- **Confidence:** {finding.confidence:.2f}",
                f"- **Source:** {finding.source}",
                f"- **Evidence:** {', '.join(f'`{item}`' for item in finding.evidence_ids) or 'none'}",
                "",
                finding.description,
                "",
            ]
        )
        if finding.impact:
            lines.extend([f"**Impact:** {finding.impact}", ""])
        if finding.remediation:
            lines.extend([f"**Remediation:** {finding.remediation}", ""])
        if finding.references:
            lines.append("**References:**")
            lines.extend(f"- {reference}" for reference in finding.references)
            lines.append("")
    if report.evidence_manifest:
        lines.extend(
            [
                "## Evidence custody annex",
                "",
                "```json",
                json.dumps(report.evidence_manifest, ensure_ascii=False, indent=2, sort_keys=True),
                "```",
                "",
            ]
        )
    return "\n".join(lines).rstrip() + "\n"


def render_html(report: Report) -> str:
    metadata = report.metadata
    rows = []
    for finding in report.findings:
        simulated = (
            ' <span class="badge simulated">SIMULATED</span>' if finding.simulated else ""
        )
        rows.append(
            "<tr>"
            f"<td>{html.escape(finding.severity.upper())}</td>"
            f"<td>{html.escape(finding.state)}</td>"
            f"<td>{finding.confidence:.2f}</td>"
            f"<td>{html.escape(finding.asset)}</td>"
            f"<td><strong>{html.escape(finding.title)}</strong>{simulated}"
            f"<div class=\"desc\">{html.escape(finding.description)}</div></td>"
            f"<td>{html.escape(', '.join(finding.evidence_ids) or '—')}</td>"
            "</tr>"
        )
    if not rows:
        rows.append('<tr><td colspan="6">No findings were recorded.</td></tr>')
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(metadata.title)}</title>
<style>
:root {{ color-scheme: dark; --bg:#070b09; --panel:#0e1511; --line:#203328; --text:#d3e2d8; --muted:#7d9687; --green:#7dff9b; --red:#ff6b78; }}
body {{ margin:0; background:var(--bg); color:var(--text); font:14px/1.55 ui-monospace, SFMono-Regular, Menlo, monospace; }}
main {{ max-width:1100px; margin:0 auto; padding:40px 24px 80px; }}
h1 {{ color:var(--green); font-size:clamp(24px,4vw,40px); letter-spacing:.04em; }}
h2 {{ color:var(--green); font-size:15px; letter-spacing:.14em; text-transform:uppercase; margin-top:36px; }}
.meta {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(220px,1fr)); gap:8px 24px; font-size:12px; }}
.meta span {{ color:var(--muted); }}
table {{ width:100%; border-collapse:collapse; margin-top:16px; background:var(--panel); }}
th,td {{ text-align:left; border-bottom:1px solid var(--line); padding:10px; vertical-align:top; }}
th {{ color:var(--muted); font-size:11px; letter-spacing:.12em; text-transform:uppercase; }}
.desc {{ color:var(--muted); margin-top:6px; white-space:pre-wrap; }}
.badge {{ border:1px solid var(--red); color:var(--red); padding:1px 6px; font-size:10px; }}
.note {{ border-left:2px solid var(--red); padding-left:12px; color:var(--muted); }}
@media (max-width:640px) {{ table {{ display:block; overflow-x:auto; }} }}
</style>
</head>
<body>
<main>
<h1>{html.escape(metadata.title)}</h1>
<p class="note">Simulated findings are synthetic and are not real vulnerabilities. Inferred findings are hypotheses.</p>
<section class="meta">
<div><span>Report ID</span><br>{html.escape(metadata.report_id)}</div>
<div><span>Engagement</span><br>{html.escape(metadata.engagement_id)}</div>
<div><span>Tenant</span><br>{html.escape(metadata.tenant_id)}</div>
<div><span>Type</span><br>{html.escape(metadata.report_type)}</div>
<div><span>Classification</span><br>{html.escape(metadata.classification)}</div>
<div><span>Generated (UTC)</span><br>{html.escape(metadata.generated_at)}</div>
<div><span>Scope</span><br>{html.escape(', '.join(metadata.scope) or '—')}</div>
<div><span>Authorization</span><br>{html.escape(', '.join(metadata.authorization_documents) or '—')}</div>
</section>
<h2>Findings ({len(report.findings)})</h2>
<table>
<thead><tr><th>Severity</th><th>State</th><th>Confidence</th><th>Asset</th><th>Finding</th><th>Evidence</th></tr></thead>
<tbody>{''.join(rows)}</tbody>
</table>
</main>
</body>
</html>
"""


def render_csv(report: Report) -> str:
    buffer = io.StringIO()
    fieldnames = [
        "finding_id",
        "severity",
        "state",
        "confidence",
        "asset",
        "title",
        "description",
        "source",
        "evidence_ids",
        "impact",
        "remediation",
        "simulated",
    ]
    writer = csv.DictWriter(buffer, fieldnames=fieldnames)
    writer.writeheader()
    for finding in report.findings:
        row = finding.to_dict()
        row["evidence_ids"] = ";".join(finding.evidence_ids)
        writer.writerow({key: row[key] for key in fieldnames})
    return buffer.getvalue()


def render(report: Report, report_format: ReportFormat | str) -> str | bytes:
    fmt = ReportFormat(report_format)
    if fmt is ReportFormat.JSON:
        return render_json(report)
    if fmt is ReportFormat.MARKDOWN:
        return render_markdown(report)
    if fmt is ReportFormat.HTML:
        return render_html(report)
    if fmt is ReportFormat.CSV:
        return render_csv(report)
    if fmt is ReportFormat.PDF:
        from fsociety.reporting.pdf import render_pdf

        return render_pdf(report)
    raise ReportError(f"unsupported report format: {report_format}")


def build_report(
    *,
    report_id: str,
    title: str,
    engagement_id: str,
    tenant_id: str,
    report_type: str,
    findings: Iterable[ReportFinding],
    scope: Iterable[str] = (),
    authorization_documents: Iterable[str] = (),
    evidence_manifest: Mapping[str, Any] | None = None,
    generated_at: str | None = None,
) -> Report:
    metadata = ReportMetadata(
        report_id=report_id,
        title=title,
        engagement_id=engagement_id,
        tenant_id=tenant_id,
        report_type=report_type,
        generated_at=generated_at or datetime.now(timezone.utc).isoformat(),
        scope=tuple(scope),
        authorization_documents=tuple(authorization_documents),
    )
    return Report.create(
        metadata=metadata, findings=findings, evidence_manifest=evidence_manifest
    )


def report_digest(report: Report) -> str:
    from fsociety.shared.canonical import sha256_bytes

    return sha256_bytes(canonical_json(report.to_dict()))
