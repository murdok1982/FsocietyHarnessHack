"""Dependency-free PDF renderer.

Generates a deterministic, text-only PDF 1.4 document.  It is intentionally
minimal: Helvetica, A4 pages, escaped text, no embedded scripts or fonts.  The
goal is a portable evidence report that works offline, not visual fidelity.
"""

from __future__ import annotations

import textwrap
from typing import Iterable

from fsociety.reporting.renderers import Report


def _escape(text: str) -> str:
    safe = (
        text.replace("\\", "\\\\")
        .replace("(", "\\(")
        .replace(")", "\\)")
        .replace("\r", " ")
        .replace("\n", " ")
    )
    return "".join(character if ord(character) < 256 else "?" for character in safe)


def _lines(report: Report) -> list[str]:
    metadata = report.metadata
    raw: list[str] = [
        f"FSOCIETY // {metadata.title}",
        "",
        f"Report ID: {metadata.report_id}",
        f"Engagement: {metadata.engagement_id}",
        f"Tenant: {metadata.tenant_id}",
        f"Type: {metadata.report_type}",
        f"Classification: {metadata.classification}",
        f"Generated (UTC): {metadata.generated_at}",
        f"Scope: {', '.join(metadata.scope) or '-'}",
        f"Authorization: {', '.join(metadata.authorization_documents) or '-'}",
        "",
        "Findings are evidence-backed. SIMULATED entries are synthetic and are",
        "not real vulnerabilities. Inferred findings are hypotheses.",
        "",
        f"Findings: {len(report.findings)}",
        "",
    ]
    for index, finding in enumerate(report.findings, start=1):
        label = " [SIMULATED - NOT A REAL FINDING]" if finding.simulated else ""
        raw.extend(
            [
                f"{index}. [{finding.severity.upper()}] {finding.title}{label}",
                f"Asset: {finding.asset} | State: {finding.state} | "
                f"Confidence: {finding.confidence:.2f} | Source: {finding.source}",
                f"Evidence: {', '.join(finding.evidence_ids) or 'none'}",
                finding.description,
            ]
        )
        if finding.impact:
            raw.append(f"Impact: {finding.impact}")
        if finding.remediation:
            raw.append(f"Remediation: {finding.remediation}")
        if finding.references:
            raw.append("References: " + ", ".join(finding.references))
        raw.append("")
    wrapped: list[str] = []
    for line in raw:
        if not line:
            wrapped.append("")
            continue
        wrapped.extend(textwrap.wrap(line, width=96) or [""])
    return wrapped


def render_pdf(report: Report) -> bytes:
    lines = _lines(report)
    lines_per_page = 52
    pages = [lines[index : index + lines_per_page] for index in range(0, len(lines), lines_per_page)]
    if not pages:
        pages = [[""]]

    objects: list[bytes] = []
    objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
    page_ids: list[int] = []
    content_ids: list[int] = []
    next_id = 4
    for _ in pages:
        page_ids.append(next_id)
        content_ids.append(next_id + 1)
        next_id += 2
    kids = " ".join(f"{page_id} 0 R" for page_id in page_ids)
    objects.append(
        f"<< /Type /Pages /Kids [{kids}] /Count {len(pages)} >>".encode("ascii")
    )
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    for page_index, page_lines in enumerate(pages):
        page_id = page_ids[page_index]
        content_id = content_ids[page_index]
        objects.append(
            (
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
                f"/Resources << /Font << /F1 3 0 R >> >> /Contents {content_id} 0 R >>"
            ).encode("ascii")
        )
        stream_lines = ["BT", "/F1 11 Tf", "50 792 Td", "13 TL"]
        for line_index, line in enumerate(page_lines):
            if line:
                stream_lines.append(f"({_escape(line)}) Tj")
            if line_index < len(page_lines) - 1:
                stream_lines.append("T*")
        stream_lines.append("ET")
        stream = "\n".join(stream_lines).encode("latin-1", errors="replace")
        objects.append(
            b"<< /Length " + str(len(stream)).encode("ascii") + b" >>\nstream\n"
            + stream
            + b"\nendstream"
        )

    output = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: list[int] = [0]
    for object_id, body in enumerate(objects, start=1):
        offsets.append(len(output))
        output.extend(f"{object_id} 0 obj\n".encode("ascii"))
        output.extend(body)
        output.extend(b"\nendobj\n")
    xref_offset = len(output)
    output.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    output.extend(b"0000000000 65535 f \n")
    for offset in offsets[1:]:
        output.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
    output.extend(
        (
            f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
            f"startxref\n{xref_offset}\n%%EOF\n"
        ).encode("ascii")
    )
    return bytes(output)


__all__ = ["render_pdf"]
