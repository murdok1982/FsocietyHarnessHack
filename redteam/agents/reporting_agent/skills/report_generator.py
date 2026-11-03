"""Genera el informe Markdown final de una misión a partir de sus hallazgos."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def report_generator(*, engagement: str, findings: list[dict[str, Any]]) -> dict[str, Any]:
    ordered = sorted(findings, key=lambda f: _SEVERITY_ORDER.get(f.get("severity", "info"), 99))

    lines = [
        f"# Informe de reconocimiento — {engagement}",
        "",
        f"_Generado: {datetime.now(timezone.utc).isoformat()}_",
        "",
        f"Total de hallazgos: {len(ordered)}",
        "",
    ]
    for finding in ordered:
        severity = finding.get("severity", "info").upper()
        lines.append(f"## [{severity}] {finding.get('title', 'Sin título')}")
        lines.append("")
        lines.append(finding.get("description", ""))
        evidence = finding.get("evidence")
        if evidence:
            lines.append("")
            lines.append("**Evidencia:**")
            lines.append("```")
            lines.append(evidence)
            lines.append("```")
        lines.append("")

    markdown = "\n".join(lines)
    return {"markdown": markdown, "finding_count": len(ordered)}
