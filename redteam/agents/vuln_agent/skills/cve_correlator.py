"""Correlación de producto/versión contra la API pública NVD (NIST).

Solo consulta; no almacena, genera ni distribuye exploits. Usa el helper de
red con IP pinning para evitar rebinding y no sigue redirects.
"""

from __future__ import annotations

from typing import Any

from redteam.core.network import pinned_get

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


async def cve_correlator(*, product: str, version: str, timeout: float = 15.0) -> dict[str, Any]:
    response = await pinned_get(
        NVD_API_URL,
        params={"keywordSearch": f"{product} {version}", "resultsPerPage": "20"},
        timeout=timeout,
        max_bytes=10_000_000,
    )
    if response.status_code != 200:
        raise RuntimeError(f"NVD returned HTTP {response.status_code}")
    data = response.json()

    cves: list[dict[str, Any]] = []
    for vuln in data.get("vulnerabilities", []):
        cve = vuln.get("cve", {})
        cve_id = cve.get("id", "")
        descriptions = cve.get("descriptions", [])
        summary = next(
            (d["value"] for d in descriptions if d.get("lang") == "en"),
            descriptions[0]["value"] if descriptions else "",
        )
        metrics = cve.get("metrics", {})
        cvss_score = None
        for metric_key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            metric_list = metrics.get(metric_key)
            if metric_list:
                cvss_score = metric_list[0].get("cvssData", {}).get("baseScore")
                break
        cves.append({"id": cve_id, "cvss_score": cvss_score, "summary": summary})

    return {"product": product, "version": version, "cves": cves}
