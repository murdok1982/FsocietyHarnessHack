"""Metrics exporters: local JSONL and OTLP/HTTP JSON through the gateway.

Telemetry export is authorized like any other outbound operation.  Exporters
never include raw evidence, secrets or high-cardinality identifiers.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from fsociety.infrastructure.network.gateway import NetworkGateway
from fsociety.security.authorization.models import AuthorizationContext, Operation


class JsonlMetricsExporter:
    def __init__(self, path: str | Path, *, max_bytes: int = 10_000_000) -> None:
        self.path = Path(path)
        self.max_bytes = max_bytes
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def export(self, snapshot: Mapping[str, Any]) -> None:
        line = json.dumps(
            {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "metrics": dict(snapshot),
            },
            sort_keys=True,
            ensure_ascii=False,
        )
        if self.path.exists() and self.path.stat().st_size + len(line) > self.max_bytes:
            rotated = self.path.with_suffix(self.path.suffix + ".1")
            if rotated.exists():
                rotated.unlink()
            self.path.replace(rotated)
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(line + "\n")


class OtlpMetricsExporter:
    """Minimal OTLP/HTTP JSON exporter.

    The collector endpoint host must be authorized for ``telemetry_export``.
    """

    def __init__(
        self,
        gateway: NetworkGateway,
        *,
        endpoint: str,
        context: AuthorizationContext,
        service_name: str = "fsociety",
        timeout_seconds: float = 10.0,
    ) -> None:
        self.gateway = gateway
        self.endpoint = endpoint
        self.context = context
        self.service_name = service_name
        self.timeout_seconds = timeout_seconds

    def _payload(self, snapshot: Mapping[str, Any]) -> dict[str, Any]:
        metrics: list[dict[str, Any]] = []
        for counter in snapshot.get("counters", []):
            metrics.append(
                {
                    "name": counter["name"],
                    "sum": {
                        "dataPoints": [
                            {
                                "asInt": int(counter["value"]),
                                "attributes": _attributes(counter.get("labels")),
                            }
                        ]
                    },
                }
            )
        for gauge in snapshot.get("gauges", []):
            metrics.append(
                {
                    "name": gauge["name"],
                    "gauge": {
                        "dataPoints": [
                            {
                                "asDouble": float(gauge["value"]),
                                "attributes": _attributes(gauge.get("labels")),
                            }
                        ]
                    },
                }
            )
        return {
            "resourceMetrics": [
                {
                    "resource": {
                        "attributes": [
                            {"key": "service.name", "value": {"stringValue": self.service_name}}
                        ]
                    },
                    "scopeMetrics": [{"metrics": metrics}],
                }
            ]
        }

    async def export(self, snapshot: Mapping[str, Any]) -> tuple[bool, str | None]:
        try:
            response = await self.gateway.post(
                self.endpoint,
                context=self.context,
                operation=Operation.TELEMETRY_EXPORT,
                headers={"Content-Type": "application/json"},
                content=json.dumps(self._payload(snapshot)).encode("utf-8"),
                max_bytes=1_000_000,
            )
        except Exception as exc:  # noqa: BLE001 - exporter boundary
            return False, f"{type(exc).__name__}: {exc}"
        if response.status_code not in {200, 202, 204}:
            return False, f"collector returned HTTP {response.status_code}"
        return True, None


def _attributes(labels: Any) -> list[dict[str, Any]]:
    if not labels:
        return []
    try:
        parsed = json.loads(labels) if isinstance(labels, str) else dict(labels)
    except (ValueError, TypeError):
        return []
    return [
        {"key": str(key), "value": {"stringValue": str(value)}}
        for key, value in sorted(parsed.items())
    ][:20]


__all__ = ["JsonlMetricsExporter", "OtlpMetricsExporter"]
