from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from fsociety.observability.exporters import JsonlMetricsExporter, OtlpMetricsExporter
from fsociety.observability.metrics import MetricsRegistry
from fsociety.security.authorization.models import AuthorizationContext, Operation


def snapshot() -> dict:
    metrics = MetricsRegistry()
    metrics.incr("requests", 2, labels={"route": "/health"})
    metrics.set_gauge("queue_depth", 1)
    return metrics.snapshot()


def test_jsonl_exporter_rotates(tmp_path) -> None:
    path = tmp_path / "metrics.jsonl"
    exporter = JsonlMetricsExporter(path, max_bytes=10)
    exporter.export(snapshot())
    exporter.export(snapshot())
    assert path.exists()
    assert json.loads(path.read_text().splitlines()[-1])["metrics"]


@pytest.mark.asyncio
async def test_otlp_exporter_uses_authorized_operation() -> None:
    class FakeGateway:
        def __init__(self):
            self.calls = []

        async def post(self, url, **kwargs):
            self.calls.append((url, kwargs))
            return SimpleNamespace(status_code=202)

    gateway = FakeGateway()
    context = AuthorizationContext.create(
        tenant_id="t",
        engagement_id="e",
        principal_id="p",
        operation=Operation.TELEMETRY_EXPORT,
        target="collector.local",
    )
    exporter = OtlpMetricsExporter(
        gateway, endpoint="https://collector.local/v1/metrics", context=context
    )
    ok, error = await exporter.export(snapshot())
    assert ok is True and error is None
    assert gateway.calls[0][1]["operation"] is Operation.TELEMETRY_EXPORT
    payload = json.loads(gateway.calls[0][1]["content"])
    assert payload["resourceMetrics"][0]["scopeMetrics"][0]["metrics"]
