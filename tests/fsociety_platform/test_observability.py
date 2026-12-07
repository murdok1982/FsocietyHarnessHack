from __future__ import annotations

import pytest

from fsociety.observability.metrics import MetricsRegistry
from fsociety.observability.tracing import InMemoryTracer


def test_metrics_counter_gauge_histogram() -> None:
    metrics = MetricsRegistry()
    metrics.incr("requests", labels={"route": "/health"})
    metrics.incr("requests", 2, labels={"route": "/health"})
    metrics.set_gauge("queue_depth", 3)
    metrics.observe("latency_ms", 10)
    metrics.observe("latency_ms", 30)
    snapshot = metrics.snapshot()
    assert snapshot["counters"][0]["value"] == 3
    assert snapshot["gauges"][0]["value"] == 3
    histogram = snapshot["histograms"][0]
    assert histogram["count"] == 2
    assert histogram["avg"] == 20


def test_metrics_redact_sensitive_labels() -> None:
    metrics = MetricsRegistry()
    metrics.incr("auth", labels={"api_key": "secret", "route": "/x"})
    labels = metrics.snapshot()["counters"][0]["labels"]
    assert "secret" not in labels
    assert "[REDACTED]" in labels


def test_metrics_cardinality_is_bounded() -> None:
    metrics = MetricsRegistry(max_series=2)
    metrics.incr("a", labels={"x": 1})
    metrics.incr("b", labels={"x": 2})
    with pytest.raises(RuntimeError):
        metrics.incr("c", labels={"x": 3})


def test_tracer_records_success_and_error() -> None:
    tracer = InMemoryTracer()
    with tracer.span("ok", {"x": 1}):
        pass
    with pytest.raises(ValueError):
        with tracer.span("fail"):
            raise ValueError("boom")
    spans = tracer.snapshot()
    assert spans[0]["name"] == "ok"
    assert spans[0]["error"] is None
    assert spans[1]["error"] == "ValueError"
