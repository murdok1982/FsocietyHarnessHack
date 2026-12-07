"""Bounded, thread-safe metrics for local observability.

No external collector is required.  Labels are sanitized and cardinality is
capped so a hostile or buggy caller cannot grow memory without bound.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Any, Mapping

from fsociety.shared.canonical import canonical_json, redact_mapping

_MAX_LABEL_VALUE = 96


@dataclass
class _Histogram:
    count: int = 0
    total: float = 0.0
    minimum: float | None = None
    maximum: float | None = None

    def observe(self, value: float) -> None:
        self.count += 1
        self.total += value
        self.minimum = value if self.minimum is None else min(self.minimum, value)
        self.maximum = value if self.maximum is None else max(self.maximum, value)

    def to_dict(self) -> dict[str, Any]:
        return {
            "count": self.count,
            "sum": round(self.total, 6),
            "min": self.minimum,
            "max": self.maximum,
            "avg": (self.total / self.count) if self.count else 0.0,
        }


def _label_key(labels: Mapping[str, Any] | None) -> str:
    if not labels:
        return ""
    sanitized = redact_mapping(dict(labels))
    cleaned = {
        str(key): str(value)[:_MAX_LABEL_VALUE]
        for key, value in sanitized.items()
    }
    return canonical_json(cleaned).decode("utf-8")


class MetricsRegistry:
    def __init__(self, *, max_series: int = 5000) -> None:
        if max_series < 1:
            raise ValueError("max_series must be >= 1")
        self.max_series = max_series
        self._counters: dict[tuple[str, str], float] = {}
        self._gauges: dict[tuple[str, str], float] = {}
        self._histograms: dict[tuple[str, str], _Histogram] = {}
        self._lock = threading.Lock()
        self._started = time.monotonic()

    def _ensure_capacity(self) -> None:
        total = len(self._counters) + len(self._gauges) + len(self._histograms)
        if total >= self.max_series:
            raise RuntimeError("metrics cardinality limit reached")

    def incr(
        self, name: str, value: float = 1.0, labels: Mapping[str, Any] | None = None
    ) -> None:
        key = (name, _label_key(labels))
        with self._lock:
            if key not in self._counters:
                self._ensure_capacity()
            self._counters[key] = self._counters.get(key, 0.0) + float(value)

    def set_gauge(
        self, name: str, value: float, labels: Mapping[str, Any] | None = None
    ) -> None:
        key = (name, _label_key(labels))
        with self._lock:
            if key not in self._gauges:
                self._ensure_capacity()
            self._gauges[key] = float(value)

    def observe(
        self, name: str, value: float, labels: Mapping[str, Any] | None = None
    ) -> None:
        key = (name, _label_key(labels))
        with self._lock:
            histogram = self._histograms.get(key)
            if histogram is None:
                self._ensure_capacity()
                histogram = _Histogram()
                self._histograms[key] = histogram
            histogram.observe(float(value))

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            counters = [
                {"name": name, "labels": labels, "value": value}
                for (name, labels), value in sorted(self._counters.items())
            ]
            gauges = [
                {"name": name, "labels": labels, "value": value}
                for (name, labels), value in sorted(self._gauges.items())
            ]
            histograms = [
                {"name": name, "labels": labels, **histogram.to_dict()}
                for (name, labels), histogram in sorted(self._histograms.items())
            ]
        return {
            "uptime_seconds": round(time.monotonic() - self._started, 3),
            "counters": counters,
            "gauges": gauges,
            "histograms": histograms,
        }

    def reset(self) -> None:
        with self._lock:
            self._counters.clear()
            self._gauges.clear()
            self._histograms.clear()
            self._started = time.monotonic()


class NullMetrics:
    def incr(self, *args: Any, **kwargs: Any) -> None:
        return None

    def set_gauge(self, *args: Any, **kwargs: Any) -> None:
        return None

    def observe(self, *args: Any, **kwargs: Any) -> None:
        return None

    def snapshot(self) -> dict[str, Any]:
        return {"counters": [], "gauges": [], "histograms": []}


__all__ = ["MetricsRegistry", "NullMetrics"]
