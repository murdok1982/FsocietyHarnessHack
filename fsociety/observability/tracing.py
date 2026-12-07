"""Minimal tracing interface with an in-memory implementation for tests."""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterator, Protocol

from fsociety.shared.ids import new_id


@dataclass(frozen=True, slots=True)
class Span:
    span_id: str
    name: str
    trace_id: str
    started_at: str
    ended_at: str | None = None
    attributes: dict[str, Any] = field(default_factory=dict)
    error: str | None = None


class Tracer(Protocol):
    @contextmanager
    def span(self, name: str, attributes: dict[str, Any] | None = None) -> Iterator[Any]: ...


class InMemoryTracer:
    def __init__(self) -> None:
        self._spans: list[Span] = []
        self._trace_id = new_id("trace")

    @contextmanager
    def span(self, name: str, attributes: dict[str, Any] | None = None) -> Iterator[dict[str, Any]]:
        span_id = new_id("span")
        started = datetime.now(timezone.utc).isoformat()
        mutable = dict(attributes or {})
        try:
            yield mutable
        except BaseException as exc:
            self._spans.append(
                Span(
                    span_id=span_id,
                    name=name,
                    trace_id=self._trace_id,
                    started_at=started,
                    ended_at=datetime.now(timezone.utc).isoformat(),
                    attributes=mutable,
                    error=type(exc).__name__,
                )
            )
            raise
        self._spans.append(
            Span(
                span_id=span_id,
                name=name,
                trace_id=self._trace_id,
                started_at=started,
                ended_at=datetime.now(timezone.utc).isoformat(),
                attributes=mutable,
            )
        )

    def snapshot(self) -> list[dict[str, Any]]:
        return [
            {
                "span_id": span.span_id,
                "trace_id": span.trace_id,
                "name": span.name,
                "started_at": span.started_at,
                "ended_at": span.ended_at,
                "attributes": span.attributes,
                "error": span.error,
            }
            for span in self._spans
        ]


class NullTracer:
    @contextmanager
    def span(self, name: str, attributes: dict[str, Any] | None = None) -> Iterator[dict[str, Any]]:
        yield dict(attributes or {})


__all__ = ["InMemoryTracer", "NullTracer", "Span", "Tracer"]
