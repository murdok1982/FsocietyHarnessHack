from __future__ import annotations

import pytest
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from fsociety.api.security import (
    STRICT_CSP,
    error_payload,
    install_security_middleware,
)
from fsociety.infrastructure.network.rate_limit import TokenBucketLimiter


def _app():
    async def index(request):
        return JSONResponse({"ok": True})

    app = Starlette(routes=[Route("/api/v1/demo", index), Route("/", index)])
    install_security_middleware(app)
    return app


def test_security_headers_and_request_id() -> None:
    client = TestClient(_app())
    response = client.get("/api/v1/demo")
    assert response.status_code == 200
    assert response.headers["content-security-policy"] == STRICT_CSP
    assert "unsafe-inline" not in response.headers["content-security-policy"]
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-request-id"]


def test_request_id_is_preserved_when_safe() -> None:
    client = TestClient(_app())
    response = client.get("/api/v1/demo", headers={"X-Request-ID": "trace-123"})
    assert response.headers["x-request-id"] == "trace-123"


def test_unsafe_request_id_is_replaced() -> None:
    client = TestClient(_app())
    response = client.get(
        "/api/v1/demo", headers={"X-Request-ID": "bad id with spaces"}
    )
    assert response.headers["x-request-id"] != "bad id with spaces"


def test_error_payload_redacts_details() -> None:
    payload = error_payload(
        401,
        "unauthorized",
        "invalid key",
        request_id="req-1",
        details={"api_key": "secret", "target": "example.com"},
        include_details=True,
    )
    assert payload["error"]["details"]["api_key"] == "[REDACTED]"
    assert payload["error"]["details"]["target"] == "example.com"


def test_rate_limiter_evicts_idle_buckets() -> None:
    now = [0.0]
    limiter = TokenBucketLimiter(
        capacity=5,
        refill_per_second=1,
        max_buckets=3,
        idle_ttl_seconds=10,
        clock=lambda: now[0],
    )
    for index in range(3):
        limiter.consume(f"key-{index}")
    assert limiter.size() == 3
    now[0] = 100.0
    limiter.consume("new-key")
    assert limiter.size() <= 3


def test_rate_limiter_rejects_after_capacity() -> None:
    limiter = TokenBucketLimiter(capacity=2, refill_per_second=0.001)
    assert limiter.consume("a")[0]
    assert limiter.consume("a")[0]
    allowed, _remaining, retry_after = limiter.consume("a")
    assert not allowed
    assert retry_after > 0
