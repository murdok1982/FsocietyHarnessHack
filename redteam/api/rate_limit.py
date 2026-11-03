"""Rate limiting por token bucket para la API."""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass

from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send


@dataclass(slots=True)
class _Bucket:
    tokens: float
    updated: float


class TokenBucketLimiter:
    def __init__(self, *, capacity: int, refill_per_second: float) -> None:
        if capacity <= 0:
            raise ValueError("capacity debe ser > 0")
        if refill_per_second <= 0:
            raise ValueError("refill_per_second debe ser > 0")
        self.capacity = float(capacity)
        self.refill_per_second = float(refill_per_second)
        self._buckets: dict[str, _Bucket] = {}

    def consume(self, key: str, cost: float = 1.0) -> tuple[bool, float, float]:
        now = time.monotonic()
        bucket = self._buckets.get(key)
        if bucket is None:
            bucket = _Bucket(tokens=self.capacity, updated=now)
            self._buckets[key] = bucket
        elapsed = max(0.0, now - bucket.updated)
        bucket.tokens = min(
            self.capacity, bucket.tokens + elapsed * self.refill_per_second
        )
        bucket.updated = now
        if bucket.tokens >= cost:
            bucket.tokens -= cost
            return True, bucket.tokens, 0.0
        retry_after = (cost - bucket.tokens) / self.refill_per_second
        return False, bucket.tokens, retry_after


def _request_key(scope: Scope) -> str:
    headers = {key.lower(): value for key, value in scope.get("headers", [])}
    auth = headers.get(b"authorization")
    if auth:
        return "auth:" + hashlib.sha256(auth).hexdigest()[:32]
    api_key = headers.get(b"x-api-key")
    if api_key:
        return "key:" + hashlib.sha256(api_key).hexdigest()[:32]
    client = scope.get("client")
    if client:
        return f"ip:{client[0]}"
    return "anonymous"


class RateLimitMiddleware:
    """Aplica rate limiting a /api/ y añade cabeceras informativas."""

    def __init__(self, app: ASGIApp, *, limiter: TokenBucketLimiter) -> None:
        self.app = app
        self.limiter = limiter

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or not scope.get("path", "").startswith("/api/"):
            await self.app(scope, receive, send)
            return
        if scope.get("path") in {"/api/v1/health", "/api/v1/health/"}:
            await self.app(scope, receive, send)
            return

        allowed, remaining, retry_after = self.limiter.consume(_request_key(scope))
        if not allowed:
            response = JSONResponse(
                {"detail": "rate limit excedido"},
                status_code=429,
                headers={
                    "Retry-After": f"{retry_after:.1f}",
                    "X-RateLimit-Limit": str(int(self.limiter.capacity)),
                    "X-RateLimit-Remaining": "0",
                },
            )
            await response(scope, receive, send)
            return

        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                headers.append(
                    (b"x-ratelimit-limit", str(int(self.limiter.capacity)).encode())
                )
                headers.append(
                    (b"x-ratelimit-remaining", str(int(remaining)).encode())
                )
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, send_with_headers)
