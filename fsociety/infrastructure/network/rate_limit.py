"""Bounded token-bucket rate limiting with idle eviction."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass


@dataclass(slots=True)
class _Bucket:
    tokens: float
    updated: float
    last_seen: float


class TokenBucketLimiter:
    """Thread-safe token bucket with a hard cap on tracked keys.

    The historical implementation kept one bucket per key forever, allowing
    unauthenticated clients to grow memory without bound.  This version
    evicts idle buckets and, if necessary, the least-recently-used bucket.
    """

    def __init__(
        self,
        *,
        capacity: float,
        refill_per_second: float,
        max_buckets: int = 10_000,
        idle_ttl_seconds: float = 900.0,
        clock=time.monotonic,
    ) -> None:
        if capacity <= 0:
            raise ValueError("capacity must be greater than zero")
        if refill_per_second <= 0:
            raise ValueError("refill_per_second must be greater than zero")
        if max_buckets < 1:
            raise ValueError("max_buckets must be >= 1")
        self.capacity = float(capacity)
        self.refill_per_second = float(refill_per_second)
        self.max_buckets = int(max_buckets)
        self.idle_ttl_seconds = float(idle_ttl_seconds)
        self._clock = clock
        self._buckets: dict[str, _Bucket] = {}
        self._lock = threading.Lock()

    def consume(self, key: str, cost: float = 1.0) -> tuple[bool, float, float]:
        if cost <= 0:
            raise ValueError("cost must be greater than zero")
        now = self._clock()
        with self._lock:
            self._evict(now)
            bucket = self._buckets.pop(key, None)
            if bucket is None:
                bucket = _Bucket(tokens=self.capacity, updated=now, last_seen=now)
            elapsed = max(0.0, now - bucket.updated)
            bucket.tokens = min(
                self.capacity, bucket.tokens + elapsed * self.refill_per_second
            )
            bucket.updated = now
            bucket.last_seen = now
            allowed = bucket.tokens >= cost
            if allowed:
                bucket.tokens -= cost
            self._buckets[key] = bucket
            retry_after = 0.0 if allowed else (cost - bucket.tokens) / self.refill_per_second
            return allowed, bucket.tokens, retry_after

    def _evict(self, now: float) -> None:
        if len(self._buckets) < self.max_buckets:
            return
        expired = [
            key
            for key, bucket in self._buckets.items()
            if now - bucket.last_seen >= self.idle_ttl_seconds
        ]
        for key in expired:
            self._buckets.pop(key, None)
        while len(self._buckets) >= self.max_buckets:
            oldest_key = next(iter(self._buckets))
            self._buckets.pop(oldest_key, None)

    def size(self) -> int:
        with self._lock:
            return len(self._buckets)

    def clear(self) -> None:
        with self._lock:
            self._buckets.clear()
