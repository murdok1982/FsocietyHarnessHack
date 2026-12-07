"""Durable event bus with bounded queues, retries, checkpoints and DLQ."""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import logging
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Mapping

from fsociety.infrastructure.persistence.event_store import EventEnvelope, EventStore
from fsociety.shared.ids import new_id

logger = logging.getLogger("fsociety.events")

EventHandler = Callable[[EventEnvelope], Awaitable[None] | None]


class EventBusError(RuntimeError):
    pass


def topic_matches(pattern: str, event_type: str) -> bool:
    if pattern in {"*", event_type}:
        return True
    if pattern.endswith(".*"):
        prefix = pattern[:-2]
        return event_type == prefix or event_type.startswith(prefix + ".")
    return False


@dataclass(slots=True)
class Subscription:
    subscription_id: str
    pattern: str
    handler: EventHandler
    max_attempts: int
    queue: asyncio.Queue[EventEnvelope] = field(repr=False)
    task: asyncio.Task | None = None
    queued: set[str] = field(default_factory=set)


@dataclass(slots=True)
class BusStats:
    published: int = 0
    duplicate_publishes: int = 0
    delivered: int = 0
    retried: int = 0
    dead_lettered: int = 0

    def to_dict(self) -> dict[str, int]:
        return {
            "published": self.published,
            "duplicate_publishes": self.duplicate_publishes,
            "delivered": self.delivered,
            "retried": self.retried,
            "dead_lettered": self.dead_lettered,
        }


class DurableEventBus:
    """At-least-once delivery with durable idempotency tracking.

    Events are persisted before they are enqueued.  Each subscription has a
    bounded queue, so a slow consumer applies backpressure instead of
    exhausting memory.  Handler failures are retried with exponential
    backoff and eventually moved to the dead-letter queue.
    """

    def __init__(
        self,
        store: EventStore,
        *,
        queue_maxsize: int = 1000,
        max_attempts: int = 3,
        retry_base_seconds: float = 0.05,
        retry_max_seconds: float = 2.0,
    ) -> None:
        if queue_maxsize < 1:
            raise ValueError("queue_maxsize must be >= 1")
        if max_attempts < 1:
            raise ValueError("max_attempts must be >= 1")
        self.store = store
        self.queue_maxsize = queue_maxsize
        self.max_attempts = max_attempts
        self.retry_base_seconds = retry_base_seconds
        self.retry_max_seconds = retry_max_seconds
        self._subscriptions: dict[str, Subscription] = {}
        self._running = False
        self._closed = False
        self.stats = BusStats()

    @property
    def running(self) -> bool:
        return self._running

    def subscribe(
        self,
        pattern: str,
        handler: EventHandler,
        *,
        subscriber_id: str | None = None,
        max_attempts: int | None = None,
        recover: bool | None = None,
    ) -> str:
        if self._closed:
            raise EventBusError("event bus is closed")
        if not pattern:
            raise ValueError("subscription pattern is required")
        if not callable(handler):
            raise ValueError("handler must be callable")
        subscription_id = subscriber_id or new_id("sub")
        if subscription_id in self._subscriptions:
            raise EventBusError(f"duplicate subscription id: {subscription_id}")
        subscription = Subscription(
            subscription_id=subscription_id,
            pattern=pattern,
            handler=handler,
            max_attempts=max(1, int(max_attempts or self.max_attempts)),
            queue=asyncio.Queue(maxsize=self.queue_maxsize),
        )
        self._subscriptions[subscription_id] = subscription
        if self._running:
            subscription.task = asyncio.create_task(
                self._worker(subscription),
                name=f"event-sub:{subscription_id}",
            )
            should_recover = bool(recover)
            if should_recover:
                asyncio.create_task(
                    self._recover(subscription), name=f"event-recover:{subscription_id}"
                )
        return subscription_id

    async def start(self) -> None:
        if self._closed:
            raise EventBusError("event bus is closed")
        if self._running:
            return
        self._running = True
        for subscription in self._subscriptions.values():
            subscription.task = asyncio.create_task(
                self._worker(subscription),
                name=f"event-sub:{subscription.subscription_id}",
            )
        for subscription in self._subscriptions.values():
            await self._recover(subscription)

    async def publish(self, envelope: EventEnvelope) -> EventEnvelope:
        if self._closed:
            raise EventBusError("event bus is closed")
        result = self.store.append(envelope)
        if result.inserted:
            self.stats.published += 1
        else:
            self.stats.duplicate_publishes += 1
        matched = [
            subscription
            for subscription in self._subscriptions.values()
            if topic_matches(subscription.pattern, envelope.event_type)
        ]
        for subscription in matched:
            await self._enqueue(subscription, envelope)
        return envelope

    async def _enqueue(
        self, subscription: Subscription, envelope: EventEnvelope
    ) -> None:
        if envelope.event_id in subscription.queued:
            return
        if self.store.is_delivered(subscription.subscription_id, envelope.event_id):
            return
        subscription.queued.add(envelope.event_id)
        try:
            await subscription.queue.put(envelope)
        except BaseException:
            subscription.queued.discard(envelope.event_id)
            raise

    async def _recover(self, subscription: Subscription) -> None:
        for envelope in self.store.undelivered(subscription.subscription_id):
            await self._enqueue(subscription, envelope)

    async def _worker(self, subscription: Subscription) -> None:
        while True:
            envelope = await subscription.queue.get()
            try:
                if self.store.is_delivered(
                    subscription.subscription_id, envelope.event_id
                ):
                    continue
                await self._process(subscription, envelope)
            except asyncio.CancelledError:
                self.store.mark_delivery(
                    subscription.subscription_id,
                    envelope.event_id,
                    status="pending",
                    attempts=0,
                    error="worker cancelled",
                )
                raise
            finally:
                subscription.queued.discard(envelope.event_id)
                subscription.queue.task_done()

    async def _process(
        self, subscription: Subscription, envelope: EventEnvelope
    ) -> None:
        attempts = 0
        while True:
            attempts += 1
            try:
                result = subscription.handler(envelope)
                if inspect.isawaitable(result):
                    await result
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - isolate subscriber failures
                if attempts >= subscription.max_attempts:
                    self.store.dead_letter(
                        subscription_id=subscription.subscription_id,
                        envelope=envelope,
                        attempts=attempts,
                        error=f"{type(exc).__name__}: {exc}",
                    )
                    self.stats.dead_lettered += 1
                    logger.exception(
                        "event moved to dead-letter queue",
                        extra={
                            "context": {
                                "subscription_id": subscription.subscription_id,
                                "event_id": envelope.event_id,
                                "event_type": envelope.event_type,
                                "attempts": attempts,
                            }
                        },
                    )
                    return
                self.store.mark_delivery(
                    subscription.subscription_id,
                    envelope.event_id,
                    status="failed",
                    attempts=attempts,
                    error=f"{type(exc).__name__}: {exc}",
                )
                self.stats.retried += 1
                delay = min(
                    self.retry_max_seconds,
                    self.retry_base_seconds * (2 ** (attempts - 1)),
                )
                await asyncio.sleep(delay)
                continue
            self.store.mark_delivery(
                subscription.subscription_id,
                envelope.event_id,
                status="delivered",
                attempts=attempts,
            )
            self.store.checkpoint(
                subscription.subscription_id, self.store.sequence(envelope.event_id)
            )
            self.stats.delivered += 1
            return

    async def replay(
        self,
        handler: EventHandler,
        *,
        correlation_id: str | None = None,
        engagement_id: str | None = None,
        mission_id: str | None = None,
    ) -> int:
        count = 0
        for envelope in self.store.replay(
            correlation_id=correlation_id,
            engagement_id=engagement_id,
            mission_id=mission_id,
        ):
            result = handler(envelope)
            if inspect.isawaitable(result):
                await result
            count += 1
        return count

    async def stop(self, *, graceful_timeout: float = 5.0) -> None:
        if not self._running:
            return
        self._running = False
        queues = [subscription.queue for subscription in self._subscriptions.values()]
        try:
            await asyncio.wait_for(
                asyncio.gather(*(queue.join() for queue in queues)),
                timeout=graceful_timeout,
            )
        except TimeoutError:
            logger.warning(
                "event bus graceful shutdown timed out; pending events remain durable"
            )
        for subscription in self._subscriptions.values():
            if subscription.task is not None:
                subscription.task.cancel()
        for subscription in self._subscriptions.values():
            if subscription.task is not None:
                with contextlib.suppress(asyncio.CancelledError):
                    await subscription.task
                subscription.task = None

    async def close(self) -> None:
        await self.stop()
        self._closed = True

    def snapshot(self) -> dict[str, Any]:
        return {
            "running": self._running,
            "stats": self.stats.to_dict(),
            "subscriptions": [
                {
                    "subscription_id": subscription.subscription_id,
                    "pattern": subscription.pattern,
                    "queued": subscription.queue.qsize(),
                    "max_attempts": subscription.max_attempts,
                }
                for subscription in self._subscriptions.values()
            ],
            "dead_letters": len(self.store.list_dead_letters(limit=1000)),
        }

    def health(self) -> Mapping[str, Any]:
        return {
            "status": "ok" if self._running and not self._closed else "stopped",
            "queued": sum(
                subscription.queue.qsize()
                for subscription in self._subscriptions.values()
            ),
            "subscriptions": len(self._subscriptions),
        }
