"""Durable event envelope and SQLite event store with hash chaining."""

from __future__ import annotations

import json
import sqlite3
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterator, Mapping

from fsociety.infrastructure.persistence.sqlite import SqliteDatabase
from fsociety.shared.canonical import canonical_json, sha256_bytes
from fsociety.shared.clock import ensure_utc
from fsociety.shared.ids import new_id

_GENESIS = "0" * 64

_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    global_seq INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    correlation_id TEXT NOT NULL,
    causation_id TEXT,
    mission_id TEXT,
    engagement_id TEXT NOT NULL,
    agent_id TEXT,
    event_type TEXT NOT NULL,
    schema_version INTEGER NOT NULL,
    timestamp_utc TEXT NOT NULL,
    source TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    execution_context_json TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_correlation ON events(correlation_id, global_seq);
CREATE INDEX IF NOT EXISTS idx_events_mission ON events(mission_id, global_seq);
CREATE INDEX IF NOT EXISTS idx_events_type ON events(event_type, global_seq);

CREATE TABLE IF NOT EXISTS event_deliveries (
    subscription_id TEXT NOT NULL,
    event_id TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'delivered', 'failed', 'dead')),
    attempts INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (subscription_id, event_id)
);
CREATE INDEX IF NOT EXISTS idx_deliveries_status ON event_deliveries(subscription_id, status);

CREATE TABLE IF NOT EXISTS dead_letters (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    subscription_id TEXT NOT NULL,
    event_id TEXT NOT NULL,
    attempts INTEGER NOT NULL,
    error TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS event_checkpoints (
    subscription_id TEXT PRIMARY KEY,
    last_global_seq INTEGER NOT NULL,
    updated_at TEXT NOT NULL
);
"""


class EventStoreError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class EventEnvelope:
    event_id: str
    correlation_id: str
    engagement_id: str
    event_type: str
    source: str
    payload: Mapping[str, Any]
    causation_id: str | None = None
    mission_id: str | None = None
    agent_id: str | None = None
    schema_version: int = 1
    timestamp_utc: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    execution_context: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        for name in ("event_id", "correlation_id", "engagement_id", "event_type", "source"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise EventStoreError(f"{name} is required")
        if int(self.schema_version) < 1:
            raise EventStoreError("schema_version must be >= 1")
        ensure_utc(self.timestamp_utc)
        if not isinstance(self.payload, Mapping):
            raise EventStoreError("payload must be a mapping")
        if not isinstance(self.execution_context, Mapping):
            raise EventStoreError("execution_context must be a mapping")
        canonical_json(dict(self.payload))
        canonical_json(dict(self.execution_context))

    @property
    def topic(self) -> str:
        return self.event_type

    @classmethod
    def create(
        cls,
        *,
        event_type: str,
        source: str,
        engagement_id: str,
        payload: Mapping[str, Any],
        correlation_id: str | None = None,
        **kwargs: Any,
    ) -> "EventEnvelope":
        return cls(
            event_id=new_id("evt"),
            correlation_id=correlation_id or new_id("corr"),
            engagement_id=engagement_id,
            event_type=event_type,
            source=source,
            payload=payload,
            **kwargs,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "correlation_id": self.correlation_id,
            "causation_id": self.causation_id,
            "mission_id": self.mission_id,
            "engagement_id": self.engagement_id,
            "agent_id": self.agent_id,
            "event_type": self.event_type,
            "schema_version": self.schema_version,
            "timestamp_utc": self.timestamp_utc.isoformat(),
            "source": self.source,
            "payload": dict(self.payload),
            "execution_context": dict(self.execution_context),
        }


@dataclass(frozen=True, slots=True)
class AppendResult:
    envelope: EventEnvelope
    inserted: bool
    global_seq: int


def _hash(previous: str, row: Mapping[str, Any]) -> str:
    return sha256_bytes(
        canonical_json(
            {
                "prev_hash": previous,
                "event_id": row["event_id"],
                "correlation_id": row["correlation_id"],
                "causation_id": row["causation_id"],
                "mission_id": row["mission_id"],
                "engagement_id": row["engagement_id"],
                "agent_id": row["agent_id"],
                "event_type": row["event_type"],
                "schema_version": row["schema_version"],
                "timestamp_utc": row["timestamp_utc"],
                "source": row["source"],
                "payload_sha256": sha256_bytes(row["payload_json"].encode("utf-8")),
                "execution_context_sha256": sha256_bytes(
                    row["execution_context_json"].encode("utf-8")
                ),
            }
        )
    )


class EventStore:
    """Append-only event storage with idempotency, replay and dead letters."""

    def __init__(self, path: str | SqliteDatabase) -> None:
        self.db = path if isinstance(path, SqliteDatabase) else SqliteDatabase(path)
        self._lock = threading.RLock()
        self.db.executescript(_SCHEMA)

    def append(self, envelope: EventEnvelope) -> AppendResult:
        row = {
            "event_id": envelope.event_id,
            "correlation_id": envelope.correlation_id,
            "causation_id": envelope.causation_id,
            "mission_id": envelope.mission_id,
            "engagement_id": envelope.engagement_id,
            "agent_id": envelope.agent_id,
            "event_type": envelope.event_type,
            "schema_version": envelope.schema_version,
            "timestamp_utc": envelope.timestamp_utc.isoformat(),
            "source": envelope.source,
            "payload_json": canonical_json(dict(envelope.payload)).decode("utf-8"),
            "execution_context_json": canonical_json(
                dict(envelope.execution_context)
            ).decode("utf-8"),
        }
        with self._lock, self.db.transaction() as connection:
            existing = connection.execute(
                "SELECT global_seq FROM events WHERE event_id = ?",
                (envelope.event_id,),
            ).fetchone()
            if existing is not None:
                return AppendResult(envelope, False, int(existing["global_seq"]))
            previous_row = connection.execute(
                "SELECT entry_hash FROM events ORDER BY global_seq DESC LIMIT 1"
            ).fetchone()
            previous = str(previous_row["entry_hash"]) if previous_row else _GENESIS
            entry_hash = _hash(previous, row)
            cursor = connection.execute(
                "INSERT INTO events (event_id, correlation_id, causation_id, mission_id, "
                "engagement_id, agent_id, event_type, schema_version, timestamp_utc, "
                "source, payload_json, execution_context_json, recorded_at, prev_hash, "
                "entry_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    row["event_id"],
                    row["correlation_id"],
                    row["causation_id"],
                    row["mission_id"],
                    row["engagement_id"],
                    row["agent_id"],
                    row["event_type"],
                    row["schema_version"],
                    row["timestamp_utc"],
                    row["source"],
                    row["payload_json"],
                    row["execution_context_json"],
                    datetime.now(timezone.utc).isoformat(),
                    previous,
                    entry_hash,
                ),
            )
            return AppendResult(envelope, True, int(cursor.lastrowid))

    def read(
        self,
        *,
        after_seq: int = 0,
        limit: int = 500,
        correlation_id: str | None = None,
        engagement_id: str | None = None,
        mission_id: str | None = None,
        event_type: str | None = None,
    ) -> list[EventEnvelope]:
        limit = max(1, min(int(limit), 5000))
        clauses = ["global_seq > ?"]
        params: list[Any] = [int(after_seq)]
        if correlation_id:
            clauses.append("correlation_id = ?")
            params.append(correlation_id)
        if engagement_id:
            clauses.append("engagement_id = ?")
            params.append(engagement_id)
        if mission_id:
            clauses.append("mission_id = ?")
            params.append(mission_id)
        if event_type:
            clauses.append("event_type = ?")
            params.append(event_type)
        params.append(limit)
        rows = self.db.fetchall(
            "SELECT * FROM events WHERE " + " AND ".join(clauses) + " ORDER BY global_seq ASC LIMIT ?",
            tuple(params),
        )
        return [self._from_row(row) for row in rows]

    def replay(
        self,
        *,
        correlation_id: str | None = None,
        engagement_id: str | None = None,
        mission_id: str | None = None,
        batch_size: int = 500,
    ) -> Iterator[EventEnvelope]:
        cursor = 0
        while True:
            batch = self.read(
                after_seq=cursor,
                limit=batch_size,
                correlation_id=correlation_id,
                engagement_id=engagement_id,
                mission_id=mission_id,
            )
            if not batch:
                return
            for envelope in batch:
                yield envelope
            cursor = self._seq_of(batch[-1].event_id)

    def get(self, event_id: str) -> EventEnvelope | None:
        row = self.db.fetchone("SELECT * FROM events WHERE event_id = ?", (event_id,))
        return self._from_row(row) if row else None

    def count(self) -> int:
        row = self.db.fetchone("SELECT COUNT(*) AS total FROM events")
        return int(row["total"]) if row else 0

    def verify_chain(self) -> bool:
        previous = _GENESIS
        for row in self.db.fetchall("SELECT * FROM events ORDER BY global_seq ASC"):
            expected = _hash(previous, row)
            if row["prev_hash"] != previous or row["entry_hash"] != expected:
                return False
            previous = str(row["entry_hash"])
        return True

    # ------------------------------------------------------------------
    # Delivery bookkeeping
    # ------------------------------------------------------------------
    def mark_delivery(
        self,
        subscription_id: str,
        event_id: str,
        *,
        status: str,
        attempts: int,
        error: str | None = None,
    ) -> None:
        if status not in {"pending", "delivered", "failed", "dead"}:
            raise ValueError(f"invalid delivery status: {status}")
        self.db.execute(
            "INSERT INTO event_deliveries (subscription_id, event_id, status, attempts, "
            "last_error, updated_at) VALUES (?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(subscription_id, event_id) DO UPDATE SET status = excluded.status, "
            "attempts = excluded.attempts, last_error = excluded.last_error, "
            "updated_at = excluded.updated_at",
            (
                subscription_id,
                event_id,
                status,
                int(attempts),
                error,
                datetime.now(timezone.utc).isoformat(),
            ),
        )

    def is_delivered(self, subscription_id: str, event_id: str) -> bool:
        row = self.db.fetchone(
            "SELECT status FROM event_deliveries WHERE subscription_id = ? AND event_id = ?",
            (subscription_id, event_id),
        )
        return row is not None and row["status"] in {"delivered", "dead"}

    def undelivered(self, subscription_id: str, *, limit: int = 1000) -> list[EventEnvelope]:
        rows = self.db.fetchall(
            "SELECT e.* FROM events e LEFT JOIN event_deliveries d "
            "ON d.event_id = e.event_id AND d.subscription_id = ? "
            "WHERE d.event_id IS NULL OR d.status IN ('pending', 'failed') "
            "ORDER BY e.global_seq ASC LIMIT ?",
            (subscription_id, max(1, min(int(limit), 5000))),
        )
        return [self._from_row(row) for row in rows]

    def dead_letter(
        self,
        *,
        subscription_id: str,
        envelope: EventEnvelope,
        attempts: int,
        error: str,
    ) -> None:
        self.db.execute(
            "INSERT INTO dead_letters (subscription_id, event_id, attempts, error, "
            "payload_json, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (
                subscription_id,
                envelope.event_id,
                int(attempts),
                error,
                canonical_json(envelope.to_dict()).decode("utf-8"),
                datetime.now(timezone.utc).isoformat(),
            ),
        )
        self.mark_delivery(
            subscription_id,
            envelope.event_id,
            status="dead",
            attempts=attempts,
            error=error,
        )

    def list_dead_letters(self, *, limit: int = 100) -> list[dict[str, Any]]:
        rows = self.db.fetchall(
            "SELECT * FROM dead_letters ORDER BY id DESC LIMIT ?",
            (max(1, min(int(limit), 1000)),),
        )
        return [
            {
                "id": row["id"],
                "subscription_id": row["subscription_id"],
                "event_id": row["event_id"],
                "attempts": row["attempts"],
                "error": row["error"],
                "payload": json.loads(row["payload_json"]),
                "created_at": row["created_at"],
            }
            for row in rows
        ]

    def checkpoint(self, subscription_id: str, global_seq: int) -> None:
        self.db.execute(
            "INSERT INTO event_checkpoints (subscription_id, last_global_seq, updated_at) "
            "VALUES (?, ?, ?) ON CONFLICT(subscription_id) DO UPDATE SET "
            "last_global_seq = excluded.last_global_seq, updated_at = excluded.updated_at",
            (subscription_id, int(global_seq), datetime.now(timezone.utc).isoformat()),
        )

    def get_checkpoint(self, subscription_id: str) -> int:
        row = self.db.fetchone(
            "SELECT last_global_seq FROM event_checkpoints WHERE subscription_id = ?",
            (subscription_id,),
        )
        return int(row["last_global_seq"]) if row else 0

    def sequence(self, event_id: str) -> int:
        row = self.db.fetchone(
            "SELECT global_seq FROM events WHERE event_id = ?", (event_id,)
        )
        if row is None:
            raise EventStoreError(f"unknown event: {event_id}")
        return int(row["global_seq"])

    def _seq_of(self, event_id: str) -> int:
        return self.sequence(event_id)

    @staticmethod
    def _from_row(row: sqlite3.Row) -> EventEnvelope:
        timestamp = datetime.fromisoformat(str(row["timestamp_utc"]))
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=timezone.utc)
        return EventEnvelope(
            event_id=row["event_id"],
            correlation_id=row["correlation_id"],
            causation_id=row["causation_id"],
            mission_id=row["mission_id"],
            engagement_id=row["engagement_id"],
            agent_id=row["agent_id"],
            event_type=row["event_type"],
            schema_version=int(row["schema_version"]),
            timestamp_utc=timestamp,
            source=row["source"],
            payload=json.loads(row["payload_json"]),
            execution_context=json.loads(row["execution_context_json"]),
        )
