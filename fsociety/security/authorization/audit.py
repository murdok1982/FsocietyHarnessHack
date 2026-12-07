"""Append-only, hash-chained audit log for policy and network events."""

from __future__ import annotations

import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Mapping, Protocol

from fsociety.infrastructure.persistence.sqlite import SqliteDatabase
from fsociety.shared.canonical import canonical_json, sha256_bytes

_GENESIS = "0" * 64

_SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    category TEXT NOT NULL,
    created_at TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL UNIQUE
);
CREATE INDEX IF NOT EXISTS idx_audit_category ON audit_log(category, id);
"""


class AuditLog(Protocol):
    def append(self, category: str, payload: Mapping[str, Any]) -> str: ...

    def entries(
        self, *, category: str | None = None, limit: int = 100, offset: int = 0
    ) -> list[dict[str, Any]]: ...

    def verify_chain(self) -> bool: ...


def _entry_hash(prev_hash: str, category: str, created_at: str, payload: bytes) -> str:
    return sha256_bytes(
        canonical_json(
            {
                "prev_hash": prev_hash,
                "category": category,
                "created_at": created_at,
                "payload_sha256": sha256_bytes(payload),
            }
        )
    )


@dataclass(slots=True)
class _Entry:
    category: str
    created_at: str
    payload: dict[str, Any]
    prev_hash: str
    entry_hash: str


class InMemoryAuditLog:
    def __init__(self) -> None:
        self._entries: list[_Entry] = []
        self._lock = threading.RLock()

    def append(self, category: str, payload: Mapping[str, Any]) -> str:
        with self._lock:
            created_at = datetime.now(timezone.utc).isoformat()
            previous = self._entries[-1].entry_hash if self._entries else _GENESIS
            body = dict(payload)
            entry_hash = _entry_hash(
                previous, category, created_at, canonical_json(body)
            )
            self._entries.append(_Entry(category, created_at, body, previous, entry_hash))
            return entry_hash

    def entries(
        self, *, category: str | None = None, limit: int = 100, offset: int = 0
    ) -> list[dict[str, Any]]:
        with self._lock:
            selected = [
                entry for entry in self._entries if category is None or entry.category == category
            ]
        sliced = selected[offset : offset + limit]
        return [
            {
                "category": entry.category,
                "created_at": entry.created_at,
                "payload": entry.payload,
                "prev_hash": entry.prev_hash,
                "entry_hash": entry.entry_hash,
            }
            for entry in sliced
        ]

    def verify_chain(self) -> bool:
        with self._lock:
            previous = _GENESIS
            for entry in self._entries:
                expected = _entry_hash(
                    previous, entry.category, entry.created_at, canonical_json(entry.payload)
                )
                if entry.prev_hash != previous or entry.entry_hash != expected:
                    return False
                previous = entry.entry_hash
        return True

    def __len__(self) -> int:
        return len(self._entries)


class SqliteAuditLog:
    """Durable hash-chained audit log.

    The chain detects accidental or malicious modification of stored rows,
    provided an operator has published a checkpoint hash elsewhere.  It is
    not a substitute for WORM storage.
    """

    def __init__(self, db: SqliteDatabase) -> None:
        self.db = db
        self._lock = threading.RLock()
        self.db.executescript(_SCHEMA)

    def append(self, category: str, payload: Mapping[str, Any]) -> str:
        created_at = datetime.now(timezone.utc).isoformat()
        body = dict(payload)
        with self._lock, self.db.transaction() as connection:
            row = connection.execute(
                "SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1"
            ).fetchone()
            previous = str(row["entry_hash"]) if row else _GENESIS
            entry_hash = _entry_hash(
                previous, category, created_at, canonical_json(body)
            )
            connection.execute(
                "INSERT INTO audit_log (category, created_at, payload_json, prev_hash, "
                "entry_hash) VALUES (?, ?, ?, ?, ?)",
                (
                    category,
                    created_at,
                    canonical_json(body).decode("utf-8"),
                    previous,
                    entry_hash,
                ),
            )
        return entry_hash

    def entries(
        self, *, category: str | None = None, limit: int = 100, offset: int = 0
    ) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 1000))
        offset = max(0, int(offset))
        if category is None:
            rows = self.db.fetchall(
                "SELECT * FROM audit_log ORDER BY id ASC LIMIT ? OFFSET ?",
                (limit, offset),
            )
        else:
            rows = self.db.fetchall(
                "SELECT * FROM audit_log WHERE category = ? ORDER BY id ASC "
                "LIMIT ? OFFSET ?",
                (category, limit, offset),
            )
        return [
            {
                "id": row["id"],
                "category": row["category"],
                "created_at": row["created_at"],
                "payload": _loads(row["payload_json"]),
                "prev_hash": row["prev_hash"],
                "entry_hash": row["entry_hash"],
            }
            for row in rows
        ]

    def verify_chain(self) -> bool:
        previous = _GENESIS
        rows = self.db.fetchall("SELECT * FROM audit_log ORDER BY id ASC")
        for row in rows:
            body = _loads(row["payload_json"])
            expected = _entry_hash(
                previous, row["category"], row["created_at"], canonical_json(body)
            )
            if row["prev_hash"] != previous or row["entry_hash"] != expected:
                return False
            previous = str(row["entry_hash"])
        return True


def _loads(value: Any) -> Any:
    import json

    return json.loads(str(value))
