"""Almacenamiento SQLite para usuarios, misiones y eventos."""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import sqlite3
import threading
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

SCHEMA = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    role TEXT NOT NULL CHECK (role IN ('admin', 'user')),
    tenant_id TEXT NOT NULL DEFAULT 'default',
    key_id TEXT NOT NULL UNIQUE,
    key_salt TEXT NOT NULL,
    key_hash TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    expires_at TEXT,
    revoked_at TEXT,
    rotated_at TEXT,
    last_used_at TEXT
);

CREATE TABLE IF NOT EXISTS missions (
    id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    target TEXT NOT NULL,
    mode TEXT NOT NULL,
    profile TEXT NOT NULL,
    status TEXT NOT NULL,
    report_path TEXT,
    result_json TEXT,
    error TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mission_id TEXT NOT NULL REFERENCES missions(id) ON DELETE CASCADE,
    event_id TEXT NOT NULL,
    correlation_id TEXT NOT NULL,
    topic TEXT NOT NULL,
    type TEXT NOT NULL,
    source TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    timestamp TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_mission ON events(mission_id, id);
CREATE INDEX IF NOT EXISTS idx_missions_owner ON missions(owner_id, created_at);
"""

_USER_MIGRATIONS = {
    "tenant_id": "ALTER TABLE users ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'default'",
    "expires_at": "ALTER TABLE users ADD COLUMN expires_at TEXT",
    "revoked_at": "ALTER TABLE users ADD COLUMN revoked_at TEXT",
    "rotated_at": "ALTER TABLE users ADD COLUMN rotated_at TEXT",
    "last_used_at": "ALTER TABLE users ADD COLUMN last_used_at TEXT",
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _hash_key(secret: str, salt_hex: str | None = None) -> tuple[str, str]:
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", secret.encode("utf-8"), salt, 200_000)
    return salt.hex(), digest.hex()


def _is_future(value: str | None) -> bool:
    if not value:
        return True
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return False
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed > datetime.now(timezone.utc)


class Database:
    """Persistencia SQLite con operaciones thread-safe."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(str(self.path), timeout=30, check_same_thread=False)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 30000")
        return connection

    def _init_schema(self) -> None:
        with self._lock, closing(self._connect()) as connection, connection:
            connection.executescript(SCHEMA)
            connection.execute("PRAGMA journal_mode = WAL")
            columns = {
                str(row["name"])
                for row in connection.execute("PRAGMA table_info(users)").fetchall()
            }
            for name, statement in _USER_MIGRATIONS.items():
                if name not in columns:
                    connection.execute(statement)

    def _fetchone(self, sql: str, params: tuple[Any, ...] = ()) -> sqlite3.Row | None:
        with self._lock, closing(self._connect()) as connection:
            return connection.execute(sql, params).fetchone()

    def _fetchall(self, sql: str, params: tuple[Any, ...] = ()) -> list[sqlite3.Row]:
        with self._lock, closing(self._connect()) as connection:
            return list(connection.execute(sql, params).fetchall())

    def _write(self, sql: str, params: tuple[Any, ...] = ()) -> None:
        with self._lock, closing(self._connect()) as connection, connection:
            connection.execute(sql, params)

    # --- users ---------------------------------------------------------
    def create_user(
        self,
        username: str,
        *,
        role: str = "user",
        api_key: str | None = None,
        expires_at: str | None = None,
        tenant_id: str = "default",
    ) -> dict[str, Any]:
        if role not in {"admin", "user"}:
            raise ValueError("role debe ser 'admin' o 'user'")
        username = username.strip()
        if not username:
            raise ValueError("username no puede estar vacío")
        tenant_id = tenant_id.strip()
        if not tenant_id:
            raise ValueError("tenant_id no puede estar vacío")

        key = api_key or self._new_api_key()
        key_id, secret = self._split_api_key(key)
        salt_hex, hash_hex = _hash_key(secret)
        user_id = str(uuid4())
        try:
            self._write(
                "INSERT INTO users (id, username, role, tenant_id, key_id, key_salt, "
                "key_hash, active, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?)",
                (
                    user_id,
                    username,
                    role,
                    tenant_id,
                    key_id,
                    salt_hex,
                    hash_hex,
                    _now(),
                    expires_at,
                ),
            )
        except sqlite3.IntegrityError as exc:
            raise ValueError(f"usuario o API key ya existe: {username}") from exc
        return {
            "id": user_id,
            "username": username,
            "role": role,
            "tenant_id": tenant_id,
            "active": True,
            "created_at": _now(),
            "expires_at": expires_at,
            "revoked_at": None,
            "api_key": key,
        }

    @staticmethod
    def _new_api_key() -> str:
        return f"rt_{secrets.token_hex(4)}_{secrets.token_urlsafe(32)}"

    @staticmethod
    def _split_api_key(api_key: str) -> tuple[str, str]:
        parts = api_key.split("_", 2)
        if len(parts) != 3 or parts[0] != "rt" or not parts[1] or not parts[2]:
            raise ValueError("API key inválida; formato esperado rt_<key_id>_<secreto>")
        return parts[1], parts[2]

    def authenticate(self, api_key: str) -> dict[str, Any] | None:
        try:
            key_id, secret = self._split_api_key(api_key.strip())
        except ValueError:
            return None
        row = self._fetchone(
            "SELECT * FROM users WHERE key_id = ? AND active = 1", (key_id,)
        )
        if row is None:
            return None
        if row["revoked_at"] or not _is_future(row["expires_at"]):
            return None
        _, digest = _hash_key(secret, str(row["key_salt"]))
        if not hmac.compare_digest(digest, str(row["key_hash"])):
            return None
        self._write("UPDATE users SET last_used_at = ? WHERE id = ?", (_now(), row["id"]))
        return self._user_from_row(row)

    def ensure_admin(
        self, username: str = "admin", api_key: str | None = None
    ) -> str | None:
        row = self._fetchone("SELECT id FROM users WHERE role = 'admin' LIMIT 1")
        if row is not None:
            return None
        created = self.create_user(username, role="admin", api_key=api_key)
        return None if api_key else str(created["api_key"])

    def list_users(self) -> list[dict[str, Any]]:
        rows = self._fetchall("SELECT * FROM users ORDER BY created_at")
        return [self._user_from_row(row) for row in rows]

    def get_user(self, user_id: str) -> dict[str, Any] | None:
        row = self._fetchone("SELECT * FROM users WHERE id = ?", (user_id,))
        return self._user_from_row(row) if row else None

    def count_admins(self) -> int:
        row = self._fetchone("SELECT COUNT(*) AS total FROM users WHERE role = 'admin'")
        return int(row["total"]) if row else 0

    def set_active(self, user_id: str, active: bool) -> None:
        self._write(
            "UPDATE users SET active = ?, revoked_at = ? WHERE id = ?",
            (int(active), None if active else _now(), user_id),
        )

    def revoke_user(self, user_id: str) -> None:
        user = self.get_user(user_id)
        if user is None:
            raise KeyError(f"usuario desconocido: {user_id}")
        if user["role"] == "admin" and self.count_admins() <= 1:
            raise ValueError("no se puede revocar el último administrador")
        self.set_active(user_id, False)

    def set_expiry(self, user_id: str, expires_at: str | None) -> None:
        if expires_at is not None:
            try:
                datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
            except ValueError as exc:
                raise ValueError("expires_at debe ser ISO-8601") from exc
        if self.get_user(user_id) is None:
            raise KeyError(f"usuario desconocido: {user_id}")
        self._write("UPDATE users SET expires_at = ? WHERE id = ?", (expires_at, user_id))

    def rotate_key(self, user_id: str) -> str:
        if self.get_user(user_id) is None:
            raise KeyError(f"usuario desconocido: {user_id}")
        key = self._new_api_key()
        key_id, secret = self._split_api_key(key)
        salt_hex, hash_hex = _hash_key(secret)
        self._write(
            "UPDATE users SET key_id = ?, key_salt = ?, key_hash = ?, rotated_at = ? "
            "WHERE id = ?",
            (key_id, salt_hex, hash_hex, _now(), user_id),
        )
        return key

    @staticmethod
    def _user_from_row(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "username": row["username"],
            "role": row["role"],
            "tenant_id": row["tenant_id"],
            "active": bool(row["active"]),
            "created_at": row["created_at"],
            "expires_at": row["expires_at"],
            "revoked_at": row["revoked_at"],
        }

    # --- missions ------------------------------------------------------
    def create_mission(
        self,
        mission_id: str,
        owner_id: str,
        target: str,
        mode: str,
        profile: str,
        report_path: str | None = None,
    ) -> dict[str, Any]:
        now = _now()
        self._write(
            "INSERT INTO missions (id, owner_id, target, mode, profile, status, "
            "report_path, created_at, updated_at) VALUES (?, ?, ?, ?, ?, 'queued', ?, ?, ?)",
            (mission_id, owner_id, target, mode, profile, report_path, now, now),
        )
        mission = self.get_mission(mission_id)
        if mission is None:
            raise RuntimeError("no se pudo crear la misión")
        return mission

    def get_mission(
        self, mission_id: str, *, owner_id: str | None = None
    ) -> dict[str, Any] | None:
        if owner_id is None:
            row = self._fetchone("SELECT * FROM missions WHERE id = ?", (mission_id,))
        else:
            row = self._fetchone(
                "SELECT * FROM missions WHERE id = ? AND owner_id = ?",
                (mission_id, owner_id),
            )
        return self._mission_from_row(row) if row else None

    def list_missions(
        self, *, owner_id: str | None = None, limit: int = 50, offset: int = 0
    ) -> list[dict[str, Any]]:
        if owner_id is None:
            rows = self._fetchall(
                "SELECT * FROM missions ORDER BY created_at DESC LIMIT ? OFFSET ?",
                (limit, offset),
            )
        else:
            rows = self._fetchall(
                "SELECT * FROM missions WHERE owner_id = ? "
                "ORDER BY created_at DESC LIMIT ? OFFSET ?",
                (owner_id, limit, offset),
            )
        return [self._mission_from_row(row) for row in rows]

    def update_status(
        self,
        mission_id: str,
        status: str,
        *,
        result: dict[str, Any] | None = None,
        error: str | None = None,
    ) -> None:
        self._write(
            "UPDATE missions SET status = ?, result_json = ?, error = ?, updated_at = ? "
            "WHERE id = ?",
            (
                status,
                json.dumps(result, ensure_ascii=False) if result is not None else None,
                error,
                _now(),
                mission_id,
            ),
        )

    def set_report_path(self, mission_id: str, report_path: str) -> None:
        self._write(
            "UPDATE missions SET report_path = ?, updated_at = ? WHERE id = ?",
            (report_path, _now(), mission_id),
        )

    @staticmethod
    def _mission_from_row(row: sqlite3.Row) -> dict[str, Any]:
        result = None
        if row["result_json"]:
            try:
                result = json.loads(row["result_json"])
            except json.JSONDecodeError:
                result = None
        return {
            "id": row["id"],
            "owner_id": row["owner_id"],
            "target": row["target"],
            "mode": row["mode"],
            "profile": row["profile"],
            "status": row["status"],
            "report_path": row["report_path"],
            "result": result,
            "error": row["error"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    # --- events --------------------------------------------------------
    def record_event(self, mission_id: str, event: Any) -> None:
        payload = event.payload if hasattr(event, "payload") else event.get("payload", {})
        event_id = getattr(event, "event_id", "") or event.get("event_id", "")
        correlation_id = getattr(event, "correlation_id", "") or event.get(
            "correlation_id", ""
        )
        topic = getattr(event, "topic", "") or event.get("topic", "")
        event_type = getattr(event, "type", "") or event.get("type", "")
        source = getattr(event, "source", "") or event.get("source", "")
        timestamp = getattr(event, "timestamp", None)
        timestamp_str = timestamp.isoformat() if hasattr(timestamp, "isoformat") else str(
            event.get("timestamp", _now())
        )
        self._write(
            "INSERT INTO events (mission_id, event_id, correlation_id, topic, type, "
            "source, payload_json, timestamp) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                mission_id,
                str(event_id),
                str(correlation_id),
                str(topic),
                str(event_type),
                str(source),
                json.dumps(payload, ensure_ascii=False),
                timestamp_str,
            ),
        )

    def list_events(
        self,
        mission_id: str,
        *,
        owner_id: str | None = None,
        after_id: int = 0,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        if self.get_mission(mission_id, owner_id=owner_id) is None:
            return []
        rows = self._fetchall(
            "SELECT * FROM events WHERE mission_id = ? AND id > ? "
            "ORDER BY id ASC LIMIT ?",
            (mission_id, after_id, limit),
        )
        return [
            {
                "id": row["id"],
                "event_id": row["event_id"],
                "correlation_id": row["correlation_id"],
                "topic": row["topic"],
                "type": row["type"],
                "source": row["source"],
                "payload": json.loads(row["payload_json"]),
                "timestamp": row["timestamp"],
            }
            for row in rows
        ]
