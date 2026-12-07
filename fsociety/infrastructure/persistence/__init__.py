"""Persistence adapters backed by SQLite by default."""

from __future__ import annotations

from fsociety.infrastructure.persistence.sqlite import SqliteDatabase

__all__ = ["SqliteDatabase"]
