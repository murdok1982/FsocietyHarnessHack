"""Deterministic canonicalisation and hashing helpers.

Signatures, audit hash chains and evidence manifests must be reproducible
across processes and platforms.  ``canonical_json`` is the single
canonicalisation primitive used for all of them.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from datetime import date, datetime
from enum import Enum
from typing import Any


def _default(value: Any) -> Any:
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, (set, frozenset)):
        return sorted(value, key=str)
    if isinstance(value, bytes):
        return value.hex()
    raise TypeError(f"object of type {type(value).__name__} is not JSON serialisable")


def canonical_json(value: Any) -> bytes:
    """Return a stable UTF-8 JSON encoding.

    Keys are sorted, separators are compact, Unicode is preserved and
    non-finite floats are rejected by ``json.dumps``.
    """

    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
        default=_default,
    ).encode("utf-8")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_hex(value: str | bytes) -> str:
    if isinstance(value, str):
        value = value.encode("utf-8")
    return sha256_bytes(value)


def constant_time_equals(left: str, right: str) -> bool:
    """Compare two hex/text strings without leaking their common prefix."""

    return hmac.compare_digest(left.encode("utf-8"), right.encode("utf-8"))


_SENSITIVE_KEYS = frozenset(
    {
        "api_key",
        "apikey",
        "authorization",
        "cookie",
        "credentials",
        "key",
        "password",
        "secret",
        "session",
        "set-cookie",
        "token",
        "x-api-key",
    }
)


def is_sensitive_key(key: str) -> bool:
    normalised = key.strip().lower().replace("-", "_")
    return normalised in _SENSITIVE_KEYS or normalised.endswith(
        ("_token", "_secret", "_password", "_api_key")
    )


def redact_mapping(values: dict[str, Any]) -> dict[str, Any]:
    """Return a copy with credential-like values replaced by ``[REDACTED]``."""

    redacted: dict[str, Any] = {}
    for key, value in values.items():
        if is_sensitive_key(str(key)):
            redacted[key] = "[REDACTED]"
        elif isinstance(value, dict):
            redacted[key] = redact_mapping(value)
        else:
            redacted[key] = value
    return redacted
