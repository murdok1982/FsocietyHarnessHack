"""Identifier helpers."""

from __future__ import annotations

import re
import uuid

_ID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.:-]{1,95}$")


def new_id(prefix: str) -> str:
    """Return a sortable, prefixed identifier (prefix + UUID4 hex)."""

    cleaned = re.sub(r"[^A-Za-z0-9_.-]", "", prefix).lower() or "id"
    return f"{cleaned}_{uuid.uuid4().hex}"


def validate_id(value: str, *, field: str = "id") -> str:
    if not _ID_RE.fullmatch(value):
        raise ValueError(
            f"{field} must start with a letter and contain only letters, digits, "
            "'.', ':', '_' or '-' (2-96 characters)"
        )
    return value
