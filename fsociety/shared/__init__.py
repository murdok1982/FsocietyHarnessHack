"""Cross-cutting utilities with no domain or infrastructure dependencies."""

from __future__ import annotations

from fsociety.shared.canonical import canonical_json, sha256_bytes, sha256_hex
from fsociety.shared.errors import (
    AuthorizationDenied,
    ConfigurationError,
    ConflictError,
    EvidenceIntegrityError,
    FsocietyError,
    NetworkPolicyViolation,
    NotFoundError,
    ValidationFailure,
)

__all__ = [
    "AuthorizationDenied",
    "ConfigurationError",
    "ConflictError",
    "EvidenceIntegrityError",
    "FsocietyError",
    "NetworkPolicyViolation",
    "NotFoundError",
    "ValidationFailure",
    "canonical_json",
    "sha256_bytes",
    "sha256_hex",
]
