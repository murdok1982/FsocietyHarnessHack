"""Exception hierarchy shared by the platform."""

from __future__ import annotations

from typing import Any


class FsocietyError(Exception):
    """Base class for expected, user-actionable platform errors."""

    code = "fsociety_error"

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.details = details or {}

    def to_dict(self) -> dict[str, Any]:
        return {"code": self.code, "message": self.message, "details": self.details}


class ConfigurationError(FsocietyError):
    code = "configuration_error"


class ValidationFailure(FsocietyError):
    code = "validation_failure"


class AuthorizationDenied(FsocietyError):
    """Raised when the policy engine denies an operation.

    ``decision`` is the immutable :class:`~fsociety.security.authorization.models.PolicyDecision`
    that produced the denial, so callers can surface an explainable reason.
    """

    code = "authorization_denied"

    def __init__(self, message: str, *, decision: Any | None = None) -> None:
        super().__init__(message)
        self.decision = decision


class NetworkPolicyViolation(FsocietyError):
    code = "network_policy_violation"


class EvidenceIntegrityError(FsocietyError):
    code = "evidence_integrity_error"


class NotFoundError(FsocietyError):
    code = "not_found"


class ConflictError(FsocietyError):
    code = "conflict"
