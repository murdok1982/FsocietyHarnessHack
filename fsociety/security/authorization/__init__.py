"""Authorization package exports."""

from __future__ import annotations

from fsociety.security.authorization.audit import (
    AuditLog,
    InMemoryAuditLog,
    SqliteAuditLog,
)
from fsociety.security.authorization.engine import AuthorizationPolicyEngine
from fsociety.security.authorization.models import (
    Approval,
    AuthorizationContext,
    AuthorizationDocument,
    Operation,
    PinnedTarget,
    PolicyDecision,
    ReasonCode,
    ScopeTarget,
    TargetKind,
)
from fsociety.security.authorization.resolver import (
    ResolutionError,
    Resolver,
    StaticResolver,
    SystemResolver,
)
from fsociety.security.authorization.signing import (
    AuthorizationSignatureError,
    SigningKey,
    load_signed_document,
    parse_document,
)
from fsociety.security.authorization.validator import (
    TargetValidationError,
    TargetValidator,
    ValidatedTarget,
)

__all__ = [
    "Approval",
    "AuditLog",
    "AuthorizationContext",
    "AuthorizationDocument",
    "AuthorizationPolicyEngine",
    "AuthorizationSignatureError",
    "InMemoryAuditLog",
    "Operation",
    "PinnedTarget",
    "PolicyDecision",
    "ReasonCode",
    "ResolutionError",
    "Resolver",
    "ScopeTarget",
    "SigningKey",
    "SqliteAuditLog",
    "StaticResolver",
    "SystemResolver",
    "TargetKind",
    "TargetValidationError",
    "TargetValidator",
    "ValidatedTarget",
    "load_signed_document",
    "parse_document",
]
