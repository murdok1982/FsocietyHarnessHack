"""HMAC-SHA256 signing for versioned authorization documents.

A symmetric secret is appropriate for a local-first deployment where the
issuer and verifier are the same trust domain.  The signature covers every
authorization-relevant field through canonical JSON and uses constant-time
comparison.  Secrets are never stored in documents or logs.
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass, replace
from datetime import datetime
from typing import Any, Mapping

from fsociety.security.authorization.models import (
    Approval,
    AuthorizationDocument,
    Operation,
    ScopeError,
    ScopeTarget,
)
from fsociety.shared.canonical import constant_time_equals
from fsociety.shared.errors import AuthorizationDenied

_DOMAIN = b"fsociety.authorization.v1\x00"
_MIN_SECRET_LENGTH = 32


class AuthorizationSignatureError(AuthorizationDenied):
    code = "authorization_signature_error"


@dataclass(frozen=True, slots=True)
class SigningKey:
    secret: bytes
    key_id: str

    def __post_init__(self) -> None:
        if len(self.secret) < _MIN_SECRET_LENGTH:
            raise ValueError(
                f"authorization secret must be at least {_MIN_SECRET_LENGTH} bytes"
            )
        if not self.key_id.strip():
            raise ValueError("key_id is required")

    @classmethod
    def from_text(cls, secret: str, *, key_id: str = "local-v1") -> "SigningKey":
        return cls(secret=secret.encode("utf-8"), key_id=key_id)

    def sign(self, payload: bytes) -> str:
        return hmac.new(self.secret, _DOMAIN + payload, hashlib.sha256).hexdigest()

    def verify(self, payload: bytes, signature: str) -> bool:
        if not signature:
            return False
        return constant_time_equals(self.sign(payload), signature)

    def sign_document(self, document: AuthorizationDocument) -> AuthorizationDocument:
        if document.signature:
            raise ValueError("document is already signed")
        unsigned = replace(document, key_id=self.key_id, signature="")
        signature = self.sign(unsigned.signing_bytes())
        return replace(unsigned, signature=signature)

    def verify_document(self, document: AuthorizationDocument) -> None:
        if not document.signature:
            raise AuthorizationSignatureError("authorization document is unsigned")
        if document.key_id and document.key_id != self.key_id:
            raise AuthorizationSignatureError(
                "authorization document was signed with an unknown key"
            )
        if not self.verify(document.signing_bytes(), document.signature):
            raise AuthorizationSignatureError(
                "authorization document signature is invalid"
            )


def _parse_time(value: Any, *, field: str) -> datetime:
    if isinstance(value, datetime):
        parsed = value
    else:
        try:
            parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        except ValueError as exc:
            raise ScopeError(f"invalid {field} timestamp") from exc
    if parsed.tzinfo is None:
        raise ScopeError(f"{field} must include a timezone")
    return parsed


def parse_document(data: Mapping[str, Any]) -> AuthorizationDocument:
    """Parse an untrusted mapping into an unsigned document.

    Signature verification is deliberately a separate step so callers cannot
    accidentally treat a parsed document as trusted.
    """

    if not isinstance(data, Mapping):
        raise ScopeError("authorization document must be an object")
    try:
        operations = tuple(Operation(item) for item in data["operations"])
        targets = tuple(
            ScopeTarget.parse(
                str(item["value"]),
                include_subdomains=bool(item.get("include_subdomains", False)),
            )
            if isinstance(item, Mapping)
            else ScopeTarget.parse(str(item))
            for item in data["targets"]
        )
        approvals = tuple(
            Approval(
                approval_id=str(item["approval_id"]),
                operation=Operation(item["operation"]),
                approver_id=str(item["approver_id"]),
                approved_at=_parse_time(item["approved_at"], field="approved_at"),
                expires_at=_parse_time(item["expires_at"], field="approval expires_at"),
                note=str(item.get("note", "")),
            )
            for item in data.get("approvals", [])
        )
    except KeyError as exc:
        raise ScopeError(f"authorization document is missing {exc}") from exc
    except (TypeError, ValueError) as exc:
        if isinstance(exc, ScopeError):
            raise
        raise ScopeError(str(exc)) from exc

    return AuthorizationDocument(
        doc_id=str(data["doc_id"]),
        tenant_id=str(data["tenant_id"]),
        engagement_id=str(data["engagement_id"]),
        issuer=str(data.get("issuer", "unknown")),
        issued_at=_parse_time(data["issued_at"], field="issued_at"),
        not_before=_parse_time(data["not_before"], field="not_before"),
        expires_at=_parse_time(data["expires_at"], field="expires_at"),
        operations=operations,
        targets=targets,
        allowed_agents=tuple(str(item) for item in data.get("allowed_agents", [])),
        allowed_ports=tuple(int(item) for item in data.get("allowed_ports", (443, 80))),
        approvals=approvals,
        schema_version=str(data.get("schema_version", "1")),
        key_id=str(data.get("key_id", "")),
        signature=str(data.get("signature", "")),
    )


def load_signed_document(
    data: Mapping[str, Any], key: SigningKey
) -> AuthorizationDocument:
    document = parse_document(data)
    key.verify_document(document)
    return document
