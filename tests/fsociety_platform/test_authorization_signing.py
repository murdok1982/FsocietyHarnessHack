from __future__ import annotations

from datetime import timedelta

import pytest

from fsociety.security.authorization.engine import AuthorizationPolicyEngine
from fsociety.security.authorization.models import Operation, ScopeTarget
from fsociety.security.authorization.signing import (
    AuthorizationSignatureError,
    SigningKey,
    parse_document,
)


def _issue(engine: AuthorizationPolicyEngine, *, operations=None, targets=None):
    return engine.issue_document(
        tenant_id="t",
        engagement_id="e",
        issuer="pytest",
        operations=operations or [Operation.PASSIVE_OSINT],
        targets=targets or ["example.com"],
        duration=timedelta(hours=1),
    )


def test_signed_document_roundtrip(signing_key: SigningKey) -> None:
    engine = AuthorizationPolicyEngine(signing_key=signing_key)
    document = _issue(engine)
    parsed = parse_document(document.to_public_dict())
    signing_key.verify_document(parsed)
    assert parsed.digest() == document.digest()
    assert parsed.signed


def test_tampered_document_is_rejected(signing_key: SigningKey) -> None:
    engine = AuthorizationPolicyEngine(signing_key=signing_key)
    document = _issue(engine)
    data = document.to_public_dict()
    data["targets"] = [
        {"value": "evil.example", "kind": "domain", "include_subdomains": True}
    ]
    with pytest.raises(AuthorizationSignatureError):
        signing_key.verify_document(parse_document(data))


def test_wrong_key_is_rejected(signing_key: SigningKey) -> None:
    engine = AuthorizationPolicyEngine(signing_key=signing_key)
    document = _issue(engine)
    other = SigningKey.from_text("b" * 32, key_id="test-key")
    with pytest.raises(AuthorizationSignatureError):
        other.verify_document(document)


def test_short_secret_is_rejected() -> None:
    with pytest.raises(ValueError):
        SigningKey.from_text("too-short")


def test_domain_subdomain_boundary() -> None:
    target = ScopeTarget.parse("example.com", include_subdomains=True)
    assert target.covers("example.com")
    assert target.covers("api.example.com")
    assert not target.covers("badexample.com")
    assert not target.covers("example.com.evil.test")
    assert not target.covers("sub.badexample.com")


def test_ipv6_cidr_matching() -> None:
    target = ScopeTarget.parse("2001:4860::/32")
    assert target.covers("2001:4860:4860::8888")
    assert not target.covers("2001:db8::1")
    assert target.kind.value == "cidr"


def test_documents_require_targets_and_operations(signing_key: SigningKey) -> None:
    engine = AuthorizationPolicyEngine(signing_key=signing_key)
    with pytest.raises(ValueError):
        engine.issue_document(
            tenant_id="t",
            engagement_id="e",
            issuer="pytest",
            operations=[],
            targets=["example.com"],
        )
    with pytest.raises(ValueError):
        engine.issue_document(
            tenant_id="t",
            engagement_id="e",
            issuer="pytest",
            operations=[Operation.PASSIVE_OSINT],
            targets=[],
        )


def test_admin_operation_cannot_be_delegated(signing_key: SigningKey) -> None:
    engine = AuthorizationPolicyEngine(signing_key=signing_key)
    with pytest.raises(ValueError, match="ADMIN"):
        engine.issue_document(
            tenant_id="t",
            engagement_id="e",
            issuer="pytest",
            operations=[Operation.ADMIN],
            targets=["example.com"],
        )
