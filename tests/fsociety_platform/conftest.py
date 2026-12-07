from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from fsociety.security.authorization.audit import InMemoryAuditLog
from fsociety.security.authorization.engine import AuthorizationPolicyEngine
from fsociety.security.authorization.models import Operation
from fsociety.security.authorization.resolver import StaticResolver
from fsociety.security.authorization.signing import SigningKey
from fsociety.shared.clock import FrozenClock

SECRET = "test-authorization-secret-with-32-bytes!"
TENANT = "tenant-a"
ENGAGEMENT = "engagement-a"


@pytest.fixture
def clock() -> FrozenClock:
    return FrozenClock(datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc))


@pytest.fixture
def signing_key() -> SigningKey:
    return SigningKey.from_text(SECRET, key_id="test-key")


@pytest.fixture
def resolver() -> StaticResolver:
    return StaticResolver({"example.com": ("93.184.216.34",)})


@pytest.fixture
def engine(
    clock: FrozenClock, signing_key: SigningKey, resolver: StaticResolver
) -> AuthorizationPolicyEngine:
    return AuthorizationPolicyEngine(
        signing_key=signing_key,
        audit_log=InMemoryAuditLog(),
        clock=clock,
        resolver=resolver,
        allow_private=False,
    )


def issue(
    engine: AuthorizationPolicyEngine,
    *,
    targets=("example.com",),
    operations=(Operation.PASSIVE_OSINT, Operation.HTTP_REQUEST),
    hours: int = 24,
    allowed_agents=(),
    allowed_ports=(443, 80),
    approvals=(),
    include_subdomains: bool = True,
):
    return engine.issue_document(
        tenant_id=TENANT,
        engagement_id=ENGAGEMENT,
        issuer="pytest",
        operations=operations,
        targets=targets,
        duration=timedelta(hours=hours),
        allowed_agents=allowed_agents,
        allowed_ports=allowed_ports,
        approvals=approvals,
        include_subdomains=include_subdomains,
    )
