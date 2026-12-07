from __future__ import annotations

import pytest

from fsociety.security.authorization.models import AuthorizationContext, Operation, ReasonCode
from fsociety.security.authorization.engine import AuthorizationPolicyEngine
from fsociety.security.authorization.resolver import StaticResolver
from fsociety.security.authorization.validator import TargetValidationError, TargetValidator

from .conftest import ENGAGEMENT, TENANT, issue


def context(operation=Operation.HTTP_REQUEST, target="example.com"):
    return AuthorizationContext.create(
        tenant_id=TENANT,
        engagement_id=ENGAGEMENT,
        principal_id="principal-1",
        operation=operation,
        target=target,
    )


@pytest.mark.asyncio
async def test_network_authorization_pins_public_ip(engine: AuthorizationPolicyEngine) -> None:
    issue(engine)
    decision, pinned = await engine.authorize_network(
        context(), scheme="https", host="example.com", port=443
    )
    assert decision.allowed
    assert pinned is not None
    assert pinned.ip == "93.184.216.34"
    assert pinned.connection_url() == "https://93.184.216.34"
    assert pinned.host_header() == "example.com"
    assert decision.resolved_ips == ("93.184.216.34",)


@pytest.mark.asyncio
async def test_network_rejects_private_resolution(engine: AuthorizationPolicyEngine, resolver: StaticResolver) -> None:
    issue(engine)
    resolver._records["example.com"] = ("127.0.0.1",)
    decision, pinned = await engine.authorize_network(
        context(), scheme="https", host="example.com", port=443
    )
    assert not decision.allowed
    assert decision.reason is ReasonCode.PRIVATE_ADDRESS
    assert pinned is None


@pytest.mark.asyncio
async def test_dns_rebinding_is_detected_on_each_request(
    engine: AuthorizationPolicyEngine, resolver: StaticResolver
) -> None:
    issue(engine)
    first, pinned = await engine.authorize_network(
        context(), scheme="https", host="example.com", port=443
    )
    assert first.allowed and pinned is not None
    resolver._records["example.com"] = ("10.0.0.5",)
    second, _ = await engine.authorize_network(
        context(), scheme="https", host="example.com", port=443
    )
    assert not second.allowed
    assert second.reason is ReasonCode.PRIVATE_ADDRESS


@pytest.mark.asyncio
async def test_private_addresses_allowed_only_in_explicit_test_mode(
    signing_key, clock, resolver: StaticResolver
) -> None:
    engine = AuthorizationPolicyEngine(
        signing_key=signing_key,
        clock=clock,
        resolver=resolver,
        allow_private=True,
    )
    issue(engine, targets=("127.0.0.1",))
    decision, pinned = await engine.authorize_network(
        context(target="127.0.0.1"), scheme="http", host="127.0.0.1", port=80
    )
    assert decision.allowed
    assert pinned is not None


@pytest.mark.asyncio
async def test_resolved_ip_scope_can_be_required(
    signing_key, clock, resolver: StaticResolver
) -> None:
    engine = AuthorizationPolicyEngine(
        signing_key=signing_key,
        clock=clock,
        resolver=resolver,
        require_resolved_ip_scope=True,
    )
    issue(engine, targets=("example.com",))
    denied, _ = await engine.authorize_network(
        context(), scheme="https", host="example.com", port=443
    )
    assert not denied.allowed
    assert denied.reason is ReasonCode.RESOLVED_IP_NOT_AUTHORIZED

    first_document = engine.list_documents(tenant_id=TENANT, engagement_id=ENGAGEMENT)[0]
    engine.revoke_document(
        first_document["doc_id"], actor="pytest", reason="replace with address-level scope"
    )
    issue(engine, targets=("example.com", "93.184.216.0/24"))
    allowed, _ = await engine.authorize_network(
        context(), scheme="https", host="example.com", port=443
    )
    assert allowed.allowed


@pytest.mark.asyncio
async def test_redirected_host_is_reauthorized(engine: AuthorizationPolicyEngine) -> None:
    issue(engine)
    decision, _ = await engine.authorize_network(
        context(target="evil.test"), scheme="https", host="evil.test", port=443
    )
    assert not decision.allowed
    assert decision.reason is ReasonCode.TARGET_NOT_AUTHORIZED


@pytest.mark.asyncio
async def test_target_validator_rejects_invalid_host(engine, clock, resolver) -> None:
    validator = TargetValidator(resolver)
    document = issue(engine)
    with pytest.raises(TargetValidationError) as error:
        await validator.validate("bad host", 443, document)
    assert error.value.reason is ReasonCode.INVALID_TARGET
