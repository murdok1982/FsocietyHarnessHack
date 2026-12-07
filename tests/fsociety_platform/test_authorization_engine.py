from __future__ import annotations

from datetime import timedelta

import pytest

from fsociety.security.authorization.models import (
    Approval,
    AuthorizationContext,
    Operation,
    ReasonCode,
)
from fsociety.security.authorization.engine import AuthorizationPolicyEngine
from fsociety.shared.clock import FrozenClock

from .conftest import ENGAGEMENT, TENANT, issue


def context(
    *,
    operation=Operation.PASSIVE_OSINT,
    target="example.com",
    tenant=TENANT,
    engagement=ENGAGEMENT,
    permissions=(),
    agent_id=None,
    port=None,
    metadata=None,
):
    return AuthorizationContext.create(
        tenant_id=tenant,
        engagement_id=engagement,
        principal_id="principal-1",
        operation=operation,
        target=target,
        permissions=tuple(permissions),
        agent_id=agent_id,
        port=port,
        metadata=dict(metadata or {}),
    )


def test_default_deny_without_document(engine: AuthorizationPolicyEngine) -> None:
    decision = engine.authorize(context())
    assert not decision.allowed
    assert decision.reason is ReasonCode.NO_DOCUMENT


def test_allowed_operation_and_scope(engine: AuthorizationPolicyEngine) -> None:
    issue(engine)
    decision = engine.authorize(context())
    assert decision.allowed
    assert decision.reason is ReasonCode.ALLOWED
    assert decision.document_id


def test_tenant_mismatch_is_denied(engine: AuthorizationPolicyEngine) -> None:
    issue(engine)
    decision = engine.authorize(context(tenant="tenant-b"))
    assert not decision.allowed
    assert decision.reason is ReasonCode.TENANT_MISMATCH


def test_operation_not_granted(engine: AuthorizationPolicyEngine) -> None:
    issue(engine, operations=(Operation.PASSIVE_OSINT,))
    decision = engine.authorize(context(operation=Operation.HTTP_REQUEST))
    assert not decision.allowed
    assert decision.reason is ReasonCode.OPERATION_NOT_AUTHORIZED


def test_target_boundary_is_enforced(engine: AuthorizationPolicyEngine) -> None:
    issue(engine)
    decision = engine.authorize(context(target="badexample.com"))
    assert not decision.allowed
    assert decision.reason is ReasonCode.TARGET_NOT_AUTHORIZED


def test_ports_are_enforced(engine: AuthorizationPolicyEngine) -> None:
    issue(engine, allowed_ports=(443,))
    decision = engine.authorize(context(operation=Operation.HTTP_REQUEST, port=8443))
    assert not decision.allowed
    assert decision.reason is ReasonCode.PORT_NOT_AUTHORIZED


def test_expiry_is_enforced(engine: AuthorizationPolicyEngine, clock: FrozenClock) -> None:
    issue(engine, hours=1)
    assert engine.authorize(context()).allowed
    clock.advance(3601)
    decision = engine.authorize(context())
    assert not decision.allowed
    assert decision.reason is ReasonCode.DOCUMENT_EXPIRED


def test_not_before_is_enforced(
    engine: AuthorizationPolicyEngine, clock: FrozenClock
) -> None:
    issue(engine, hours=1)
    clock.advance(-7200)
    decision = engine.authorize(context())
    assert not decision.allowed
    assert decision.reason is ReasonCode.DOCUMENT_NOT_YET_VALID


def test_revocation_denies_and_blocks_inflight_recheck(
    engine: AuthorizationPolicyEngine,
) -> None:
    document = issue(engine)
    assert engine.ensure_active(document.doc_id, engagement_id=ENGAGEMENT)
    engine.revoke_engagement(ENGAGEMENT, actor="operator", reason="operator stop")
    decision = engine.authorize(context())
    assert not decision.allowed
    assert decision.reason is ReasonCode.ENGAGEMENT_REVOKED
    assert not engine.ensure_active(document.doc_id, engagement_id=ENGAGEMENT)


def test_document_revocation(engine: AuthorizationPolicyEngine) -> None:
    document = issue(engine)
    engine.revoke_document(document.doc_id, actor="operator", reason="superseded")
    decision = engine.authorize(context())
    assert not decision.allowed
    assert decision.reason is ReasonCode.DOCUMENT_REVOKED


def test_active_scan_requires_approval(
    engine: AuthorizationPolicyEngine, clock: FrozenClock
) -> None:
    issue(engine, operations=(Operation.ACTIVE_SCAN,))
    denied = engine.authorize(context(operation=Operation.ACTIVE_SCAN))
    assert not denied.allowed
    assert denied.reason is ReasonCode.APPROVAL_REQUIRED

    approval = Approval(
        approval_id="approval-1",
        operation=Operation.ACTIVE_SCAN,
        approver_id="approver-1",
        approved_at=clock.now() - timedelta(minutes=1),
        expires_at=clock.now() + timedelta(hours=1),
    )
    issue(engine, operations=(Operation.ACTIVE_SCAN,), approvals=(approval,))
    allowed = engine.authorize(context(operation=Operation.ACTIVE_SCAN))
    assert allowed.allowed


def test_agent_allowlist_and_permissions(engine: AuthorizationPolicyEngine) -> None:
    issue(
        engine,
        operations=(Operation.AGENT_EXECUTE,),
        allowed_agents=("recon.agent",),
    )
    required = {"required_permissions": ["recon.passive"]}
    denied = engine.authorize(
        context(
            operation=Operation.AGENT_EXECUTE,
            target="recon.agent",
            agent_id="recon.agent",
            metadata=required,
        )
    )
    assert not denied.allowed
    assert denied.reason is ReasonCode.PERMISSION_MISSING

    allowed = engine.authorize(
        context(
            operation=Operation.AGENT_EXECUTE,
            target="recon.agent",
            agent_id="recon.agent",
            permissions=("recon.passive",),
            metadata=required,
        )
    )
    assert allowed.allowed

    missing_agent = engine.authorize(
        context(operation=Operation.AGENT_EXECUTE, target="other.agent", agent_id="other.agent")
    )
    assert not missing_agent.allowed
    assert missing_agent.reason is ReasonCode.AGENT_NOT_AUTHORIZED


def test_decisions_are_audited(engine: AuthorizationPolicyEngine) -> None:
    issue(engine)
    engine.authorize(context())
    engine.authorize(context(target="evil.test"))
    entries = engine.audit_log.entries(category="authorization_decision")
    assert len(entries) == 2
    assert entries[0]["payload"]["outcome"] == "allow"
    assert entries[1]["payload"]["outcome"] == "deny"
    assert engine.audit_log.verify_chain()


def test_sqlite_audit_chain(tmp_path) -> None:
    from fsociety.infrastructure.persistence.sqlite import SqliteDatabase
    from fsociety.security.authorization.audit import SqliteAuditLog

    log = SqliteAuditLog(SqliteDatabase(tmp_path / "audit.db"))
    log.append("authorization_decision", {"outcome": "allow", "n": 1})
    log.append("authorization_decision", {"outcome": "deny", "n": 2})
    assert log.verify_chain()
    assert len(log.entries()) == 2
