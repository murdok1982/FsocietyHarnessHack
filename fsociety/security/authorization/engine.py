"""Centralised, default-deny authorization policy engine."""

from __future__ import annotations

import threading
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable

from fsociety.security.authorization.audit import AuditLog, InMemoryAuditLog
from fsociety.security.authorization.models import (
    APPROVAL_REQUIRED_OPERATIONS,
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
from fsociety.security.authorization.resolver import Resolver, SystemResolver
from fsociety.security.authorization.signing import SigningKey
from fsociety.security.authorization.validator import (
    TargetValidationError,
    TargetValidator,
)
from fsociety.shared.clock import Clock, SystemClock
from fsociety.shared.errors import AuthorizationDenied, ConfigurationError, ConflictError
from fsociety.shared.ids import new_id

_NETWORK_OPERATIONS = frozenset(
    {
        Operation.PASSIVE_OSINT,
        Operation.ACTIVE_SCAN,
        Operation.HTTP_REQUEST,
        Operation.DNS_RESOLVE,
    }
)


class AuthorizationPolicyEngine:
    """Authorize every externally visible operation.

    Rules, in order:

    1. an active, signed document must exist for the tenant/engagement;
    2. the engagement and document must not be revoked;
    3. the operation must be explicitly granted;
    4. the target, port and agent must be covered;
    5. operations marked as requiring approval need a valid approval;
    6. network operations additionally resolve and pin a public IP address.

    Denials are audited with an explainable reason code.  Authorization
    decisions are never implicit: absence of a matching document denies.
    """

    def __init__(
        self,
        *,
        signing_key: SigningKey | None = None,
        audit_log: AuditLog | None = None,
        clock: Clock | None = None,
        resolver: Resolver | None = None,
        allow_private: bool = False,
        require_resolved_ip_scope: bool = False,
    ) -> None:
        self.signing_key = signing_key
        self.audit_log = audit_log or InMemoryAuditLog()
        self.clock = clock or SystemClock()
        self.resolver = resolver or SystemResolver()
        self.allow_private = allow_private
        self.validator = TargetValidator(
            self.resolver,
            allow_private=allow_private,
            require_resolved_ip_scope=require_resolved_ip_scope,
        )
        self._documents: dict[str, list[AuthorizationDocument]] = {}
        self._documents_by_id: dict[str, AuthorizationDocument] = {}
        self._revoked_engagements: dict[str, dict[str, Any]] = {}
        self._revoked_documents: dict[str, dict[str, Any]] = {}
        self._lock = threading.RLock()

    # ------------------------------------------------------------------
    # Document lifecycle
    # ------------------------------------------------------------------
    def issue_document(
        self,
        *,
        tenant_id: str,
        engagement_id: str,
        issuer: str,
        operations: Iterable[Operation | str],
        targets: Iterable[str | ScopeTarget],
        duration: timedelta = timedelta(hours=24),
        not_before: datetime | None = None,
        allowed_agents: Iterable[str] = (),
        allowed_ports: Iterable[int] = (443, 80),
        approvals: Iterable[Approval] = (),
        include_subdomains: bool = True,
    ) -> AuthorizationDocument:
        if self.signing_key is None:
            raise ConfigurationError("a signing key is required to issue documents")
        now = self.clock.now()
        start = not_before or now
        parsed_targets = tuple(
            target
            if isinstance(target, ScopeTarget)
            else ScopeTarget.parse(str(target), include_subdomains=include_subdomains)
            for target in targets
        )
        document = AuthorizationDocument(
            doc_id=new_id("authz"),
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            issuer=issuer,
            issued_at=now,
            not_before=start,
            expires_at=start + duration,
            operations=tuple(Operation(operation) for operation in operations),
            targets=parsed_targets,
            allowed_agents=tuple(allowed_agents),
            allowed_ports=tuple(int(port) for port in allowed_ports),
            approvals=tuple(approvals),
        )
        signed = self.signing_key.sign_document(document)
        self.register_document(signed, actor=issuer)
        return signed

    def register_document(
        self, document: AuthorizationDocument, *, actor: str
    ) -> AuthorizationDocument:
        if self.signing_key is not None:
            self.signing_key.verify_document(document)
        elif not document.signature:
            raise AuthorizationDenied("unsigned authorization documents are rejected")
        with self._lock:
            if document.doc_id in self._documents_by_id:
                raise ConflictError(f"authorization document already registered: {document.doc_id}")
            self._documents.setdefault(document.engagement_id, []).append(document)
            self._documents_by_id[document.doc_id] = document
        self.audit_log.append(
            "authorization_document_registered",
            {
                "actor": actor,
                "tenant_id": document.tenant_id,
                "engagement_id": document.engagement_id,
                "document_id": document.doc_id,
                "document_digest": document.digest(),
                "operations": sorted(item.value for item in document.operations),
                "targets": sorted(target.value for target in document.targets),
                "expires_at": document.expires_at.isoformat(),
            },
        )
        return document

    def revoke_engagement(self, engagement_id: str, *, actor: str, reason: str) -> None:
        if not reason.strip():
            raise ValueError("a revocation reason is required")
        with self._lock:
            self._revoked_engagements[engagement_id] = {
                "actor": actor,
                "reason": reason.strip(),
                "at": self.clock.now().isoformat(),
            }
        self.audit_log.append(
            "engagement_revoked",
            {
                "actor": actor,
                "engagement_id": engagement_id,
                "reason": reason.strip(),
                "at": self.clock.now().isoformat(),
            },
        )

    def revoke_document(self, document_id: str, *, actor: str, reason: str) -> None:
        if not reason.strip():
            raise ValueError("a revocation reason is required")
        with self._lock:
            if document_id not in self._documents_by_id:
                raise KeyError(f"unknown authorization document: {document_id}")
            self._revoked_documents[document_id] = {
                "actor": actor,
                "reason": reason.strip(),
                "at": self.clock.now().isoformat(),
            }
        self.audit_log.append(
            "document_revoked",
            {
                "actor": actor,
                "document_id": document_id,
                "reason": reason.strip(),
                "at": self.clock.now().isoformat(),
            },
        )

    def emergency_cancel(self, engagement_id: str, *, actor: str, reason: str) -> None:
        self.revoke_engagement(engagement_id, actor=actor, reason=f"emergency: {reason}")

    def is_engagement_revoked(self, engagement_id: str) -> bool:
        with self._lock:
            return engagement_id in self._revoked_engagements

    def ensure_active(self, document_id: str, *, engagement_id: str) -> bool:
        """Re-check a decision immediately before a side effect.

        This narrows (but cannot mathematically eliminate) the window
        between authorization and connection.
        """

        with self._lock:
            if engagement_id in self._revoked_engagements:
                return False
            if document_id in self._revoked_documents:
                return False
            document = self._documents_by_id.get(document_id)
            return document is not None and document.is_active(self.clock.now())

    def list_documents(
        self, *, tenant_id: str, engagement_id: str | None = None
    ) -> list[dict[str, Any]]:
        with self._lock:
            documents = [
                document
                for document in self._documents_by_id.values()
                if document.tenant_id == tenant_id
                and (engagement_id is None or document.engagement_id == engagement_id)
            ]
        return [document.to_public_dict() for document in documents]

    # ------------------------------------------------------------------
    # Evaluation
    # ------------------------------------------------------------------
    def authorize(self, context: AuthorizationContext) -> PolicyDecision:
        allowed, reason, explanation, document, metadata = self._evaluate(context)
        decision = self._decision(
            context,
            allowed=allowed,
            reason=reason,
            explanation=explanation,
            document=document,
            metadata=metadata,
        )
        self._audit(decision)
        return decision

    def check(self, context: AuthorizationContext) -> PolicyDecision:
        decision = self.authorize(context)
        if not decision.allowed:
            raise AuthorizationDenied(decision.explanation, decision=decision)
        return decision

    async def authorize_network(
        self,
        context: AuthorizationContext,
        *,
        scheme: str,
        host: str,
        port: int,
    ) -> tuple[PolicyDecision, PinnedTarget | None]:
        allowed, reason, explanation, document, metadata = self._evaluate(context)
        if not allowed or document is None:
            decision = self._decision(
                context,
                allowed=False,
                reason=reason,
                explanation=explanation,
                document=document,
                metadata=metadata,
            )
            self._audit(decision)
            return decision, None
        try:
            validated = await self.validator.validate(host, port, document)
        except TargetValidationError as exc:
            decision = self._decision(
                context,
                allowed=False,
                reason=exc.reason,
                explanation=str(exc),
                document=document,
                metadata={**metadata, "scheme": scheme},
            )
            self._audit(decision)
            return decision, None
        pinned = PinnedTarget(
            scheme=scheme,
            host=validated.host,
            port=validated.port,
            ip=validated.pinned_ip,
            original_url=f"{scheme}://{validated.host}:{validated.port}",
            document_id=document.doc_id,
            document_digest=document.digest(),
        )
        decision = self._decision(
            context,
            allowed=True,
            reason=ReasonCode.ALLOWED,
            explanation=(
                f"operation {context.operation.value} authorised for "
                f"{validated.host} and pinned to {validated.pinned_ip}"
            ),
            document=document,
            metadata={
                **metadata,
                "scheme": scheme,
                "matched_target": validated.matched_target.to_dict(),
                "resolved_ips": list(validated.addresses),
                "pinned_ip": validated.pinned_ip,
            },
            resolved_ips=validated.addresses,
            pinned_ip=validated.pinned_ip,
        )
        self._audit(decision)
        return decision, pinned

    def _evaluate(
        self, context: AuthorizationContext
    ) -> tuple[
        bool,
        ReasonCode,
        str,
        AuthorizationDocument | None,
        dict[str, Any],
    ]:
        now = self.clock.now()
        with self._lock:
            revocation = self._revoked_engagements.get(context.engagement_id)
            documents = tuple(self._documents.get(context.engagement_id, ()))
            revoked_documents = dict(self._revoked_documents)

        if revocation is not None:
            return (
                False,
                ReasonCode.ENGAGEMENT_REVOKED,
                f"engagement revoked by {revocation['actor']}: {revocation['reason']}",
                None,
                {"revocation": revocation},
            )
        if not documents:
            return (
                False,
                ReasonCode.NO_DOCUMENT,
                f"no signed authorization document for engagement {context.engagement_id!r}",
                None,
                {},
            )

        tenant_documents = [doc for doc in documents if doc.tenant_id == context.tenant_id]
        if not tenant_documents:
            return (
                False,
                ReasonCode.TENANT_MISMATCH,
                "authorization document does not belong to the request tenant",
                None,
                {},
            )

        active = [
            doc
            for doc in tenant_documents
            if doc.doc_id not in revoked_documents and doc.is_active(now)
        ]
        if not active:
            expired = [doc for doc in tenant_documents if doc.doc_id not in revoked_documents]
            if any(doc.expires_at <= now for doc in expired):
                reason = ReasonCode.DOCUMENT_EXPIRED
                explanation = "all authorization documents for this engagement have expired"
            elif any(doc.not_before > now for doc in expired):
                reason = ReasonCode.DOCUMENT_NOT_YET_VALID
                explanation = "authorization document is not valid yet"
            else:
                reason = ReasonCode.DOCUMENT_REVOKED
                explanation = "all authorization documents for this engagement are revoked"
            return False, reason, explanation, None, {}

        failures: list[tuple[ReasonCode, str]] = []
        for document in sorted(active, key=lambda item: item.expires_at, reverse=True):
            if not document.allows_operation(context.operation):
                failures.append(
                    (
                        ReasonCode.OPERATION_NOT_AUTHORIZED,
                        f"operation {context.operation.value!r} is not granted",
                    )
                )
                continue
            if context.target and context.operation in _NETWORK_OPERATIONS:
                matched = document.match_target(context.target)
                if matched is None:
                    failures.append(
                        (
                            ReasonCode.TARGET_NOT_AUTHORIZED,
                            f"target {context.target!r} is outside the signed scope",
                        )
                    )
                    continue
            if context.port is not None and not document.allows_port(context.port):
                failures.append(
                    (
                        ReasonCode.PORT_NOT_AUTHORIZED,
                        f"port {context.port} is not authorised",
                    )
                )
                continue
            if (
                context.operation is Operation.AGENT_EXECUTE
                and context.agent_id
                and not document.allows_agent(context.agent_id)
            ):
                failures.append(
                    (
                        ReasonCode.AGENT_NOT_AUTHORIZED,
                        f"agent {context.agent_id!r} is not authorised for this engagement",
                    )
                )
                continue
            required_permissions = {
                str(permission)
                for permission in context.metadata.get("required_permissions", ())
            }
            missing_permissions = required_permissions - set(context.permissions)
            if missing_permissions:
                failures.append(
                    (
                        ReasonCode.PERMISSION_MISSING,
                        f"principal is missing permissions: {sorted(missing_permissions)}",
                    )
                )
                continue
            if (
                context.operation in APPROVAL_REQUIRED_OPERATIONS
                and not document.has_valid_approval(context.operation, now)
            ):
                failures.append(
                    (
                        ReasonCode.APPROVAL_REQUIRED,
                        f"operation {context.operation.value!r} requires a valid approval",
                    )
                )
                continue
            metadata = {
                "document_expires_at": document.expires_at.isoformat(),
                "operation": context.operation.value,
            }
            if context.target:
                metadata["target"] = context.target
            return True, ReasonCode.ALLOWED, "operation authorised", document, metadata

        reason, explanation = failures[0] if failures else (
            ReasonCode.POLICY_ERROR,
            "no matching authorization document",
        )
        return False, reason, explanation, None, {}

    def _decision(
        self,
        context: AuthorizationContext,
        *,
        allowed: bool,
        reason: ReasonCode,
        explanation: str,
        document: AuthorizationDocument | None,
        metadata: dict[str, Any],
        resolved_ips: tuple[str, ...] = (),
        pinned_ip: str | None = None,
    ) -> PolicyDecision:
        return PolicyDecision(
            decision_id=new_id("decision"),
            request_id=context.request_id,
            allowed=allowed,
            reason=reason,
            explanation=explanation,
            operation=context.operation.value,
            tenant_id=context.tenant_id,
            engagement_id=context.engagement_id,
            principal_id=context.principal_id,
            target=context.target,
            document_id=document.doc_id if document else None,
            document_digest=document.digest() if document else None,
            resolved_ips=resolved_ips,
            pinned_ip=pinned_ip,
            decided_at=self.clock.now().isoformat(),
            metadata=metadata,
        )

    def _audit(self, decision: PolicyDecision) -> None:
        self.audit_log.append(
            "authorization_decision",
            {
                **decision.to_dict(),
                "outcome": "allow" if decision.allowed else "deny",
            },
        )

    # Convenience used by tests and diagnostics.
    def target_kind(self, value: str) -> TargetKind:
        return ScopeTarget.parse(value).kind


def utc_now() -> datetime:
    return datetime.now(timezone.utc)
