"""Immutable authorization domain models.

Signed authorization documents are the only source of truth for what an
engagement may do.  Documents are versioned, canonicalised and scoped to a
single tenant and engagement.  Nothing in this module performs I/O.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Mapping

from fsociety.shared.canonical import canonical_json, sha256_bytes
from fsociety.shared.clock import ensure_utc
from fsociety.shared.ids import new_id

_DOMAIN_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_MAX_DOMAIN_LENGTH = 253


class Operation(str, Enum):
    PASSIVE_OSINT = "passive_osint"
    ACTIVE_SCAN = "active_scan"
    HTTP_REQUEST = "http_request"
    DNS_RESOLVE = "dns_resolve"
    AI_INFERENCE = "ai_inference"
    TELEMETRY_EXPORT = "telemetry_export"
    SIMULATION_RUN = "simulation_run"
    AGENT_EXECUTE = "agent_execute"
    EVIDENCE_READ = "evidence_read"
    REPORT_GENERATE = "report_generate"
    ADMIN = "admin"


class ReasonCode(str, Enum):
    ALLOWED = "allowed"
    NO_DOCUMENT = "no_document"
    DOCUMENT_EXPIRED = "document_expired"
    DOCUMENT_NOT_YET_VALID = "document_not_yet_valid"
    DOCUMENT_REVOKED = "document_revoked"
    ENGAGEMENT_REVOKED = "engagement_revoked"
    TENANT_MISMATCH = "tenant_mismatch"
    ENGAGEMENT_MISMATCH = "engagement_mismatch"
    OPERATION_NOT_AUTHORIZED = "operation_not_authorized"
    TARGET_NOT_AUTHORIZED = "target_not_authorized"
    PORT_NOT_AUTHORIZED = "port_not_authorized"
    APPROVAL_REQUIRED = "approval_required"
    AGENT_NOT_AUTHORIZED = "agent_not_authorized"
    PERMISSION_MISSING = "permission_missing"
    INVALID_SIGNATURE = "invalid_signature"
    PRIVATE_ADDRESS = "private_address"
    RESOLUTION_FAILED = "resolution_failed"
    RESOLVED_IP_NOT_AUTHORIZED = "resolved_ip_not_authorized"
    INVALID_TARGET = "invalid_target"
    POLICY_ERROR = "policy_error"


class TargetKind(str, Enum):
    DOMAIN = "domain"
    IPV4 = "ipv4"
    IPV6 = "ipv6"
    CIDR = "cidr"


class ScopeError(ValueError):
    pass


def normalize_host(value: str) -> str:
    """Normalise a DNS hostname to lowercase ASCII (IDNA) without a trailing dot."""

    raw = value.strip()
    if not raw:
        raise ScopeError("target host is empty")
    if raw.startswith("[") and raw.endswith("]"):
        raw = raw[1:-1]
    if any(character in raw for character in ("/", "\\", "@", "?", "#", " ")):
        raise ScopeError(f"invalid hostname: {value!r}")
    try:
        host = raw.rstrip(".").lower()
        if not host.isascii():
            host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ScopeError(f"invalid IDNA hostname: {value!r}") from exc
    if len(host) > _MAX_DOMAIN_LENGTH:
        raise ScopeError("hostname is too long")
    labels = host.split(".")
    for label in labels:
        if not _DOMAIN_LABEL.fullmatch(label):
            raise ScopeError(f"invalid hostname label: {label!r}")
    return host


def parse_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


@dataclass(frozen=True, slots=True)
class ScopeTarget:
    value: str
    kind: TargetKind
    include_subdomains: bool = False

    @classmethod
    def parse(cls, value: str, *, include_subdomains: bool = False) -> "ScopeTarget":
        raw = value.strip()
        if not raw:
            raise ScopeError("scope target is empty")
        if raw.startswith("*."):
            include_subdomains = True
            raw = raw[2:]
        if "/" in raw:
            try:
                network = ipaddress.ip_network(raw, strict=False)
            except ValueError as exc:
                raise ScopeError(f"invalid CIDR target: {value!r}") from exc
            return cls(value=str(network), kind=TargetKind.CIDR)
        ip = parse_ip(raw)
        if ip is not None:
            kind = TargetKind.IPV4 if ip.version == 4 else TargetKind.IPV6
            return cls(value=str(ip), kind=kind)
        return cls(
            value=normalize_host(raw),
            kind=TargetKind.DOMAIN,
            include_subdomains=include_subdomains,
        )

    def covers(self, host: str) -> bool:
        try:
            candidate_ip = parse_ip(host)
        except ValueError:
            candidate_ip = None
        if self.kind is TargetKind.CIDR:
            if candidate_ip is None:
                return False
            try:
                return candidate_ip in ipaddress.ip_network(self.value, strict=False)
            except ValueError:
                return False
        if self.kind in (TargetKind.IPV4, TargetKind.IPV6):
            return candidate_ip is not None and str(candidate_ip) == self.value
        if candidate_ip is not None:
            return False
        try:
            candidate = normalize_host(host)
        except ScopeError:
            return False
        if candidate == self.value:
            return True
        return self.include_subdomains and candidate.endswith("." + self.value)

    def to_dict(self) -> dict[str, Any]:
        return {
            "value": self.value,
            "kind": self.kind.value,
            "include_subdomains": self.include_subdomains,
        }


@dataclass(frozen=True, slots=True)
class Approval:
    approval_id: str
    operation: Operation
    approver_id: str
    approved_at: datetime
    expires_at: datetime
    note: str = ""

    def __post_init__(self) -> None:
        ensure_utc(self.approved_at)
        ensure_utc(self.expires_at)
        if self.expires_at <= self.approved_at:
            raise ScopeError("approval expiry must be after approval time")
        if not self.approver_id.strip():
            raise ScopeError("approval requires an approver id")

    def is_valid(self, now: datetime) -> bool:
        now = ensure_utc(now)
        return self.approved_at <= now < self.expires_at

    def to_dict(self) -> dict[str, Any]:
        return {
            "approval_id": self.approval_id,
            "operation": self.operation.value,
            "approver_id": self.approver_id,
            "approved_at": self.approved_at.isoformat(),
            "expires_at": self.expires_at.isoformat(),
            "note": self.note,
        }


@dataclass(frozen=True, slots=True)
class AuthorizationDocument:
    doc_id: str
    tenant_id: str
    engagement_id: str
    issuer: str
    issued_at: datetime
    not_before: datetime
    expires_at: datetime
    operations: tuple[Operation, ...]
    targets: tuple[ScopeTarget, ...]
    allowed_agents: tuple[str, ...] = ()
    allowed_ports: tuple[int, ...] = (443, 80)
    approvals: tuple[Approval, ...] = ()
    schema_version: str = "1"
    key_id: str = ""
    signature: str = ""

    def __post_init__(self) -> None:
        for field_name in ("issued_at", "not_before", "expires_at"):
            ensure_utc(getattr(self, field_name))
        if self.expires_at <= self.not_before:
            raise ScopeError("document expiry must be after not_before")
        if not self.tenant_id.strip() or not self.engagement_id.strip():
            raise ScopeError("tenant_id and engagement_id are required")
        if not self.targets:
            raise ScopeError("authorization document requires at least one target")
        if not self.operations:
            raise ScopeError("authorization document requires at least one operation")
        if Operation.ADMIN in self.operations:
            raise ScopeError("ADMIN cannot be delegated through an engagement document")
        for port in self.allowed_ports:
            if not 1 <= int(port) <= 65535:
                raise ScopeError(f"invalid port in authorization document: {port}")
        for agent_id in self.allowed_agents:
            if not agent_id.strip():
                raise ScopeError("allowed agent ids cannot be empty")
        if self.schema_version != "1":
            raise ScopeError(f"unsupported authorization schema version: {self.schema_version}")

    @property
    def signed(self) -> bool:
        return bool(self.signature)

    def canonical_payload(self) -> dict[str, Any]:
        """Canonical representation that is signed (signature excluded)."""

        return {
            "schema_version": self.schema_version,
            "doc_id": self.doc_id,
            "tenant_id": self.tenant_id,
            "engagement_id": self.engagement_id,
            "issuer": self.issuer,
            "issued_at": self.issued_at.isoformat(),
            "not_before": self.not_before.isoformat(),
            "expires_at": self.expires_at.isoformat(),
            "operations": sorted(operation.value for operation in self.operations),
            "targets": sorted(
                (target.to_dict() for target in self.targets),
                key=lambda item: (item["kind"], item["value"], item["include_subdomains"]),
            ),
            "allowed_agents": sorted(self.allowed_agents),
            "allowed_ports": sorted(set(self.allowed_ports)),
            "approvals": sorted(
                (approval.to_dict() for approval in self.approvals),
                key=lambda item: item["approval_id"],
            ),
            "key_id": self.key_id,
        }

    def signing_bytes(self) -> bytes:
        return canonical_json(self.canonical_payload())

    def digest(self) -> str:
        """Digest binding the payload and its signature."""

        return sha256_bytes(self.signing_bytes() + b"\n" + self.signature.encode("ascii"))

    def is_active(self, now: datetime) -> bool:
        now = ensure_utc(now)
        return self.not_before <= now < self.expires_at

    def allows_operation(self, operation: Operation) -> bool:
        return operation in self.operations

    def allows_agent(self, agent_id: str) -> bool:
        return agent_id in self.allowed_agents

    def allows_port(self, port: int) -> bool:
        return int(port) in self.allowed_ports

    def has_valid_approval(self, operation: Operation, now: datetime) -> bool:
        return any(
            approval.operation is operation and approval.is_valid(now)
            for approval in self.approvals
        )

    def match_target(self, host: str) -> ScopeTarget | None:
        for target in self.targets:
            if target.covers(host):
                return target
        return None

    def without_signature(self) -> "AuthorizationDocument":
        return replace(self, signature="")

    def with_signature(self, signature: str, *, key_id: str) -> "AuthorizationDocument":
        return replace(self, signature=signature, key_id=key_id)

    def to_public_dict(self) -> dict[str, Any]:
        return {
            **self.canonical_payload(),
            "signature": self.signature,
            "digest": self.digest(),
        }


@dataclass(frozen=True, slots=True)
class AuthorizationContext:
    request_id: str
    tenant_id: str
    engagement_id: str
    principal_id: str
    operation: Operation
    target: str = ""
    mission_id: str | None = None
    agent_id: str | None = None
    port: int | None = None
    permissions: tuple[str, ...] = ()
    redirect_from: str | None = None
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.request_id or not self.principal_id:
            raise ValueError("request_id and principal_id are required")
        if self.port is not None and not 1 <= int(self.port) <= 65535:
            raise ValueError("port must be between 1 and 65535")

    @classmethod
    def create(
        cls,
        *,
        tenant_id: str,
        engagement_id: str,
        principal_id: str,
        operation: Operation | str,
        target: str = "",
        **kwargs: Any,
    ) -> "AuthorizationContext":
        return cls(
            request_id=new_id("req"),
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            principal_id=principal_id,
            operation=Operation(operation),
            target=target,
            **kwargs,
        )


@dataclass(frozen=True, slots=True)
class PolicyDecision:
    decision_id: str
    request_id: str
    allowed: bool
    reason: ReasonCode
    explanation: str
    operation: str
    tenant_id: str
    engagement_id: str
    principal_id: str
    target: str
    document_id: str | None
    document_digest: str | None
    resolved_ips: tuple[str, ...] = ()
    pinned_ip: str | None = None
    decided_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision_id": self.decision_id,
            "request_id": self.request_id,
            "allowed": self.allowed,
            "reason": self.reason.value,
            "explanation": self.explanation,
            "operation": self.operation,
            "tenant_id": self.tenant_id,
            "engagement_id": self.engagement_id,
            "principal_id": self.principal_id,
            "target": self.target,
            "document_id": self.document_id,
            "document_digest": self.document_digest,
            "resolved_ips": list(self.resolved_ips),
            "pinned_ip": self.pinned_ip,
            "decided_at": self.decided_at,
            "metadata": dict(self.metadata),
        }


@dataclass(frozen=True, slots=True)
class PinnedTarget:
    """A resolved and validated network destination.

    The gateway connects to ``ip`` rather than re-resolving ``host``.  This
    closes the DNS-rebinding window between authorization and connection.
    """

    scheme: str
    host: str
    port: int
    ip: str
    original_url: str
    document_id: str
    document_digest: str

    def connection_url(self) -> str:
        literal = f"[{self.ip}]" if ":" in self.ip else self.ip
        default_port = 443 if self.scheme == "https" else 80
        suffix = "" if self.port == default_port else f":{self.port}"
        return f"{self.scheme}://{literal}{suffix}"

    def host_header(self) -> str:
        default_port = 443 if self.scheme == "https" else 80
        return self.host if self.port == default_port else f"{self.host}:{self.port}"


APPROVAL_REQUIRED_OPERATIONS = frozenset({Operation.ACTIVE_SCAN})
