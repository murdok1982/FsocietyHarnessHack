"""Target validation: scope matching, DNS resolution and address pinning."""

from __future__ import annotations

from dataclasses import dataclass

from fsociety.security.authorization.models import (
    AuthorizationDocument,
    ReasonCode,
    ScopeTarget,
    normalize_host,
    parse_ip,
)
from fsociety.security.authorization.resolver import ResolutionError, Resolver
from fsociety.security.authorization.scope import is_public_address


class TargetValidationError(ValueError):
    def __init__(self, reason: ReasonCode, message: str) -> None:
        super().__init__(message)
        self.reason = reason


@dataclass(frozen=True, slots=True)
class ValidatedTarget:
    host: str
    port: int
    addresses: tuple[str, ...]
    pinned_ip: str
    matched_target: ScopeTarget


class TargetValidator:
    """Validate a host against a document and pin a vetted IP address.

    ``require_resolved_ip_scope`` optionally demands that every resolved
    address also matches an explicit IP/CIDR scope entry.  It is stricter
    than normal domain authorization and should be enabled for engagements
    that require address-level assurance.
    """

    def __init__(
        self,
        resolver: Resolver,
        *,
        allow_private: bool = False,
        require_resolved_ip_scope: bool = False,
    ) -> None:
        self.resolver = resolver
        self.allow_private = allow_private
        self.require_resolved_ip_scope = require_resolved_ip_scope

    def _normalise_host(self, host: str) -> str:
        literal = parse_ip(host)
        if literal is not None:
            return str(literal)
        try:
            return normalize_host(host)
        except ValueError as exc:
            raise TargetValidationError(ReasonCode.INVALID_TARGET, str(exc)) from exc

    async def validate(
        self, host: str, port: int, document: AuthorizationDocument
    ) -> ValidatedTarget:
        normalised = self._normalise_host(host)
        matched = document.match_target(normalised)
        if matched is None:
            raise TargetValidationError(
                ReasonCode.TARGET_NOT_AUTHORIZED,
                f"target {normalised!r} is not covered by the signed scope",
            )
        try:
            addresses = await self.resolver.resolve(normalised, port)
        except ResolutionError as exc:
            raise TargetValidationError(ReasonCode.RESOLUTION_FAILED, str(exc)) from exc
        if not addresses:
            raise TargetValidationError(
                ReasonCode.RESOLUTION_FAILED, f"no addresses resolved for {normalised!r}"
            )
        if not self.allow_private:
            for address in addresses:
                if not is_public_address(address):
                    raise TargetValidationError(
                        ReasonCode.PRIVATE_ADDRESS,
                        f"{normalised!r} resolves to non-public address {address}",
                    )
        if self.require_resolved_ip_scope:
            for address in addresses:
                if document.match_target(address) is None:
                    raise TargetValidationError(
                        ReasonCode.RESOLVED_IP_NOT_AUTHORIZED,
                        f"resolved address {address} is not explicitly authorised",
                    )
        pinned = addresses[0]
        return ValidatedTarget(
            host=normalised,
            port=int(port),
            addresses=tuple(addresses),
            pinned_ip=pinned,
            matched_target=matched,
        )
