"""OSINT collection orchestrator with authorization, provenance and evidence."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import Iterable, Sequence

from fsociety.evidence.custody import EvidenceCustodian
from fsociety.infrastructure.network.gateway import NetworkGateway
from fsociety.intelligence.osint.models import (
    AdapterResult,
    CollectionReport,
    Observation,
    OsintAdapter,
)
from fsociety.security.authorization.engine import AuthorizationPolicyEngine
from fsociety.security.authorization.models import AuthorizationContext, Operation
from fsociety.security.authorization.resolver import Resolver
from fsociety.shared.errors import AuthorizationDenied


@dataclass(frozen=True, slots=True)
class OsintExecutionContext:
    gateway: NetworkGateway
    authorization: AuthorizationPolicyEngine
    authorization_context: AuthorizationContext
    resolver: Resolver


class OsintEngine:
    """Run passive adapters against an authorized target.

    The engine authorizes the target once, then each adapter authorizes its own
    source host through the gateway (or the DNS operation).  It never invents
    observations: empty source results stay empty and adapter failures are
    returned as errors.
    """

    def __init__(
        self,
        adapters: Iterable[OsintAdapter],
        *,
        evidence: EvidenceCustodian | None = None,
        timeout_seconds: float = 30.0,
    ) -> None:
        self.adapters = tuple(adapters)
        if not self.adapters:
            raise ValueError("at least one OSINT adapter is required")
        self.evidence = evidence
        self.timeout_seconds = float(timeout_seconds)

    async def collect(
        self,
        target: str,
        *,
        context: OsintExecutionContext,
        adapter_names: Sequence[str] | None = None,
    ) -> CollectionReport:
        requested = set(adapter_names or ())
        selected = [
            adapter
            for adapter in self.adapters
            if not requested or adapter.source.name in requested
        ]
        if not selected:
            raise ValueError("no adapters matched the requested names")
        auth_context = replace(
            context.authorization_context,
            operation=Operation.PASSIVE_OSINT,
            target=target,
        )
        decision = context.authorization.authorize(auth_context)
        if not decision.allowed:
            raise AuthorizationDenied(decision.explanation, decision=decision)

        started = datetime.now(timezone.utc).isoformat()
        results: list[AdapterResult] = []
        for adapter in selected:
            try:
                result = await asyncio.wait_for(
                    adapter.collect(target, context), timeout=self.timeout_seconds
                )
            except TimeoutError:
                result = AdapterResult(
                    source=adapter.source,
                    errors=(f"adapter timed out after {self.timeout_seconds:.0f}s",),
                )
            except Exception as exc:  # noqa: BLE001 - isolate adapter failures
                result = AdapterResult(
                    source=adapter.source, errors=(f"{type(exc).__name__}: {exc}",)
                )
            result = self._attach_evidence(result, target, context)
            results.append(result)

        observations = tuple(
            observation
            for result in results
            for observation in result.observations
        )
        errors = tuple(error for result in results for error in result.errors)
        return CollectionReport(
            target=target,
            engagement_id=auth_context.engagement_id,
            started_at=started,
            finished_at=datetime.now(timezone.utc).isoformat(),
            results=tuple(results),
            observations=observations,
            errors=errors,
        )

    def _attach_evidence(
        self,
        result: AdapterResult,
        target: str,
        context: OsintExecutionContext,
    ) -> AdapterResult:
        if self.evidence is None or result.raw_content is None:
            return result
        try:
            record = self.evidence.record(
                engagement_id=context.authorization_context.engagement_id,
                kind="osint_raw",
                source=result.source.name,
                collection_method="network_gateway",
                content=result.raw_content,
                confidence=0.8,
                mission_id=context.authorization_context.mission_id,
                metadata={
                    "target": target,
                    "source_url": result.source.url,
                    "quality": result.source.quality.value,
                },
            )
        except Exception as exc:  # noqa: BLE001 - evidence failure is reported, not hidden
            return replace(result, errors=(*result.errors, f"evidence error: {exc}"))
        observations = tuple(
            replace(observation, evidence_id=record.evidence_id)
            for observation in result.observations
        )
        return replace(result, observations=observations)

    def available_sources(self) -> list[dict[str, object]]:
        return [adapter.source.to_dict() for adapter in self.adapters]
