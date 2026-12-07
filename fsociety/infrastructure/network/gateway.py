"""Centralised network security gateway.

Every outbound HTTP(S) request in the platform must pass through this
gateway.  It enforces:

* authorization, scope and operation checks through the policy engine;
* DNS resolution, public-address validation and IP pinning (rebinding defence);
* redirect re-authorization and credential stripping on cross-origin hops;
* TLS verification (SNI preserved when connecting to a pinned IP);
* timeouts, response-size limits, per-host and global rate limits;
* bounded concurrency and redacted audit records.

The gateway deliberately exposes no generic "fetch arbitrary URL" primitive
to agents.  Agents receive a connector-specific allowlisted operation.
"""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass, replace
from typing import Any, Mapping
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx

from fsociety.security.authorization.audit import AuditLog, InMemoryAuditLog
from fsociety.security.authorization.engine import AuthorizationPolicyEngine
from fsociety.security.authorization.models import (
    AuthorizationContext,
    Operation,
    PinnedTarget,
)
from fsociety.shared.canonical import redact_mapping
from fsociety.shared.errors import AuthorizationDenied, NetworkPolicyViolation
from fsociety.shared.ids import new_id

logger = logging.getLogger("fsociety.network")


class RateLimitedError(NetworkPolicyViolation):
    code = "rate_limited"


class ResponseTooLargeError(NetworkPolicyViolation):
    code = "response_too_large"


class InvalidUrlError(NetworkPolicyViolation):
    code = "invalid_url"


@dataclass(frozen=True, slots=True)
class NetworkGatewayConfig:
    allowed_schemes: tuple[str, ...] = ("https", "http")
    max_redirects: int = 3
    max_response_bytes: int = 2_000_000
    connect_timeout: float = 5.0
    read_timeout: float = 20.0
    total_timeout: float = 30.0
    per_host_capacity: float = 20.0
    per_host_refill: float = 2.0
    global_capacity: float = 100.0
    global_refill: float = 10.0
    max_rate_limit_buckets: int = 5_000
    max_concurrent_connections: int = 16
    max_request_bytes: int = 1_000_000
    user_agent: str = "fsociety/0.3 (authorized-security-operations)"
    allow_insecure_tls: bool = False

    def __post_init__(self) -> None:
        if not self.allowed_schemes or any(
            scheme not in {"http", "https"} for scheme in self.allowed_schemes
        ):
            raise ValueError("only http and https are supported schemes")
        if self.max_redirects < 0 or self.max_redirects > 10:
            raise ValueError("max_redirects must be between 0 and 10")
        if self.max_response_bytes < 1024:
            raise ValueError("max_response_bytes is too small")
        if self.max_concurrent_connections < 1:
            raise ValueError("max_concurrent_connections must be >= 1")


@dataclass(frozen=True, slots=True)
class NetworkResponse:
    url: str
    status_code: int
    headers: Mapping[str, str]
    content: bytes
    pinned_ip: str
    redirects: tuple[str, ...] = ()
    elapsed_ms: float = 0.0
    document_id: str | None = None

    def text(self, encoding: str = "utf-8") -> str:
        return self.content.decode(encoding, errors="replace")

    def json(self) -> Any:
        import json

        return json.loads(self.content)


_SENSITIVE_HEADERS = frozenset(
    {"authorization", "cookie", "proxy-authorization", "x-api-key"}
)


class NetworkGateway:
    def __init__(
        self,
        authorization: AuthorizationPolicyEngine,
        *,
        config: NetworkGatewayConfig | None = None,
        audit_log: AuditLog | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.authorization = authorization
        self.config = config or NetworkGatewayConfig()
        self.audit_log = (
            audit_log
            or getattr(authorization, "audit_log", None)
            or InMemoryAuditLog()
        )
        self._transport = transport
        self._semaphore = asyncio.Semaphore(self.config.max_concurrent_connections)
        self._host_limiter: Any = None
        self._global_limiter: Any = None
        self._init_limiters()
        self.logger = logger

    def _init_limiters(self) -> None:
        from fsociety.infrastructure.network.rate_limit import TokenBucketLimiter

        self._host_limiter = TokenBucketLimiter(
            capacity=self.config.per_host_capacity,
            refill_per_second=self.config.per_host_refill,
            max_buckets=self.config.max_rate_limit_buckets,
            idle_ttl_seconds=600.0,
        )
        self._global_limiter = TokenBucketLimiter(
            capacity=self.config.global_capacity,
            refill_per_second=self.config.global_refill,
            max_buckets=1,
            idle_ttl_seconds=600.0,
        )

    def _limiters(self) -> tuple[Any, Any]:
        if self._host_limiter is None or self._global_limiter is None:
            self._init_limiters()
        return self._host_limiter, self._global_limiter

    async def request(
        self,
        method: str,
        url: str,
        *,
        context: AuthorizationContext,
        operation: Operation = Operation.HTTP_REQUEST,
        headers: Mapping[str, str] | None = None,
        content: bytes | str | None = None,
        max_bytes: int | None = None,
        extra_extensions: Mapping[str, Any] | None = None,
    ) -> NetworkResponse:
        method = method.upper().strip()
        if method not in {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}:
            raise InvalidUrlError(f"HTTP method not allowed: {method!r}")
        if isinstance(content, str):
            content = content.encode("utf-8")
        if content is not None and len(content) > self.config.max_request_bytes:
            raise NetworkPolicyViolation("request body exceeds the configured limit")
        prepared_headers = self._prepare_headers(headers or {})
        limit = min(
            int(max_bytes or self.config.max_response_bytes),
            self.config.max_response_bytes,
        )
        current_url = url
        redirects: list[str] = []
        started = time.monotonic()

        async with asyncio.timeout(self.config.total_timeout):
            while True:
                parsed = self._parse_url(current_url)
                scheme, host, port, target = parsed
                host_key = f"{scheme}://{host}:{port}"
                host_limiter, global_limiter = self._limiters()
                allowed, _remaining, retry_after = global_limiter.consume("global")
                if not allowed:
                    raise RateLimitedError(
                        f"global network rate limit exceeded; retry in {retry_after:.1f}s"
                    )
                allowed, _remaining, retry_after = host_limiter.consume(host_key)
                if not allowed:
                    raise RateLimitedError(
                        f"per-host network rate limit exceeded for {host}; "
                        f"retry in {retry_after:.1f}s"
                    )

                hop_context = replace(
                    context,
                    request_id=new_id("req"),
                    operation=operation,
                    target=host,
                    port=port,
                    redirect_from=redirects[-1] if redirects else context.redirect_from,
                )
                decision, pinned = await self.authorization.authorize_network(
                    hop_context, scheme=scheme, host=host, port=port
                )
                if not decision.allowed or pinned is None:
                    raise AuthorizationDenied(decision.explanation, decision=decision)
                if not self.authorization.ensure_active(
                    pinned.document_id, engagement_id=context.engagement_id
                ):
                    raise AuthorizationDenied(
                        "authorization was revoked between the decision and the connection",
                        decision=decision,
                    )

                response, location = await self._send_once(
                    method,
                    pinned,
                    target,
                    headers=prepared_headers,
                    content=content,
                    limit=limit,
                    extra_extensions=extra_extensions,
                )
                self.audit_log.append(
                    "network_request",
                    {
                        "request_id": hop_context.request_id,
                        "principal_id": context.principal_id,
                        "tenant_id": context.tenant_id,
                        "engagement_id": context.engagement_id,
                        "operation": operation.value,
                        "method": method,
                        "url": current_url,
                        "host": host,
                        "port": port,
                        "pinned_ip": pinned.ip,
                        "status_code": response.status_code,
                        "response_bytes": len(response.content),
                        "elapsed_ms": response.elapsed_ms,
                        "request_headers": redact_mapping(dict(prepared_headers)),
                        "document_id": pinned.document_id,
                        "redirect_from": hop_context.redirect_from,
                    },
                )
                if response.status_code not in {301, 302, 303, 307, 308}:
                    return NetworkResponse(
                        url=current_url,
                        status_code=response.status_code,
                        headers=response.headers,
                        content=response.content,
                        pinned_ip=pinned.ip,
                        redirects=tuple(redirects),
                        elapsed_ms=(time.monotonic() - started) * 1000.0,
                        document_id=pinned.document_id,
                    )
                if not location:
                    return NetworkResponse(
                        url=current_url,
                        status_code=response.status_code,
                        headers=response.headers,
                        content=response.content,
                        pinned_ip=pinned.ip,
                        redirects=tuple(redirects),
                        elapsed_ms=(time.monotonic() - started) * 1000.0,
                        document_id=pinned.document_id,
                    )
                if len(redirects) >= self.config.max_redirects:
                    raise NetworkPolicyViolation(
                        f"redirect limit ({self.config.max_redirects}) exceeded"
                    )
                next_url = urljoin(current_url, location)
                next_scheme, next_host, _next_port, _ = self._parse_url(next_url)
                if next_scheme not in self.config.allowed_schemes:
                    raise NetworkPolicyViolation(
                        f"redirect to disallowed scheme: {next_scheme}"
                    )
                if next_host != host:
                    prepared_headers = {
                        key: value
                        for key, value in prepared_headers.items()
                        if key.lower() not in _SENSITIVE_HEADERS
                    }
                redirects.append(current_url)
                current_url = next_url

    async def get(self, url: str, **kwargs: Any) -> NetworkResponse:
        return await self.request("GET", url, **kwargs)

    async def post(self, url: str, **kwargs: Any) -> NetworkResponse:
        return await self.request("POST", url, **kwargs)

    # ------------------------------------------------------------------
    async def _send_once(
        self,
        method: str,
        pinned: PinnedTarget,
        target: str,
        *,
        headers: Mapping[str, str],
        content: bytes | None,
        limit: int,
        extra_extensions: Mapping[str, Any] | None,
    ) -> tuple[NetworkResponse, str | None]:
        connection_url = pinned.connection_url() + target
        request_headers = dict(headers)
        request_headers["Host"] = pinned.host_header()
        extensions: dict[str, Any] = dict(extra_extensions or {})
        if pinned.scheme == "https":
            extensions.setdefault("sni_hostname", pinned.host)
        started = time.monotonic()
        timeout = httpx.Timeout(
            connect=self.config.connect_timeout,
            read=self.config.read_timeout,
            write=self.config.read_timeout,
            pool=self.config.connect_timeout,
        )
        async with self._semaphore:
            async with httpx.AsyncClient(
                follow_redirects=False,
                verify=not self.config.allow_insecure_tls,
                timeout=timeout,
                transport=self._transport,
                headers={"User-Agent": self.config.user_agent},
            ) as client:
                async with client.stream(
                    method,
                    connection_url,
                    headers=request_headers,
                    content=content,
                    extensions=extensions,
                ) as response:
                    chunks: list[bytes] = []
                    total = 0
                    exceeded = False
                    async for chunk in response.aiter_bytes():
                        total += len(chunk)
                        if total > limit:
                            exceeded = True
                            break
                        chunks.append(chunk)
                    if exceeded:
                        raise ResponseTooLargeError(
                            f"response exceeded {limit} bytes; aborted"
                        )
                    body = b"".join(chunks)
                    result = NetworkResponse(
                        url=connection_url,
                        status_code=response.status_code,
                        headers=dict(response.headers),
                        content=body,
                        pinned_ip=pinned.ip,
                        elapsed_ms=(time.monotonic() - started) * 1000.0,
                        document_id=pinned.document_id,
                    )
                    return result, response.headers.get("location")

    def _prepare_headers(self, headers: Mapping[str, str]) -> dict[str, str]:
        prepared: dict[str, str] = {}
        for key, value in headers.items():
            if not isinstance(key, str) or not isinstance(value, str):
                raise NetworkPolicyViolation("headers must be strings")
            if any(character in key for character in "\r\n:") or any(
                character in value for character in "\r\n"
            ):
                raise NetworkPolicyViolation("invalid header characters")
            if key.lower() in {"host", "content-length", "connection"}:
                raise NetworkPolicyViolation(f"header {key!r} is controlled by the gateway")
            prepared[key] = value
        return prepared

    def _parse_url(self, url: str) -> tuple[str, str, int, str]:
        if not isinstance(url, str) or not url.strip():
            raise InvalidUrlError("URL is empty")
        if any(character in url for character in ("\r", "\n", "\\", "\x00")):
            raise InvalidUrlError("URL contains forbidden control characters")
        split = urlsplit(url)
        if split.scheme.lower() not in self.config.allowed_schemes:
            raise InvalidUrlError(f"URL scheme not allowed: {split.scheme!r}")
        if split.username or split.password:
            raise InvalidUrlError("URLs with embedded credentials are rejected")
        host = (split.hostname or "").strip().lower()
        if not host:
            raise InvalidUrlError("URL has no host")
        try:
            port = split.port or (443 if split.scheme.lower() == "https" else 80)
        except ValueError as exc:
            raise InvalidUrlError("URL has an invalid port") from exc
        path = split.path or "/"
        if not path.startswith("/"):
            raise InvalidUrlError("invalid URL path")
        target = path + (f"?{split.query}" if split.query else "")
        normalised = urlunsplit(
            (split.scheme.lower(), split.netloc.lower(), split.path, split.query, "")
        )
        del normalised
        return split.scheme.lower(), host, port, target
