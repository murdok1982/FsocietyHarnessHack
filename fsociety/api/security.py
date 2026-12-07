"""Reusable HTTP security middleware for the FastAPI application.

The middleware is framework-light (pure ASGI plus an optional FastAPI
upload) so it can be tested without booting the full application.
"""

from __future__ import annotations

import json
import logging
from typing import Any, Mapping

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from fsociety.shared.canonical import redact_mapping
from fsociety.shared.ids import new_id
from fsociety.shared.logging import set_request_id

logger = logging.getLogger("fsociety.api")

STRICT_CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)


def security_headers(*, is_https: bool = True) -> list[tuple[bytes, bytes]]:
    headers = [
        (b"x-content-type-options", b"nosniff"),
        (b"x-frame-options", b"DENY"),
        (b"referrer-policy", b"no-referrer"),
        (b"permissions-policy", b"geolocation=(), microphone=(), camera=()"),
        (b"cross-origin-opener-policy", b"same-origin"),
        (b"cross-origin-resource-policy", b"same-origin"),
        (b"content-security-policy", STRICT_CSP.encode("ascii")),
        (b"x-permitted-cross-domain-policies", b"none"),
    ]
    if is_https:
        headers.append(
            (b"strict-transport-security", b"max-age=31536000; includeSubDomains")
        )
    return headers


class SecurityHeadersMiddleware:
    def __init__(self, app: ASGIApp, *, force_https_headers: bool = False) -> None:
        self.app = app
        self.force_https_headers = force_https_headers

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        is_https = self.force_https_headers or scope.get("scheme") == "https"

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                existing = {key.lower() for key, _ in headers}
                for key, value in security_headers(is_https=is_https):
                    if key not in existing:
                        headers.append((key, value))
                path = scope.get("path", "")
                if path.startswith("/api/"):
                    headers.append((b"cache-control", b"no-store"))
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, send_with_headers)


class RequestContextMiddleware:
    """Attach a request id to logs and responses and emit access records."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = {key.lower(): value for key, value in scope.get("headers", [])}
        raw_request_id = headers.get(b"x-request-id", b"").decode("latin-1").strip()
        request_id = raw_request_id if _safe_request_id(raw_request_id) else new_id("req")
        set_request_id(request_id)

        async def send_with_id(message: Message) -> None:
            if message["type"] == "http.response.start":
                response_headers = list(message.get("headers", []))
                response_headers.append((b"x-request-id", request_id.encode("ascii")))
                message = {**message, "headers": response_headers}
            await send(message)

        try:
            await self.app(scope, receive, send_with_id)
        finally:
            logger.info(
                "http_request",
                extra={
                    "request_id": request_id,
                    "context": {
                        "method": scope.get("method"),
                        "path": scope.get("path"),
                        "client": scope.get("client", ("", 0))[0],
                    },
                },
            )


def _safe_request_id(value: str) -> bool:
    return 1 <= len(value) <= 128 and all(
        character.isalnum() or character in "-_.:" for character in value
    )


def error_payload(
    status_code: int,
    code: str,
    message: str,
    *,
    request_id: str | None = None,
    details: Mapping[str, Any] | None = None,
    include_details: bool = False,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "error": {
            "status": status_code,
            "code": code,
            "message": message,
            "request_id": request_id,
        }
    }
    if include_details and details:
        payload["error"]["details"] = redact_mapping(dict(details))
    return payload


def error_body(payload: Mapping[str, Any]) -> bytes:
    return json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")


def configure_cors(app: Any, *, origins: tuple[str, ...], allow_credentials: bool) -> None:
    if not origins:
        return
    if "*" in origins and allow_credentials:
        raise ValueError("wildcard CORS with credentials is unsafe")
    from fastapi.middleware.cors import CORSMiddleware

    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(origins),
        allow_credentials=allow_credentials,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-API-Key", "X-Request-ID"],
        expose_headers=["X-Request-ID"],
        max_age=600,
    )


def install_security_middleware(app: Any, *, force_https_headers: bool = False) -> None:
    """Install middleware in the correct order (last added runs first)."""

    app.add_middleware(SecurityHeadersMiddleware, force_https_headers=force_https_headers)
    app.add_middleware(RequestContextMiddleware)
