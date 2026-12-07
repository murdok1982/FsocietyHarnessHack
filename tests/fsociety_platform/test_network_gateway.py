from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from fsociety.infrastructure.network.gateway import (
    NetworkGateway,
    NetworkGatewayConfig,
    RateLimitedError,
    ResponseTooLargeError,
)
from fsociety.security.authorization.audit import InMemoryAuditLog
from fsociety.security.authorization.engine import AuthorizationPolicyEngine
from fsociety.security.authorization.models import AuthorizationContext, Operation
from fsociety.shared.errors import AuthorizationDenied, NetworkPolicyViolation

from .conftest import ENGAGEMENT, TENANT, issue


@pytest.fixture
def local_engine(signing_key, clock, resolver):
    return AuthorizationPolicyEngine(
        signing_key=signing_key,
        audit_log=InMemoryAuditLog(),
        clock=clock,
        resolver=resolver,
        allow_private=True,
    )


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/ok":
            body = b"hello from gateway"
            self._respond(200, body)
        elif self.path == "/echo-host":
            self._respond(200, self.headers.get("Host", "").encode("ascii"))
        elif self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{self.server.server_port}/ok")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path == "/redirect-out":
            self.send_response(302)
            self.send_header("Location", "http://example.com/")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path == "/big":
            self._respond(200, b"x" * 5000)
        else:
            self._respond(404, b"missing")

    def _respond(self, status: int, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


@pytest.fixture
def server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield httpd
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=2)


def context(port: int) -> AuthorizationContext:
    return AuthorizationContext.create(
        tenant_id=TENANT,
        engagement_id=ENGAGEMENT,
        principal_id="gateway-test",
        operation=Operation.HTTP_REQUEST,
        target="127.0.0.1",
        port=port,
    )


@pytest.mark.asyncio
async def test_gateway_connects_to_pinned_ip_and_sets_host_header(local_engine, server) -> None:
    port = server.server_port
    issue(local_engine, targets=("127.0.0.1",), allowed_ports=(port,))
    gateway = NetworkGateway(
        local_engine,
        config=NetworkGatewayConfig(per_host_capacity=100, global_capacity=100),
    )
    response = await gateway.get(
        f"http://127.0.0.1:{port}/echo-host", context=context(port)
    )
    assert response.status_code == 200
    assert response.content == f"127.0.0.1:{port}".encode()
    assert response.pinned_ip == "127.0.0.1"
    audit = local_engine.audit_log.entries(category="network_request")
    assert audit[-1]["payload"]["pinned_ip"] == "127.0.0.1"
    assert audit[-1]["payload"]["status_code"] == 200


@pytest.mark.asyncio
async def test_gateway_redacts_credentials_in_audit(local_engine, server) -> None:
    port = server.server_port
    issue(local_engine, targets=("127.0.0.1",), allowed_ports=(port,))
    gateway = NetworkGateway(local_engine)
    await gateway.get(
        f"http://127.0.0.1:{port}/ok",
        context=context(port),
        headers={"Authorization": "Bearer super-secret", "X-Test": "visible"},
    )
    audit = local_engine.audit_log.entries(category="network_request")[-1]["payload"]
    assert audit["request_headers"]["Authorization"] == "[REDACTED]"
    assert audit["request_headers"]["X-Test"] == "visible"


@pytest.mark.asyncio
async def test_gateway_follows_authorized_redirect(local_engine, server) -> None:
    port = server.server_port
    issue(local_engine, targets=("127.0.0.1",), allowed_ports=(port,))
    gateway = NetworkGateway(local_engine)
    response = await gateway.get(
        f"http://127.0.0.1:{port}/redirect", context=context(port)
    )
    assert response.status_code == 200
    assert response.content == b"hello from gateway"
    assert len(response.redirects) == 1


@pytest.mark.asyncio
async def test_gateway_blocks_redirect_to_unauthorized_host(local_engine, server) -> None:
    port = server.server_port
    issue(local_engine, targets=("127.0.0.1",), allowed_ports=(port,))
    gateway = NetworkGateway(local_engine)
    with pytest.raises(AuthorizationDenied):
        await gateway.get(
            f"http://127.0.0.1:{port}/redirect-out", context=context(port)
        )


@pytest.mark.asyncio
async def test_gateway_enforces_response_size(local_engine, server) -> None:
    port = server.server_port
    issue(local_engine, targets=("127.0.0.1",), allowed_ports=(port,))
    gateway = NetworkGateway(
        local_engine, config=NetworkGatewayConfig(max_response_bytes=1024)
    )
    with pytest.raises(ResponseTooLargeError):
        await gateway.get(f"http://127.0.0.1:{port}/big", context=context(port))


@pytest.mark.asyncio
async def test_gateway_rejects_header_injection(local_engine, server) -> None:
    port = server.server_port
    issue(local_engine, targets=("127.0.0.1",), allowed_ports=(port,))
    gateway = NetworkGateway(local_engine)
    with pytest.raises(NetworkPolicyViolation):
        await gateway.get(
            f"http://127.0.0.1:{port}/ok",
            context=context(port),
            headers={"X-Test": "value\r\nInjected: yes"},
        )


@pytest.mark.asyncio
async def test_gateway_rechecks_revocation(local_engine, server) -> None:
    port = server.server_port
    document = issue(local_engine, targets=("127.0.0.1",), allowed_ports=(port,))
    local_engine.revoke_document(document.doc_id, actor="operator", reason="stop")
    gateway = NetworkGateway(local_engine)
    with pytest.raises(AuthorizationDenied):
        await gateway.get(f"http://127.0.0.1:{port}/ok", context=context(port))


@pytest.mark.asyncio
async def test_gateway_rate_limits_per_host(local_engine, server) -> None:
    port = server.server_port
    issue(local_engine, targets=("127.0.0.1",), allowed_ports=(port,))
    gateway = NetworkGateway(
        local_engine,
        config=NetworkGatewayConfig(
            per_host_capacity=1,
            per_host_refill=0.001,
            global_capacity=100,
            global_refill=100,
        ),
    )
    await gateway.get(f"http://127.0.0.1:{port}/ok", context=context(port))
    with pytest.raises(RateLimitedError):
        await gateway.get(f"http://127.0.0.1:{port}/ok", context=context(port))
