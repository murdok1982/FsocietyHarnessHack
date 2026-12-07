from __future__ import annotations

import subprocess
from datetime import date, timedelta
from pathlib import Path

import pytest

from redteam.agents.osint_agent.skills import metadata_harvester as metadata_module
from redteam.core.network import LegacyNetworkError, PinnedResponse, pinned_get, resolve_public_ips
from redteam.agents.osint_agent.skills.secret_scanner import secret_scanner
from redteam.agents.vuln_agent.skills import port_profiler as port_module
from redteam.core.guardrails import ScopePolicy, ScopeViolation, check_target


def _policy(targets: tuple[str, ...]) -> ScopePolicy:
    return ScopePolicy(
        engagement="regression",
        authorized_until=date.today() + timedelta(days=1),
        targets=targets,
    )


def test_ipv6_cidr_scope_is_supported() -> None:
    policy = _policy(("2001:4860::/32",))
    check_target(policy, "2001:4860:4860::8888")
    with pytest.raises(ScopeViolation):
        check_target(policy, "2001:db8::1")


def test_hostname_suffix_cannot_escape_scope() -> None:
    policy = _policy(("target.test",))
    with pytest.raises(ScopeViolation):
        check_target(policy, "eviltarget.test")
    with pytest.raises(ScopeViolation):
        check_target(policy, "target.test.evil.example")


def test_secret_scanner_returns_serialisable_findings(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "test"], cwd=repo, check=True)
    (repo / "config.py").write_text(
        'AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"\n', encoding="utf-8"
    )
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-qm", "fixture"], cwd=repo, check=True)

    result = secret_scanner(repo_path=str(repo))
    assert result["findings"]
    assert isinstance(result["findings"][0], dict)
    assert result["findings"][0]["pattern_name"] == "aws_access_key"
    assert "AKIAIOSFODNN7EXAMPLE" not in result["findings"][0]["snippet_redacted"]


@pytest.mark.asyncio
async def test_metadata_harvester_refuses_redirect(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake_pinned_get(*args, **kwargs):
        return PinnedResponse(
            url="https://example.com/",
            status_code=302,
            headers={"location": "http://evil.example/"},
            content=b"",
            pinned_ip="93.184.216.34",
        )

    monkeypatch.setattr(metadata_module, "pinned_get", fake_pinned_get)
    with pytest.raises(RuntimeError, match="refuses to follow redirects"):
        await metadata_module.metadata_harvester(target="example.com")


@pytest.mark.asyncio
async def test_private_domain_resolution_is_blocked() -> None:
    with pytest.raises(LegacyNetworkError):
        await resolve_public_ips("localhost")


@pytest.mark.asyncio
async def test_explicit_private_literal_is_allowed_for_local_lab() -> None:
    assert await resolve_public_ips("127.0.0.1") == ("127.0.0.1",)


@pytest.mark.asyncio
async def test_port_profiler_rejects_injected_port_spec(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(port_module.shutil, "which", lambda _: "/usr/bin/nmap")
    with pytest.raises(ValueError):
        await port_module.port_profiler(target="example.com", ports="22 -oN /tmp/pwn")
    with pytest.raises(ValueError):
        await port_module.port_profiler(target="-oN", ports="22")


@pytest.mark.asyncio
async def test_pinned_get_preserves_host_header() -> None:
    import asyncio

    async def handler(reader, writer):
        request = await reader.readuntil(b"\r\n\r\n")
        host = ""
        for line in request.split(b"\r\n"):
            if line.lower().startswith(b"host:"):
                host = line.split(b":", 1)[1].strip().decode()
        body = host.encode()
        writer.write(
            b"HTTP/1.1 200 OK\r\nContent-Length: "
            + str(len(body)).encode()
            + b"\r\nConnection: close\r\n\r\n"
            + body
        )
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    server = await asyncio.start_server(handler, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        response = await pinned_get(f"http://127.0.0.1:{port}/x")
    finally:
        server.close()
        await server.wait_closed()
    assert response.pinned_ip == "127.0.0.1"
    assert response.content == f"127.0.0.1:{port}".encode()
