from __future__ import annotations

import subprocess
from datetime import date, timedelta
from pathlib import Path

import pytest

from redteam.agents.osint_agent.skills import metadata_harvester as metadata_module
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
    class FakeResponse:
        is_redirect = True
        headers = {"location": "http://evil.example/"}
        status_code = 302
        text = ""

    class FakeClient:
        def __init__(self, *args, **kwargs) -> None:
            assert kwargs.get("follow_redirects") is False

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args) -> None:
            return None

        async def get(self, url):
            return FakeResponse()

    monkeypatch.setattr(metadata_module.httpx, "AsyncClient", FakeClient)
    with pytest.raises(RuntimeError, match="refuses to follow redirects"):
        await metadata_module.metadata_harvester(target="example.com")


@pytest.mark.asyncio
async def test_port_profiler_rejects_injected_port_spec(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(port_module.shutil, "which", lambda _: "/usr/bin/nmap")
    with pytest.raises(ValueError):
        await port_module.port_profiler(target="example.com", ports="22 -oN /tmp/pwn")
    with pytest.raises(ValueError):
        await port_module.port_profiler(target="-oN", ports="22")
