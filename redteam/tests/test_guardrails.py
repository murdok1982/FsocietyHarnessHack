from __future__ import annotations

from datetime import date, timedelta

import pytest

from redteam.core.guardrails import ScopePolicy, ScopeViolation, check_target


def _policy(*, authorized_until: date, targets: tuple[str, ...]) -> ScopePolicy:
    return ScopePolicy(engagement="test", authorized_until=authorized_until, targets=targets)


def test_target_within_scope_passes() -> None:
    policy = _policy(authorized_until=date.today() + timedelta(days=1), targets=("example.com",))
    check_target(policy, "example.com")  # no debe lanzar


def test_subdomain_covered_by_parent_domain() -> None:
    policy = _policy(authorized_until=date.today() + timedelta(days=1), targets=("example.com",))
    check_target(policy, "api.example.com")  # no debe lanzar


def test_target_outside_scope_raises() -> None:
    policy = _policy(authorized_until=date.today() + timedelta(days=1), targets=("example.com",))
    with pytest.raises(ScopeViolation):
        check_target(policy, "evil.org")


def test_expired_engagement_raises_even_for_listed_target() -> None:
    policy = _policy(authorized_until=date.today() - timedelta(days=1), targets=("example.com",))
    with pytest.raises(ScopeViolation):
        check_target(policy, "example.com")


def test_cidr_target_matching() -> None:
    policy = _policy(
        authorized_until=date.today() + timedelta(days=1), targets=("192.0.2.0/24",)
    )
    check_target(policy, "192.0.2.42")
    with pytest.raises(ScopeViolation):
        check_target(policy, "203.0.113.1")
