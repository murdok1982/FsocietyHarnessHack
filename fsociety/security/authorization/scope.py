"""Scope matching and public-address classification."""

from __future__ import annotations

import ipaddress
from typing import Iterable

from fsociety.security.authorization.models import ScopeTarget, parse_ip

# Ranges that must never be reachable in live operations even if an operator
# mistakenly authorises them.  ``ipaddress.is_global`` covers most of these,
# but the explicit list documents intent and blocks exceptions.
_BLOCKED_NETWORKS = tuple(
    ipaddress.ip_network(value)
    for value in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "255.255.255.255/32",
        "::/128",
        "::1/128",
        "::ffff:0:0/96",
        "64:ff9b::/96",
        "100::/64",
        "2001:db8::/32",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    )
)


def is_public_address(value: str) -> bool:
    """Return ``True`` only for globally routable unicast addresses."""

    address = parse_ip(value)
    if address is None:
        return False
    if (
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
    ):
        return False
    if not address.is_global:
        return False
    return not any(address in network for network in _BLOCKED_NETWORKS)


def matching_target(host: str, targets: Iterable[ScopeTarget]) -> ScopeTarget | None:
    for target in targets:
        if target.covers(host):
            return target
    return None


def all_addresses_public(addresses: Iterable[str]) -> bool:
    addresses = tuple(addresses)
    return bool(addresses) and all(is_public_address(address) for address in addresses)
