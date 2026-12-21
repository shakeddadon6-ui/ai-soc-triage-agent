"""Shared IP-address classification helpers (stdlib only)."""

from __future__ import annotations

import ipaddress

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

DOCUMENTATION_NETWORKS = tuple(
    ipaddress.ip_network(net)
    for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
)


def parse_ip(ip_str: str) -> IPAddress | None:
    """Parse a strict IPv4/IPv6 address string, returning None if invalid."""
    try:
        return ipaddress.ip_address(ip_str)
    except ValueError:
        return None


def is_documentation_ip(ip_str: str) -> bool:
    """True for RFC 5737 TEST-NET documentation addresses used in demos."""
    ip_obj = parse_ip(ip_str)
    if ip_obj is None:
        return False
    return any(ip_obj in net for net in DOCUMENTATION_NETWORKS)


def is_non_public_ip(ip_str: str) -> bool:
    """True for invalid, private, loopback, link-local, multicast, reserved,
    unspecified, or documentation IPv4/IPv6 addresses (fail-closed)."""
    ip_obj = parse_ip(ip_str)
    if ip_obj is None:
        return True
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def is_internal_ip(ip_str: str) -> bool:
    """True for valid non-public IPv4/IPv6 addresses outside RFC 5737 TEST-NET."""
    ip_obj = parse_ip(ip_str)
    if ip_obj is None:
        return False
    return not is_documentation_ip(ip_str) and is_non_public_ip(ip_str)


def is_blockable_ip(ip_str: str, allow_documentation: bool = False) -> bool:
    """True if an IP may be added to the SOAR blocklist."""
    ip_obj = parse_ip(ip_str)
    if ip_obj is None:
        return False
    if any(ip_obj in net for net in DOCUMENTATION_NETWORKS):
        return allow_documentation
    return not is_non_public_ip(ip_str)
