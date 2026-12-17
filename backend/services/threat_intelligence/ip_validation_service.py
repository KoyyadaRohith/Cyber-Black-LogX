"""IPv4 and IPv6 validation and privacy filtering before external TI lookups."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

# Documentation & benchmarking ranges (RFC 5737, RFC 3849, RFC 2544, RFC 6598 CGNAT)
_NON_PUBLIC_V4_NETWORKS = (
    ipaddress.ip_network("100.64.0.0/10"),    # CGNAT (RFC 6598)
    ipaddress.ip_network("192.0.0.0/24"),     # IETF Protocol Assignments
    ipaddress.ip_network("192.0.2.0/24"),     # TEST-NET-1
    ipaddress.ip_network("198.18.0.0/15"),    # Benchmarking
    ipaddress.ip_network("198.51.100.0/24"),  # TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),   # TEST-NET-3
)

_NON_PUBLIC_V6_NETWORKS = (
    ipaddress.ip_network("2001:db8::/32"),    # Documentation (RFC 3849)
    ipaddress.ip_network("fc00::/7"),         # Unique Local Addresses (RFC 4193)
)

_IPV4_EXTRACT_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


@dataclass(frozen=True)
class IPValidationResult:
    raw_input: str
    normalized_ip: str | None
    ip_version: int | None
    is_eligible: bool
    status: str  # ELIGIBLE | INVALID_IP | SKIPPED_PRIVATE_IP | SKIPPED_RESERVED_IP
    reason: str


def validate_public_ip(raw_ip: str | None) -> IPValidationResult:
    """Validate an IPv4/IPv6 address and exclude private, loopback, reserved, or documentation IPs."""
    raw = str(raw_ip or "").strip()
    if not raw:
        return IPValidationResult(
            raw_input=raw,
            normalized_ip=None,
            ip_version=None,
            is_eligible=False,
            status="INVALID_IP",
            reason="IP address is empty.",
        )

    # Strip optional port for IPv4 like 1.2.3.4:443 or bracketed IPv6 [::1]:443
    candidate = raw
    if candidate.startswith("[") and "]" in candidate:
        candidate = candidate[1:candidate.index("]")]
    elif candidate.count(":") == 1 and "." in candidate:
        candidate = candidate.split(":", 1)[0]

    try:
        ip_obj = ipaddress.ip_address(candidate)
    except ValueError:
        return IPValidationResult(
            raw_input=raw,
            normalized_ip=None,
            ip_version=None,
            is_eligible=False,
            status="INVALID_IP",
            reason="Invalid IPv4 or IPv6 address format.",
        )

    normalized = str(ip_obj)
    version = ip_obj.version

    if ip_obj.is_loopback:
        return IPValidationResult(
            raw_input=raw,
            normalized_ip=normalized,
            ip_version=version,
            is_eligible=False,
            status="SKIPPED_PRIVATE_IP",
            reason="Loopback addresses are excluded from external Threat Intelligence queries.",
        )

    if ip_obj.is_link_local:
        return IPValidationResult(
            raw_input=raw,
            normalized_ip=normalized,
            ip_version=version,
            is_eligible=False,
            status="SKIPPED_PRIVATE_IP",
            reason="Link-local addresses are excluded from external Threat Intelligence queries.",
        )

    networks = _NON_PUBLIC_V4_NETWORKS if version == 4 else _NON_PUBLIC_V6_NETWORKS
    if any(ip_obj in net for net in networks):
        return IPValidationResult(
            raw_input=raw,
            normalized_ip=normalized,
            ip_version=version,
            is_eligible=False,
            status="SKIPPED_RESERVED_IP",
            reason="Non-globally-routable or documentation IP addresses are excluded.",
        )

    if ip_obj.is_multicast or ip_obj.is_unspecified or ip_obj.is_reserved:
        return IPValidationResult(
            raw_input=raw,
            normalized_ip=normalized,
            ip_version=version,
            is_eligible=False,
            status="SKIPPED_RESERVED_IP",
            reason="Reserved, multicast, or unspecified IP addresses are not globally routable.",
        )

    if ip_obj.is_private:
        return IPValidationResult(
            raw_input=raw,
            normalized_ip=normalized,
            ip_version=version,
            is_eligible=False,
            status="SKIPPED_PRIVATE_IP",
            reason="Private/internal network addresses are excluded to protect internal privacy.",
        )

    if not ip_obj.is_global:
        return IPValidationResult(
            raw_input=raw,
            normalized_ip=normalized,
            ip_version=version,
            is_eligible=False,
            status="SKIPPED_RESERVED_IP",
            reason="Non-globally-routable IP addresses are excluded.",
        )

    return IPValidationResult(
        raw_input=raw,
        normalized_ip=normalized,
        ip_version=version,
        is_eligible=True,
        status="ELIGIBLE",
        reason="Valid globally routable public IP address.",
    )


def extract_unique_ips_from_text(text: str | None) -> list[str]:
    """Extract deduplicated valid IPv4 literals from log fields/messages."""
    if not text:
        return []
    seen: list[str] = []
    seen_set: set[str] = set()
    for match in _IPV4_EXTRACT_RE.findall(str(text)):
        try:
            normalized = str(ipaddress.ip_address(match))
        except ValueError:
            continue
        if normalized not in seen_set:
            seen_set.add(normalized)
            seen.append(normalized)
    return seen
