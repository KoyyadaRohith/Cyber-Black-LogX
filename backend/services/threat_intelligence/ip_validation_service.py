"""IPv4 and IPv6 validation and privacy filtering before external TI lookups."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlparse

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


_HASH_RE = re.compile(r"^[A-Fa-f0-9]{32}$|^[A-Fa-f0-9]{40}$|^[A-Fa-f0-9]{64}$")
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$"
)


@dataclass(frozen=True)
class IndicatorValidationResult:
    raw_input: str
    indicator_type: str  # ip | domain | url | hash | unknown
    normalized_value: str | None
    is_eligible: bool
    status: str  # ELIGIBLE | INVALID_INDICATOR | SKIPPED_PRIVATE_IP | SKIPPED_RESERVED_IP
    reason: str


def validate_indicator(raw_input: str | None, preferred_type: str | None = None) -> IndicatorValidationResult:
    """Validate and classify an IP, domain, URL, or file hash (MD5/SHA-1/SHA-256)."""
    raw = str(raw_input or "").strip()
    if not raw:
        return IndicatorValidationResult(
            raw_input=raw,
            indicator_type="unknown",
            normalized_value=None,
            is_eligible=False,
            status="INVALID_INDICATOR",
            reason="Indicator value cannot be empty.",
        )

    pref = str(preferred_type or "").strip().lower()

    # 1. IPv4 / IPv6
    if pref in ("", "ip"):
        ip_res = validate_public_ip(raw)
        if ip_res.status != "INVALID_IP":
            return IndicatorValidationResult(
                raw_input=raw,
                indicator_type="ip",
                normalized_value=ip_res.normalized_ip,
                is_eligible=ip_res.is_eligible,
                status=ip_res.status,
                reason=ip_res.reason,
            )
        if pref == "ip":
            return IndicatorValidationResult(
                raw_input=raw,
                indicator_type="ip",
                normalized_value=None,
                is_eligible=False,
                status="INVALID_INDICATOR",
                reason=ip_res.reason,
            )

    # 2. File Hash (MD5 / SHA-1 / SHA-256)
    if pref in ("", "hash"):
        if _HASH_RE.fullmatch(raw):
            return IndicatorValidationResult(
                raw_input=raw,
                indicator_type="hash",
                normalized_value=raw.lower(),
                is_eligible=True,
                status="ELIGIBLE",
                reason="Valid MD5/SHA-1/SHA-256 file hash.",
            )
        if pref == "hash":
            return IndicatorValidationResult(
                raw_input=raw,
                indicator_type="hash",
                normalized_value=None,
                is_eligible=False,
                status="INVALID_INDICATOR",
                reason="Invalid file hash. Provide a 32-char MD5, 40-char SHA-1, or 64-char SHA-256 hash.",
            )

    # 3. URL (http:// or https://)
    if pref in ("", "url"):
        if raw.lower().startswith(("http://", "https://")):
            parsed = urlparse(raw)
            if parsed.scheme in ("http", "https") and parsed.netloc and " " not in raw:
                return IndicatorValidationResult(
                    raw_input=raw,
                    indicator_type="url",
                    normalized_value=raw,
                    is_eligible=True,
                    status="ELIGIBLE",
                    reason="Valid HTTP/HTTPS URL indicator.",
                )
        if pref == "url":
            return IndicatorValidationResult(
                raw_input=raw,
                indicator_type="url",
                normalized_value=None,
                is_eligible=False,
                status="INVALID_INDICATOR",
                reason="Invalid URL. Include http:// or https:// with a valid host.",
            )

    # 4. Domain
    if pref in ("", "domain"):
        candidate = raw.lower().rstrip(".")
        if _DOMAIN_RE.fullmatch(candidate):
            return IndicatorValidationResult(
                raw_input=raw,
                indicator_type="domain",
                normalized_value=candidate,
                is_eligible=True,
                status="ELIGIBLE",
                reason="Valid domain name indicator.",
            )
        if pref == "domain":
            return IndicatorValidationResult(
                raw_input=raw,
                indicator_type="domain",
                normalized_value=None,
                is_eligible=False,
                status="INVALID_INDICATOR",
                reason="Invalid domain name format.",
            )

    return IndicatorValidationResult(
        raw_input=raw,
        indicator_type="unknown",
        normalized_value=None,
        is_eligible=False,
        status="INVALID_INDICATOR",
        reason="Unsupported indicator format. Enter a valid IPv4/IPv6, domain, http(s) URL, or MD5/SHA-1/SHA-256 hash.",
    )
