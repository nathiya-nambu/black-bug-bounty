from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
from dataclasses import dataclass

from app.core.config import settings

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

# Always blocked even when allow_private_ips=True (prevents cloud metadata SSRF)
ALWAYS_BLOCKED_NETWORKS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("169.254.169.254/32"),  # AWS/GCP/Azure/DigitalOcean metadata
    ipaddress.ip_network("169.254.170.2/32"),    # AWS ECS task metadata
    ipaddress.ip_network("fd00:ec2::254/128"),   # AWS IPv6 IMDS
)

# Blocked unless explicitly allowed for local isolated lab testing (e.g., OWASP Juice Shop)
PRIVATE_AND_SPECIAL_NETWORKS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),       # Carrier-Grade NAT (RFC 6598)
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),      # Link-local
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),       # Benchmarking
    ipaddress.ip_network("224.0.0.0/4"),         # Multicast
    ipaddress.ip_network("240.0.0.0/4"),         # Reserved
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),            # Unique local IPv6
    ipaddress.ip_network("fe80::/10"),           # Link-local IPv6
    ipaddress.ip_network("ff00::/8"),            # Multicast IPv6
)

DnsResolverFunc = Callable[[str, int], list[str]]


@dataclass(frozen=True)
class IpSafetyResult:
    safe: bool
    resolved_ips: list[str]
    blocked_ips: list[str]
    reason_code: str | None = None
    reason_message: str | None = None


def unwrap_ip(raw_ip: str) -> IPAddress:
    """Parses an IP string and unwraps IPv4-mapped IPv6 addresses (e.g., ::ffff:127.0.0.1 -> 127.0.0.1)."""
    ip_obj = ipaddress.ip_address(raw_ip.strip())
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return ip_obj.ipv4_mapped
    return ip_obj


def check_ip_address_safety(raw_ip: str, *, allow_private_ips: bool = False) -> tuple[bool, str | None]:
    """Returns (True, None) if safe, or (False, reason_code) if blocked."""
    try:
        ip_obj = unwrap_ip(raw_ip)
    except ValueError:
        return False, "invalid_ip_address"

    for net in ALWAYS_BLOCKED_NETWORKS:
        if ip_obj.version == net.version and ip_obj in net:
            return False, "ssrf_metadata_blocked"

    if allow_private_ips:
        return True, None

    for net in PRIVATE_AND_SPECIAL_NETWORKS:
        if ip_obj.version == net.version and ip_obj in net:
            return False, "ssrf_private_or_internal_ip_blocked"

    if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_reserved or ip_obj.is_unspecified:
        return False, "ssrf_non_global_ip_blocked"

    return True, None


def resolve_hostname(hostname: str, timeout_seconds: int | None = None) -> list[str]:
    """Resolves A and AAAA records for a hostname within a strict timeout."""
    timeout = timeout_seconds if timeout_seconds is not None else settings.scope_dns_timeout_seconds

    def _lookup() -> list[str]:
        infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
        unique_ips: list[str] = []
        for _family, _socktype, _proto, _canonname, sockaddr in infos:
            ip_str = str(sockaddr[0]).split("%", 1)[0]  # Strip IPv6 zone index if present
            if ip_str not in unique_ips:
                unique_ips.append(ip_str)
        return unique_ips

    executor = ThreadPoolExecutor(max_workers=1)
    future = executor.submit(_lookup)
    try:
        return future.result(timeout=timeout)
    except FuturesTimeoutError as exc:
        # Do not use the executor as a context manager here: its __exit__
        # calls shutdown(wait=True), defeating the timeout while libc DNS is
        # stuck. The lookup thread cannot be force-killed, but this caller
        # returns promptly and the worker is released when the resolver ends.
        future.cancel()
        raise TimeoutError(f"DNS lookup timed out for {hostname}") from exc
    finally:
        executor.shutdown(wait=False, cancel_futures=True)


def validate_host_dns_safety(
    hostname: str,
    *,
    is_ip_literal: bool,
    allow_private_ips: bool = False,
    resolver: DnsResolverFunc | None = None,
    timeout_seconds: int | None = None,
) -> IpSafetyResult:
    """Resolves a hostname (or checks an IP literal) and verifies ALL returned IPs pass SSRF rules."""
    if is_ip_literal:
        ips = [hostname]
    else:
        resolve_fn = resolver or resolve_hostname
        try:
            ips = resolve_fn(hostname, timeout_seconds or settings.scope_dns_timeout_seconds)
        except TimeoutError:
            return IpSafetyResult(
                safe=False,
                resolved_ips=[],
                blocked_ips=[],
                reason_code="dns_timeout",
                reason_message=f"DNS resolution timed out for '{hostname}' (fail-closed).",
            )
        except OSError:
            return IpSafetyResult(
                safe=False,
                resolved_ips=[],
                blocked_ips=[],
                reason_code="dns_resolution_failed",
                reason_message=f"Unable to resolve DNS for '{hostname}' (fail-closed).",
            )

    if not ips:
        return IpSafetyResult(
            safe=False,
            resolved_ips=[],
            blocked_ips=[],
            reason_code="dns_no_records",
            reason_message=f"DNS returned zero IP records for '{hostname}' (fail-closed).",
        )

    blocked: list[str] = []
    first_reason: str | None = None
    canonical_ips: list[str] = []

    for raw_ip in ips:
        try:
            unwrapped = unwrap_ip(raw_ip).compressed
        except ValueError:
            unwrapped = raw_ip
        canonical_ips.append(unwrapped)

        is_safe, reason = check_ip_address_safety(raw_ip, allow_private_ips=allow_private_ips)
        if not is_safe:
            blocked.append(unwrapped)
            if first_reason is None:
                first_reason = reason

    if blocked:
        return IpSafetyResult(
            safe=False,
            resolved_ips=canonical_ips,
            blocked_ips=blocked,
            reason_code=first_reason or "ssrf_blocked",
            reason_message=(
                f"SSRF protection blocked host '{hostname}' resolving to restricted IP(s): "
                f"{', '.join(blocked)}."
            ),
        )

    return IpSafetyResult(safe=True, resolved_ips=canonical_ips, blocked_ips=[])
