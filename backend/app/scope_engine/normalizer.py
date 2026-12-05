from __future__ import annotations

import ipaddress
import posixpath
import re
import socket
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit

ALLOWED_SCHEMES = frozenset({"http", "https"})

_HOSTNAME_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_HOST_PORT_RE = re.compile(r"^[A-Za-z0-9.\[\]-]+:[0-9]{1,5}$")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f\s]")


class NormalizationError(ValueError):
    """Raised when a URL, hostname, or scope pattern is malformed or unsafe."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class NormalizedTarget:
    raw_input: str
    scheme: str
    hostname: str
    port: int | None
    path: str
    canonical_url: str
    is_ip_literal: bool


def _is_obfuscated_ip(hostname: str) -> bool:
    """Detects decimal, hex, octal, or short-form IPv4 literals (e.g., 2130706433, 0x7f000001, 127.1)."""
    try:
        ipaddress.ip_address(hostname)
        return False  # Already a standard canonical IP literal
    except ValueError:
        pass

    # Pure integer host (e.g., 2130706433 -> 127.0.0.1)
    if hostname.isdigit():
        return True

    # Non-canonical IPv4 accepted by OS inet_aton (e.g., 127.1, 0177.0.0.1, 0x7f.0.0.1)
    try:
        socket.inet_aton(hostname)
        return True
    except OSError:
        return False


def normalize_hostname(raw_host: str) -> tuple[str, bool]:
    """Normalizes a hostname or IP literal to lowercase ASCII/IDNA and rejects unsafe characters."""
    host = raw_host.strip()
    if not host:
        raise NormalizationError("empty_hostname", "Hostname cannot be empty.")
    if _CONTROL_CHAR_RE.search(host) or "\\" in host or "@" in host:
        raise NormalizationError("invalid_hostname", "Hostname contains forbidden characters.")

    # Strip brackets around IPv6 literal
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]

    # Try canonical IP first
    try:
        ip_obj = ipaddress.ip_address(host)
        return ip_obj.compressed, True
    except ValueError:
        pass

    host = host.rstrip(".").lower()
    if not host or len(host) > 253:
        raise NormalizationError("invalid_hostname", "Hostname length is invalid.")

    # Convert internationalized domain names safely to ASCII punycode
    try:
        ascii_host = host.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise NormalizationError("invalid_idna_hostname", "Hostname failed IDNA encoding.") from exc

    if _is_obfuscated_ip(ascii_host):
        raise NormalizationError(
            "obfuscated_ip_rejected",
            "Obfuscated numeric/hex/octal IP hostnames are rejected.",
        )

    labels = ascii_host.split(".")
    if any(not _HOSTNAME_LABEL_RE.match(label) for label in labels):
        raise NormalizationError("invalid_hostname", f"Invalid hostname syntax: {raw_host}")

    return ascii_host, False


def normalize_url_path(raw_path: str) -> str:
    """Decodes percent-encoding safely and collapses dot segments so /a/../admin cannot bypass /admin."""
    decoded = unquote(raw_path or "/")
    if "\x00" in decoded or "\\" in decoded:
        raise NormalizationError("unsafe_url_path", "URL path contains forbidden null byte or backslash.")

    # Collapse duplicate slashes and resolve ../ and ./ segments deterministically
    collapsed = re.sub(r"/{2,}", "/", decoded)
    if not collapsed.startswith("/"):
        collapsed = "/" + collapsed

    normalized = posixpath.normpath(collapsed)
    if not normalized.startswith("/"):
        normalized = "/" + normalized
    return normalized


def normalize_target_url(raw_input: str) -> NormalizedTarget:
    """Parses and canonicalizes a target URL or bare hostname with strict parser-confusion defenses."""
    if isinstance(raw_input, str):
        if "\\" in raw_input:
            raise NormalizationError(
                "backslash_not_allowed",
                "Backslash characters are rejected to prevent URL authority parser confusion.",
            )
        _trimmed_raw = raw_input.strip()
        _pre_authority = _trimmed_raw.split("://", 1)[1] if "://" in _trimmed_raw else _trimmed_raw
        _pre_authority = _pre_authority.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        if "%" in _pre_authority:
            raise NormalizationError(
                "percent_encoded_host_not_allowed",
                "Percent-encoded characters in URL host/authority are rejected fail-closed.",
            )
    candidate = raw_input.strip()
    if not candidate:
        raise NormalizationError("empty_target", "Target URL or hostname cannot be empty.")
    if _CONTROL_CHAR_RE.search(candidate):
        raise NormalizationError("invalid_url_chars", "Target contains whitespace or control characters.")
    if "\\" in candidate:
        raise NormalizationError("backslash_in_url", "Backslashes in target URLs are rejected.")

    # Add default https:// only for bare hostnames or host:port inputs (never for explicit schemes like file: or javascript:)
    if "://" not in candidate:
        prefix_before_slash = candidate.split("/", 1)[0]
        if ":" in prefix_before_slash and not _HOST_PORT_RE.match(prefix_before_slash):
            parsed_check = urlsplit(candidate)
            if parsed_check.scheme and parsed_check.scheme.lower() not in ALLOWED_SCHEMES:
                raise NormalizationError(
                    "disallowed_scheme",
                    f"URL scheme '{parsed_check.scheme}' is not permitted.",
                )
        candidate_with_scheme = f"https://{candidate}"
    else:
        candidate_with_scheme = candidate

    parsed = urlsplit(candidate_with_scheme)
    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise NormalizationError("disallowed_scheme", f"URL scheme '{scheme}' is not permitted.")

    # Block userinfo credentials (https://good.com@evil.com/ SSRF confusion vector)
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise NormalizationError(
            "userinfo_in_url_rejected",
            "Embedded credentials or '@' in URL authority are not allowed.",
        )

    if not parsed.hostname:
        raise NormalizationError("missing_hostname", "Target URL is missing a hostname.")

    try:
        port = parsed.port
    except ValueError as exc:
        raise NormalizationError("invalid_port", "Target URL contains an invalid port number.") from exc

    if port is not None and not (1 <= port <= 65535):
        raise NormalizationError("invalid_port", "Port must be between 1 and 65535.")

    hostname, is_ip = normalize_hostname(parsed.hostname)
    path = normalize_url_path(parsed.path)

    # Strip default HTTP/HTTPS ports for canonical comparison
    effective_port = port
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        effective_port = None

    host_display = f"[{hostname}]" if ":" in hostname else hostname
    port_suffix = f":{effective_port}" if effective_port is not None else ""
    canonical_url = f"{scheme}://{host_display}{port_suffix}{path}"

    return NormalizedTarget(
        raw_input=raw_input,
        scheme=scheme,
        hostname=hostname,
        port=effective_port,
        path=path,
        canonical_url=canonical_url,
        is_ip_literal=is_ip,
    )


def normalize_scope_pattern(asset_type: str, raw_pattern: str) -> str:
    """Validates and normalizes a scope rule pattern based on its asset_type."""
    pattern = raw_pattern.strip()
    if not pattern:
        raise NormalizationError("empty_pattern", "Scope pattern cannot be empty.")

    if asset_type == "domain":
        if "://" in pattern or "/" in pattern or pattern.startswith("*."):
            raise NormalizationError(
                "invalid_domain_pattern",
                "Domain rule must be a plain hostname without scheme, path, or wildcard.",
            )
        host, is_ip = normalize_hostname(pattern)
        if is_ip:
            raise NormalizationError(
                "ip_in_domain_rule",
                "Use asset_type='ip_cidr' for IP addresses instead of 'domain'.",
            )
        return host

    if asset_type == "wildcard":
        if not pattern.startswith("*.") or pattern.count("*") != 1:
            raise NormalizationError(
                "invalid_wildcard_pattern",
                "Wildcard rule must follow '*.domain.tld' format with a single leading asterisk.",
            )
        base_domain, is_ip = normalize_hostname(pattern[2:])
        if is_ip or "." not in base_domain:
            raise NormalizationError(
                "invalid_wildcard_pattern",
                "Wildcard base must be a valid domain name (e.g., '*.app.example.com').",
            )
        return f"*.{base_domain}"

    if asset_type == "url_prefix":
        if "://" not in pattern:
            raise NormalizationError(
                "invalid_url_prefix",
                "url_prefix rule must include an explicit http:// or https:// scheme.",
            )
        normalized = normalize_target_url(pattern)
        return normalized.canonical_url

    if asset_type == "ip_cidr":
        try:
            network = ipaddress.ip_network(pattern, strict=False)
        except ValueError as exc:
            raise NormalizationError("invalid_ip_cidr", f"Invalid IP or CIDR notation: {pattern}") from exc
        return network.compressed

    if asset_type == "repository":
        if _CONTROL_CHAR_RE.search(pattern):
            raise NormalizationError("invalid_repository_pattern", "Repository pattern cannot contain whitespace.")
        return pattern

    raise NormalizationError("unsupported_asset_type", f"Unsupported asset_type: {asset_type}")
