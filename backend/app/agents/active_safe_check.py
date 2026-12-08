from __future__ import annotations

import json
import re
import time
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urljoin

import httpx
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import Asset, Evidence, Finding, Program, Target
from app.scope_engine.dns_ssrf import DnsResolverFunc
from app.scope_engine.evaluator import ScopeGuardian
from app.scope_engine.normalizer import normalize_target_url
from app.scope_engine.service import build_scope_guardian_for_program
from app.tools.parsers import compute_finding_dedup_hash
from app.tools.runner import save_artifact_bytes

_SENSITIVE_HEADER_NAMES = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "x-api-key",
        "x-auth-token",
        "x-csrf-token",
    }
)
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_VERSIONED_BANNER_RE = re.compile(r"/\d+\.\d+")
_SAFE_DIAGNOSTIC_PATHS: tuple[str, ...] = ("/robots.txt", "/.well-known/security.txt")


class ActiveCheckSummary(BaseModel):
    agent_code: str = "agent_06_safe_http_check"
    final_url: str
    http_status: int
    redirects_followed: int = 0
    diagnostic_paths_checked: list[str] = Field(default_factory=list)
    findings_created: int = 0
    findings_deduplicated: int = 0
    artifact_sha256: str
    artifact_path: str
    warnings: list[str] = Field(default_factory=list)


def redact_set_cookie_header(raw_cookie: str) -> str:
    """Preserves cookie name and security attributes while redacting the secret cookie value."""
    parts = [p.strip() for p in raw_cookie.split(";") if p.strip()]
    if not parts:
        return "[REDACTED]"
    name_val = parts[0]
    if "=" in name_val:
        cookie_name = name_val.split("=", 1)[0].strip()
        redacted_first = f"{cookie_name}=[REDACTED]"
    else:
        redacted_first = "[REDACTED]"
    return "; ".join([redacted_first, *parts[1:]])


def redact_http_headers(headers: httpx.Headers | dict[str, str]) -> dict[str, str | list[str]]:
    """Returns a copy of HTTP headers with credentials and cookie token values scrubbed."""
    result: dict[str, str | list[str]] = {}
    if isinstance(headers, httpx.Headers):
        set_cookies = headers.get_list("set-cookie")
        for key, value in headers.items():
            lower_key = key.lower()
            if lower_key == "set-cookie":
                continue
            result[lower_key] = "[REDACTED]" if lower_key in _SENSITIVE_HEADER_NAMES else value
        if set_cookies:
            result["set-cookie"] = [redact_set_cookie_header(c) for c in set_cookies]
        return result

    for key, value in headers.items():
        lower_key = key.lower()
        if lower_key == "set-cookie":
            result[lower_key] = [redact_set_cookie_header(value)]
        elif lower_key in _SENSITIVE_HEADER_NAMES:
            result[lower_key] = "[REDACTED]"
        else:
            result[lower_key] = value
    return result


def _fetch_with_scope_checks(
    client: httpx.Client,
    guardian: ScopeGuardian,
    start_url: str,
    *,
    max_hops: int = 3,
    check_dns: bool = True,
) -> tuple[httpx.Response, list[dict[str, Any]], list[str]]:
    """Executes a read-only GET while validating every redirect hop through Agent 02."""
    current_url = start_url
    hops: list[dict[str, Any]] = []
    warnings: list[str] = []

    for hop_index in range(max_hops + 1):
        resp = client.get(current_url, follow_redirects=False)
        hops.append({"hop": hop_index, "url": current_url, "status_code": resp.status_code})

        if resp.status_code not in _REDIRECT_STATUSES:
            return resp, hops, warnings

        location = resp.headers.get("location")
        if not location:
            return resp, hops, warnings

        if hop_index >= max_hops:
            warnings.append(f"Stopped following redirects after reaching max_hops={max_hops}.")
            return resp, hops, warnings

        decision = guardian.validate_redirect(
            source_url=current_url,
            location_header=location,
            execution_mode="active_safe_check",
            human_approved=True,
            check_dns=check_dns,
        )
        if not decision.allowed:
            warnings.append(
                f"Redirect blocked by Agent 02 ({decision.reason_code}): {decision.reason_message}"
            )
            return resp, hops, warnings

        current_url = decision.normalized_url or urljoin(current_url, location)

    return resp, hops, warnings  # pragma: no cover


def _analyze_http_response(
    *,
    final_url: str,
    scheme: str,
    headers: httpx.Headers,
) -> list[dict[str, Any]]:
    """Deterministically identifies non-destructive HTTP security hygiene issues as hypotheses."""
    candidates: list[dict[str, Any]] = []
    lower_headers = {k.lower(): v for k, v in headers.items()}

    # 1. Missing Content-Security-Policy
    csp = lower_headers.get("content-security-policy", "")
    if not csp:
        candidates.append(
            {
                "rule_id": "http.header.missing_csp",
                "title": "Missing Content-Security-Policy (CSP) Header",
                "severity": "low",
                "owasp_category": "A05:2021-Security Misconfiguration",
                "confidence": 0.75,
                "description": f"The HTTP response from {final_url} did not include a Content-Security-Policy header.",
                "impact": "Without CSP, any reflected or stored XSS flaw has fewer browser-enforced mitigations against script execution or data exfiltration.",
                "remediation": "Define a strict Content-Security-Policy restricting script-src, object-src, base-uri, and frame-ancestors.",
            }
        )

    # 2. Missing X-Content-Type-Options: nosniff
    if lower_headers.get("x-content-type-options", "").strip().lower() != "nosniff":
        candidates.append(
            {
                "rule_id": "http.header.missing_nosniff",
                "title": "Missing X-Content-Type-Options: nosniff Header",
                "severity": "low",
                "owasp_category": "A05:2021-Security Misconfiguration",
                "confidence": 0.75,
                "description": f"The response from {final_url} lacked 'X-Content-Type-Options: nosniff'.",
                "impact": "Browsers may MIME-sniff user-controlled responses into executable content types.",
                "remediation": "Set 'X-Content-Type-Options: nosniff' on all HTTP responses.",
            }
        )

    # 3. Missing Clickjacking Protection
    has_xfo = bool(lower_headers.get("x-frame-options"))
    has_frame_ancestors = "frame-ancestors" in csp.lower()
    if not has_xfo and not has_frame_ancestors:
        candidates.append(
            {
                "rule_id": "http.header.missing_clickjacking_defense",
                "title": "Missing Clickjacking Protection (X-Frame-Options / frame-ancestors)",
                "severity": "low",
                "owasp_category": "A05:2021-Security Misconfiguration",
                "confidence": 0.7,
                "description": f"Neither X-Frame-Options nor CSP frame-ancestors was present on {final_url}.",
                "impact": "Authenticated pages may be embedded in hostile iframes for clickjacking attacks.",
                "remediation": "Configure CSP 'frame-ancestors' (e.g., 'none' or 'self') and 'X-Frame-Options: DENY'.",
            }
        )

    # 4. Missing HSTS (HTTPS targets only)
    if scheme == "https" and not lower_headers.get("strict-transport-security"):
        candidates.append(
            {
                "rule_id": "http.header.missing_hsts",
                "title": "Missing Strict-Transport-Security (HSTS) Header on HTTPS Target",
                "severity": "low",
                "owasp_category": "A02:2021-Cryptographic Failures",
                "confidence": 0.75,
                "description": f"HTTPS endpoint {final_url} did not return a Strict-Transport-Security header.",
                "impact": "Clients could be downgraded to plaintext HTTP on initial navigation.",
                "remediation": "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' over HTTPS.",
            }
        )

    # 5. Overly Permissive CORS
    acao = lower_headers.get("access-control-allow-origin", "").strip()
    acac = lower_headers.get("access-control-allow-credentials", "").strip().lower()
    if acao == "*" and acac == "true":
        candidates.append(
            {
                "rule_id": "http.cors.wildcard_with_credentials",
                "title": "Permissive CORS Configuration (Wildcard Origin with Credentials)",
                "severity": "high",
                "owasp_category": "A05:2021-Security Misconfiguration",
                "confidence": 0.85,
                "description": f"{final_url} returned Access-Control-Allow-Origin: * alongside Access-Control-Allow-Credentials: true.",
                "impact": "Indicates an unsafe cross-origin policy that may expose authenticated API data if origin reflection is also enabled.",
                "remediation": "Use an explicit allowlist of trusted origins and disable credentials unless strictly required.",
            }
        )
    elif acao == "*":
        candidates.append(
            {
                "rule_id": "http.cors.wildcard_origin",
                "title": "Wildcard CORS Policy (Access-Control-Allow-Origin: *)",
                "severity": "info",
                "owasp_category": "A05:2021-Security Misconfiguration",
                "confidence": 0.65,
                "description": f"{final_url} allows cross-origin reads from any origin via Access-Control-Allow-Origin: *.",
                "impact": "Safe for purely public resources, but risky if sensitive non-cookie endpoints share this policy.",
                "remediation": "Confirm only intentionally public endpoints emit wildcard CORS headers.",
            }
        )

    # 6. Cookie Security Flags (values always redacted)
    for raw_cookie in headers.get_list("set-cookie"):
        lower_cookie = raw_cookie.lower()
        cookie_name = raw_cookie.split("=", 1)[0].strip() or "unnamed_cookie"
        missing_flags: list[str] = []
        if "httponly" not in lower_cookie:
            missing_flags.append("HttpOnly")
        if "samesite" not in lower_cookie:
            missing_flags.append("SameSite")
        if scheme == "https" and "secure" not in lower_cookie:
            missing_flags.append("Secure")

        if missing_flags:
            candidates.append(
                {
                    "rule_id": f"http.cookie.insecure_flags.{cookie_name.lower()}",
                    "title": f"Cookie '{cookie_name}' Missing Security Flag(s): {', '.join(missing_flags)}",
                    "severity": "medium",
                    "owasp_category": "A05:2021-Security Misconfiguration",
                    "confidence": 0.75,
                    "description": (
                        f"Cookie '{cookie_name}' returned by {final_url} is missing: {', '.join(missing_flags)}. "
                        f"Redacted header: {redact_set_cookie_header(raw_cookie)}"
                    ),
                    "impact": "Missing cookie attributes increase exposure to client-side script theft, CSRF, or cleartext interception.",
                    "remediation": "Set HttpOnly, Secure (on HTTPS), and SameSite=Lax or Strict on session and state cookies.",
                }
            )

    # 7. Server / Technology Banner Disclosure
    powered_by = lower_headers.get("x-powered-by")
    server_hdr = lower_headers.get("server", "")
    if powered_by or _VERSIONED_BANNER_RE.search(server_hdr):
        disclosed = ", ".join(
            p for p in [f"Server={server_hdr}" if server_hdr else "", f"X-Powered-By={powered_by}" if powered_by else ""] if p
        )
        candidates.append(
            {
                "rule_id": "http.header.tech_banner_disclosure",
                "title": "Technology / Server Version Banner Disclosure",
                "severity": "info",
                "owasp_category": "A05:2021-Security Misconfiguration",
                "confidence": 0.8,
                "description": f"{final_url} disclosed framework or server version headers ({disclosed}).",
                "impact": "Version banners reduce attacker reconnaissance effort when targeting known CVE versions.",
                "remediation": "Suppress X-Powered-By and minimize Server version banners in reverse proxy/application config.",
            }
        )

    return candidates


def _upsert_target_asset(
    db: Session,
    *,
    program_id,
    target_id,
    hostname: str,
    resolved_ips: list[str],
    http_status: int,
    tech_meta: dict[str, Any],
) -> Asset:
    now = datetime.now(timezone.utc)
    stmt = select(Asset).where(
        Asset.program_id == program_id,
        Asset.asset_type == "domain",
        Asset.normalized_value == hostname,
    )
    existing = db.execute(stmt).scalar_one_or_none()
    if existing is not None:
        existing.http_status = http_status
        existing.last_seen_at = now
        existing.in_scope_verified = True
        if resolved_ips:
            existing.resolved_ips = sorted(set(existing.resolved_ips or []) | set(resolved_ips))
        merged = dict(existing.tech_stack or {})
        merged.update(tech_meta)
        existing.tech_stack = merged
        return existing

    asset = Asset(
        program_id=program_id,
        target_id=target_id,
        asset_type="domain",
        normalized_value=hostname,
        resolved_ips=sorted(set(resolved_ips)),
        http_status=http_status,
        tech_stack=tech_meta,
        in_scope_verified=True,
        first_seen_at=now,
        last_seen_at=now,
    )
    db.add(asset)
    db.flush()
    return asset


def run_safe_active_http_check(
    db: Session,
    *,
    program: Program,
    target: Target,
    resolver: DnsResolverFunc | None = None,
    transport: httpx.BaseTransport | None = None,
    timeout_seconds: float = 10.0,
    rate_limit_sleep: bool = True,
) -> ActiveCheckSummary:
    """Agent 06: Runs rate-limited, scope-checked, non-destructive HTTP security checks."""
    guardian = build_scope_guardian_for_program(program, resolver=resolver)
    normalized = normalize_target_url(target.raw_input)

    # Re-verify scope & SSRF right before opening any network socket
    precheck = guardian.evaluate(
        normalized.canonical_url,
        execution_mode="active_safe_check",
        human_approved=True,
        check_dns=True,
    )
    if not precheck.allowed:
        raise PermissionError(
            f"Agent 06 refused execution ({precheck.reason_code}): {precheck.reason_message}"
        )

    delay_seconds = min(1.0, 1.0 / max(float(program.max_requests_per_second or 2.0), 0.5))
    client_kwargs: dict[str, Any] = {
        "timeout": timeout_seconds,
        "follow_redirects": False,
        "headers": {"User-Agent": "BlackBugBountyAI/1.0.0 (AuthorizedSafeActiveCheck)"},
    }
    if transport is not None:
        client_kwargs["transport"] = transport

    diagnostic_results: dict[str, int] = {}
    with httpx.Client(**client_kwargs) as client:
        root_resp, redirect_hops, warnings = _fetch_with_scope_checks(
            client,
            guardian,
            normalized.canonical_url,
            max_hops=3,
            check_dns=True,
        )

        # Read-only diagnostic probes (/robots.txt, /.well-known/security.txt)
        for diag_path in _SAFE_DIAGNOSTIC_PATHS:
            diag_url = urljoin(normalized.canonical_url, diag_path)
            diag_decision = guardian.evaluate(
                diag_url,
                execution_mode="active_safe_check",
                human_approved=True,
                check_dns=True,
            )
            if not diag_decision.allowed:
                continue
            if rate_limit_sleep:
                time.sleep(delay_seconds)
            try:
                d_resp, _diag_hops, _diag_warnings = _fetch_with_scope_checks(
                    client,
                    guardian,
                    diag_url,
                    max_hops=3,
                    check_dns=True,
                )
                diagnostic_results[diag_path] = d_resp.status_code
                warnings.extend(_diag_warnings)
                if _diag_hops and _diag_hops[-1].get("url") != diag_url:
                    warnings.append(
                        f"Diagnostic probe {diag_path} stopped after a redirect; "
                        "no redirected diagnostic request was sent."
                    )
            except httpx.HTTPError as exc:
                warnings.append(f"Diagnostic probe {diag_path} failed: {exc.__class__.__name__}")

    final_url = str(redirect_hops[-1]["url"])
    final_scheme = normalize_target_url(final_url).scheme
    redacted_headers = redact_http_headers(root_resp.headers)

    exchange_record = {
        "agent_code": "agent_06_safe_http_check",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "requested_url": normalized.canonical_url,
        "final_url": final_url,
        "status_code": root_resp.status_code,
        "redirect_hops": redirect_hops,
        "response_headers_redacted": redacted_headers,
        "diagnostic_probes": diagnostic_results,
        "warnings": warnings,
    }
    raw_bytes = json.dumps(exchange_record, sort_keys=True, indent=2).encode("utf-8")
    artifact_path, sha256_digest = save_artifact_bytes(str(program.id), raw_bytes, extension="json")

    tech_meta = {
        "discovery_source": "agent_06_safe_http_check",
        "server": redacted_headers.get("server"),
        "x_powered_by": redacted_headers.get("x-powered-by"),
        "diagnostic_probes": diagnostic_results,
    }
    asset = _upsert_target_asset(
        db,
        program_id=program.id,
        target_id=target.id,
        hostname=normalized.hostname,
        resolved_ips=precheck.resolved_ips,
        http_status=root_resp.status_code,
        tech_meta=tech_meta,
    )

    candidate_findings = _analyze_http_response(
        final_url=final_url,
        scheme=final_scheme,
        headers=root_resp.headers,
    )

    created = 0
    deduplicated = 0
    excerpt = json.dumps(
        {
            "url": final_url,
            "status_code": root_resp.status_code,
            "headers": redacted_headers,
        },
        sort_keys=True,
    )[:2000]

    for item in candidate_findings:
        fp = compute_finding_dedup_hash(str(program.id), item["rule_id"], final_url, 0)
        existing = (
            db.execute(
                select(Finding).where(
                    Finding.program_id == program.id,
                    Finding.fingerprint_hash == fp,
                )
            )
            .scalar_one_or_none()
        )
        if existing is not None:
            deduplicated += 1
            continue

        finding = Finding(
            program_id=program.id,
            asset_id=asset.id,
            fingerprint_hash=fp,
            title=item["title"],
            owasp_category=item["owasp_category"],
            status="hypothesis",  # Fail-closed: human confirmation always required
            severity=item["severity"],
            confidence=item["confidence"],
            description=item["description"],
            impact=item["impact"],
            remediation=item["remediation"],
            validation_limitations=(
                "Detected via automated safe HTTP header/response inspection; "
                "verify exploitability and application context manually."
            ),
        )
        db.add(finding)
        db.flush()

        db.add(
            Evidence(
                finding_id=finding.id,
                asset_id=asset.id,
                artifact_type="http_exchange",
                storage_path=artifact_path,
                sha256_hash=sha256_digest,
                redacted_excerpt=excerpt,
                redaction_applied=True,
                metadata_json={
                    "rule_id": item["rule_id"],
                    "final_url": final_url,
                    "status_code": root_resp.status_code,
                },
            )
        )
        created += 1

    db.flush()
    return ActiveCheckSummary(
        final_url=final_url,
        http_status=root_resp.status_code,
        redirects_followed=max(0, len(redirect_hops) - 1),
        diagnostic_paths_checked=sorted(diagnostic_results.keys()),
        findings_created=created,
        findings_deduplicated=deduplicated,
        artifact_sha256=sha256_digest,
        artifact_path=artifact_path,
        warnings=warnings,
    )
