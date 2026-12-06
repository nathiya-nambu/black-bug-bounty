from __future__ import annotations

import json
import time
import uuid
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.agents.active_safe_check import _fetch_with_scope_checks, redact_http_headers
from app.agents.surface_extractors import (
    DiscoveredEndpoint,
    extract_html_links_and_scripts,
    extract_routes_from_js,
    fingerprint_waf,
    normalize_endpoint_path,
    parse_openapi_spec,
)
from app.db.models import Asset, Endpoint, Program, Target
from app.scope_engine.dns_ssrf import DnsResolverFunc
from app.scope_engine.evaluator import ScopeGuardian
from app.scope_engine.normalizer import normalize_target_url
from app.scope_engine.service import build_scope_guardian_for_program
from app.tools.runner import save_artifact_bytes

_MAX_BODY_BYTES = 1_048_576  # 1 MiB cap per HTML/JS/OpenAPI response
_SAFE_SPEC_PATHS: tuple[str, ...] = (
    "/openapi.json",
    "/swagger.json",
    "/v3/api-docs",
    "/api-docs/swagger.json",
)


class SurfaceDiscoverySummary(BaseModel):
    agent_code: str = "agent_06b_surface_mapper"
    program_id: str
    target_url: str
    asset_id: str | None = None
    http_status: int
    waf_vendors: list[str] = Field(default_factory=list)
    scripts_analyzed: int = 0
    openapi_specs_parsed: int = 0
    endpoints_discovered: int = 0
    new_endpoints_count: int = 0
    existing_endpoints_count: int = 0
    new_endpoints_diff: list[str] = Field(default_factory=list)
    artifact_sha256: str
    artifact_path: str
    warnings: list[str] = Field(default_factory=list)


def validate_url_with_guardian(
    guardian: ScopeGuardian,
    url: str,
    *,
    execution_mode: str = "active_safe_check",
    human_approved: bool = True,
    check_dns: bool = True,
) -> Any:
    """Invokes Agent 02 ScopeGuardian's primary URL validator fail-closed."""
    for attr in ("evaluate", "validate_target", "validate_url", "evaluate_target"):
        fn = getattr(guardian, attr, None)
        if callable(fn):
            return fn(
                url,
                execution_mode=execution_mode,
                human_approved=human_approved,
                check_dns=check_dns,
            )
    raise RuntimeError("ScopeGuardian does not expose a recognized URL validation method.")


def upsert_http_asset(
    db: Session,
    *,
    program: Program,
    origin: str,
    target_id: uuid.UUID | None = None,
    http_status: int | None = None,
    tech_updates: dict[str, Any] | None = None,
) -> Asset:
    now = datetime.now(timezone.utc)
    existing = (
        db.execute(
            select(Asset).where(
                Asset.program_id == program.id,
                Asset.asset_type == "http_service",
                Asset.normalized_value == origin,
            )
        )
        .scalar_one_or_none()
    )
    if existing is not None:
        if http_status is not None:
            existing.http_status = http_status
        if tech_updates:
            merged = dict(existing.tech_stack or {})
            merged.update(tech_updates)
            existing.tech_stack = merged
        existing.in_scope_verified = True
        existing.last_seen_at = now
        db.flush()
        return existing

    asset = Asset(
        program_id=program.id,
        target_id=target_id,
        asset_type="http_service",
        normalized_value=origin,
        http_status=http_status,
        tech_stack=dict(tech_updates or {}),
        in_scope_verified=True,
        first_seen_at=now,
        last_seen_at=now,
    )
    db.add(asset)
    db.flush()
    return asset


def upsert_endpoints(
    db: Session,
    *,
    asset: Asset,
    discovered: list[DiscoveredEndpoint],
) -> tuple[list[str], int]:
    """Persists discovered endpoints into PostgreSQL and returns (new_endpoint_keys, existing_count)."""
    new_keys: list[str] = []
    existing_count = 0
    seen_batch: set[tuple[str, str]] = set()

    for ep in discovered:
        key = (ep.http_method, ep.normalized_path)
        if key in seen_batch:
            continue
        seen_batch.add(key)

        row = (
            db.execute(
                select(Endpoint).where(
                    Endpoint.asset_id == asset.id,
                    Endpoint.http_method == ep.http_method,
                    Endpoint.normalized_path == ep.normalized_path,
                )
            )
            .scalar_one_or_none()
        )
        if row is not None:
            merged_params = dict(row.parameters or {})
            old_samples = list(merged_params.get("sample_paths") or [])
            if ep.sample_path and ep.sample_path not in old_samples:
                old_samples.append(ep.sample_path)
            if old_samples:
                merged_params["sample_paths"] = old_samples[:10]
            for pk, pv in (ep.parameters or {}).items():
                if pk != "sample_paths" and pk not in merged_params:
                    merged_params[pk] = pv
            row.parameters = merged_params
            row.owasp_wstg_categories = sorted(
                set(row.owasp_wstg_categories or []) | set(ep.owasp_wstg_categories or [])
            )
            if row.auth_boundary == "unknown" and ep.auth_boundary != "unknown":
                row.auth_boundary = ep.auth_boundary
            existing_count += 1
            continue

        db.add(
            Endpoint(
                asset_id=asset.id,
                http_method=ep.http_method[:12],
                normalized_path=ep.normalized_path[:1024],
                parameters=ep.parameters,
                auth_boundary=ep.auth_boundary[:32],
                owasp_wstg_categories=ep.owasp_wstg_categories,
                discovery_source=ep.discovery_source[:64],
            )
        )
        new_keys.append(f"{ep.http_method} {ep.normalized_path}")

    db.flush()
    return new_keys, existing_count


def run_surface_discovery(
    db: Session,
    *,
    program: Program,
    target: Target,
    human_approved: bool = True,
    max_js_files: int = 8,
    http_client: httpx.Client | None = None,
    dns_resolver: DnsResolverFunc | None = None,
    check_dns: bool = True,
) -> SurfaceDiscoverySummary:
    """Agent 06b: Scope-guarded JS/OpenAPI route mapper, WAF fingerprinter & endpoint diff engine."""
    guardian = build_scope_guardian_for_program(program, resolver=dns_resolver)
    initial_decision = validate_url_with_guardian(
        guardian,
        target.raw_input,
        execution_mode="active_safe_check",
        human_approved=human_approved,
        check_dns=check_dns,
    )
    if not initial_decision.allowed:
        raise ValueError(f"Scope denied ({initial_decision.reason_code}): {initial_decision.reason_message}")

    start_url = initial_decision.normalized_url or normalize_target_url(target.raw_input).canonical_url
    parsed_start = urlsplit(start_url)
    origin = f"{parsed_start.scheme.lower()}://{parsed_start.netloc.lower()}"

    rps = max(1, min(int(program.max_requests_per_second or 2), 10))
    throttle_sec = 0.0 if http_client is not None else (1.0 / rps)

    owns_client = http_client is None
    client = http_client or httpx.Client(
        timeout=httpx.Timeout(10.0),
        headers={"User-Agent": "BlackBugBountyAI-SurfaceMapper/1.3"},
    )

    warnings: list[str] = []
    discovered: list[DiscoveredEndpoint] = []
    scripts_analyzed = 0
    specs_parsed = 0

    try:
        root_resp, hops, hop_warnings = _fetch_with_scope_checks(
            client, guardian, start_url, max_hops=3, check_dns=check_dns
        )
        warnings.extend(hop_warnings)
        root_text = root_resp.text[:_MAX_BODY_BYTES]
        raw_headers = {k.lower(): v for k, v in root_resp.headers.items()}
        waf_vendors = fingerprint_waf(raw_headers, root_text)

        tech_updates: dict[str, Any] = {
            "waf_vendors": waf_vendors,
            "last_surface_scan_utc": datetime.now(timezone.utc).isoformat(),
        }
        if raw_headers.get("server"):
            tech_updates["server"] = raw_headers["server"][:120]
        if raw_headers.get("x-powered-by"):
            tech_updates["powered_by"] = raw_headers["x-powered-by"][:120]

        asset = upsert_http_asset(
            db,
            program=program,
            origin=origin,
            target_id=target.id,
            http_status=root_resp.status_code,
            tech_updates=tech_updates,
        )

        # 1. Extract inline JS routes and HTML links/scripts
        discovered.extend(extract_routes_from_js(root_text, source="html_inline_js"))
        script_urls, html_links = extract_html_links_and_scripts(root_text, start_url)

        for link in html_links[:40]:
            ls = urlsplit(link)
            if f"{ls.scheme.lower()}://{ls.netloc.lower()}" != origin:
                continue
            sample = ls.path or "/"
            if ls.query:
                sample = f"{sample}?{ls.query}"
            norm_path, _, params = normalize_endpoint_path(sample)
            if norm_path != "/":
                discovered.append(
                    DiscoveredEndpoint(
                        http_method="GET",
                        normalized_path=norm_path,
                        sample_path=sample[:512],
                        parameters={**params, "sample_paths": [sample[:512]]},
                        auth_boundary="admin" if "/admin" in norm_path.lower() else "unknown",
                        owasp_wstg_categories=["WSTG-INFO-05-SURFACE"],
                        discovery_source="html_crawl",
                    )
                )

        # 2. Fetch and mine in-scope JS bundles (bounded & scope-checked)
        for js_url in script_urls[:max(1, min(max_js_files, 15))]:
            dec = validate_url_with_guardian(
                guardian, js_url, execution_mode="active_safe_check", human_approved=human_approved, check_dns=check_dns
            )
            if not dec.allowed:
                warnings.append(f"Skipped out-of-scope script '{js_url}': {dec.reason_code}")
                continue
            if throttle_sec:
                time.sleep(throttle_sec)
            try:
                js_resp = client.get(dec.normalized_url or js_url, follow_redirects=False)
                if 200 <= js_resp.status_code < 300:
                    scripts_analyzed += 1
                    discovered.extend(extract_routes_from_js(js_resp.text[:_MAX_BODY_BYTES], source="js_bundle"))
            except httpx.HTTPError as exc:
                warnings.append(f"JS fetch error for '{js_url}': {exc.__class__.__name__}")

        # 3. Probe safe OpenAPI / Swagger endpoints
        for spec_path in _SAFE_SPEC_PATHS:
            spec_url = urljoin(origin + "/", spec_path.lstrip("/"))
            dec = validate_url_with_guardian(
                guardian, spec_url, execution_mode="active_safe_check", human_approved=human_approved, check_dns=check_dns
            )
            if not dec.allowed:
                continue
            if throttle_sec:
                time.sleep(throttle_sec)
            try:
                s_resp = client.get(dec.normalized_url or spec_url, follow_redirects=False)
                if 200 <= s_resp.status_code < 300 and s_resp.text.strip().startswith("{"):
                    spec_obj = json.loads(s_resp.text[:_MAX_BODY_BYTES])
                    oa_eps = parse_openapi_spec(spec_obj, source="openapi_spec")
                    if oa_eps:
                        specs_parsed += 1
                        discovered.extend(oa_eps)
            except (httpx.HTTPError, ValueError):
                continue

        new_keys, existing_count = upsert_endpoints(db, asset=asset, discovered=discovered)

        manifest = {
            "target_url": start_url,
            "http_status": root_resp.status_code,
            "redirect_hops": hops,
            "redacted_headers": redact_http_headers(root_resp.headers),
            "waf_vendors": waf_vendors,
            "scripts_analyzed": scripts_analyzed,
            "openapi_specs_parsed": specs_parsed,
            "new_endpoints_diff": new_keys,
            "existing_endpoints_count": existing_count,
            "warnings": warnings,
        }
        artifact_path, artifact_sha = save_artifact_bytes(
            str(program.id),
            json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8"),
            extension="json",
        )

        return SurfaceDiscoverySummary(
            program_id=str(program.id),
            target_url=start_url,
            asset_id=str(asset.id),
            http_status=root_resp.status_code,
            waf_vendors=waf_vendors,
            scripts_analyzed=scripts_analyzed,
            openapi_specs_parsed=specs_parsed,
            endpoints_discovered=len(new_keys) + existing_count,
            new_endpoints_count=len(new_keys),
            existing_endpoints_count=existing_count,
            new_endpoints_diff=new_keys[:50],
            artifact_sha256=artifact_sha,
            artifact_path=artifact_path,
            warnings=warnings[:30],
        )
    finally:
        if owns_client:
            client.close()
