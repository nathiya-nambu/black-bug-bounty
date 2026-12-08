from __future__ import annotations

import json
import time
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.agents.active_safe_check import redact_http_headers
from app.agents.surface_discovery import validate_url_with_guardian
from app.agents.surface_extractors import (
    IdorDiffVerdict,
    ReplaySnapshot,
    evaluate_idor_differential,
    normalize_endpoint_path,
)
from app.db.models import Asset, Endpoint, Evidence, Finding, Program, Target
from app.scope_engine.dns_ssrf import DnsResolverFunc
from app.scope_engine.service import build_scope_guardian_for_program
from app.tools.parsers import compute_finding_dedup_hash
from app.tools.runner import save_artifact_bytes

_MAX_REPLAY_BYTES = 131_072  # 128 KiB comparison cap per response


class IdorDiffRunSummary(BaseModel):
    agent_code: str = "agent_08_idor_diff"
    program_id: str
    urls_tested: int = 0
    urls_blocked_scope: int = 0
    findings_created: int = 0
    findings_deduplicated: int = 0
    verdicts: list[IdorDiffVerdict] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


def _snapshot_from_response(resp: httpx.Response) -> ReplaySnapshot:
    return ReplaySnapshot(
        status_code=resp.status_code,
        content_type=resp.headers.get("content-type", ""),
        body_text=resp.text[:_MAX_REPLAY_BYTES],
        headers={k.lower(): v for k, v in resp.headers.items()},
    )


def _discover_candidate_urls_from_db(
    db: Session,
    *,
    program: Program,
    target: Target | None,
    limit: int,
) -> list[str]:
    asset_stmt = select(Asset).where(Asset.program_id == program.id, Asset.asset_type == "http_service")
    if target is not None:
        asset_stmt = asset_stmt.where(Asset.target_id == target.id)
    assets = list(db.execute(asset_stmt).scalars().all())
    if not assets:
        return []

    asset_map = {a.id: a.normalized_value.rstrip("/") for a in assets}
    eps = list(
        db.execute(
            select(Endpoint).where(
                Endpoint.asset_id.in_(list(asset_map.keys())),
                Endpoint.http_method == "GET",
            )
        )
        .scalars()
        .all()
    )

    urls: list[str] = []
    # Prioritize IDOR/BOLA-tagged endpoints first
    eps.sort(
        key=lambda e: (
            0 if "WSTG-ATHZ-04-IDOR" in (e.owasp_wstg_categories or []) else 1,
            e.normalized_path,
        )
    )
    for ep in eps:
        origin = asset_map.get(ep.asset_id)
        if not origin:
            continue
        samples = (ep.parameters or {}).get("sample_paths") or []
        chosen_path = str(samples[0]) if samples else ep.normalized_path
        if "{" in chosen_path and "}" in chosen_path:
            continue  # Skip uninstantiated template paths lacking concrete IDs
        full = urljoin(origin + "/", chosen_path.lstrip("/"))
        if full not in urls:
            urls.append(full)
        if len(urls) >= limit:
            break
    return urls


def run_idor_diff_scan(
    db: Session,
    *,
    program: Program,
    target: Target | None = None,
    candidate_urls: list[str] | None = None,
    user_a_headers: dict[str, str],
    user_b_headers: dict[str, str],
    include_unauth: bool = True,
    human_approved: bool = True,
    max_endpoints: int = 15,
    http_client: httpx.Client | None = None,
    dns_resolver: DnsResolverFunc | None = None,
    check_dns: bool = True,
) -> IdorDiffRunSummary:
    """Agent 08: Scope-guarded 2-account (User A vs User B vs Unauth) IDOR/BOLA differential engine."""
    if not user_a_headers or not user_b_headers:
        raise ValueError("Both user_a_headers and user_b_headers are required for 2-account IDOR diffing.")

    guardian = build_scope_guardian_for_program(program, resolver=dns_resolver)
    bounded_max = max(1, min(max_endpoints, 25))
    urls = [u.strip() for u in (candidate_urls or []) if u and u.strip()][:bounded_max]
    if not urls:
        urls = _discover_candidate_urls_from_db(db, program=program, target=target, limit=bounded_max)

    rps = max(1, min(int(program.max_requests_per_second or 2), 10))
    # An injected client is for deterministic tests/local fixtures; still
    # preserve the configured pacing between actual cross-account requests.
    throttle_sec = 1.0 / rps

    owns_client = http_client is None
    client = http_client or httpx.Client(
        timeout=httpx.Timeout(10.0),
        headers={"User-Agent": "BlackBugBountyAI-IDORDiff/1.3"},
    )

    verdicts: list[IdorDiffVerdict] = []
    warnings: list[str] = []
    urls_tested = 0
    urls_blocked = 0
    created = 0
    deduped = 0

    try:
        for raw_url in urls:
            dec = validate_url_with_guardian(
                guardian,
                raw_url,
                execution_mode="active_safe_check",
                human_approved=human_approved,
                check_dns=check_dns,
            )
            if not dec.allowed:
                urls_blocked += 1
                warnings.append(f"Blocked '{raw_url}' ({dec.reason_code}): {dec.reason_message}")
                continue

            safe_url = dec.normalized_url or raw_url
            try:
                # Never follow redirects automatically so auth tokens cannot leak cross-origin
                resp_a = client.get(safe_url, headers=user_a_headers, follow_redirects=False)
                if throttle_sec:
                    time.sleep(throttle_sec)
                resp_b = client.get(safe_url, headers=user_b_headers, follow_redirects=False)
                resp_u = None
                if include_unauth:
                    if throttle_sec:
                        time.sleep(throttle_sec)
                    resp_u = client.get(safe_url, follow_redirects=False)
            except httpx.HTTPError as exc:
                warnings.append(f"HTTP error replaying '{safe_url}': {exc.__class__.__name__}")
                continue
            finally:
                # Preserve rate limiting regardless of injected/default client.
                # The sleep above spaces A->B and B->unauth; ensure final call
                # spacing before next endpoint too.
                if throttle_sec:
                    time.sleep(throttle_sec)

            urls_tested += 1
            snap_a = _snapshot_from_response(resp_a)
            snap_b = _snapshot_from_response(resp_b)
            snap_u = _snapshot_from_response(resp_u) if resp_u is not None else None

            verdict = evaluate_idor_differential(
                url=safe_url,
                http_method="GET",
                user_a=snap_a,
                user_b=snap_b,
                unauth=snap_u,
            )
            verdicts.append(verdict)

            if not verdict.is_vulnerable:
                continue

            split = urlsplit(safe_url)
            norm_path, _, _ = normalize_endpoint_path(split.path or "/")
            dedup_hash = compute_finding_dedup_hash(
                str(program.id), f"agent08.idor.{verdict.finding_kind}", f"{split.netloc}{norm_path}", 0
            )
            existing = (
                db.execute(
                    select(Finding).where(
                        Finding.program_id == program.id,
                        Finding.fingerprint_hash == dedup_hash,
                    )
                )
                .scalar_one_or_none()
            )
            if existing is not None:
                deduped += 1
                continue

            # Persist strictly redacted HTTP exchange artifact (credentials never touch disk)
            exchange_doc = {
                "url": safe_url,
                "http_method": "GET",
                "verdict": verdict.model_dump(mode="json"),
                "user_a": {
                    "request_headers": redact_http_headers(user_a_headers),
                    "status_code": resp_a.status_code,
                    "response_headers": redact_http_headers(resp_a.headers),
                    "body_length": len(snap_a.body_text),
                },
                "user_b": {
                    "request_headers": redact_http_headers(user_b_headers),
                    "status_code": resp_b.status_code,
                    "response_headers": redact_http_headers(resp_b.headers),
                    "body_length": len(snap_b.body_text),
                },
                "unauthenticated": (
                    {
                        "status_code": resp_u.status_code,
                        "response_headers": redact_http_headers(resp_u.headers),
                        "body_length": len(snap_u.body_text) if snap_u else 0,
                    }
                    if resp_u is not None
                    else None
                ),
            }
            artifact_path, artifact_sha = save_artifact_bytes(
                str(program.id),
                json.dumps(exchange_doc, indent=2, sort_keys=True).encode("utf-8"),
                extension="json",
            )

            title = f"Potential IDOR / BOLA ({verdict.finding_kind}) on GET {norm_path}"
            description = (
                f"Agent 08 2-Account Differential Engine flagged {safe_url}.\n\n"
                f"Rationale: {verdict.rationale}\n"
                f"Statuses: User A={verdict.user_a_status}, User B={verdict.user_b_status}, Unauth={verdict.unauth_status}\n"
                f"Body Similarity (A vs B): {verdict.similarity_user_b}\n"
                f"Sensitive JSON Fields: {', '.join(verdict.sensitive_keys_matched) or 'none'}\n"
                "Human analyst verification required to confirm cross-account ownership boundaries."
            )
            finding = Finding(
                program_id=program.id,
                fingerprint_hash=dedup_hash,
                title=title[:255],
                description=description[:4000],
                severity=verdict.severity,
                status="hypothesis",
                confidence=verdict.confidence,
                owasp_category=verdict.owasp_category,
            )
            db.add(finding)
            db.flush()

            db.add(
                Evidence(
                    finding_id=finding.id,
                    artifact_type="http_exchange",
                    storage_path=artifact_path,
                    sha256_hash=artifact_sha,
                    redacted_excerpt=f"IDOR diff on {safe_url}: A={verdict.user_a_status}, B={verdict.user_b_status}, Unauth={verdict.unauth_status}"[:500],
                    redaction_applied=True,
                    metadata_json={
                        "agent_code": "agent_08_idor_diff",
                        "finding_kind": verdict.finding_kind,
                        "similarity_user_b": verdict.similarity_user_b,
                        "sensitive_keys_matched": verdict.sensitive_keys_matched,
                    },
                )
            )
            created += 1

        db.flush()
        return IdorDiffRunSummary(
            program_id=str(program.id),
            urls_tested=urls_tested,
            urls_blocked_scope=urls_blocked,
            findings_created=created,
            findings_deduplicated=deduped,
            verdicts=verdicts,
            warnings=warnings[:30],
        )
    finally:
        if owns_client:
            client.close()
