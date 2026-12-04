from __future__ import annotations

import logging
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any

import dns.exception
import dns.resolver
import httpx
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.db.models import Asset, Program, Target
from app.scope_engine.dns_ssrf import DnsResolverFunc
from app.scope_engine.normalizer import NormalizationError, normalize_hostname
from app.scope_engine.service import build_scope_guardian_for_program

logger = logging.getLogger("bbb.agent_03")

DNS_RECORD_TYPES: tuple[str, ...] = ("A", "AAAA", "CNAME", "MX", "TXT", "NS")

DnsRecordLookupFn = Callable[[str], dict[str, list[str]]]
CertTransparencyFetchFn = Callable[[str], list[str]]


class PassiveReconSummary(BaseModel):
    root_domain: str
    dns_records: dict[str, list[str]] = Field(default_factory=dict)
    raw_subdomains_found: int = 0
    in_scope_assets_saved: int = 0
    in_scope_assets_updated: int = 0
    filtered_out_of_scope: int = 0
    discovered_in_scope_hosts: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


def lookup_public_dns_records(hostname: str) -> dict[str, list[str]]:
    """Read-only public DNS lookup for standard record types with bounded timeouts."""
    resolver = dns.resolver.Resolver()
    resolver.timeout = float(settings.scope_dns_timeout_seconds)
    resolver.lifetime = float(settings.scope_dns_timeout_seconds)

    records: dict[str, list[str]] = {}
    for rtype in DNS_RECORD_TYPES:
        try:
            answers = resolver.resolve(hostname, rtype)
            values = sorted({str(rdata).strip().rstrip(".") for rdata in answers})
            if values:
                records[rtype] = values
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers):
            continue
        except dns.exception.Timeout:
            logger.warning("DNS %s lookup timed out for %s", rtype, hostname)
            continue
        except Exception:
            logger.debug("DNS %s lookup failed for %s", rtype, hostname, exc_info=True)
            continue
    return records


def fetch_crtsh_subdomains(root_domain: str, timeout_seconds: float = 15.0) -> list[str]:
    """Queries public Certificate Transparency logs (crt.sh) for passive subdomain intelligence."""
    url = "https://crt.sh/"
    params = {"q": f"%.{root_domain}", "output": "json"}
    headers = {"User-Agent": "BlackBugBountyAI/0.5.0 (PassiveRecon; AuthorizedScopeOnly)"}

    with httpx.Client(timeout=timeout_seconds, follow_redirects=False) as client:
        resp = client.get(url, params=params, headers=headers)
        resp.raise_for_status()
        entries = resp.json()

    if not isinstance(entries, list):
        return []

    found: set[str] = set()
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        name_value = str(entry.get("name_value") or "")
        for raw_line in name_value.splitlines():
            candidate = raw_line.strip().lower()
            if candidate.startswith("*."):
                candidate = candidate[2:]
            if not candidate or "@" in candidate:
                continue
            try:
                norm_host, is_ip = normalize_hostname(candidate)
            except NormalizationError:
                continue
            if not is_ip and (norm_host == root_domain or norm_host.endswith("." + root_domain)):
                found.add(norm_host)

    return sorted(found)


def _upsert_asset(
    db: Session,
    *,
    program_id,
    target_id,
    asset_type: str,
    normalized_value: str,
    resolved_ips: list[str],
    tech_stack: dict[str, Any],
) -> tuple[Asset, bool]:
    """Inserts or updates an asset cleanly while respecting the (program_id, asset_type, normalized_value) constraint."""
    now = datetime.now(timezone.utc)
    stmt = select(Asset).where(
        Asset.program_id == program_id,
        Asset.asset_type == asset_type,
        Asset.normalized_value == normalized_value,
    )
    existing = db.execute(stmt).scalar_one_or_none()
    if existing is not None:
        existing.last_seen_at = now
        existing.in_scope_verified = True
        if resolved_ips:
            existing.resolved_ips = sorted(set(existing.resolved_ips or []) | set(resolved_ips))
        if tech_stack:
            merged = dict(existing.tech_stack or {})
            merged.update(tech_stack)
            existing.tech_stack = merged
        return existing, False

    asset = Asset(
        program_id=program_id,
        target_id=target_id,
        asset_type=asset_type,
        normalized_value=normalized_value,
        resolved_ips=sorted(set(resolved_ips)),
        tech_stack=tech_stack,
        in_scope_verified=True,
        first_seen_at=now,
        last_seen_at=now,
    )
    db.add(asset)
    db.flush()
    return asset, True


def run_passive_recon(
    db: Session,
    *,
    program: Program,
    target: Target,
    root_hostname: str,
    resolver: DnsResolverFunc | None = None,
    dns_lookup_fn: DnsRecordLookupFn | None = None,
    ct_fetch_fn: CertTransparencyFetchFn | None = None,
) -> PassiveReconSummary:
    """Agent 03: Runs passive DNS + Certificate Transparency discovery and filters every host via Agent 02."""
    guardian = build_scope_guardian_for_program(program, resolver=resolver)
    dns_fn = dns_lookup_fn or lookup_public_dns_records
    ct_fn = ct_fetch_fn or fetch_crtsh_subdomains

    warnings: list[str] = []

    # 1. Public DNS records for the root target hostname
    dns_records = dns_fn(root_hostname)
    root_ips = sorted(set(dns_records.get("A", []) + dns_records.get("AAAA", [])))

    # 2. Passive Certificate Transparency subdomain enumeration (degrades gracefully if offline/rate-limited)
    raw_subdomains: list[str] = []
    try:
        raw_subdomains = ct_fn(root_hostname)
    except Exception as exc:
        warnings.append(f"Certificate Transparency (crt.sh) unavailable or rate-limited: {exc}")

    # Combine root + CT candidates (deduplicated)
    candidates = sorted({root_hostname, *raw_subdomains})

    saved_count = 0
    updated_count = 0
    filtered_out = 0
    in_scope_hosts: list[str] = []

    for host in candidates:
        # Fail-closed Scope Guardian check on every single discovered host (without requiring live DNS for passive-only CT names)
        decision = guardian.evaluate(
            f"https://{host}",
            execution_mode="passive_recon",
            human_approved=False,
            check_dns=False,
        )
        if not decision.allowed:
            filtered_out += 1
            continue

        asset_type = "domain" if host == root_hostname else "subdomain"
        host_ips = root_ips if host == root_hostname else []
        metadata: dict[str, Any] = {"discovery_source": "agent_03_passive_recon"}
        if host == root_hostname and dns_records:
            metadata["dns_records"] = dns_records

        _asset, created = _upsert_asset(
            db,
            program_id=program.id,
            target_id=target.id,
            asset_type=asset_type,
            normalized_value=host,
            resolved_ips=host_ips,
            tech_stack=metadata,
        )
        if created:
            saved_count += 1
        else:
            updated_count += 1
        in_scope_hosts.append(host)

    return PassiveReconSummary(
        root_domain=root_hostname,
        dns_records=dns_records,
        raw_subdomains_found=len(raw_subdomains),
        in_scope_assets_saved=saved_count,
        in_scope_assets_updated=updated_count,
        filtered_out_of_scope=filtered_out,
        discovered_in_scope_hosts=in_scope_hosts,
        warnings=warnings,
    )
