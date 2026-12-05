from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import Asset, CoverageLedger, Endpoint, Finding, Program
from app.knowledge.retriever import search_knowledge_sync

# Maps detected tech signals to high-priority OWASP Top 10:2025 vulnerability classes
_TECH_TO_PLAYBOOKS: tuple[tuple[str, str, str, str, str], ...] = (
    # (tech_signal, vuln_class, fallback_skill, owasp_2025_category, priority)
    ("rest_api", "idor", "hunt-idor", "A01:2025-Broken Access Control", "critical"),
    ("jwt", "jwt", "hunt-jwt-crypto", "A07:2025-Authentication Failures", "high"),
    ("oauth", "oauth", "hunt-oauth", "A07:2025-Authentication Failures", "high"),
    ("graphql", "graphql", "hunt-graphql", "A01:2025-Broken Access Control", "high"),
    ("express", "sqli", "hunt-sqli", "A05:2025-Injection", "high"),
    ("express", "xss", "hunt-xss", "A05:2025-Injection", "medium"),
    ("cors", "cors", "hunt-cors", "A02:2025-Security Misconfiguration", "medium"),
    ("cookie", "csrf", "hunt-csrf", "A01:2025-Broken Access Control", "medium"),
    ("nginx", "request_smuggling", "hunt-http-smuggling", "A02:2025-Security Misconfiguration", "medium"),
    ("waf", "waf_bypass", "offensive-waf-bypass", "A05:2025-Injection", "medium"),
    ("llm", "ai_security", "offensive-ai-security", "A05:2025-Injection", "high"),
)

# Baseline checks always planned for any web program
_BASELINE_PLAYBOOKS: tuple[tuple[str, str, str, str], ...] = (
    ("idor", "hunt-idor", "A01:2025-Broken Access Control", "high"),
    ("mfa_auth", "hunt-auth-bypass", "A07:2025-Authentication Failures", "high"),
    ("sqli", "hunt-sqli", "A05:2025-Injection", "high"),
    ("xss", "hunt-xss", "A05:2025-Injection", "medium"),
    ("ssrf", "hunt-ssrf", "A01:2025-Broken Access Control", "high"),
    ("fast_checking", "offensive-fast-checking", "A02:2025-Security Misconfiguration", "medium"),
    ("business_logic", "hunt-business-logic", "A06:2025-Insecure Design", "medium"),
    ("exceptional_conditions", "hunt-exceptional-conditions", "A10:2025-Mishandling of Exceptional Conditions", "low"),
)


class AttackPlanSummary(BaseModel):
    agent_code: str = "agent_04_attack_planner"
    program_id: str
    detected_tech_tags: list[str] = Field(default_factory=list)
    entries_created: int = 0
    entries_updated: int = 0
    total_coverage_entries: int = 0
    knowledge_chunks_referenced: int = 0


def _detect_program_tech(
    assets: list[Asset],
    endpoints: list[Endpoint],
    findings: list[Finding],
) -> list[str]:
    blob_parts: list[str] = []
    for a in assets:
        blob_parts.append(a.normalized_value)
        blob_parts.append(str(a.tech_stack or {}))
    for e in endpoints:
        blob_parts.append(e.normalized_path)
        blob_parts.append(e.auth_boundary)
        blob_parts.append(str(e.parameters or {}))
    for f in findings:
        blob_parts.append(f.title)
        blob_parts.append(f.description[:300])

    blob = " ".join(blob_parts).lower()
    detected: set[str] = set()
    signal_map = {
        "express": ("express", "node", "juice"),
        "jwt": ("jwt", "bearer", "token"),
        "oauth": ("oauth", "authorize", "oidc"),
        "graphql": ("graphql", "/gql"),
        "cors": ("cors", "access-control-allow-origin"),
        "cookie": ("cookie", "set-cookie", "session"),
        "nginx": ("nginx",),
        "waf": ("cloudflare", "akamai", "imperva", "waf"),
        "rest_api": ("/api/", "/rest/", "swagger", "openapi", "json"),
        "llm": ("/chat", "prompt", "llm", "copilot", "rag"),
    }
    for tag, needles in signal_map.items():
        if any(n in blob for n in needles):
            detected.add(tag)
    return sorted(detected)


def build_attack_coverage_plan(db: Session, *, program: Program) -> AttackPlanSummary:
    """Agent 04: Maps detected tech stack to RoE-safe playbooks and populates coverage_ledger."""
    assets = list(db.execute(select(Asset).where(Asset.program_id == program.id)).scalars().all())
    asset_ids = [a.id for a in assets]
    endpoints = (
        list(db.execute(select(Endpoint).where(Endpoint.asset_id.in_(asset_ids))).scalars().all())
        if asset_ids
        else []
    )
    findings = list(db.execute(select(Finding).where(Finding.program_id == program.id)).scalars().all())

    detected_tags = _detect_program_tech(assets, endpoints, findings)
    finding_blob = " ".join(f"{f.title} {f.owasp_category or ''}".lower() for f in findings)

    planned_specs: dict[tuple[str, str], dict[str, Any]] = {}
    for vuln_class, skill, owasp, prio in _BASELINE_PLAYBOOKS:
        planned_specs[(vuln_class, skill)] = {
            "owasp": owasp,
            "priority": prio,
            "tags": [],
        }

    for tech_sig, vuln_class, skill, owasp, prio in _TECH_TO_PLAYBOOKS:
        if tech_sig in detected_tags:
            key = (vuln_class, skill)
            if key not in planned_specs:
                planned_specs[key] = {"owasp": owasp, "priority": prio, "tags": [tech_sig]}
            else:
                planned_specs[key]["priority"] = prio
                if tech_sig not in planned_specs[key]["tags"]:
                    planned_specs[key]["tags"].append(tech_sig)

    created = 0
    updated = 0
    refs_used = 0
    primary_asset_id = assets[0].id if assets else None

    for (vuln_class, fallback_skill), spec in planned_specs.items():
        # Resolve best matching playbook from ingested knowledge_chunks if present
        hits = search_knowledge_sync(db, query=f"{vuln_class} {' '.join(spec['tags'])}", vuln_class=vuln_class, limit=2)
        chosen_skill = hits[0].skill_name if hits else fallback_skill
        refs_used += len(hits)

        has_related_finding = vuln_class.replace("_", " ") in finding_blob or chosen_skill.replace("hunt-", "") in finding_blob
        auto_note = (
            f"Matched {len(hits)} indexed playbook section(s): {', '.join(h.section_heading[:40] for h in hits)}"
            if hits
            else "Planned from OWASP Top 10:2025 baseline matrix (ingest knowledge zips for deep playbook references)."
        )

        existing = (
            db.execute(
                select(CoverageLedger).where(
                    CoverageLedger.program_id == program.id,
                    CoverageLedger.vuln_class == vuln_class,
                    CoverageLedger.playbook_skill == chosen_skill,
                )
            )
            .scalar_one_or_none()
        )
        if existing is not None:
            existing.priority = spec["priority"]
            existing.matched_tech_tags = sorted(set(existing.matched_tech_tags or []) | set(spec["tags"]))
            if has_related_finding and existing.status == "planned":
                existing.status = "finding_flagged"
            if not existing.notes:
                existing.notes = auto_note
            updated += 1
            continue

        db.add(
            CoverageLedger(
                program_id=program.id,
                asset_id=primary_asset_id,
                vuln_class=vuln_class,
                playbook_skill=chosen_skill,
                owasp_2025_category=spec["owasp"],
                status="finding_flagged" if has_related_finding else "planned",
                priority=spec["priority"],
                matched_tech_tags=spec["tags"],
                notes=auto_note,
            )
        )
        created += 1

    db.flush()
    total = len(
        db.execute(select(CoverageLedger.id).where(CoverageLedger.program_id == program.id)).scalars().all()
    )
    return AttackPlanSummary(
        program_id=str(program.id),
        detected_tech_tags=detected_tags,
        entries_created=created,
        entries_updated=updated,
        total_coverage_entries=total,
        knowledge_chunks_referenced=refs_used,
    )
