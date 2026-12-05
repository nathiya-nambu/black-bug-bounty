from __future__ import annotations

import zipfile
from pathlib import Path

import pytest
from sqlalchemy import delete, select

from app.db.models import KnowledgeChunk
from app.db.session import SyncSessionLocal
from app.knowledge.ingestor import QUARANTINED_SKILLS, ingest_zip_archive
from app.scope_engine.importer import parse_platform_scope
from app.scope_engine.normalizer import NormalizationError, normalize_target_url


def test_knowledge_ingestor_quarantines_tier3_redteam_skills_and_deduplicates(tmp_path: Path) -> None:
    sample_zip = tmp_path / "dual_corpus_test.zip"
    unique_token = "PHASE14_SECURITY_TEST_UNIQUE_TOKEN_991"
    with zipfile.ZipFile(sample_zip, "w") as zf:
        # Tier 1 valid web skill
        zf.writestr(
            "Claude-BugHunter-main/skills/hunt-idor/SKILL.md",
            f"# IDOR Playbook\n\n## Testing Object IDs\nCheck sequential UUID/integer object swaps with dual accounts. {unique_token} "
            + ("Detailed verification checklist for authorization bypass. " * 4),
        )
        # Tier 2 valid AI skill from Red-Snail
        zf.writestr(
            "Claude-Red-Snail/Skills/offensive-ai-security/SKILL.md",
            f"# AI Security\n\n## Indirect Prompt Injection\nAudit RAG pipelines for cross-tenant document leakage and system prompt disclosure. {unique_token} "
            + ("Always verify isolation boundaries across vector stores. " * 4),
        )
        # Tier 3 red-team skills MUST be quarantined
        zf.writestr(
            "Claude-Red-Snail/Skills/offensive-edr-evasion/SKILL.md",
            "## EDR Unhooking\n" + ("Red team evasion content that must never enter bug bounty DB. " * 6),
        )
        zf.writestr(
            "Claude-Red-Snail/Skills/offensive-keylogger-arch/SKILL.md",
            "## Keylogger Hooks\n" + ("Malware architecture content that must be quarantined. " * 6),
        )

    db = SyncSessionLocal()
    created_hashes: list[str] = []
    try:
        stats1 = ingest_zip_archive(db, sample_zip)
        assert stats1.files_scanned == 2
        assert stats1.chunks_created == 2
        assert stats1.skills_quarantined == 2
        assert set(stats1.quarantined_names) == {"offensive-edr-evasion", "offensive-keylogger-arch"}

        rows = (
            db.execute(select(KnowledgeChunk).where(KnowledgeChunk.content.contains(unique_token)))
            .scalars()
            .all()
        )
        created_hashes = [r.content_sha256 for r in rows]
        assert len(rows) == 2
        assert {r.skill_name for r in rows} == {"hunt-idor", "offensive-ai-security"}
        assert all(r.skill_name not in QUARANTINED_SKILLS for r in rows)

        # Re-ingesting the same archive deduplicates 100%
        stats2 = ingest_zip_archive(db, sample_zip)
        assert stats2.chunks_created == 0
        assert stats2.chunks_deduplicated == 2
    finally:
        if created_hashes:
            db.execute(delete(KnowledgeChunk).where(KnowledgeChunk.content_sha256.in_(created_hashes)))
            db.commit()
        db.close()


def test_scope_normalizer_blocks_backslash_and_percent_encoded_authority() -> None:
    with pytest.raises(NormalizationError) as exc_bs:
        normalize_target_url("https://inscope.example.com\\@evil.test/")
    assert exc_bs.value.code == "backslash_not_allowed"

    with pytest.raises(NormalizationError) as exc_pct:
        normalize_target_url("https://evil%2eexample.com/")
    assert exc_pct.value.code == "percent_encoded_host_not_allowed"

    # Valid percent-encoding inside query string must still pass cleanly
    valid = normalize_target_url("https://app.example.com/search?q=hello%20world")
    assert valid.hostname == "app.example.com"


def test_platform_scope_importer_parses_hackerone_json_and_csv() -> None:
    h1_json = """
    {
      "targets": {
        "in_scope": [
          {"asset_identifier": "*.acme.test"},
          {"asset_identifier": "https://api.acme.test/v1"}
        ],
        "out_of_scope": [
          {"asset_identifier": "billing.acme.test"}
        ]
      }
    }
    """
    res_json = parse_platform_scope(h1_json, format_hint="auto")
    assert len(res_json.rules) == 3
    assert any(r.rule_type == "include" and r.asset_type == "wildcard" and r.normalized_pattern == "*.acme.test" for r in res_json.rules)
    assert any(r.rule_type == "exclude" and r.normalized_pattern == "billing.acme.test" for r in res_json.rules)

    h1_csv = "identifier,eligible_for_submission\nportal.acme.test,true\nlegacy.acme.test,false\n"
    res_csv = parse_platform_scope(h1_csv, format_hint="auto")
    assert len(res_csv.rules) == 2
    assert res_csv.rules[0].rule_type == "include"
    assert res_csv.rules[1].rule_type == "exclude"


def test_nested_category_ingestion_and_ad_quarantine(tmp_path: Path) -> None:
    nested_zip = tmp_path / "claude_red_nested.zip"
    token = "NESTED_RED_CORPUS_TEST_TOKEN_772"
    with zipfile.ZipFile(nested_zip, "w") as zf:
        zf.writestr(
            "Claude-Red-main/Skills/api/offensive-api-abuse/SKILL.md",
            f"# API Abuse\n\n## BOLA & Mass Assignment\nTest object-level authorization and hidden JSON fields on REST APIs. {token} "
            + ("Always verify authorization boundaries across distinct accounts. " * 4),
        )
        zf.writestr(
            "Claude-Red-main/Skills/active-directory/offensive-netexec/SKILL.md",
            "## NetExec SMB Spray\n" + ("Internal Active Directory lateral movement content to quarantine. " * 6),
        )

    db = SyncSessionLocal()
    created_hashes: list[str] = []
    try:
        stats = ingest_zip_archive(db, nested_zip)
        assert stats.files_scanned == 1
        assert stats.chunks_created == 1
        assert stats.skills_quarantined == 1
        assert stats.quarantined_names == ["offensive-netexec"]

        rows = (
            db.execute(select(KnowledgeChunk).where(KnowledgeChunk.content.contains(token)))
            .scalars()
            .all()
        )
        created_hashes = [r.content_sha256 for r in rows]
        assert len(rows) == 1
        assert rows[0].source_corpus == "claude_red_snail"
        assert rows[0].skill_name == "offensive-api-abuse"
    finally:
        if created_hashes:
            db.execute(delete(KnowledgeChunk).where(KnowledgeChunk.content_sha256.in_(created_hashes)))
            db.commit()
        db.close()
