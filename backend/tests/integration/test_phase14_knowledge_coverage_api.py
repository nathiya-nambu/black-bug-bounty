from __future__ import annotations

import uuid
import zipfile
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete, select

from app.agents import triage_agent
from app.api import jobs as jobs_api
from app.core.security import hash_password
from app.db.models import Asset, AuditLog, Finding, KnowledgeChunk, ModelUsage, Program, User
from app.db.session import SyncSessionLocal, async_engine
from app.knowledge.ingestor import ingest_zip_archive
from app.llm.ollama_client import LLMJsonResponse
from app.main import create_app
from app.orchestrator.tasks import run_job_orchestration

TEST_PASSWORD = "KnowledgeBrain!2026Strong"


@pytest.fixture(autouse=True)
async def _dispose_async_engine_per_test():
    yield
    await async_engine.dispose()


async def test_knowledge_rag_wf03_coverage_and_scope_import_pipeline(
    monkeypatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(jobs_api, "dispatch_job_execution", lambda _jid: "mock-task")

    captured_prompts: list[str] = []

    def _mock_ollama_json(**kwargs) -> LLMJsonResponse:
        captured_prompts.append(kwargs.get("user_prompt", ""))
        return LLMJsonResponse(
            provider="ollama",
            model_name="qwen2.5:1.5b",
            parsed_json={
                "recommended_status": "needs_review",
                "recommended_severity": "high",
                "owasp_category": "A01:2025-Broken Access Control",
                "cvss_score": 8.1,
                "confidence": 0.82,
                "impact": "Cross-account object retrieval confirmed in hypothesis.",
                "remediation": "Enforce server-side ownership validation.",
                "validation_limitations": "Requires dual-account live replay.",
                "rationale": "Grounded by indexed IDOR playbook.",
            },
            prompt_tokens=260,
            completion_tokens=90,
            latency_ms=310,
        )

    monkeypatch.setattr(triage_agent, "call_ollama_json", _mock_ollama_json)

    suffix = uuid.uuid4().hex[:10]
    marker = f"P14RAGMARKER_{suffix}"
    sample_zip = tmp_path / f"kb_{suffix}.zip"
    with zipfile.ZipFile(sample_zip, "w") as zf:
        zf.writestr(
            "Claude-BugHunter-main/skills/hunt-idor/SKILL.md",
            f"# Hunt IDOR\n\n## Dual Account Replay\nSwap basket or invoice object identifiers across two sessions to detect BOLA/IDOR. {marker} "
            + ("Always verify response delta with User B token. " * 4),
        )

    db = SyncSessionLocal()
    created_hashes: list[str] = []
    before_usage_ids = set(db.execute(select(ModelUsage.id)).scalars().all())
    try:
        ingest_zip_archive(db, sample_zip)
        created_hashes = list(
            db.execute(
                select(KnowledgeChunk.content_sha256).where(KnowledgeChunk.content.contains(marker))
            )
            .scalars()
            .all()
        )
        analyst = User(
            email=f"p14_analyst_{suffix}@example.test",
            username=f"p14_analyst_{suffix}",
            password_hash=hash_password(TEST_PASSWORD),
            role="analyst",
            is_active=True,
        )
        db.add(analyst)
        db.flush()

        program = Program(
            name=f"P14 Knowledge Lab {suffix}",
            platform="local_lab",
            authorization_reference="LAB-P14-001",
            authorization_status="draft",
            created_by=analyst.id,
        )
        db.add(program)
        db.flush()

        asset = Asset(
            program_id=program.id,
            asset_type="domain",
            normalized_value="api.p14-lab.test",
            tech_stack={"server": "Express", "auth": "JWT"},
            in_scope_verified=True,
        )
        finding = Finding(
            program_id=program.id,
            fingerprint_hash=uuid.uuid4().hex + uuid.uuid4().hex,
            title=f"Potential IDOR on /api/invoices/{marker}",
            description=f"Swapping invoice IDs may leak another user's basket data ({marker}).",
            severity="medium",
            status="hypothesis",
            confidence=0.5,
        )
        db.add_all([asset, finding])
        db.commit()
        user_id, username, program_id, finding_id = (
            analyst.id,
            analyst.username,
            program.id,
            finding.id,
        )
    finally:
        db.close()

    try:
        app = create_app()
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            token = (
                await client.post(
                    "/api/v1/auth/login",
                    json={"identifier": username, "password": TEST_PASSWORD},
                )
            ).json()["access_token"]
            headers = {"Authorization": f"Bearer {token}"}

            # 1. Knowledge stats & search find our indexed playbook chunk
            stats_resp = await client.get("/api/v1/knowledge/stats", headers=headers)
            assert stats_resp.status_code == 200
            assert stats_resp.json()["total_chunks"] >= 1

            search_resp = await client.get(
                f"/api/v1/knowledge/search?q={marker}", headers=headers
            )
            assert search_resp.status_code == 200
            assert any(marker in h["excerpt"] for h in search_resp.json())

            # 2. Scope importer adds rules without auto-authorizing draft program
            imp_resp = await client.post(
                f"/api/v1/programs/{program_id}/import-scope",
                headers=headers,
                json={
                    "raw_payload": "In Scope:\n*.p14-lab.test\nOut of Scope:\nadmin.p14-lab.test\n",
                    "format_hint": "auto",
                },
            )
            assert imp_resp.status_code == 201
            assert imp_resp.json()["rules_created"] == 2
            assert imp_resp.json()["authorization_status"] == "draft"

            # 3. WF-03 populates coverage_ledger via Agent 04
            job_resp = await client.post(
                "/api/v1/jobs",
                headers=headers,
                json={"program_id": str(program_id), "workflow_code": "WF-03"},
            )
            assert job_resp.status_code == 201
            outcome = run_job_orchestration(job_resp.json()["id"])
            assert outcome["status"] == "completed"
            assert outcome["steps_completed"] == 2

            cov_resp = await client.get(f"/api/v1/programs/{program_id}/coverage", headers=headers)
            assert cov_resp.status_code == 200
            cov_items = cov_resp.json()
            assert len(cov_items) >= 8
            assert any(c["vuln_class"] == "idor" for c in cov_items)

            # Update one coverage entry status
            patch_cov = await client.patch(
                f"/api/v1/coverage/{cov_items[0]['id']}",
                headers=headers,
                json={"status": "tested_clean", "notes": "Verified clean in lab."},
            )
            assert patch_cov.status_code == 200
            assert patch_cov.json()["status"] == "tested_clean"

            # 4. Agent 07 single-finding triage injects <reference_playbooks> RAG context
            tr_resp = await client.post(
                f"/api/v1/findings/{finding_id}/triage", headers=headers
            )
            assert tr_resp.status_code == 200
            assert tr_resp.json()["finding"]["owasp_category"] == "A01:2025-Broken Access Control"
            assert captured_prompts and "<reference_playbooks>" in captured_prompts[-1]
            assert marker in captured_prompts[-1]
    finally:
        db = SyncSessionLocal()
        try:
            after_ids = set(db.execute(select(ModelUsage.id)).scalars().all())
            new_usage = list(after_ids - before_usage_ids)
            if new_usage:
                db.execute(delete(ModelUsage).where(ModelUsage.id.in_(new_usage)))
            if created_hashes:
                db.execute(
                    delete(KnowledgeChunk).where(KnowledgeChunk.content_sha256.in_(created_hashes))
                )
            db.execute(delete(Program).where(Program.id == program_id))
            db.execute(delete(AuditLog).where(AuditLog.user_id == user_id))
            db.execute(delete(User).where(User.id == user_id))
            db.commit()
        finally:
            db.close()
