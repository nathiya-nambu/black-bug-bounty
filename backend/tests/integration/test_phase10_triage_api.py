from __future__ import annotations

import uuid

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete, select

from app.agents import triage_agent
from app.api import jobs as jobs_api
from app.core.security import hash_password
from app.db.models import AuditLog, Finding, ModelUsage, Program, User
from app.db.session import SyncSessionLocal, async_engine
from app.llm.ollama_client import LLMJsonResponse
from app.main import create_app
from app.orchestrator.tasks import run_job_orchestration

TEST_PASSWORD = "TriageEngine!2026Strong"


@pytest.fixture(autouse=True)
async def _dispose_async_engine_per_test():
    yield
    await async_engine.dispose()


async def test_single_triage_human_review_model_usage_and_wf07_batch(monkeypatch) -> None:
    monkeypatch.setattr(jobs_api, "dispatch_job_execution", lambda _jid: "mock-task")

    def _mock_ollama_json(**_kwargs) -> LLMJsonResponse:
        return LLMJsonResponse(
            provider="ollama",
            model_name="qwen2.5:1.5b",
            parsed_json={
                "recommended_status": "needs_review",
                "recommended_severity": "high",
                "owasp_category": "A03:2021-Injection",
                "cvss_score": 8.2,
                "confidence": 0.78,
                "impact": "Attacker-controlled input reaches SQL execution.",
                "remediation": "Use bound parameters via SQLAlchemy.",
                "validation_limitations": "Static finding only; verify live reachability.",
                "rationale": "Pattern strongly matches SQL injection.",
            },
            prompt_tokens=210,
            completion_tokens=88,
            latency_ms=340,
        )

    monkeypatch.setattr(triage_agent, "call_ollama_json", _mock_ollama_json)

    suffix = uuid.uuid4().hex[:10]
    db = SyncSessionLocal()
    try:
        analyst = User(
            email=f"p10_analyst_{suffix}@example.test",
            username=f"p10_analyst_{suffix}",
            password_hash=hash_password(TEST_PASSWORD),
            role="analyst",
            is_active=True,
        )
        db.add(analyst)
        db.flush()

        program = Program(
            name=f"P10 Triage Lab {suffix}",
            platform="local_lab",
            authorization_reference="LAB-P10-001",
            authorization_status="verified",
            created_by=analyst.id,
        )
        db.add(program)
        db.flush()

        f1 = Finding(
            program_id=program.id,
            fingerprint_hash=uuid.uuid4().hex + uuid.uuid4().hex,
            title="SQL Injection in search handler",
            description="User query parameter concatenated directly into SQL.",
            severity="medium",
            status="hypothesis",
            confidence=0.5,
        )
        f2 = Finding(
            program_id=program.id,
            fingerprint_hash=uuid.uuid4().hex + uuid.uuid4().hex,
            title="Reflected XSS on error page",
            description="Unescaped message rendered in HTML response.",
            severity="medium",
            status="hypothesis",
            confidence=0.5,
        )
        db.add_all([f1, f2])
        db.commit()
        user_id, username, program_id, f1_id, f2_id = (
            analyst.id,
            analyst.username,
            program.id,
            f1.id,
            f2.id,
        )
    finally:
        db.close()

    before_usage_ids: set[uuid.UUID] = set()
    db_check = SyncSessionLocal()
    try:
        before_usage_ids = set(db_check.execute(select(ModelUsage.id)).scalars().all())
    finally:
        db_check.close()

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

            # 1. Single-finding triage updates Finding and writes ModelUsage
            triage_resp = await client.post(
                f"/api/v1/findings/{f1_id}/triage",
                headers=headers,
            )
            assert triage_resp.status_code == 200
            tbody = triage_resp.json()
            assert tbody["used_fallback"] is False
            assert tbody["prompt_tokens"] == 210
            assert tbody["finding"]["status"] == "needs_review"
            assert tbody["finding"]["severity"] == "high"
            assert tbody["finding"]["cvss_score"] == 8.2

            # 2. Human analyst reviews and confirms the finding
            review_resp = await client.patch(
                f"/api/v1/findings/{f1_id}/status",
                headers=headers,
                json={
                    "status": "confirmed",
                    "severity": "high",
                    "reason": "Reproduced safely in local Juice Shop lab.",
                },
            )
            assert review_resp.status_code == 200
            assert review_resp.json()["status"] == "confirmed"

            # 3. WF-07 batch job triages remaining hypothesis finding (f2) and links ModelUsage
            job_resp = await client.post(
                "/api/v1/jobs",
                headers=headers,
                json={"program_id": str(program_id), "workflow_code": "WF-07"},
            )
            assert job_resp.status_code == 201
            job_id = job_resp.json()["id"]

            outcome = run_job_orchestration(job_id)
            assert outcome["status"] == "completed"
            assert outcome["steps_completed"] == 2

            # Verify f2 transitioned to needs_review
            findings_list = (
                await client.get(f"/api/v1/programs/{program_id}/findings", headers=headers)
            ).json()
            f2_row = next(row for row in findings_list if row["id"] == str(f2_id))
            assert f2_row["status"] == "needs_review"

            # 4. Telemetry endpoint reports at least 2 calls with accumulated tokens
            usage_resp = await client.get("/api/v1/llm/usage", headers=headers)
            assert usage_resp.status_code == 200
            assert usage_resp.json()["total_calls"] >= 2
            assert usage_resp.json()["total_prompt_tokens"] >= 420
    finally:
        db = SyncSessionLocal()
        try:
            after_ids = set(db.execute(select(ModelUsage.id)).scalars().all())
            created_usage_ids = list(after_ids - before_usage_ids)
            if created_usage_ids:
                db.execute(delete(ModelUsage).where(ModelUsage.id.in_(created_usage_ids)))
            db.execute(delete(Program).where(Program.id == program_id))
            db.execute(delete(AuditLog).where(AuditLog.user_id == user_id))
            db.execute(delete(User).where(User.id == user_id))
            db.commit()
        finally:
            db.close()
