from __future__ import annotations

import uuid
from pathlib import Path

import httpx
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete, select

from app.agents import active_safe_check
from app.api import jobs as jobs_api
from app.core.security import hash_password
from app.db.models import AuditLog, Evidence, Program, ScopeRule, Target, User
from app.db.session import SyncSessionLocal, async_engine
from app.main import create_app
from app.orchestrator.tasks import run_job_orchestration

TEST_PASSWORD = "ActiveSafeCheck!2026Strong"


@pytest.fixture(autouse=True)
async def _dispose_async_engine_per_test():
    yield
    await async_engine.dispose()


async def test_wf05_approval_gate_safe_http_check_evidence_and_deduplication(monkeypatch) -> None:
    monkeypatch.setattr(jobs_api, "dispatch_job_execution", lambda _jid: "mock-task")

    # Simulate an OWASP Juice Shop-like HTTP target offline via MockTransport
    def _mock_target(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/robots.txt":
            return httpx.Response(200, text="User-agent: *\nDisallow: /ftp")
        if request.url.path == "/.well-known/security.txt":
            return httpx.Response(404, text="Not Found")
        return httpx.Response(
            200,
            text="<html><body>Juice Shop Lab</body></html>",
            headers=[
                ("X-Powered-By", "Express"),
                ("Access-Control-Allow-Origin", "*"),
                ("Set-Cookie", "language=en; Path=/"),
            ],
        )

    mock_transport = httpx.MockTransport(_mock_target)
    real_runner = active_safe_check.run_safe_active_http_check

    def _patched_runner(db, *, program, target, resolver=None, **_kwargs):
        return real_runner(
            db,
            program=program,
            target=target,
            resolver=resolver,
            transport=mock_transport,
            rate_limit_sleep=False,
        )

    monkeypatch.setattr("app.orchestrator.workflows.run_safe_active_http_check", _patched_runner)

    def _offline_resolver(hostname: str, _timeout: int) -> list[str]:
        if hostname == "lab-shop.example.test":
            return ["93.184.216.34"]
        raise OSError(f"NXDOMAIN: {hostname}")

    suffix = uuid.uuid4().hex[:10]
    db = SyncSessionLocal()
    try:
        admin = User(
            email=f"p13_admin_{suffix}@example.test",
            username=f"p13_admin_{suffix}",
            password_hash=hash_password(TEST_PASSWORD),
            role="admin",
            is_active=True,
        )
        analyst = User(
            email=f"p13_analyst_{suffix}@example.test",
            username=f"p13_analyst_{suffix}",
            password_hash=hash_password(TEST_PASSWORD),
            role="analyst",
            is_active=True,
        )
        db.add_all([admin, analyst])
        db.flush()

        program = Program(
            name=f"P13 Active Safe Lab {suffix}",
            platform="local_lab",
            authorization_reference="LAB-P13-001",
            authorization_status="verified",
            max_requests_per_second=5.0,
            created_by=admin.id,
        )
        db.add(program)
        db.flush()

        rule = ScopeRule(
            program_id=program.id,
            rule_type="include",
            asset_type="domain",
            raw_pattern="lab-shop.example.test",
            normalized_pattern="lab-shop.example.test",
            allowed_modes=["passive_recon", "active_safe_check"],
            is_active=True,
        )
        target = Target(
            program_id=program.id,
            raw_input="https://lab-shop.example.test/",
            normalized_root="https://lab-shop.example.test/",
            target_type="web_domain",
            status="authorized",
        )
        db.add_all([rule, target])
        db.commit()
        admin_id, admin_user = admin.id, admin.username
        analyst_id, analyst_user = analyst.id, analyst.username
        program_id, target_id = program.id, target.id
    finally:
        db.close()

    artifacts_to_clean: list[Path] = []
    try:
        app = create_app()
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            analyst_token = (
                await client.post(
                    "/api/v1/auth/login",
                    json={"identifier": analyst_user, "password": TEST_PASSWORD},
                )
            ).json()["access_token"]
            admin_token = (
                await client.post(
                    "/api/v1/auth/login",
                    json={"identifier": admin_user, "password": TEST_PASSWORD},
                )
            ).json()["access_token"]
            analyst_headers = {"Authorization": f"Bearer {analyst_token}"}
            admin_headers = {"Authorization": f"Bearer {admin_token}"}

            # 1. Analyst creates WF-05 job -> held in awaiting_approval
            job_resp = await client.post(
                "/api/v1/jobs",
                headers=analyst_headers,
                json={
                    "program_id": str(program_id),
                    "target_id": str(target_id),
                    "workflow_code": "WF-05",
                },
            )
            assert job_resp.status_code == 201
            job_id = job_resp.json()["id"]
            assert job_resp.json()["status"] == "awaiting_approval"
            assert len(job_resp.json()["steps"]) == 4

            # 2. Analyst cannot self-approve (403); admin approves (200)
            assert (
                await client.post(
                    f"/api/v1/jobs/{job_id}/approve",
                    headers=analyst_headers,
                    json={"approved": True, "reason": "Self-approve attempt"},
                )
            ).status_code == 403

            approve_resp = await client.post(
                f"/api/v1/jobs/{job_id}/approve",
                headers=admin_headers,
                json={"approved": True, "reason": "Approved safe active HTTP check"},
            )
            assert approve_resp.status_code == 200
            assert approve_resp.json()["status"] == "queued"

            # 3. Execute all 4 steps via Agent 00 Orchestrator
            outcome = run_job_orchestration(job_id, resolver=_offline_resolver)
            assert outcome["status"] == "completed"
            assert outcome["steps_completed"] == 4

            # 4. Verify hypothesis findings, asset HTTP status, and redacted Evidence artifact
            findings = (
                await client.get(f"/api/v1/programs/{program_id}/findings", headers=analyst_headers)
            ).json()
            assert len(findings) >= 5
            assert all(f["status"] == "hypothesis" for f in findings)

            assets = (
                await client.get(f"/api/v1/programs/{program_id}/assets", headers=analyst_headers)
            ).json()
            assert len(assets) == 1
            assert assets[0]["http_status"] == 200

            job_detail = (await client.get(f"/api/v1/jobs/{job_id}", headers=analyst_headers)).json()
            check_step = next(s for s in job_detail["steps"] if s["step_name"] == "agent_06_safe_http_check")
            artifact_path = Path(check_step["agent_runs"][0]["output_payload"]["data"]["artifact_path"])
            artifacts_to_clean.append(artifact_path)
            assert artifact_path.exists()

            # 5. Re-running WF-05 deduplicates all findings cleanly (0 newly created)
            job2_id = (
                await client.post(
                    "/api/v1/jobs",
                    headers=analyst_headers,
                    json={
                        "program_id": str(program_id),
                        "target_id": str(target_id),
                        "workflow_code": "WF-05",
                    },
                )
            ).json()["id"]
            await client.post(
                f"/api/v1/jobs/{job2_id}/approve",
                headers=admin_headers,
                json={"approved": True, "reason": "Second pass deduplication check"},
            )
            outcome2 = run_job_orchestration(job2_id, resolver=_offline_resolver)
            assert outcome2["status"] == "completed"

            job2_detail = (await client.get(f"/api/v1/jobs/{job2_id}", headers=analyst_headers)).json()
            check_step2 = next(s for s in job2_detail["steps"] if s["step_name"] == "agent_06_safe_http_check")
            data2 = check_step2["agent_runs"][0]["output_payload"]["data"]
            artifacts_to_clean.append(Path(data2["artifact_path"]))
            assert data2["findings_created"] == 0
            assert data2["findings_deduplicated"] == len(findings)
    finally:
        for p in artifacts_to_clean:
            if p.exists():
                p.unlink()
            try:
                p.parent.rmdir()
            except OSError:
                pass
        db = SyncSessionLocal()
        try:
            db.execute(delete(Evidence).where(Evidence.finding_id.is_(None)))
            db.execute(delete(Program).where(Program.id == program_id))
            db.execute(delete(AuditLog).where(AuditLog.user_id.in_([admin_id, analyst_id])))
            db.execute(delete(User).where(User.id.in_([admin_id, analyst_id])))
            db.commit()
        finally:
            db.close()
