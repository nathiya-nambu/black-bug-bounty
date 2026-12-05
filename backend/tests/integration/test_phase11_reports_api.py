from __future__ import annotations

import uuid
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete

from app.api import jobs as jobs_api
from app.core.security import hash_password
from app.db.models import Asset, AuditLog, Finding, Program, User
from app.db.session import SyncSessionLocal, async_engine
from app.main import create_app
from app.orchestrator.tasks import run_job_orchestration

TEST_PASSWORD = "ReportEngine!2026Strong"


@pytest.fixture(autouse=True)
async def _dispose_async_engine_per_test():
    yield
    await async_engine.dispose()


async def test_reports_api_download_tamper_guard_and_wf08_pipeline(monkeypatch) -> None:
    monkeypatch.setattr(jobs_api, "dispatch_job_execution", lambda _jid: "mock-task")

    suffix = uuid.uuid4().hex[:10]
    db = SyncSessionLocal()
    try:
        analyst = User(
            email=f"p11_analyst_{suffix}@example.test",
            username=f"p11_analyst_{suffix}",
            password_hash=hash_password(TEST_PASSWORD),
            role="analyst",
            is_active=True,
        )
        db.add(analyst)
        db.flush()

        program = Program(
            name=f"P11 Report Lab {suffix}",
            platform="local_lab",
            authorization_reference="LAB-P11-001",
            authorization_status="verified",
            created_by=analyst.id,
        )
        db.add(program)
        db.flush()

        asset = Asset(
            program_id=program.id,
            asset_type="domain",
            normalized_value="portal.p11-lab.test",
            resolved_ips=["93.184.216.34"],
            in_scope_verified=True,
        )
        finding = Finding(
            program_id=program.id,
            fingerprint_hash=uuid.uuid4().hex + uuid.uuid4().hex,
            title="Stored XSS <script>alert(1)</script>",
            description="Payload executes in profile bio.",
            severity="high",
            status="confirmed",
            owasp_category="A03:2021-Injection",
            cvss_score=7.6,
            confidence=0.92,
            impact="Account takeover via injected JS.",
            remediation="Sanitize and escape user-supplied HTML.",
            validation_limitations="Confirmed against local test instance.",
        )
        db.add_all([asset, finding])
        db.commit()
        user_id, username, program_id = analyst.id, analyst.username, program.id
    finally:
        db.close()

    files_to_clean: list[Path] = []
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

            # 1. Generate HTML report via API
            create_html = await client.post(
                f"/api/v1/programs/{program_id}/reports",
                headers=headers,
                json={"report_format": "html", "include_unconfirmed": True},
            )
            assert create_html.status_code == 201
            rep = create_html.json()
            files_to_clean.append(Path(rep["storage_path"]))
            assert rep["report_format"] == "html"
            assert rep["summary_stats"]["confirmed_count"] == 1
            assert rep["summary_stats"]["verified_assets_count"] == 1

            # 2. Download report and check XSS escaping + defensive headers
            dl = await client.get(f"/api/v1/reports/{rep['id']}/download", headers=headers)
            assert dl.status_code == 200
            assert "attachment;" in dl.headers["content-disposition"]
            assert "default-src 'none'" in dl.headers["content-security-policy"]
            assert dl.headers["x-report-sha256"] == rep["sha256_hash"]
            assert "<script>alert(1)</script>" not in dl.text
            assert "&lt;script&gt;alert(1)&lt;/script&gt;" in dl.text

            # 3. Tamper with stored artifact on disk -> download fails closed with 409
            Path(rep["storage_path"]).write_text("tampered", encoding="utf-8")
            tampered = await client.get(f"/api/v1/reports/{rep['id']}/download", headers=headers)
            assert tampered.status_code == 409
            assert tampered.json()["error"]["code"] == "report_integrity_mismatch"

            # 4. Run WF-08 Markdown report generation via Agent 00 Orchestrator
            job_resp = await client.post(
                "/api/v1/jobs",
                headers=headers,
                json={
                    "program_id": str(program_id),
                    "workflow_code": "WF-08",
                    "config": {"report_format": "markdown"},
                },
            )
            assert job_resp.status_code == 201
            job_id = job_resp.json()["id"]

            outcome = run_job_orchestration(job_id)
            assert outcome["status"] == "completed"
            assert outcome["steps_completed"] == 2

            # Verify 2 reports now listed for program
            listed = await client.get(f"/api/v1/programs/{program_id}/reports", headers=headers)
            assert listed.status_code == 200
            reports = listed.json()
            assert len(reports) == 2
            for r in reports:
                files_to_clean.append(Path(r["storage_path"]))
    finally:
        for p in files_to_clean:
            if p.exists():
                p.unlink()
            try:
                p.parent.rmdir()
            except OSError:
                pass
        db = SyncSessionLocal()
        try:
            db.execute(delete(Program).where(Program.id == program_id))
            db.execute(delete(AuditLog).where(AuditLog.user_id == user_id))
            db.execute(delete(User).where(User.id == user_id))
            db.commit()
        finally:
            db.close()
