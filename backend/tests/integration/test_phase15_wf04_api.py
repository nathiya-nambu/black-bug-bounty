from __future__ import annotations

import shutil
import uuid

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete, select

from app.agents.static_scan import DEFAULT_REPOS_ROOT
from app.api import jobs as jobs_api
from app.core.security import hash_password
from app.db.models import AuditLog, Finding, JobStep, Program, ToolRun, User
from app.db.session import SyncSessionLocal, async_engine
from app.main import create_app
from app.orchestrator.tasks import run_job_orchestration

TEST_PASSWORD = "WF04StaticScan!2026Strong"


@pytest.fixture(autouse=True)
async def _dispose_async_engine_per_test():
    yield
    await async_engine.dispose()


async def test_wf04_api_repos_failclosed_auth_and_live_toolrun_pipeline(monkeypatch) -> None:
    monkeypatch.setattr(jobs_api, "dispatch_job_execution", lambda _jid: "mock-wf04-task")

    suffix = uuid.uuid4().hex[:10]
    repo_name = f"_pytest_wf04_{suffix}"
    repo_dir = DEFAULT_REPOS_ROOT / repo_name
    repo_dir.mkdir(parents=True, exist_ok=True)

    fake_key = "AKIA" + "Q7M2X5B4" + "K6P3W7N2"
    (repo_dir / "secrets.env").write_text(f"AWS_ACCESS_KEY_ID={fake_key}\n", encoding="utf-8")
    (repo_dir / "app.py").write_text(
        "import os\ndef run_cmd(x):\n    os.system(x)\n",
        encoding="utf-8",
    )

    db = SyncSessionLocal()
    try:
        analyst = User(
            email=f"wf04_analyst_{suffix}@example.test",
            username=f"wf04_analyst_{suffix}",
            password_hash=hash_password(TEST_PASSWORD),
            role="analyst",
            is_active=True,
        )
        db.add(analyst)
        db.flush()

        draft_prog = Program(
            name=f"WF04 Draft {suffix}",
            platform="local_lab",
            authorization_reference="LAB-WF04-DRAFT",
            authorization_status="draft",
            created_by=analyst.id,
        )
        verified_prog = Program(
            name=f"WF04 Verified {suffix}",
            platform="local_lab",
            authorization_reference="LAB-WF04-OK",
            authorization_status="verified",
            created_by=analyst.id,
        )
        db.add_all([draft_prog, verified_prog])
        db.commit()
        user_id, username = analyst.id, analyst.username
        draft_id, verified_id = draft_prog.id, verified_prog.id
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

            # 1. Workspace repo discovery lists our mounted directory
            repos_resp = await client.get("/api/v1/static-scan/repos", headers=headers)
            assert repos_resp.status_code == 200
            assert repo_name in repos_resp.json()["repos"]

            # 2. Fail-closed: WF-04 rejects unverified draft program cleanly
            draft_job = await client.post(
                "/api/v1/jobs",
                headers=headers,
                json={
                    "program_id": str(draft_id),
                    "workflow_code": "WF-04",
                    "config": {"repo_name": repo_name, "scanners": ["gitleaks"]},
                },
            )
            assert draft_job.status_code == 201
            draft_outcome = run_job_orchestration(draft_job.json()["id"])
            assert draft_outcome["status"] == "failed"

            # 3. Fail-closed: WF-04 rejects path traversal repo_name
            trav_job = await client.post(
                "/api/v1/jobs",
                headers=headers,
                json={
                    "program_id": str(verified_id),
                    "workflow_code": "WF-04",
                    "config": {"repo_name": "../etc", "scanners": ["gitleaks"]},
                },
            )
            assert trav_job.status_code == 201
            trav_outcome = run_job_orchestration(trav_job.json()["id"])
            assert trav_outcome["status"] == "failed"

            # 4. Authorized WF-04 runs live Gitleaks + Semgrep + Trivy and links ToolRuns + Findings
            ok_job = await client.post(
                "/api/v1/jobs",
                headers=headers,
                json={
                    "program_id": str(verified_id),
                    "workflow_code": "WF-04",
                    "config": {
                        "repo_name": repo_name,
                        "scanners": ["gitleaks", "semgrep", "trivy"],
                        "trivy_offline": True,
                    },
                },
            )
            assert ok_job.status_code == 201
            job_id = ok_job.json()["id"]
            outcome = run_job_orchestration(job_id)
            assert outcome["status"] == "completed"
            assert outcome["steps_completed"] == 2

        db_check = SyncSessionLocal()
        try:
            step = (
                db_check.execute(
                    select(JobStep).where(
                        JobStep.job_id == uuid.UUID(job_id),
                        JobStep.step_name == "agent_05_static_scan",
                    )
                )
                .scalar_one()
            )
            tool_runs = list(
                db_check.execute(select(ToolRun).where(ToolRun.job_step_id == step.id))
                .scalars()
                .all()
            )
            assert {tr.tool_name for tr in tool_runs} == {"gitleaks", "semgrep", "trivy"}
            assert all(tr.status == "completed" for tr in tool_runs)

            findings = list(
                db_check.execute(select(Finding).where(Finding.program_id == verified_id))
                .scalars()
                .all()
            )
            assert len(findings) >= 2
            assert all(f.status == "hypothesis" for f in findings)
            assert all(fake_key not in f.description for f in findings)
        finally:
            db_check.close()
    finally:
        shutil.rmtree(repo_dir, ignore_errors=True)
        db_clean = SyncSessionLocal()
        try:
            db_clean.execute(delete(Program).where(Program.id.in_([draft_id, verified_id])))
            db_clean.execute(delete(AuditLog).where(AuditLog.user_id == user_id))
            db_clean.execute(delete(User).where(User.id == user_id))
            db_clean.commit()
        finally:
            db_clean.close()
