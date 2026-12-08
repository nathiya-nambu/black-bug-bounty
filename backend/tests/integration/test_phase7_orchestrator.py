from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete

from app.api import jobs as jobs_api
from app.api.jobs_schemas import JobSummaryResponse
from app.core.security import hash_password
from app.db.models import AuditLog, Job, JobStep, Program, ScopeRule, Target, User
from app.orchestrator.workflows import get_workflow_definition
from app.db.session import SyncSessionLocal, async_engine
from app.main import create_app
from app.orchestrator.contracts import AgentOutput
from app.orchestrator.recovery import TransientWorkflowError
from app.orchestrator.tasks import ping_worker, run_job_orchestration

TEST_PASSWORD = "Orchestrator!2026Strong"


@pytest.fixture(autouse=True)
async def _dispose_async_engine_per_test():
    yield
    await async_engine.dispose()


def _seed_users_and_verified_program(
    *, allow_active_mode: bool = True
) -> dict[str, object]:
    suffix = uuid.uuid4().hex[:10]
    db = SyncSessionLocal()
    try:
        admin = User(
            email=f"p7_admin_{suffix}@example.test",
            username=f"p7_admin_{suffix}",
            password_hash=hash_password(TEST_PASSWORD),
            role="admin",
            is_active=True,
        )
        analyst = User(
            email=f"p7_analyst_{suffix}@example.test",
            username=f"p7_analyst_{suffix}",
            password_hash=hash_password(TEST_PASSWORD),
            role="analyst",
            is_active=True,
        )
        db.add_all([admin, analyst])
        db.flush()

        modes = ["passive_recon", "active_safe_check"] if allow_active_mode else ["passive_recon"]
        program = Program(
            name=f"P7 Orchestrator Lab {suffix}",
            platform="local_lab",
            authorization_reference="LAB-P7-AUTH-001",
            authorization_status="verified",
            max_requests_per_second=2.0,
            created_by=admin.id,
        )
        db.add(program)
        db.flush()

        rule = ScopeRule(
            program_id=program.id,
            rule_type="include",
            asset_type="domain",
            raw_pattern="lab.orchestrator.test",
            normalized_pattern="lab.orchestrator.test",
            allowed_modes=modes,
            is_active=True,
        )
        target_ok = Target(
            program_id=program.id,
            raw_input="https://lab.orchestrator.test/app",
            normalized_root="https://lab.orchestrator.test/app",
            target_type="web_domain",
            status="authorized",
        )
        target_oob = Target(
            program_id=program.id,
            raw_input="https://outside.evil.test/app",
            normalized_root="https://outside.evil.test/app",
            target_type="web_domain",
            status="rejected",
        )
        db.add_all([rule, target_ok, target_oob])
        db.commit()

        return {
            "admin_id": admin.id,
            "admin_user": admin.username,
            "analyst_id": analyst.id,
            "analyst_user": analyst.username,
            "program_id": program.id,
            "target_ok_id": target_ok.id,
            "target_oob_id": target_oob.id,
        }
    finally:
        db.close()


def _cleanup(fixture_data: dict[str, object]) -> None:
    db = SyncSessionLocal()
    try:
        program_id = fixture_data["program_id"]
        user_ids = [fixture_data["admin_id"], fixture_data["analyst_id"]]
        db.execute(delete(Program).where(Program.id == program_id))
        db.execute(delete(AuditLog).where(AuditLog.user_id.in_(user_ids)))
        db.execute(delete(User).where(User.id.in_(user_ids)))
        db.commit()
    finally:
        db.close()


def _offline_resolver(hostname: str, _timeout: int) -> list[str]:
    dns_map = {
        "lab.orchestrator.test": ["93.184.216.34"],
        "outside.evil.test": ["93.184.216.34"],
    }
    if hostname not in dns_map:
        raise OSError(f"NXDOMAIN: {hostname}")
    return dns_map[hostname]


def test_live_celery_worker_executes_ping_over_redis() -> None:
    result = ping_worker.delay("phase7-live-check").get(timeout=10)
    assert result["status"] == "ok"
    assert result["echo"] == "phase7-live-check"


async def test_wf01_job_lifecycle_deduplication_and_scope_denial(monkeypatch) -> None:
    dispatched: list[str] = []
    monkeypatch.setattr(jobs_api, "dispatch_job_execution", lambda jid: dispatched.append(jid) or "mock-task")

    fx = _seed_users_and_verified_program()
    try:
        app = create_app()
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            token = (
                await client.post(
                    "/api/v1/auth/login",
                    json={"identifier": fx["analyst_user"], "password": TEST_PASSWORD},
                )
            ).json()["access_token"]
            headers = {"Authorization": f"Bearer {token}"}

            # 1. Create WF-01 job -> queued & dispatched
            create_resp = await client.post(
                "/api/v1/jobs",
                headers=headers,
                json={
                    "program_id": str(fx["program_id"]),
                    "target_id": str(fx["target_ok_id"]),
                    "workflow_code": "WF-01",
                },
            )
            assert create_resp.status_code == 201
            job = create_resp.json()
            assert job["status"] == "queued"
            assert len(job["steps"]) == 2
            assert dispatched == [job["id"]]

            # 2. Duplicate active job blocked with 409 Conflict
            dup_resp = await client.post(
                "/api/v1/jobs",
                headers=headers,
                json={
                    "program_id": str(fx["program_id"]),
                    "target_id": str(fx["target_ok_id"]),
                    "workflow_code": "WF-01",
                },
            )
            assert dup_resp.status_code == 409
            assert dup_resp.json()["error"]["code"] == "duplicate_active_job"

            # 3. Execute orchestration with deterministic offline DNS -> completes both steps
            outcome = run_job_orchestration(job["id"], resolver=_offline_resolver)
            assert outcome["status"] == "completed"
            assert outcome["steps_completed"] == 2

            detail = (await client.get(f"/api/v1/jobs/{job['id']}", headers=headers)).json()
            assert detail["status"] == "completed"
            assert all(s["status"] == "completed" for s in detail["steps"])
            assert detail["steps"][0]["agent_runs"][0]["agent_code"] == "agent_02_scope_guardian"
            assert detail["steps"][1]["agent_runs"][0]["agent_code"] == "agent_00_orchestrator"

            # 4. Out-of-scope target fails closed inside Agent 00 with zero retries (permanent)
            oob_resp = await client.post(
                "/api/v1/jobs",
                headers=headers,
                json={
                    "program_id": str(fx["program_id"]),
                    "target_id": str(fx["target_oob_id"]),
                    "workflow_code": "WF-01",
                },
            )
            assert oob_resp.status_code == 201
            oob_id = oob_resp.json()["id"]

            oob_outcome = run_job_orchestration(oob_id, resolver=_offline_resolver)
            assert oob_outcome["status"] == "failed"
            assert oob_outcome["category"] == "permanent"
            assert oob_outcome["should_retry"] is False

            # 5. Live orchestrator health endpoint reports online worker
            orch_health = await client.get("/api/v1/orchestrator/health", headers=headers)
            assert orch_health.status_code == 200
            assert orch_health.json()["status"] == "ok"
            assert orch_health.json()["workers_online"] >= 1
    finally:
        _cleanup(fx)


async def test_wf06_human_approval_gate_enforces_admin_separation_of_duties(monkeypatch) -> None:
    dispatched: list[str] = []
    monkeypatch.setattr(jobs_api, "dispatch_job_execution", lambda jid: dispatched.append(jid) or "mock-task")

    fx = _seed_users_and_verified_program(allow_active_mode=True)
    try:
        app = create_app()
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            analyst_token = (
                await client.post(
                    "/api/v1/auth/login",
                    json={"identifier": fx["analyst_user"], "password": TEST_PASSWORD},
                )
            ).json()["access_token"]
            admin_token = (
                await client.post(
                    "/api/v1/auth/login",
                    json={"identifier": fx["admin_user"], "password": TEST_PASSWORD},
                )
            ).json()["access_token"]

            analyst_headers = {"Authorization": f"Bearer {analyst_token}"}
            admin_headers = {"Authorization": f"Bearer {admin_token}"}

            # 1. WF-06 starts in awaiting_approval and is NOT dispatched
            create_resp = await client.post(
                "/api/v1/jobs",
                headers=analyst_headers,
                json={
                    "program_id": str(fx["program_id"]),
                    "target_id": str(fx["target_ok_id"]),
                    "workflow_code": "WF-06",
                },
            )
            assert create_resp.status_code == 201
            job_id = create_resp.json()["id"]
            assert create_resp.json()["status"] == "awaiting_approval"
            assert create_resp.json()["approval_status"] == "pending"
            assert dispatched == []

            # Even if invoked directly, Agent 00 refuses to run an unapproved job
            premature = run_job_orchestration(job_id, resolver=_offline_resolver)
            assert premature["status"] == "awaiting_approval"

            # 2. Analyst cannot self-approve (403)
            denied = await client.post(
                f"/api/v1/jobs/{job_id}/approve",
                headers=analyst_headers,
                json={"approved": True, "reason": "Analyst trying to self-approve"},
            )
            assert denied.status_code == 403

            # 3. Admin approves -> transitions to queued and dispatches
            approved = await client.post(
                f"/api/v1/jobs/{job_id}/approve",
                headers=admin_headers,
                json={"approved": True, "reason": "Authorized active safe check window"},
            )
            assert approved.status_code == 200
            assert approved.json()["status"] == "queued"
            assert approved.json()["approval_status"] == "approved"
            assert dispatched == [job_id]

            # 4. Orchestration now passes all 3 steps
            outcome = run_job_orchestration(job_id, resolver=_offline_resolver)
            assert outcome["status"] == "completed"
            assert outcome["steps_completed"] == 3
    finally:
        _cleanup(fx)


def test_wf11_agent_run_input_redacts_credentials(monkeypatch) -> None:
    from app.db.models import AgentRun

    fx = _seed_users_and_verified_program()
    try:
        db = SyncSessionLocal()
        try:
            job = Job(
                program_id=fx["program_id"],
                workflow_code="WF-11",
                status="queued",
                approval_status="approved",
                approved_by=fx["admin_id"],
                initiated_by=fx["analyst_id"],
                config={
                    "user_a_headers": {"Authorization": "Bearer USER_A_SECRET"},
                    "user_b_headers": {"Cookie": "session=USER_B_SECRET"},
                    "candidate_urls": [],
                },
            )
            db.add(job)
            db.flush()
            step = JobStep(job_id=job.id, step_order=1, step_name="agent_08_idor_diff", status="pending")
            db.add(step)
            db.commit()
            job_id = str(job.id)
        finally:
            db.close()

        def harmless_handler(_db, _job, _agent_input, _resolver):
            return AgentOutput(agent_code="agent_08_idor_diff", summary="test", data={"ok": True})

        outcome = run_job_orchestration(job_id, custom_handlers={"agent_08_idor_diff": harmless_handler})
        assert outcome["status"] == "completed"

        db = SyncSessionLocal()
        try:
            persisted = db.query(AgentRun).join(JobStep).filter(JobStep.job_id == uuid.UUID(job_id)).one()
            serialized = str(persisted.input_payload)
            assert "USER_A_SECRET" not in serialized
            assert "USER_B_SECRET" not in serialized
            assert "[REDACTED]" in serialized
        finally:
            db.close()
    finally:
        _cleanup(fx)


async def test_resume_failed_job_is_compare_and_set_and_dispatches_once(monkeypatch) -> None:
    dispatched: list[str] = []
    monkeypatch.setattr(jobs_api, "dispatch_job_execution", lambda jid: dispatched.append(jid) or "mock-task")
    fx = _seed_users_and_verified_program()
    try:
        db = SyncSessionLocal()
        try:
            job = Job(
                program_id=fx["program_id"],
                target_id=fx["target_ok_id"],
                workflow_code="WF-01",
                status="failed",
                approval_status="not_required",
                initiated_by=fx["analyst_id"],
                error_message="test failure",
                completed_at=datetime.now(timezone.utc),
            )
            db.add(job)
            db.flush()
            for spec in get_workflow_definition("WF-01").steps:
                db.add(JobStep(job_id=job.id, step_order=spec.step_order, step_name=spec.step_name, status="pending"))
            db.commit()
            job_id = str(job.id)
        finally:
            db.close()

        app = create_app()
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            token = (await client.post("/api/v1/auth/login", json={"identifier": fx["analyst_user"], "password": TEST_PASSWORD})).json()["access_token"]
            headers = {"Authorization": f"Bearer {token}"}
            first = await client.post(f"/api/v1/jobs/{job_id}/resume", headers=headers)
            assert first.status_code == 200
            assert first.json()["status"] == "queued"
            assert dispatched == [job_id]
            second = await client.post(f"/api/v1/jobs/{job_id}/resume", headers=headers)
            assert second.status_code == 400
            assert dispatched == [job_id]
    finally:
        _cleanup(fx)


async def test_agent_12_retry_resume_without_duplicating_completed_steps_and_stale_sweep(
    monkeypatch,
) -> None:
    dispatched: list[str] = []
    monkeypatch.setattr(jobs_api, "dispatch_job_execution", lambda jid: dispatched.append(jid) or "mock-task")

    fx = _seed_users_and_verified_program()
    try:
        app = create_app()
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            token = (
                await client.post(
                    "/api/v1/auth/login",
                    json={"identifier": fx["analyst_user"], "password": TEST_PASSWORD},
                )
            ).json()["access_token"]
            headers = {"Authorization": f"Bearer {token}"}

            job_id = (
                await client.post(
                    "/api/v1/jobs",
                    headers=headers,
                    json={
                        "program_id": str(fx["program_id"]),
                        "target_id": str(fx["target_ok_id"]),
                        "workflow_code": "WF-01",
                    },
                )
            ).json()["id"]

            step1_calls = 0
            step2_should_fail = True

            def _counting_step1(_db, _job, _inp, _resolver):
                nonlocal step1_calls
                step1_calls += 1
                return AgentOutput(
                    agent_code="agent_02_scope_guardian",
                    summary="Step 1 passed once",
                    data={"ok": True},
                )

            def _flaky_step2(_db, _job, _inp, _resolver):
                if step2_should_fail:
                    raise TransientWorkflowError("dns_timeout", "Simulated transient flake")
                return AgentOutput(
                    agent_code="agent_00_orchestrator",
                    summary="Step 2 recovered on resume",
                    data={"recovered": True},
                )

            custom = {
                "agent_02_scope_validation": _counting_step1,
                "agent_00_execution_summary": _flaky_step2,
            }

            # Attempt 1: step 1 succeeds, step 2 hits transient error -> retrying (retry_count=1)
            r1 = run_job_orchestration(job_id, custom_handlers=custom, max_retries=1)
            assert r1["status"] == "retrying"
            assert r1["should_retry"] is True
            assert step1_calls == 1

            # Attempt 2: step 1 is SKIPPED (still 1 call), step 2 exhausts retry cap -> failed
            r2 = run_job_orchestration(job_id, custom_handlers=custom, max_retries=1)
            assert r2["status"] == "failed"
            assert r2["category"] == "retry_exhausted"
            assert step1_calls == 1

            # Resume via API after transient issue clears -> step 1 still NOT duplicated, job completes
            step2_should_fail = False
            resume_resp = await client.post(f"/api/v1/jobs/{job_id}/resume", headers=headers)
            assert resume_resp.status_code == 200
            assert resume_resp.json()["status"] == "queued"

            r3 = run_job_orchestration(job_id, custom_handlers=custom, max_retries=1)
            assert r3["status"] == "completed"
            assert step1_calls == 1  # Confirmed zero duplicate execution of completed step 1

            # Test WF-10 stale-job recovery sweep on an expired running job
            db = SyncSessionLocal()
            try:
                stale_job = Job(
                    program_id=fx["program_id"],
                    workflow_code="WF-01",
                    status="running",
                    approval_status="not_required",
                    budget_seconds=60,
                    started_at=datetime.now(timezone.utc) - timedelta(minutes=10),
                )
                db.add(stale_job)
                db.flush()
                db.add(JobStep(job_id=stale_job.id, step_order=1, step_name="agent_02_scope_validation", status="running"))
                db.commit()
                stale_job_id = str(stale_job.id)
            finally:
                db.close()

            sweep_job_id = (
                await client.post(
                    "/api/v1/jobs",
                    headers=headers,
                    json={
                        "program_id": str(fx["program_id"]),
                        "workflow_code": "WF-10",
                    },
                )
            ).json()["id"]
            sweep_outcome = run_job_orchestration(sweep_job_id)
            assert sweep_outcome["status"] == "completed"

            stale_detail = (await client.get(f"/api/v1/jobs/{stale_job_id}", headers=headers)).json()
            assert stale_detail["status"] == "failed"
            assert "budget_exceeded" in (stale_detail["error_message"] or "")
    finally:
        _cleanup(fx)


def test_wf11_job_response_redacts_auth_header_values():
    response = JobSummaryResponse(
        id=uuid.uuid4(), program_id=uuid.uuid4(), target_id=None,
        workflow_code="WF-11", status="awaiting_approval", approval_status="pending",
        approved_by=None, initiated_by=None,
        config={"user_a_headers": {"Authorization": "secret-one", "X-Session": "secret-two"},
                "user_b_headers": {"Authorization": "secret-three"},
                "candidate_urls": ["https://example.test/account"]},
        budget_seconds=300, started_at=None, completed_at=None,
        error_message=None, created_at=datetime.now(timezone.utc),
    )
    payload = response.model_dump()
    assert payload["config"]["user_a_headers"] == {"Authorization": "[REDACTED]", "X-Session": "[REDACTED]"}
    assert payload["config"]["user_b_headers"]["Authorization"] == "[REDACTED]"
    assert payload["config"]["credentials_scrubbed_for_api"] is True
    assert "secret-one" not in str(payload) and "secret-three" not in str(payload)


def test_non_wf11_job_config_serializer_preserves_config():
    response = JobSummaryResponse(
        id=uuid.uuid4(), program_id=uuid.uuid4(), target_id=None,
        workflow_code="WF-02", status="queued", approval_status="not_required",
        approved_by=None, initiated_by=None, config={"headers": {"X-Test": "value"}},
        budget_seconds=300, started_at=None, completed_at=None,
        error_message=None, created_at=datetime.now(timezone.utc),
    )
    assert response.model_dump()["config"] == {"headers": {"X-Test": "value"}}
