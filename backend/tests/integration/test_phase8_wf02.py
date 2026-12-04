from __future__ import annotations

import uuid

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete

from app.agents import passive_recon
from app.api import jobs as jobs_api
from app.core.security import hash_password
from app.db.models import AuditLog, Program, ScopeRule, Target, User
from app.db.session import SyncSessionLocal, async_engine
from app.main import create_app
from app.orchestrator.tasks import run_job_orchestration

TEST_PASSWORD = "PassiveRecon!2026Strong"


@pytest.fixture(autouse=True)
async def _dispose_async_engine_per_test():
    yield
    await async_engine.dispose()


def _seed_recon_program() -> dict[str, object]:
    suffix = uuid.uuid4().hex[:10]
    db = SyncSessionLocal()
    try:
        analyst = User(
            email=f"p8_analyst_{suffix}@example.test",
            username=f"p8_analyst_{suffix}",
            password_hash=hash_password(TEST_PASSWORD),
            role="analyst",
            is_active=True,
        )
        db.add(analyst)
        db.flush()

        program = Program(
            name=f"P8 Recon Lab {suffix}",
            platform="local_lab",
            authorization_reference="LAB-P8-AUTH-001",
            authorization_status="verified",
            max_requests_per_second=2.0,
            created_by=analyst.id,
        )
        db.add(program)
        db.flush()

        inc_root = ScopeRule(
            program_id=program.id,
            rule_type="include",
            asset_type="domain",
            raw_pattern="acme-lab.test",
            normalized_pattern="acme-lab.test",
            allowed_modes=["passive_recon"],
            is_active=True,
        )
        inc_wild = ScopeRule(
            program_id=program.id,
            rule_type="include",
            asset_type="wildcard",
            raw_pattern="*.acme-lab.test",
            normalized_pattern="*.acme-lab.test",
            allowed_modes=["passive_recon"],
            is_active=True,
        )
        exc_pay = ScopeRule(
            program_id=program.id,
            rule_type="exclude",
            asset_type="domain",
            raw_pattern="payments.acme-lab.test",
            normalized_pattern="payments.acme-lab.test",
            allowed_modes=["passive_recon"],
            is_active=True,
        )
        target = Target(
            program_id=program.id,
            raw_input="https://acme-lab.test",
            normalized_root="https://acme-lab.test/",
            target_type="web_domain",
            status="authorized",
        )
        db.add_all([inc_root, inc_wild, exc_pay, target])
        db.commit()

        return {
            "user_id": analyst.id,
            "username": analyst.username,
            "program_id": program.id,
            "target_id": target.id,
        }
    finally:
        db.close()


def _cleanup(fx: dict[str, object]) -> None:
    db = SyncSessionLocal()
    try:
        db.execute(delete(Program).where(Program.id == fx["program_id"]))
        db.execute(delete(AuditLog).where(AuditLog.user_id == fx["user_id"]))
        db.execute(delete(User).where(User.id == fx["user_id"]))
        db.commit()
    finally:
        db.close()


async def test_analyze_policy_endpoint_and_wf02_passive_recon_pipeline(monkeypatch) -> None:
    monkeypatch.setattr(jobs_api, "dispatch_job_execution", lambda _jid: "mock-task")
    monkeypatch.setattr(
        passive_recon,
        "lookup_public_dns_records",
        lambda _host: {
            "A": ["93.184.216.34"],
            "MX": ["10 mail.acme-lab.test"],
            "TXT": ["v=spf1 -all"],
        },
    )
    monkeypatch.setattr(
        passive_recon,
        "fetch_crtsh_subdomains",
        lambda _root: [
            "api.acme-lab.test",
            "docs.acme-lab.test",
            "payments.acme-lab.test",  # Must be filtered out by exclude rule
        ],
    )

    def _offline_resolver(hostname: str, _timeout: int) -> list[str]:
        if hostname == "acme-lab.test":
            return ["93.184.216.34"]
        raise OSError(f"NXDOMAIN: {hostname}")

    fx = _seed_recon_program()
    try:
        app = create_app()
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            token = (
                await client.post(
                    "/api/v1/auth/login",
                    json={"identifier": fx["username"], "password": TEST_PASSWORD},
                )
            ).json()["access_token"]
            headers = {"Authorization": f"Bearer {token}"}

            # 1. Agent 01 endpoint returns draft policy
            analyze_resp = await client.post(
                "/api/v1/programs/analyze-policy",
                headers=headers,
                json={
                    "policy_text": "In Scope: *.acme-lab.test\nOut of Scope: payments.acme-lab.test\nMax 3 req/s."
                },
            )
            assert analyze_resp.status_code == 200
            assert analyze_resp.json()["authorization_status"] == "draft"
            assert analyze_resp.json()["detected_max_rps"] == 3.0

            # 2. Create and run WF-02 Passive Reconnaissance job
            job_resp = await client.post(
                "/api/v1/jobs",
                headers=headers,
                json={
                    "program_id": str(fx["program_id"]),
                    "target_id": str(fx["target_id"]),
                    "workflow_code": "WF-02",
                },
            )
            assert job_resp.status_code == 201
            job_id = job_resp.json()["id"]
            assert len(job_resp.json()["steps"]) == 3

            outcome = run_job_orchestration(job_id, resolver=_offline_resolver)
            assert outcome["status"] == "completed"
            assert outcome["steps_completed"] == 3

            # 3. Verify only in-scope assets were persisted and excluded host was filtered out
            assets_resp = await client.get(
                f"/api/v1/programs/{fx['program_id']}/assets",
                headers=headers,
            )
            assert assets_resp.status_code == 200
            values = {a["normalized_value"] for a in assets_resp.json()}
            assert values == {"acme-lab.test", "api.acme-lab.test", "docs.acme-lab.test"}
            assert "payments.acme-lab.test" not in values

            # 4. Verify Agent 03 output recorded filtered_out_of_scope=1
            detail = (await client.get(f"/api/v1/jobs/{job_id}", headers=headers)).json()
            recon_step = next(s for s in detail["steps"] if s["step_name"] == "agent_03_passive_recon")
            recon_data = recon_step["agent_runs"][0]["output_payload"]["data"]
            assert recon_data["filtered_out_of_scope"] == 1
            assert recon_data["in_scope_assets_saved"] == 3
    finally:
        _cleanup(fx)
