from __future__ import annotations

import uuid

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete

from app.core.security import hash_password
from app.db.models import AuditLog, Program, User
from app.db.session import SyncSessionLocal, async_engine
from app.main import create_app
from app.scope_engine import dns_ssrf

TEST_PASSWORD = "ScopeEngine!2026Strong"


@pytest.fixture(autouse=True)
async def _dispose_async_engine_per_test():
    yield
    await async_engine.dispose()


def _create_temp_user(role: str) -> tuple[uuid.UUID, str]:
    suffix = uuid.uuid4().hex[:10]
    username = f"p6_{role}_{suffix}"
    db = SyncSessionLocal()
    try:
        user = User(
            email=f"{username}@example.test",
            username=username,
            password_hash=hash_password(TEST_PASSWORD),
            role=role,
            is_active=True,
        )
        db.add(user)
        db.commit()
        return user.id, username
    finally:
        db.close()


def _cleanup(user_ids: list[uuid.UUID], program_ids: list[uuid.UUID]) -> None:
    db = SyncSessionLocal()
    try:
        if program_ids:
            db.execute(delete(Program).where(Program.id.in_(program_ids)))
        if user_ids:
            db.execute(delete(AuditLog).where(AuditLog.user_id.in_(user_ids)))
            db.execute(delete(User).where(User.id.in_(user_ids)))
        db.commit()
    finally:
        db.close()


async def test_program_intake_rbac_and_scope_validation_workflow(monkeypatch) -> None:
    # Deterministic offline DNS fixture for integration testing (zero external network calls)
    fake_dns = {
        "portal.lab-target.test": ["93.184.216.34"],
        "billing.lab-target.test": ["93.184.216.34"],
        "internal.lab-target.test": ["10.0.0.99"],
        "outside.other.test": ["93.184.216.34"],
    }

    def _mock_resolve(hostname: str, _timeout: int | None = None) -> list[str]:
        if hostname not in fake_dns:
            raise OSError(f"NXDOMAIN: {hostname}")
        return fake_dns[hostname]

    monkeypatch.setattr(dns_ssrf, "resolve_hostname", _mock_resolve)

    admin_id, admin_user = _create_temp_user("admin")
    analyst_id, analyst_user = _create_temp_user("analyst")
    created_program_ids: list[uuid.UUID] = []

    try:
        app = create_app()
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            admin_token = (
                await client.post(
                    "/api/v1/auth/login",
                    json={"identifier": admin_user, "password": TEST_PASSWORD},
                )
            ).json()["access_token"]
            analyst_token = (
                await client.post(
                    "/api/v1/auth/login",
                    json={"identifier": analyst_user, "password": TEST_PASSWORD},
                )
            ).json()["access_token"]

            admin_headers = {"Authorization": f"Bearer {admin_token}"}
            analyst_headers = {"Authorization": f"Bearer {analyst_token}"}

            # 1. Analyst registers a program (starts in draft status)
            prog_resp = await client.post(
                "/api/v1/programs",
                headers=analyst_headers,
                json={
                    "name": f"Lab Scope Program {uuid.uuid4().hex[:8]}",
                    "platform": "local_lab",
                    "authorization_reference": "LAB-AUTH-2026-001",
                    "max_requests_per_second": 3.0,
                },
            )
            assert prog_resp.status_code == 201
            prog = prog_resp.json()
            program_id = prog["id"]
            created_program_ids.append(uuid.UUID(program_id))
            assert prog["authorization_status"] == "draft"

            # 2. Add include wildcard + exclude domain rules
            inc = await client.post(
                f"/api/v1/programs/{program_id}/scope-rules",
                headers=analyst_headers,
                json={
                    "rule_type": "include",
                    "asset_type": "wildcard",
                    "raw_pattern": "*.lab-target.test",
                    "allowed_modes": ["passive_recon", "active_safe_check"],
                },
            )
            assert inc.status_code == 201
            assert inc.json()["normalized_pattern"] == "*.lab-target.test"

            exc = await client.post(
                f"/api/v1/programs/{program_id}/scope-rules",
                headers=analyst_headers,
                json={
                    "rule_type": "exclude",
                    "asset_type": "domain",
                    "raw_pattern": "billing.lab-target.test",
                },
            )
            assert exc.status_code == 201

            # 3. Draft program fails closed during dry-run validation
            draft_check = await client.post(
                f"/api/v1/programs/{program_id}/scope/validate",
                headers=analyst_headers,
                json={"target": "https://portal.lab-target.test/app"},
            )
            assert draft_check.status_code == 200
            assert draft_check.json()["allowed"] is False
            assert draft_check.json()["reason_code"] == "program_not_authorized"

            # 4. Analyst cannot self-verify authorization (403); Admin verifies it (200)
            analyst_verify = await client.patch(
                f"/api/v1/programs/{program_id}/authorization",
                headers=analyst_headers,
                json={"authorization_status": "verified", "reason": "Self-approving attempt"},
            )
            assert analyst_verify.status_code == 403

            admin_verify = await client.patch(
                f"/api/v1/programs/{program_id}/authorization",
                headers=admin_headers,
                json={"authorization_status": "verified", "reason": "Verified lab authorization ref"},
            )
            assert admin_verify.status_code == 200
            assert admin_verify.json()["authorization_status"] == "verified"

            # 5. WF-00 Target Intake: authorized target succeeds
            ok_target = await client.post(
                f"/api/v1/programs/{program_id}/targets",
                headers=analyst_headers,
                json={"raw_input": "https://portal.lab-target.test/login"},
            )
            assert ok_target.status_code == 201
            assert ok_target.json()["status"] == "authorized"
            assert ok_target.json()["validation_summary"]["allowed"] is True

            # 6. WF-00 Target Intake: excluded domain stored as rejected
            exc_target = await client.post(
                f"/api/v1/programs/{program_id}/targets",
                headers=analyst_headers,
                json={"raw_input": "https://billing.lab-target.test/pay"},
            )
            assert exc_target.status_code == 201
            assert exc_target.json()["status"] == "rejected"
            assert exc_target.json()["validation_summary"]["reason_code"] == "excluded_by_scope_rule"

            # 7. WF-00 Target Intake: internal RFC1918 DNS target blocked by SSRF guard
            ssrf_target = await client.post(
                f"/api/v1/programs/{program_id}/targets",
                headers=analyst_headers,
                json={"raw_input": "https://internal.lab-target.test/"},
            )
            assert ssrf_target.status_code == 201
            assert ssrf_target.json()["status"] == "rejected"
            assert ssrf_target.json()["validation_summary"]["reason_code"].startswith("ssrf_")

            # 8. Dry-run redirect validation blocks out-of-scope redirect hop
            redir = await client.post(
                f"/api/v1/programs/{program_id}/scope/validate",
                headers=analyst_headers,
                json={
                    "target": "https://portal.lab-target.test/login",
                    "redirect_location": "https://outside.other.test/oauth",
                },
            )
            assert redir.status_code == 200
            assert redir.json()["allowed"] is False
            assert "not_in_scope" in redir.json()["reason_code"]

            # 9. Program detail returns nested scope_rules and targets cleanly
            detail = await client.get(f"/api/v1/programs/{program_id}", headers=analyst_headers)
            assert detail.status_code == 200
            assert len(detail.json()["scope_rules"]) == 2
            assert len(detail.json()["targets"]) == 3
    finally:
        _cleanup([admin_id, analyst_id], created_program_ids)
