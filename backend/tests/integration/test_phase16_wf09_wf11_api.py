from __future__ import annotations

import json
import uuid

import httpx
import pytest
from cryptography.fernet import Fernet
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete, select

from app.agents import idor_diff, surface_discovery
from app.api import jobs as jobs_api
from app.core import wf11_credentials
from app.core.security import hash_password
from app.db.models import AuditLog, Evidence, Finding, Job, Program, ScopeRule, Target, User
from app.db.session import SyncSessionLocal, async_engine
from app.main import create_app
from app.orchestrator import workflows
from app.orchestrator.tasks import run_job_orchestration
from app.scope_engine.service import build_scope_guardian_for_program as _real_build_guardian

TEST_PASSWORD = "SurfaceIdor!2026Strong"
TOKEN_USER_A = "Bearer USER_A_SECRET_JWT_9911"
TOKEN_USER_B = "Bearer USER_B_SECRET_JWT_8822"


@pytest.fixture(autouse=True)
async def _dispose_async_engine_per_test():
    yield
    await async_engine.dispose()


async def test_wf09_surface_discovery_har_bridge_and_wf11_idor_diff_pipeline(monkeypatch) -> None:
    monkeypatch.setattr(wf11_credentials.settings, "wf11_credential_encryption_key", Fernet.generate_key().decode())
    monkeypatch.setattr(jobs_api, "dispatch_job_execution", lambda _jid: "mock-p16-task")

    # Deterministic public IP DNS resolver so real ScopeGuardian SSRF checks execute deterministically
    def _guardian_with_public_dns(program, resolver=None, **_kwargs):
        return _real_build_guardian(program, resolver=lambda _host, _timeout=None: ["93.184.216.34"])

    monkeypatch.setattr(workflows, "build_scope_guardian_for_program", _guardian_with_public_dns)
    monkeypatch.setattr(surface_discovery, "build_scope_guardian_for_program", _guardian_with_public_dns)
    monkeypatch.setattr(idor_diff, "build_scope_guardian_for_program", _guardian_with_public_dns)

    def _mock_target_handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        auth = request.headers.get("authorization", "")

        if path == "/":
            return httpx.Response(
                200,
                headers={"content-type": "text/html", "server": "cloudflare", "cf-ray": "12345-MAA"},
                text='<html><body><script src="/main.js"></script><a href="/about">About</a></body></html>',
            )
        if path == "/main.js":
            return httpx.Response(
                200,
                headers={"content-type": "application/javascript"},
                text="const u = '/rest/basket/7'; fetch('/api/Products');",
            )
        if path == "/openapi.json":
            return httpx.Response(
                200,
                headers={"content-type": "application/json"},
                json={
                    "openapi": "3.0.0",
                    "paths": {
                        "/api/v1/profile": {"get": {"security": [{"bearer": []}]}},
                    },
                },
            )
        if path == "/rest/basket/7":
            if auth in (TOKEN_USER_A, TOKEN_USER_B):
                return httpx.Response(
                    200,
                    headers={"content-type": "application/json"},
                    json={"id": 7, "email": "alice@p16.test", "items": ["juice"]},
                )
            return httpx.Response(401, headers={"content-type": "application/json"}, json={"error": "Unauthorized"})
        if path == "/api/Products":
            return httpx.Response(
                200,
                headers={"content-type": "application/json"},
                json={"products": [{"name": "Apple Juice", "price": 2.99}]},
            )
        return httpx.Response(404, text="not found")

    mock_transport = httpx.MockTransport(_mock_target_handler)

    class _MockHttpClient(httpx.Client):
        def __init__(self, *args, **kwargs):
            kwargs["transport"] = mock_transport
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(surface_discovery.httpx, "Client", _MockHttpClient)
    monkeypatch.setattr(idor_diff.httpx, "Client", _MockHttpClient)

    suffix = uuid.uuid4().hex[:10]
    domain = f"shop-{suffix}.example.test"

    db = SyncSessionLocal()
    try:
        analyst = User(
            email=f"p16_analyst_{suffix}@example.test",
            username=f"p16_analyst_{suffix}",
            password_hash=hash_password(TEST_PASSWORD),
            role="analyst",
            is_active=True,
        )
        admin = User(
            email=f"p16_admin_{suffix}@example.test",
            username=f"p16_admin_{suffix}",
            password_hash=hash_password(TEST_PASSWORD),
            role="admin",
            is_active=True,
        )
        db.add_all([analyst, admin])
        db.flush()

        program = Program(
            name=f"P16 Surface & IDOR Lab {suffix}",
            platform="local_lab",
            authorization_reference="LAB-P16-001",
            authorization_status="verified",
            max_requests_per_second=5,
            created_by=admin.id,
        )
        db.add(program)
        db.flush()

        rule = ScopeRule(
            program_id=program.id,
            rule_type="include",
            asset_type="domain",
            raw_pattern=domain,
            normalized_pattern=domain,
            allowed_modes=["passive_recon", "active_safe_check"],
            is_active=True,
        )
        target = Target(
            program_id=program.id,
            raw_input=f"https://{domain}/",
            normalized_root=f"https://{domain}",
            target_type="web_domain",
            status="authorized",
        )
        db.add_all([rule, target])
        db.commit()
        analyst_id, analyst_un = analyst.id, analyst.username
        admin_id, admin_un = admin.id, admin.username
        program_id, target_id = program.id, target.id
    finally:
        db.close()

    try:
        app = create_app()
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            analyst_tok = (
                await client.post("/api/v1/auth/login", json={"identifier": analyst_un, "password": TEST_PASSWORD})
            ).json()["access_token"]
            admin_tok = (
                await client.post("/api/v1/auth/login", json={"identifier": admin_un, "password": TEST_PASSWORD})
            ).json()["access_token"]
            analyst_hdr = {"Authorization": f"Bearer {analyst_tok}"}
            admin_hdr = {"Authorization": f"Bearer {admin_tok}"}

            # 1. Queue WF-09 -> awaits admin approval -> approve -> execute
            wf09_resp = await client.post(
                "/api/v1/jobs",
                headers=analyst_hdr,
                json={"program_id": str(program_id), "target_id": str(target_id), "workflow_code": "WF-09"},
            )
            assert wf09_resp.status_code == 201
            assert wf09_resp.json()["status"] == "awaiting_approval"
            wf09_id = wf09_resp.json()["id"]

            appr09 = await client.post(
                f"/api/v1/jobs/{wf09_id}/approve",
                headers=admin_hdr,
                json={"approved": True, "reason": "Authorized surface discovery in lab"},
            )
            assert appr09.status_code == 200
            out09 = run_job_orchestration(wf09_id)
            assert out09["status"] == "completed", out09

            # Verify discovered endpoints and Cloudflare WAF via GET /surface
            surf_resp = await client.get(f"/api/v1/programs/{program_id}/surface", headers=analyst_hdr)
            assert surf_resp.status_code == 200
            surf_data = surf_resp.json()
            assert "Cloudflare" in surf_data["waf_vendors"]
            ep_paths = {e["normalized_path"] for e in surf_data["endpoints"]}
            assert "/rest/basket/{id}" in ep_paths
            assert "/api/v1/profile" in ep_paths

            # 2. Ingest HAR traffic (1 in-scope endpoint + 1 out-of-scope skipped)
            har_payload = json.dumps(
                {
                    "log": {
                        "entries": [
                            {
                                "request": {
                                    "method": "POST",
                                    "url": f"https://{domain}/api/v1/orders/55",
                                    "headers": [{"name": "Authorization", "value": TOKEN_USER_A}],
                                }
                            },
                            {
                                "request": {
                                    "method": "GET",
                                    "url": "https://out-of-scope.evil.test/secret",
                                    "headers": [],
                                }
                            },
                        ]
                    }
                }
            )
            har_resp = await client.post(
                f"/api/v1/programs/{program_id}/traffic/ingest",
                headers=analyst_hdr,
                json={"raw_har_json": har_payload},
            )
            assert har_resp.status_code == 201
            assert har_resp.json()["endpoints_created"] == 1
            assert har_resp.json()["out_of_scope_skipped"] == 1

            # 3. Queue WF-11 2-Account IDOR Diff -> admin approves -> executes & scrubs credentials
            wf11_resp = await client.post(
                "/api/v1/jobs",
                headers=analyst_hdr,
                json={
                    "program_id": str(program_id),
                    "target_id": str(target_id),
                    "workflow_code": "WF-11",
                    "config": {
                        "candidate_urls": [
                            f"https://{domain}/rest/basket/7",
                            f"https://{domain}/api/Products",
                            "https://evil-out-of-scope.test/admin",
                        ],
                        "user_a_headers": {"Authorization": TOKEN_USER_A},
                        "user_b_headers": {"Authorization": TOKEN_USER_B},
                        "include_unauth": True,
                    },
                },
            )
            assert wf11_resp.status_code == 201
            assert wf11_resp.json()["status"] == "awaiting_approval"
            wf11_id = wf11_resp.json()["id"]

            # Secrets must be encrypted in PostgreSQL and redacted from API output before approval.
            assert wf11_resp.json()["config"]["user_a_headers"]["Authorization"] == "[REDACTED]"
            assert wf11_resp.json()["config"]["user_b_headers"]["Authorization"] == "[REDACTED]"
            db_pre = SyncSessionLocal()
            try:
                stored_pre = db_pre.get(Job, uuid.UUID(wf11_id))
                assert stored_pre is not None
                stored_json = json.dumps(stored_pre.config)
                assert TOKEN_USER_A not in stored_json and TOKEN_USER_B not in stored_json
                assert stored_pre.config["user_a_headers"]["Authorization"].startswith("fernet:v1:")
                assert stored_pre.config["user_b_headers"]["Authorization"].startswith("fernet:v1:")
            finally:
                db_pre.close()

            appr11 = await client.post(
                f"/api/v1/jobs/{wf11_id}/approve",
                headers=admin_hdr,
                json={"approved": True, "reason": "Authorized 2-account IDOR diff test"},
            )
            assert appr11.status_code == 200
            out11 = run_job_orchestration(wf11_id)
            assert out11["status"] == "completed"

        # Verify Finding, Evidence, and Credential Scrubbing in PostgreSQL
        db_v = SyncSessionLocal()
        try:
            job_row = db_v.get(Job, uuid.UUID(wf11_id))
            assert job_row is not None
            assert job_row.config.get("credentials_scrubbed") is True
            assert TOKEN_USER_A not in json.dumps(job_row.config)
            assert TOKEN_USER_B not in json.dumps(job_row.config)

            findings = list(
                db_v.execute(select(Finding).where(Finding.program_id == program_id)).scalars().all()
            )
            assert len(findings) == 1  # /rest/basket/7 flagged; /api/Products NOT flagged as FP
            assert findings[0].status == "hypothesis"
            assert findings[0].severity == "high"
            assert findings[0].owasp_category == "A01:2025-Broken Access Control"
            assert TOKEN_USER_A not in findings[0].description
            assert TOKEN_USER_B not in findings[0].description

            ev = db_v.execute(select(Evidence).where(Evidence.finding_id == findings[0].id)).scalar_one()
            assert ev.artifact_type == "http_exchange"
            assert ev.redaction_applied is True
        finally:
            db_v.close()
    finally:
        db_c = SyncSessionLocal()
        try:
            db_c.execute(delete(Program).where(Program.id == program_id))
            db_c.execute(delete(AuditLog).where(AuditLog.user_id.in_([analyst_id, admin_id])))
            db_c.execute(delete(User).where(User.id.in_([analyst_id, admin_id])))
            db_c.commit()
        finally:
            db_c.close()
