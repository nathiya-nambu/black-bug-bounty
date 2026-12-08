from __future__ import annotations

import uuid
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete

from app.core.security import hash_password
from app.db.models import AuditLog, Program, User
from app.db.session import SyncSessionLocal, async_engine
from app.main import create_app

TEST_PASSWORD = "SarifIngest!2026Strong"


@pytest.fixture(autouse=True)
async def _dispose_async_engine_per_test():
    yield
    await async_engine.dispose()


async def test_sarif_ingest_rejects_wrong_version_and_malformed_shapes() -> None:
    suffix = uuid.uuid4().hex[:10]
    db = SyncSessionLocal()
    try:
        analyst = User(
            email=f"sarif_bad_{suffix}@example.test",
            username=f"sarif_bad_{suffix}",
            password_hash=hash_password(TEST_PASSWORD),
            role="analyst",
            is_active=True,
        )
        db.add(analyst)
        db.flush()
        program = Program(
            name=f"SARIF malformed test {suffix}",
            platform="local_lab",
            authorization_reference="LAB-SARIF-NEG",
            authorization_status="verified",
            created_by=analyst.id,
        )
        db.add(program)
        db.commit()
        user_id, username, program_id = analyst.id, analyst.username, program.id
    finally:
        db.close()

    try:
        app = create_app()
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            token = (await client.post("/api/v1/auth/login", json={"identifier": username, "password": TEST_PASSWORD})).json()["access_token"]
            headers = {"Authorization": f"Bearer {token}"}
            invalid_docs = [
                {"version": "2.0.0", "runs": []},
                {"version": "2.1.0", "runs": [{"tool": {"driver": "bad"}, "results": []}]},
                {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "scanner"}}, "results": "not-array"}]},
            ]
            for doc in invalid_docs:
                response = await client.post(
                    f"/api/v1/programs/{program_id}/sarif/ingest",
                    headers=headers,
                    json={"sarif_payload": doc, "source_label": "malformed_test"},
                )
                assert response.status_code == 422
                assert response.json()["error"]["code"] == "invalid_sarif_payload"

            # Count cap and malformed nested location are validation errors,
            # not server-side exceptions.
            too_many = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "scanner"}}, "results": [{}] * 5001}]}
            response = await client.post(
                f"/api/v1/programs/{program_id}/sarif/ingest",
                headers=headers,
                json={"sarif_payload": too_many, "source_label": "malformed_test"},
            )
            assert response.status_code == 422
    finally:
        db = SyncSessionLocal()
        try:
            db.execute(delete(Program).where(Program.id == program_id))
            db.execute(delete(AuditLog).where(AuditLog.user_id == user_id))
            db.execute(delete(User).where(User.id == user_id))
            db.commit()
        finally:
            db.close()


async def test_allowlist_endpoint_and_sarif_ingest_deduplication() -> None:
    suffix = uuid.uuid4().hex[:10]
    db = SyncSessionLocal()
    try:
        analyst = User(
            email=f"p9_analyst_{suffix}@example.test",
            username=f"p9_analyst_{suffix}",
            password_hash=hash_password(TEST_PASSWORD),
            role="analyst",
            is_active=True,
        )
        db.add(analyst)
        db.flush()

        program = Program(
            name=f"P9 SARIF Lab {suffix}",
            platform="local_lab",
            authorization_reference="LAB-P9-001",
            authorization_status="verified",
            created_by=analyst.id,
        )
        db.add(program)
        db.commit()
        user_id, username, program_id = analyst.id, analyst.username, program.id
    finally:
        db.close()

    artifact_to_clean: Path | None = None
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

            # 1. List allowlisted tools
            tools_resp = await client.get("/api/v1/tools/allowlist", headers=headers)
            assert tools_resp.status_code == 200
            tool_names = {t["name"] for t in tools_resp.json()}
            assert {"semgrep", "gitleaks", "httpx_probe"}.issubset(tool_names)

            # 2. First SARIF ingestion creates 1 finding + SHA-256 artifact
            sarif_doc = {
                "version": "2.1.0",
                "runs": [
                    {
                        "tool": {"driver": {"name": "Semgrep OSS", "rules": []}},
                        "results": [
                            {
                                "ruleId": "python.security.xss",
                                "level": "warning",
                                "message": {"text": "Unescaped template output."},
                                "locations": [
                                    {
                                        "physicalLocation": {
                                            "artifactLocation": {"uri": "app/views.py"},
                                            "region": {"startLine": 19},
                                        }
                                    }
                                ],
                            }
                        ],
                    }
                ],
            }
            first = await client.post(
                f"/api/v1/programs/{program_id}/sarif/ingest",
                headers=headers,
                json={"sarif_payload": sarif_doc, "source_label": "ci_semgrep_run"},
            )
            assert first.status_code == 201
            body1 = first.json()
            assert body1["findings_created"] == 1
            assert body1["findings_deduplicated"] == 0
            artifact_to_clean = Path(body1["artifact_path"])
            assert artifact_to_clean.exists()

            # 3. Re-ingesting the same SARIF deduplicates cleanly (0 created, 1 deduplicated)
            second = await client.post(
                f"/api/v1/programs/{program_id}/sarif/ingest",
                headers=headers,
                json={"sarif_payload": sarif_doc, "source_label": "ci_semgrep_run_repeat"},
            )
            assert second.status_code == 201
            assert second.json()["findings_created"] == 0
            assert second.json()["findings_deduplicated"] == 1

            # 4. List findings returns the single normalized finding
            listed = await client.get(f"/api/v1/programs/{program_id}/findings", headers=headers)
            assert listed.status_code == 200
            assert len(listed.json()) == 1
            assert listed.json()[0]["severity"] == "medium"
    finally:
        if artifact_to_clean and artifact_to_clean.exists():
            artifact_to_clean.unlink()
            try:
                artifact_to_clean.parent.rmdir()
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
