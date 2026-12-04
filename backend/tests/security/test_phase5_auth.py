from __future__ import annotations

import uuid

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete

from app.core.config import settings
from app.core.rate_limit import clear_failed_logins
from app.core.security import hash_password, verify_password
from app.db.models import AuditLog, User
from app.db.session import SyncSessionLocal, async_engine
from app.main import create_app

STRONG_PASSWORD = "BlackBounty!2026Strong"


@pytest.fixture(autouse=True)
async def _dispose_async_engine_per_test():
    yield
    await async_engine.dispose()


@pytest.fixture
def auth_app():
    return create_app()


def _seed_user(role: str, is_active: bool = True) -> tuple[uuid.UUID, str, str]:
    suffix = uuid.uuid4().hex[:10]
    username = f"test_{role}_{suffix}"
    email = f"{username}@example.local"
    db = SyncSessionLocal()
    try:
        user = User(
            email=email,
            username=username,
            password_hash=hash_password(STRONG_PASSWORD),
            role=role,
            is_active=is_active,
        )
        db.add(user)
        db.commit()
        return user.id, username, email
    finally:
        db.close()


def _cleanup_users(user_ids: list[uuid.UUID], identifiers: list[str] | None = None) -> None:
    db = SyncSessionLocal()
    try:
        if user_ids:
            db.execute(delete(AuditLog).where(AuditLog.user_id.in_(user_ids)))
            db.execute(delete(User).where(User.id.in_(user_ids)))
        if identifiers:
            for ident in identifiers:
                db.execute(
                    delete(AuditLog).where(AuditLog.details["identifier"].astext == ident.lower())
                )
        db.commit()
    finally:
        db.close()


def test_argon2id_password_hashing_and_verification() -> None:
    hashed = hash_password(STRONG_PASSWORD)
    assert hashed.startswith("$argon2id$")
    assert verify_password(STRONG_PASSWORD, hashed) is True
    assert verify_password("WrongPassword123", hashed) is False


async def test_login_me_refresh_rotation_and_logout_revocation(auth_app) -> None:
    user_id, username, _email = _seed_user("analyst")
    try:
        transport = ASGITransport(app=auth_app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            # 1. Login succeeds and returns access + refresh tokens
            login_resp = await client.post(
                "/api/v1/auth/login",
                json={"identifier": username, "password": STRONG_PASSWORD},
            )
            assert login_resp.status_code == 200
            tokens = login_resp.json()
            assert tokens["token_type"] == "bearer"
            assert tokens["user"]["username"] == username
            assert "password_hash" not in tokens["user"]

            # 2. Access token unlocks /auth/me
            me_resp = await client.get(
                "/api/v1/auth/me",
                headers={"Authorization": f"Bearer {tokens['access_token']}"},
            )
            assert me_resp.status_code == 200
            assert me_resp.json()["role"] == "analyst"

            # 3. Refresh token rotates cleanly
            refresh_resp = await client.post(
                "/api/v1/auth/refresh",
                json={"refresh_token": tokens["refresh_token"]},
            )
            assert refresh_resp.status_code == 200
            new_tokens = refresh_resp.json()
            assert new_tokens["refresh_token"] != tokens["refresh_token"]

            # 4. Replaying the already-used refresh token is rejected (401)
            replay_resp = await client.post(
                "/api/v1/auth/refresh",
                json={"refresh_token": tokens["refresh_token"]},
            )
            assert replay_resp.status_code == 401
            assert replay_resp.json()["error"]["code"] == "refresh_token_revoked"

            # 5. Logout revokes active access token immediately
            logout_resp = await client.post(
                "/api/v1/auth/logout",
                headers={"Authorization": f"Bearer {new_tokens['access_token']}"},
                json={"refresh_token": new_tokens["refresh_token"]},
            )
            assert logout_resp.status_code == 200

            revoked_me = await client.get(
                "/api/v1/auth/me",
                headers={"Authorization": f"Bearer {new_tokens['access_token']}"},
            )
            assert revoked_me.status_code == 401
            assert revoked_me.json()["error"]["code"] == "token_revoked"
    finally:
        _cleanup_users([user_id])


async def test_rbac_admin_vs_analyst_and_viewer_and_audit_trail(auth_app) -> None:
    admin_id, admin_user, _ = _seed_user("admin")
    analyst_id, analyst_user, _ = _seed_user("analyst")
    created_ids: list[uuid.UUID] = [admin_id, analyst_id]

    try:
        transport = ASGITransport(app=auth_app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            # Unauthenticated request to protected route fails closed with 401
            unauth = await client.get("/api/v1/users")
            assert unauth.status_code == 401

            # Login as analyst
            analyst_login = await client.post(
                "/api/v1/auth/login",
                json={"identifier": analyst_user, "password": STRONG_PASSWORD},
            )
            analyst_token = analyst_login.json()["access_token"]

            # Analyst cannot list users or inspect audit logs (403)
            for admin_path in ("/api/v1/users", "/api/v1/audit-logs"):
                denied = await client.get(
                    admin_path,
                    headers={"Authorization": f"Bearer {analyst_token}"},
                )
                assert denied.status_code == 403
                assert denied.json()["error"]["code"] == "forbidden"

            # Login as admin
            admin_login = await client.post(
                "/api/v1/auth/login",
                json={"identifier": admin_user, "password": STRONG_PASSWORD},
            )
            admin_token = admin_login.json()["access_token"]

            # Admin creates a viewer account
            new_viewer_name = f"test_viewer_{uuid.uuid4().hex[:8]}"
            create_resp = await client.post(
                "/api/v1/users",
                headers={"Authorization": f"Bearer {admin_token}"},
                json={
                    "email": f"{new_viewer_name}@example.local",
                    "username": new_viewer_name,
                    "password": STRONG_PASSWORD,
                    "role": "viewer",
                },
            )
            assert create_resp.status_code == 201
            created_viewer = create_resp.json()
            created_ids.append(uuid.UUID(created_viewer["id"]))

            # Admin cannot deactivate themselves
            self_disable = await client.patch(
                f"/api/v1/users/{admin_id}/status",
                headers={"Authorization": f"Bearer {admin_token}"},
                json={"is_active": False},
            )
            assert self_disable.status_code == 400
            assert self_disable.json()["error"]["code"] == "self_deactivation_denied"

            # Admin deactivates viewer -> viewer login now denied
            disable_viewer = await client.patch(
                f"/api/v1/users/{created_viewer['id']}/status",
                headers={"Authorization": f"Bearer {admin_token}"},
                json={"is_active": False},
            )
            assert disable_viewer.status_code == 200
            assert disable_viewer.json()["is_active"] is False

            viewer_login = await client.post(
                "/api/v1/auth/login",
                json={"identifier": new_viewer_name, "password": STRONG_PASSWORD},
            )
            assert viewer_login.status_code == 403

            # Admin inspects audit logs and verifies creation event was recorded without passwords
            logs_resp = await client.get(
                "/api/v1/audit-logs",
                params={"action": "user.created", "limit": 20},
                headers={"Authorization": f"Bearer {admin_token}"},
            )
            assert logs_resp.status_code == 200
            assert STRONG_PASSWORD not in logs_resp.text
            assert any(
                row["resource_id"] == created_viewer["id"] for row in logs_resp.json()
            )
    finally:
        _cleanup_users(created_ids)


async def test_bootstrap_fails_closed_when_users_already_exist(auth_app) -> None:
    user_id, _username, _email = _seed_user("admin")
    try:
        transport = ASGITransport(app=auth_app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            resp = await client.post(
                "/api/v1/auth/bootstrap",
                json={
                    "email": "attacker@example.local",
                    "username": "attacker_admin",
                    "password": STRONG_PASSWORD,
                },
            )
        assert resp.status_code == 403
        assert resp.json()["error"]["code"] == "bootstrap_disabled"
    finally:
        _cleanup_users([user_id])


async def test_weak_password_rejected_without_leaking_plaintext(auth_app) -> None:
    admin_id, admin_user, _ = _seed_user("admin")
    try:
        transport = ASGITransport(app=auth_app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            login_resp = await client.post(
                "/api/v1/auth/login",
                json={"identifier": admin_user, "password": STRONG_PASSWORD},
            )
            admin_token = login_resp.json()["access_token"]

            weak_secret = "short1A"
            resp = await client.post(
                "/api/v1/users",
                headers={"Authorization": f"Bearer {admin_token}"},
                json={
                    "email": f"weak_{uuid.uuid4().hex[:6]}@example.local",
                    "username": f"weak_{uuid.uuid4().hex[:6]}",
                    "password": weak_secret,
                    "role": "analyst",
                },
            )
        assert resp.status_code == 422
        assert resp.json()["error"]["code"] == "validation_error"
        assert weak_secret not in resp.text
    finally:
        _cleanup_users([admin_id])


async def test_login_rate_limiting_blocks_brute_force(auth_app) -> None:
    ghost_user = f"bruteforce_{uuid.uuid4().hex[:10]}"
    try:
        transport = ASGITransport(app=auth_app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            for _ in range(settings.auth_login_max_attempts):
                resp = await client.post(
                    "/api/v1/auth/login",
                    json={"identifier": ghost_user, "password": "WrongPassword123!"},
                )
                assert resp.status_code == 401

            blocked = await client.post(
                "/api/v1/auth/login",
                json={"identifier": ghost_user, "password": "WrongPassword123!"},
            )
            assert blocked.status_code == 429
            assert blocked.json()["error"]["code"] == "rate_limit_exceeded"
    finally:
        await clear_failed_logins("127.0.0.1", ghost_user)
        _cleanup_users([], identifiers=[ghost_user])
