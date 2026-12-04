from __future__ import annotations

import pytest
from httpx import ASGITransport, AsyncClient

from app.core.exceptions import AppError
from app.db.session import async_engine
from app.main import create_app


@pytest.fixture(autouse=True)
async def _dispose_async_engine_per_test():
    """Ensure pooled asyncpg connections never cross pytest function event loops."""
    yield
    await async_engine.dispose()


@pytest.fixture
def test_app():
    app = create_app()

    @app.get("/_test/domain-error")
    async def _domain_error():
        raise AppError(
            message="Target is outside authorized scope.",
            code="scope_denied",
            status_code=403,
        )

    @app.get("/_test/unhandled-crash")
    async def _unhandled_crash():
        raise RuntimeError("SENSITIVE_INTERNAL_DB_SECRET_LEAK_TEST")

    return app


async def test_liveness_and_security_headers(test_app) -> None:
    transport = ASGITransport(app=test_app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.get("/health")

    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["service"] == "black-bug-bounty-ai"
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert resp.headers["Referrer-Policy"] == "no-referrer"
    assert resp.headers["Cache-Control"] == "no-store"
    assert len(resp.headers["X-Request-ID"]) >= 8


async def test_readiness_checks_live_postgres_and_redis(test_app) -> None:
    transport = ASGITransport(app=test_app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.get("/health/ready")

    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ready"
    assert body["dependencies"]["postgres"]["status"] == "ok"
    assert body["dependencies"]["redis"]["status"] == "ok"


async def test_system_info_reports_fail_closed_defaults(test_app) -> None:
    transport = ASGITransport(app=test_app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.get("/api/v1/system/info")

    assert resp.status_code == 200
    body = resp.json()
    assert body["scope_defaults"]["allow_private_ips"] is False
    assert body["scope_defaults"]["require_human_approval_active"] is True
    assert "phase-4-fastapi-core" in body["implemented_phases"]


async def test_request_id_accepts_safe_value_and_rejects_log_injection(test_app) -> None:
    transport = ASGITransport(app=test_app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        valid = await client.get("/health", headers={"X-Request-ID": "trace-abc-12345"})
        injected = await client.get(
            "/health", headers={"X-Request-ID": "evil\r\nFAKE_LOG=true"}
        )

    assert valid.headers["X-Request-ID"] == "trace-abc-12345"
    assert injected.headers["X-Request-ID"] != "evil\r\nFAKE_LOG=true"
    assert "\n" not in injected.headers["X-Request-ID"]


async def test_structured_error_envelopes_and_no_stack_trace_leak(test_app) -> None:
    transport = ASGITransport(app=test_app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        not_found = await client.get("/api/v1/does-not-exist")
        domain_err = await client.get("/_test/domain-error")
        crash = await client.get("/_test/unhandled-crash")

    assert not_found.status_code == 404
    assert not_found.json()["error"]["code"] == "http_404"
    assert not_found.json()["error"]["request_id"]

    assert domain_err.status_code == 403
    assert domain_err.json()["error"]["code"] == "scope_denied"
    assert domain_err.json()["error"]["message"] == "Target is outside authorized scope."

    assert crash.status_code == 500
    assert crash.json()["error"]["code"] == "internal_server_error"
    assert "SENSITIVE_INTERNAL_DB_SECRET_LEAK_TEST" not in crash.text
    assert crash.headers["X-Content-Type-Options"] == "nosniff"


async def test_cors_allows_configured_frontend_and_blocks_unknown_origin(test_app) -> None:
    transport = ASGITransport(app=test_app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        allowed = await client.options(
            "/health",
            headers={
                "Origin": "http://localhost:5173",
                "Access-Control-Request-Method": "GET",
            },
        )
        blocked = await client.options(
            "/health",
            headers={
                "Origin": "https://evil.example.com",
                "Access-Control-Request-Method": "GET",
            },
        )

    assert allowed.headers.get("access-control-allow-origin") == "http://localhost:5173"
    assert "access-control-allow-origin" not in blocked.headers
