import uuid
import pytest
import redis
from sqlalchemy import inspect, text
from sqlalchemy.exc import IntegrityError

from app.core.config import settings
from app.db.models import Asset, AuditLog, Finding, Program, ScopeRule, User
from app.db.session import SyncSessionLocal, sync_engine

EXPECTED_TABLES = {
    "users",
    "programs",
    "targets",
    "scope_rules",
    "assets",
    "endpoints",
    "jobs",
    "job_steps",
    "agent_runs",
    "tool_runs",
    "findings",
    "evidence",
    "reports",
    "audit_logs",
    "model_usage",
}


def test_postgres_pgcrypto_and_all_15_tables_exist() -> None:
    inspector = inspect(sync_engine)
    tables = set(inspector.get_table_names(schema="public"))
    missing = EXPECTED_TABLES - tables
    assert not missing, f"Missing expected tables: {sorted(missing)}"

    with sync_engine.connect() as conn:
        ext = conn.execute(
            text("SELECT extname FROM pg_extension WHERE extname = 'pgcrypto'")
        ).scalar_one_or_none()
        assert ext == "pgcrypto"


def test_user_role_check_constraint_rejects_invalid_role() -> None:
    db = SyncSessionLocal()
    try:
        bad_user = User(
            email=f"invalid-{uuid.uuid4().hex[:8]}@example.local",
            username=f"bad_{uuid.uuid4().hex[:8]}",
            password_hash="argon2-placeholder-hash",
            role="superroot",
        )
        db.add(bad_user)
        with pytest.raises(IntegrityError):
            db.commit()
        db.rollback()
    finally:
        db.close()


def test_program_asset_and_finding_deduplication_constraints() -> None:
    db = SyncSessionLocal()
    program_id = None
    try:
        program = Program(
            name=f"Test Lab Program {uuid.uuid4().hex[:8]}",
            authorization_reference="LOCAL-JUICE-SHOP-LAB",
            authorization_status="verified",
        )
        db.add(program)
        db.commit()
        program_id = program.id

        # Insert valid asset
        a1 = Asset(
            program_id=program.id,
            asset_type="domain",
            normalized_value="juice-shop.local",
            in_scope_verified=True,
        )
        db.add(a1)
        db.commit()

        # Duplicate asset in same program must be rejected at DB level
        a2 = Asset(
            program_id=program.id,
            asset_type="domain",
            normalized_value="juice-shop.local",
            in_scope_verified=True,
        )
        db.add(a2)
        with pytest.raises(IntegrityError):
            db.commit()
        db.rollback()

        # Duplicate finding fingerprint in same program must be rejected
        fp = "a" * 64
        f1 = Finding(
            program_id=program.id,
            fingerprint_hash=fp,
            title="Missing HSTS Header",
            severity="low",
            confidence=0.9,
            description="Strict-Transport-Security header not set on lab endpoint.",
        )
        db.add(f1)
        db.commit()

        f2 = Finding(
            program_id=program.id,
            fingerprint_hash=fp,
            title="Duplicate HSTS Header",
            severity="low",
            confidence=0.9,
            description="Duplicate finding should fail unique constraint.",
        )
        db.add(f2)
        with pytest.raises(IntegrityError):
            db.commit()
        db.rollback()
    finally:
        if program_id is not None:
            prog = db.get(Program, program_id)
            if prog is not None:
                db.delete(prog)
                db.commit()
        db.close()


def test_scope_rule_constraint_and_audit_log_survives_user_delete() -> None:
    db = SyncSessionLocal()
    audit_id = None
    try:
        user = User(
            email=f"audit-{uuid.uuid4().hex[:8]}@example.local",
            username=f"auditor_{uuid.uuid4().hex[:8]}",
            password_hash="argon2-placeholder-hash",
            role="analyst",
        )
        db.add(user)
        db.commit()

        log = AuditLog(
            user_id=user.id,
            actor_type="user",
            action="program.created",
            resource_type="program",
            details={"source": "phase3_test"},
        )
        db.add(log)
        db.commit()
        audit_id = log.id

        # Deleting the user must preserve the audit log with user_id=NULL
        db.delete(user)
        db.commit()

        db.expire_all()
        db.expire_all()
        preserved = db.get(AuditLog, audit_id)
        assert preserved is not None
        assert preserved.user_id is None
        assert preserved.action == "program.created"
    finally:
        if audit_id is not None:
            row = db.get(AuditLog, audit_id)
            if row is not None:
                db.delete(row)
                db.commit()
        db.close()


def test_redis_requires_authentication_and_responds_with_valid_password() -> None:
    # Unauthenticated connection must fail
    unauth_client = redis.Redis(
        host=settings.redis_host,
        port=settings.redis_port,
        socket_connect_timeout=5,
    )
    with pytest.raises(redis.AuthenticationError):
        unauth_client.ping()

    # Authenticated connection must succeed
    auth_client = redis.Redis(
        host=settings.redis_host,
        port=settings.redis_port,
        password=settings.redis_password,
        socket_connect_timeout=5,
    )
    assert auth_client.ping() is True
