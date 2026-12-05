from __future__ import annotations

import shutil
import uuid
from pathlib import Path

import pytest
from sqlalchemy import delete, select

from app.agents.static_scan import (
    DEFAULT_REPOS_ROOT,
    WorkspacePathError,
    resolve_repo_path,
    run_static_repo_scan,
)
from app.core.security import hash_password
from app.db.models import Evidence, Finding, Program, User
from app.db.session import SyncSessionLocal


def test_workspace_resolver_blocks_traversal_absolute_and_symlink_escapes(tmp_path: Path) -> None:
    repos_root = tmp_path / "repos"
    repos_root.mkdir()
    outside = tmp_path / "outside_secret_dir"
    outside.mkdir()
    (repos_root / "escape_link").symlink_to(outside)
    (repos_root / "valid_repo").mkdir()

    for bad in ("", "../outside_secret_dir", "/etc", "valid_repo/../../etc", "a\\b"):
        with pytest.raises(WorkspacePathError):
            resolve_repo_path(bad, repos_root=repos_root)

    with pytest.raises(WorkspacePathError) as exc_sym:
        resolve_repo_path("escape_link", repos_root=repos_root)
    assert exc_sym.value.code == "symlink_escape_blocked"

    ok = resolve_repo_path("valid_repo", repos_root=repos_root)
    assert ok == (repos_root / "valid_repo").resolve()


def test_agent_05_live_gitleaks_semgrep_trivy_scan_and_deduplication() -> None:
    suffix = uuid.uuid4().hex[:10]
    repo_name = f"_pytest_vuln_repo_{suffix}"
    repo_dir = DEFAULT_REPOS_ROOT / repo_name
    repo_dir.mkdir(parents=True, exist_ok=True)

    # Synthetic vulnerable files (non-real dummy token constructed safely for Gitleaks detection)
    fake_aws_secret = "AKIA" + "Q7M2X5B4" + "K6P3W7N2"
    (repo_dir / "config.env").write_text(
        f"AWS_ACCESS_KEY_ID={fake_aws_secret}\n",
        encoding="utf-8",
    )
    (repo_dir / "vuln.py").write_text(
        "import subprocess\n"
        "def bad_query(cur, user_id):\n"
        "    cur.execute(f'SELECT * FROM users WHERE id = {user_id}')\n"
        "def bad_cmd(host):\n"
        "    subprocess.run(f'ping -c 1 {host}', shell=True)\n",
        encoding="utf-8",
    )
    (repo_dir / "vuln.js").write_text(
        "function render(el, input) { el.innerHTML = input; }\n",
        encoding="utf-8",
    )
    (repo_dir / "Dockerfile").write_text(
        "FROM ubuntu:latest\nUSER root\nRUN apt-get update\n",
        encoding="utf-8",
    )

    db = SyncSessionLocal()
    user_id = None
    program_id = None
    try:
        user = User(
            email=f"p15_scan_{suffix}@example.test",
            username=f"p15_scan_{suffix}",
            password_hash=hash_password("StaticScan!2026Strong"),
            role="analyst",
            is_active=True,
        )
        db.add(user)
        db.flush()
        user_id = user.id

        program = Program(
            name=f"P15 Static Lab {suffix}",
            platform="local_lab",
            authorization_reference="LAB-P15-001",
            authorization_status="verified",
            created_by=user.id,
        )
        db.add(program)
        db.commit()
        program_id = program.id

        # Pass 1: Live Gitleaks + Semgrep + Trivy (offline misconfig mode for deterministic CI)
        summary1 = run_static_repo_scan(
            db,
            program=program,
            repo_name=repo_name,
            scanners=["gitleaks", "semgrep", "trivy"],
            trivy_offline=True,
        )
        db.commit()

        by_tool = {r.scanner: r for r in summary1.runs}
        assert by_tool["gitleaks"].status == "completed", by_tool["gitleaks"].warning
        assert by_tool["semgrep"].status == "completed", by_tool["semgrep"].warning
        assert by_tool["trivy"].status == "completed", by_tool["trivy"].warning

        assert by_tool["gitleaks"].findings_created >= 1
        assert by_tool["semgrep"].findings_created >= 3
        assert summary1.total_findings_created >= 4

        persisted = (
            db.execute(select(Finding).where(Finding.program_id == program.id))
            .scalars()
            .all()
        )
        assert all(f.status == "hypothesis" for f in persisted)
        # Raw secret must NEVER appear unredacted in Finding title/description
        assert all(fake_aws_secret not in f.description and fake_aws_secret not in f.title for f in persisted)

        ev_rows = (
            db.execute(select(Evidence).where(Evidence.finding_id.in_([f.id for f in persisted])))
            .scalars()
            .all()
        )
        assert len(ev_rows) == len(persisted)
        assert all(e.redaction_applied is True and len(e.sha256_hash) == 64 for e in ev_rows)

        # Pass 2: Re-running the same scan deduplicates 100%
        summary2 = run_static_repo_scan(
            db,
            program=program,
            repo_name=repo_name,
            scanners=["gitleaks", "semgrep", "trivy"],
            trivy_offline=True,
        )
        db.commit()
        assert summary2.total_findings_created == 0
        assert summary2.total_findings_deduplicated == summary1.total_findings_created
    finally:
        shutil.rmtree(repo_dir, ignore_errors=True)
        if program_id is not None:
            db.execute(delete(Program).where(Program.id == program_id))
        if user_id is not None:
            db.execute(delete(User).where(User.id == user_id))
        db.commit()
        db.close()
