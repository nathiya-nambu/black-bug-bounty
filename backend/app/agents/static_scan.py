from __future__ import annotations

import json
import tempfile
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import Evidence, Finding, Program, ToolRun
from app.tools.parsers import NormalizedFinding, parse_gitleaks_json, parse_sarif_210
from app.tools.runner import (
    ToolSandboxError,
    run_sandboxed_tool,
    save_artifact_bytes,
)

ScannerName = Literal["gitleaks", "semgrep", "trivy"]
DEFAULT_REPOS_ROOT = Path("/app/storage/repos")
DEFAULT_SEMGREP_RULES = Path("/app/configs/semgrep_rules/owasp_2025_core.yaml")
VALID_SCANNERS: tuple[ScannerName, ...] = ("gitleaks", "semgrep", "trivy")


class WorkspacePathError(ValueError):
    """Raised when a requested repository target violates workspace containment rules."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class ScannerRunSummary(BaseModel):
    scanner: ScannerName
    status: Literal["completed", "failed", "skipped"]
    exit_code: int | None = None
    duration_ms: int = 0
    findings_parsed: int = 0
    findings_created: int = 0
    findings_deduplicated: int = 0
    artifact_sha256: str | None = None
    warning: str | None = None


class StaticScanSummary(BaseModel):
    agent_code: str = "agent_05_static_scan"
    program_id: str
    repo_name: str
    scanners_requested: list[ScannerName] = Field(default_factory=list)
    total_findings_created: int = 0
    total_findings_deduplicated: int = 0
    runs: list[ScannerRunSummary] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


def resolve_repo_path(repo_name: str, *, repos_root: Path = DEFAULT_REPOS_ROOT) -> Path:
    """Resolves a local repository directory strictly inside storage/repos (fail-closed)."""
    raw = (repo_name or "").strip()
    if not raw or "\x00" in raw or "\\" in raw:
        raise WorkspacePathError("invalid_repo_name", "Repository name is empty or contains forbidden characters.")
    if raw.startswith("/") or ".." in Path(raw).parts:
        raise WorkspacePathError("path_traversal_blocked", "Absolute paths and '..' traversal are forbidden.")

    root_resolved = repos_root.resolve()
    candidate = repos_root / raw
    if not candidate.exists():
        raise WorkspacePathError("repo_not_found", f"Repository '{raw}' does not exist under storage/repos.")

    resolved = candidate.resolve()
    try:
        resolved.relative_to(root_resolved)
    except ValueError as exc:
        raise WorkspacePathError(
            "symlink_escape_blocked",
            "Resolved repository path escapes storage/repos boundary.",
        ) from exc

    if resolved == root_resolved:
        raise WorkspacePathError("root_scan_blocked", "Specify a repository subdirectory inside storage/repos.")
    if not resolved.is_dir():
        raise WorkspacePathError("not_a_directory", f"Target '{raw}' must be a directory.")
    return resolved


def list_workspace_repos(*, repos_root: Path = DEFAULT_REPOS_ROOT) -> list[str]:
    """Lists top-level directories inside storage/repos safely."""
    if not repos_root.exists():
        return []
    root_resolved = repos_root.resolve()
    repos: list[str] = []
    for entry in sorted(repos_root.iterdir()):
        if entry.name.startswith(".") or not entry.is_dir():
            continue
        try:
            entry.resolve().relative_to(root_resolved)
        except ValueError:
            continue
        repos.append(entry.name)
    return repos


def _persist_normalized_findings(
    db: Session,
    *,
    program: Program,
    findings: list[NormalizedFinding],
    artifact_type: Literal["sarif", "tool_output"],
    artifact_path: str,
    artifact_sha256: str,
    tool_run_id: uuid.UUID | None,
) -> tuple[int, int]:
    created = 0
    deduped = 0
    for nf in findings:
        existing = (
            db.execute(
                select(Finding).where(
                    Finding.program_id == program.id,
                    Finding.fingerprint_hash == nf.dedup_hash,
                )
            )
            .scalar_one_or_none()
        )
        if existing is not None:
            deduped += 1
            continue

        finding = Finding(
            program_id=program.id,
            fingerprint_hash=nf.dedup_hash,
            title=nf.title[:255],
            description=nf.description[:4000],
            severity=nf.severity,
            status="hypothesis",  # Always starts as hypothesis; human analyst confirms
            confidence=0.65,
            owasp_category=nf.owasp_category[:64] if nf.owasp_category else None,
        )
        db.add(finding)
        db.flush()

        excerpt = f"[{nf.tool_name}] {nf.rule_id} at {nf.file_path or 'unknown'}:{nf.start_line or 0}"
        db.add(
            Evidence(
                finding_id=finding.id,
                tool_run_id=tool_run_id,
                artifact_type=artifact_type,
                storage_path=artifact_path,
                sha256_hash=artifact_sha256,
                redacted_excerpt=excerpt[:500],
                redaction_applied=True,
                metadata_json={
                    "tool_name": nf.tool_name,
                    "rule_id": nf.rule_id,
                    "file_path": nf.file_path,
                    "start_line": nf.start_line,
                    **nf.raw_metadata,
                },
            )
        )
        created += 1

    db.flush()
    return created, deduped


def _record_tool_run(
    db: Session,
    *,
    job_step_id: uuid.UUID | None,
    tool_name: str,
    args: list[str],
    status: str,
    exit_code: int | None,
    duration_ms: int,
    artifact_path: str | None,
    error_excerpt: str | None = None,
) -> uuid.UUID | None:
    if job_step_id is None:
        return None
    row = ToolRun(
        job_step_id=job_step_id,
        tool_name=tool_name,
        execution_mode="static_analysis",
        sanitized_args={"args": args},
        status=status,
        exit_code=exit_code,
        duration_ms=duration_ms,
        artifact_path=artifact_path,
        error_excerpt=error_excerpt[:1000] if error_excerpt else None,
    )
    db.add(row)
    db.flush()
    return row.id


def _run_gitleaks(
    db: Session,
    *,
    program: Program,
    repo_path: Path,
    job_step_id: uuid.UUID | None,
) -> ScannerRunSummary:
    with tempfile.TemporaryDirectory(prefix="bbb_gitleaks_") as tmp_dir:
        report_file = Path(tmp_dir) / "gitleaks.json"
        args = [
            "detect",
            "--no-git",
            "--source",
            str(repo_path),
            "--report-format",
            "json",
            "--report-path",
            str(report_file),
            "--exit-code",
            "0",
            "--redact",
        ]
        try:
            res = run_sandboxed_tool("gitleaks", args)
        except ToolSandboxError as exc:
            _record_tool_run(
                db,
                job_step_id=job_step_id,
                tool_name="gitleaks",
                args=args,
                status="timed_out" if exc.code == "tool_timeout" else "failed",
                exit_code=None,
                duration_ms=0,
                artifact_path=None,
                error_excerpt=f"{exc.code}: {exc.message}",
            )
            return ScannerRunSummary(scanner="gitleaks", status="failed", warning=f"{exc.code}: {exc.message}")

        raw_bytes = report_file.read_bytes() if report_file.exists() else b"[]"
        if not raw_bytes.strip():
            raw_bytes = b"[]"
        artifact_path, artifact_sha = save_artifact_bytes(str(program.id), raw_bytes, extension="json")
        tool_run_id = _record_tool_run(
            db,
            job_step_id=job_step_id,
            tool_name="gitleaks",
            args=args,
            status="completed" if res.exit_code == 0 else "failed",
            exit_code=res.exit_code,
            duration_ms=res.duration_ms,
            artifact_path=artifact_path,
            error_excerpt=res.stderr if res.exit_code != 0 else None,
        )
        if res.exit_code != 0:
            return ScannerRunSummary(
                scanner="gitleaks",
                status="failed",
                exit_code=res.exit_code,
                duration_ms=res.duration_ms,
                artifact_sha256=artifact_sha,
                warning=f"Gitleaks exited with code {res.exit_code}: {res.stderr[:240]}",
            )

        parsed_json = json.loads(raw_bytes.decode("utf-8", errors="replace"))
        entries = parsed_json if isinstance(parsed_json, list) else []
        normalized = parse_gitleaks_json(str(program.id), entries)
        created, deduped = _persist_normalized_findings(
            db,
            program=program,
            findings=normalized,
            artifact_type="tool_output",
            artifact_path=artifact_path,
            artifact_sha256=artifact_sha,
            tool_run_id=tool_run_id,
        )
        return ScannerRunSummary(
            scanner="gitleaks",
            status="completed",
            exit_code=res.exit_code,
            duration_ms=res.duration_ms,
            findings_parsed=len(normalized),
            findings_created=created,
            findings_deduplicated=deduped,
            artifact_sha256=artifact_sha,
        )


def _run_semgrep(
    db: Session,
    *,
    program: Program,
    repo_path: Path,
    job_step_id: uuid.UUID | None,
    rules_path: Path = DEFAULT_SEMGREP_RULES,
) -> ScannerRunSummary:
    if not rules_path.exists():
        fallback = Path("configs/semgrep_rules/owasp_2025_core.yaml")
        rules_path = fallback if fallback.exists() else rules_path
    if not rules_path.exists():
        return ScannerRunSummary(scanner="semgrep", status="failed", warning=f"Semgrep ruleset missing: {rules_path}")

    args = [
        "scan",
        "--config",
        str(rules_path),
        "--sarif",
        "--quiet",
        "--metrics=off",
        "--disable-version-check",
        "--no-git-ignore",
        "--timeout",
        "30",
        "--max-target-bytes",
        "1000000",
        str(repo_path),
    ]
    try:
        res = run_sandboxed_tool("semgrep", args)
    except ToolSandboxError as exc:
        _record_tool_run(
            db,
            job_step_id=job_step_id,
            tool_name="semgrep",
            args=args,
            status="timed_out" if exc.code == "tool_timeout" else "failed",
            exit_code=None,
            duration_ms=0,
            artifact_path=None,
            error_excerpt=f"{exc.code}: {exc.message}",
        )
        return ScannerRunSummary(scanner="semgrep", status="failed", warning=f"{exc.code}: {exc.message}")

    raw_bytes = res.stdout.encode("utf-8") if res.stdout.strip() else b'{"version":"2.1.0","runs":[]}'
    artifact_path, artifact_sha = save_artifact_bytes(str(program.id), raw_bytes, extension="sarif")
    ok_exit = res.exit_code in (0, 1)
    tool_run_id = _record_tool_run(
        db,
        job_step_id=job_step_id,
        tool_name="semgrep",
        args=args,
        status="completed" if ok_exit else "failed",
        exit_code=res.exit_code,
        duration_ms=res.duration_ms,
        artifact_path=artifact_path,
        error_excerpt=res.stderr if not ok_exit else None,
    )
    if not ok_exit:
        return ScannerRunSummary(
            scanner="semgrep",
            status="failed",
            exit_code=res.exit_code,
            duration_ms=res.duration_ms,
            artifact_sha256=artifact_sha,
            warning=f"Semgrep exited with code {res.exit_code}: {res.stderr[:240]}",
        )

    sarif_obj = json.loads(raw_bytes.decode("utf-8", errors="replace"))
    normalized = parse_sarif_210(str(program.id), sarif_obj)
    created, deduped = _persist_normalized_findings(
        db,
        program=program,
        findings=normalized,
        artifact_type="sarif",
        artifact_path=artifact_path,
        artifact_sha256=artifact_sha,
        tool_run_id=tool_run_id,
    )
    return ScannerRunSummary(
        scanner="semgrep",
        status="completed",
        exit_code=res.exit_code,
        duration_ms=res.duration_ms,
        findings_parsed=len(normalized),
        findings_created=created,
        findings_deduplicated=deduped,
        artifact_sha256=artifact_sha,
    )


def _run_trivy(
    db: Session,
    *,
    program: Program,
    repo_path: Path,
    job_step_id: uuid.UUID | None,
    offline_only: bool = False,
) -> ScannerRunSummary:
    cache_dir = Path("/tmp/bbb_trivy_cache")
    cache_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="bbb_trivy_") as tmp_dir:
        out_file = Path(tmp_dir) / "trivy.sarif"
        args = [
            "fs",
            "--format",
            "sarif",
            "--scanners",
            "misconfig" if offline_only else "vuln,misconfig",
            "--quiet",
            "--no-progress",
            "--exit-code",
            "0",
            "--cache-dir",
            str(cache_dir),
            "--output",
            str(out_file),
        ]
        if offline_only:
            args.extend(["--offline-scan", "--skip-db-update"])
        args.append(str(repo_path))

        try:
            res = run_sandboxed_tool("trivy", args)
        except ToolSandboxError as exc:
            _record_tool_run(
                db,
                job_step_id=job_step_id,
                tool_name="trivy",
                args=args,
                status="timed_out" if exc.code == "tool_timeout" else "failed",
                exit_code=None,
                duration_ms=0,
                artifact_path=None,
                error_excerpt=f"{exc.code}: {exc.message}",
            )
            return ScannerRunSummary(scanner="trivy", status="failed", warning=f"{exc.code}: {exc.message}")

        raw_bytes = out_file.read_bytes() if out_file.exists() else b'{"version":"2.1.0","runs":[]}'
        if not raw_bytes.strip():
            raw_bytes = b'{"version":"2.1.0","runs":[]}'
        artifact_path, artifact_sha = save_artifact_bytes(str(program.id), raw_bytes, extension="sarif")
        tool_run_id = _record_tool_run(
            db,
            job_step_id=job_step_id,
            tool_name="trivy",
            args=args,
            status="completed" if res.exit_code == 0 else "failed",
            exit_code=res.exit_code,
            duration_ms=res.duration_ms,
            artifact_path=artifact_path,
            error_excerpt=res.stderr if res.exit_code != 0 else None,
        )
        if res.exit_code != 0:
            return ScannerRunSummary(
                scanner="trivy",
                status="failed",
                exit_code=res.exit_code,
                duration_ms=res.duration_ms,
                artifact_sha256=artifact_sha,
                warning=f"Trivy exited with code {res.exit_code}: {res.stderr[:240]}",
            )

        sarif_obj = json.loads(raw_bytes.decode("utf-8", errors="replace"))
        normalized = parse_sarif_210(str(program.id), sarif_obj)
        created, deduped = _persist_normalized_findings(
            db,
            program=program,
            findings=normalized,
            artifact_type="sarif",
            artifact_path=artifact_path,
            artifact_sha256=artifact_sha,
            tool_run_id=tool_run_id,
        )
        return ScannerRunSummary(
            scanner="trivy",
            status="completed",
            exit_code=res.exit_code,
            duration_ms=res.duration_ms,
            findings_parsed=len(normalized),
            findings_created=created,
            findings_deduplicated=deduped,
            artifact_sha256=artifact_sha,
        )


def run_static_repo_scan(
    db: Session,
    *,
    program: Program,
    repo_name: str,
    scanners: list[ScannerName] | None = None,
    job_step_id: uuid.UUID | None = None,
    repos_root: Path = DEFAULT_REPOS_ROOT,
    trivy_offline: bool = False,
) -> StaticScanSummary:
    """Agent 05: Executes allowlisted static scanners against a local repo inside storage/repos."""
    repo_path = resolve_repo_path(repo_name, repos_root=repos_root)
    chosen: list[ScannerName] = [s for s in (scanners or list(VALID_SCANNERS)) if s in VALID_SCANNERS]
    if not chosen:
        chosen = list(VALID_SCANNERS)

    runs: list[ScannerRunSummary] = []
    warnings: list[str] = []
    total_created = 0
    total_deduped = 0

    for scanner in chosen:
        if scanner == "gitleaks":
            run = _run_gitleaks(db, program=program, repo_path=repo_path, job_step_id=job_step_id)
        elif scanner == "semgrep":
            run = _run_semgrep(db, program=program, repo_path=repo_path, job_step_id=job_step_id)
        else:
            run = _run_trivy(
                db,
                program=program,
                repo_path=repo_path,
                job_step_id=job_step_id,
                offline_only=trivy_offline,
            )
        runs.append(run)
        total_created += run.findings_created
        total_deduped += run.findings_deduplicated
        if run.warning:
            warnings.append(f"[{scanner}] {run.warning}")

    return StaticScanSummary(
        program_id=str(program.id),
        repo_name=repo_name,
        scanners_requested=chosen,
        total_findings_created=total_created,
        total_findings_deduplicated=total_deduped,
        runs=runs,
        warnings=warnings,
    )
