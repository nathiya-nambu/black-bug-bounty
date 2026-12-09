from __future__ import annotations

import uuid
from collections.abc import Callable
from typing import Any

from sqlalchemy import desc, or_, select
from sqlalchemy.orm import Session, selectinload

import httpx
from app.agents.active_safe_check import run_safe_active_http_check
from app.agents.attack_planner import build_attack_coverage_plan
from app.agents.idor_diff import run_idor_diff_scan
from app.agents.static_scan import VALID_SCANNERS, WorkspacePathError, run_static_repo_scan
from app.agents.surface_discovery import run_surface_discovery
from app.agents.passive_recon import run_passive_recon
from app.knowledge.retriever import format_rag_context, search_knowledge_sync
from app.core.wf11_credentials import decrypt_wf11_credentials
from app.agents.report_generator import generate_program_report
from app.agents.triage_agent import triage_finding_payload
from app.db.models import AgentRun, Asset, Evidence, Finding, Job, JobStep, ModelUsage, Program, Report, Target
from app.orchestrator.contracts import AgentInput, AgentOutput, StepSpec, WorkflowDefinition
from app.orchestrator.recovery import (
    PermanentWorkflowError,
    TransientWorkflowError,
    mark_stale_running_jobs,
)
from app.scope_engine.dns_ssrf import DnsResolverFunc
from app.scope_engine.normalizer import normalize_target_url
from app.scope_engine.service import build_scope_guardian_for_program
from app.validation_engine.evidence_verifier import verify_artifact

StepHandler = Callable[[Session, Job, AgentInput, DnsResolverFunc | None], AgentOutput]

WORKFLOW_REGISTRY: dict[str, WorkflowDefinition] = {
    "WF-01": WorkflowDefinition(
        workflow_code="WF-01",
        name="Scope Validation Workflow",
        description="Validates program authorization, scope rules, DNS safety, and SSRF controls via Agent 02.",
        default_execution_mode="passive_recon",
        requires_target=True,
        requires_human_approval=False,
        steps=(
            StepSpec(
                step_order=1,
                step_name="agent_02_scope_validation",
                agent_code="agent_02_scope_guardian",
                description="Run deterministic fail-closed Scope Guardian checks on target.",
            ),
            StepSpec(
                step_order=2,
                step_name="agent_00_execution_summary",
                agent_code="agent_00_orchestrator",
                description="Aggregate validated scope policy and generate final job summary.",
            ),
        ),
    ),
    "WF-02": WorkflowDefinition(
        workflow_code="WF-02",
        name="Passive Reconnaissance Workflow",
        description="Validates scope via Agent 02, then collects public DNS and CT subdomains via Agent 03.",
        default_execution_mode="passive_recon",
        requires_target=True,
        requires_human_approval=False,
        steps=(
            StepSpec(
                step_order=1,
                step_name="agent_02_scope_validation",
                agent_code="agent_02_scope_guardian",
                description="Verify target authorization, scope rules, and SSRF safety before recon.",
            ),
            StepSpec(
                step_order=2,
                step_name="agent_03_passive_recon",
                agent_code="agent_03_passive_recon",
                description="Collect public DNS records and CT subdomains; persist verified in-scope assets.",
            ),
            StepSpec(
                step_order=3,
                step_name="agent_00_execution_summary",
                agent_code="agent_00_orchestrator",
                description="Summarize discovered assets, filtered out-of-scope hosts, and warnings.",
            ),
        ),
    ),
    "WF-03": WorkflowDefinition(
        workflow_code="WF-03",
        name="Attack Surface Planning & Playbook Routing",
        description="Maps program assets, endpoints, and findings to RoE-safe playbooks via Agent 04 and updates coverage_ledger.",
        default_execution_mode="evidence_ingest",
        requires_target=False,
        requires_human_approval=False,
        steps=(
            StepSpec(
                step_order=1,
                step_name="agent_04_attack_planner",
                agent_code="agent_04_attack_planner",
                description="Detect program tech stack and populate OWASP Top 10:2025 coverage ledger from indexed playbooks.",
            ),
            StepSpec(
                step_order=2,
                step_name="agent_00_execution_summary",
                agent_code="agent_00_orchestrator",
                description="Summarize planned attack coverage matrix and referenced playbooks.",
            ),
        ),
    ),
    "WF-04": WorkflowDefinition(
        workflow_code="WF-04",
        name="Static Code, Secret & Supply-Chain Scan",
        description="Runs allowlisted Gitleaks, Semgrep OSS, and Trivy inside storage/repos via Agent 05 and ingests deduplicated hypotheses.",
        default_execution_mode="static_analysis",
        requires_target=False,
        requires_human_approval=False,
        steps=(
            StepSpec(
                step_order=1,
                step_name="agent_05_static_scan",
                agent_code="agent_05_static_scan",
                description="Execute sandboxed Gitleaks, Semgrep OSS, and Trivy scans and persist SHA-256 artifacts and findings.",
            ),
            StepSpec(
                step_order=2,
                step_name="agent_00_execution_summary",
                agent_code="agent_00_orchestrator",
                description="Summarize static scanner results and newly created finding hypotheses.",
            ),
        ),
    ),
    "WF-05": WorkflowDefinition(
        workflow_code="WF-05",
        name="Safe Active HTTP Inspection",
        description="Admin-approved, rate-limited HTTP header, CORS, cookie, and redirect-chain security check via Agent 06.",
        default_execution_mode="active_safe_check",
        requires_target=True,
        requires_human_approval=True,
        steps=(
            StepSpec(
                step_order=1,
                step_name="agent_00_approval_verification",
                agent_code="agent_00_orchestrator",
                description="Fail-closed verification that an administrator approved this active inspection.",
            ),
            StepSpec(
                step_order=2,
                step_name="agent_02_scope_validation",
                agent_code="agent_02_scope_guardian",
                description="Validate target against active_safe_check scope rules and SSRF guard.",
            ),
            StepSpec(
                step_order=3,
                step_name="agent_06_safe_http_check",
                agent_code="agent_06_safe_http_check",
                description="Run non-destructive rate-limited HTTP inspection and record redacted evidence.",
            ),
            StepSpec(
                step_order=4,
                step_name="agent_00_execution_summary",
                agent_code="agent_00_orchestrator",
                description="Summarize HTTP status, findings created, and SHA-256 artifact reference.",
            ),
        ),
    ),
    "WF-06": WorkflowDefinition(
        workflow_code="WF-06",
        name="Approval-Gated Validation Pre-Flight",
        description="Requires explicit administrator approval before verifying active-check scope authorization.",
        default_execution_mode="active_safe_check",
        requires_target=True,
        requires_human_approval=True,
        steps=(
            StepSpec(
                step_order=1,
                step_name="agent_00_approval_verification",
                agent_code="agent_00_orchestrator",
                description="Fail-closed verification that an administrator approved this active workflow.",
            ),
            StepSpec(
                step_order=2,
                step_name="agent_02_scope_validation",
                agent_code="agent_02_scope_guardian",
                description="Validate target against active_safe_check scope rules and SSRF guard.",
            ),
            StepSpec(
                step_order=3,
                step_name="agent_00_execution_summary",
                agent_code="agent_00_orchestrator",
                description="Record approved pre-flight validation readiness summary.",
            ),
        ),
    ),
    "WF-07": WorkflowDefinition(
        workflow_code="WF-07",
        name="AI Finding Triage Pipeline",
        description="Triages open hypothesis findings using Agent 07 (local Ollama + deterministic fallback) and logs ModelUsage telemetry.",
        default_execution_mode="evidence_ingest",
        requires_target=False,
        requires_human_approval=False,
        steps=(
            StepSpec(
                step_order=1,
                step_name="agent_07_finding_triage",
                agent_code="agent_07_finding_triage",
                description="Evaluate hypothesis findings via local LLM with fail-closed status guardrails.",
            ),
            StepSpec(
                step_order=2,
                step_name="agent_00_execution_summary",
                agent_code="agent_00_orchestrator",
                description="Summarize triaged findings, fallback counts, and local model token usage.",
            ),
        ),
    ),
    "WF-08": WorkflowDefinition(
        workflow_code="WF-08",
        name="Report Generation Pipeline",
        description="Compiles verified assets and findings into a SHA-256 verified Markdown or HTML report via Agent 09.",
        default_execution_mode="evidence_ingest",
        requires_target=False,
        requires_human_approval=False,
        steps=(
            StepSpec(
                step_order=1,
                step_name="agent_09_report_generator",
                agent_code="agent_09_report_generator",
                description="Render findings & assets into a SHA-256 verified report artifact and persist Report row.",
            ),
            StepSpec(
                step_order=2,
                step_name="agent_00_execution_summary",
                agent_code="agent_00_orchestrator",
                description="Summarize generated report artifact path, format, and SHA-256 digest.",
            ),
        ),
    ),
    "WF-09": WorkflowDefinition(
        workflow_code="WF-09",
        name="Web/JS/API Surface Discovery & Diff",
        description="Admin-approved bounded crawl mining JS bundles, OpenAPI specs, and WAF fingerprints into endpoints with snapshot diffing.",
        default_execution_mode="active_safe_check",
        requires_target=True,
        requires_human_approval=True,
        steps=(
            StepSpec(
                step_order=1,
                step_name="agent_02_scope_validation",
                agent_code="agent_02_scope_guardian",
                description="Verify target authorization, scope rules, and SSRF controls before surface discovery.",
            ),
            StepSpec(
                step_order=2,
                step_name="agent_06b_surface_discovery",
                agent_code="agent_06b_surface_mapper",
                description="Mine JS bundles, OpenAPI specs, and WAF vendors into PostgreSQL endpoints with snapshot diffing.",
            ),
            StepSpec(
                step_order=3,
                step_name="agent_00_execution_summary",
                agent_code="agent_00_orchestrator",
                description="Summarize newly discovered endpoints and WAF fingerprints.",
            ),
        ),
    ),
    "WF-11": WorkflowDefinition(
        workflow_code="WF-11",
        name="2-Account IDOR / BOLA Differential Engine",
        description="Admin-approved dual-account (User A vs User B vs Unauth) authorization diffing via Agent 08 with automatic credential scrubbing.",
        default_execution_mode="active_safe_check",
        requires_target=False,
        requires_human_approval=True,
        steps=(
            StepSpec(
                step_order=1,
                step_name="agent_08_idor_diff",
                agent_code="agent_08_idor_diff",
                description="Replay candidate endpoints across User A, User B, and Unauth sessions and scrub tokens on completion.",
            ),
            StepSpec(
                step_order=2,
                step_name="agent_00_execution_summary",
                agent_code="agent_00_orchestrator",
                description="Summarize IDOR/BOLA verdicts and created hypotheses.",
            ),
        ),
    ),
    "WF-10": WorkflowDefinition(
        workflow_code="WF-10",
        name="Recovery & Stale-Job Sweep",
        description="Runs Agent 12 recovery checks to detect and safely terminate budget-expired jobs.",
        default_execution_mode="passive_recon",
        requires_target=False,
        requires_human_approval=False,
        steps=(
            StepSpec(
                step_order=1,
                step_name="agent_12_stale_job_scan",
                agent_code="agent_12_workflow_recovery",
                description="Scan PostgreSQL for running jobs past budget_seconds and mark them failed.",
            ),
            StepSpec(
                step_order=2,
                step_name="agent_00_execution_summary",
                agent_code="agent_00_orchestrator",
                description="Summarize recovery sweep counts and operational status.",
            ),
        ),
    ),

    "WF-17": WorkflowDefinition(
        workflow_code="WF-17",
        name="Evidence Integrity Verification",
        description="Audits program-scoped evidence artifacts for trusted-root containment and SHA-256 integrity; does not validate findings.",
        default_execution_mode="passive_recon",
        requires_target=False,
        requires_human_approval=False,
        steps=(
            StepSpec(
                step_order=1,
                step_name="agent_17_evidence_integrity",
                agent_code="agent_17_evidence_integrity",
                description="Verify artifact paths and recorded SHA-256 digests for evidence attributable to this program.",
            ),
            StepSpec(
                step_order=2,
                step_name="agent_00_execution_summary",
                agent_code="agent_00_orchestrator",
                description="Summarize evidence integrity audit results.",
            ),
        ),
    ),
}


def get_workflow_definition(workflow_code: str) -> WorkflowDefinition | None:
    return WORKFLOW_REGISTRY.get(workflow_code.upper())


def _step_approval_verification(
    _db: Session,
    job: Job,
    agent_input: AgentInput,
    _resolver: DnsResolverFunc | None,
) -> AgentOutput:
    if job.approval_status != "approved" or job.approved_by is None or not agent_input.human_approved:
        raise PermanentWorkflowError(
            "approval_required",
            "Active workflow cannot run without explicit administrator approval.",
        )
    return AgentOutput(
        agent_code="agent_00_orchestrator",
        status="succeeded",
        summary="Administrator approval verified.",
        data={
            "approval_status": job.approval_status,
            "approved_by": str(job.approved_by),
        },
    )


def _step_scope_validation(
    db: Session,
    job: Job,
    agent_input: AgentInput,
    resolver: DnsResolverFunc | None,
) -> AgentOutput:
    if job.target_id is None:
        raise PermanentWorkflowError(
            "missing_target",
            "Scope validation requires an associated target_id.",
        )

    stmt = (
        select(Program)
        .where(Program.id == job.program_id)
        .options(selectinload(Program.scope_rules))
    )
    program = db.execute(stmt).scalar_one_or_none()
    if program is None:
        raise PermanentWorkflowError("program_not_found", "Associated program no longer exists.")

    target = db.get(Target, job.target_id)
    if target is None or target.program_id != program.id:
        raise PermanentWorkflowError("target_not_found", "Associated target no longer exists.")

    guardian = build_scope_guardian_for_program(program, resolver=resolver)
    decision = guardian.evaluate(
        target.raw_input,
        execution_mode=agent_input.execution_mode,
        human_approved=agent_input.human_approved,
        check_dns=True,
    )

    if decision.reason_code == "dns_timeout":
        raise TransientWorkflowError("dns_timeout", decision.reason_message)

    if not decision.allowed:
        raise PermanentWorkflowError(
            "scope_denied",
            f"Scope Guardian denied target '{target.raw_input}' ({decision.reason_code}): "
            f"{decision.reason_message}",
        )

    return AgentOutput(
        agent_code="agent_02_scope_guardian",
        status="succeeded",
        summary=decision.reason_message,
        data={
            "allowed": decision.allowed,
            "reason_code": decision.reason_code,
            "normalized_url": decision.normalized_url,
            "hostname": decision.hostname,
            "matched_rule_id": decision.matched_rule_id,
            "matched_pattern": decision.matched_pattern,
            "resolved_ips": decision.resolved_ips,
            "effective_max_rps": decision.effective_max_rps,
        },
    )


def _step_passive_recon(
    db: Session,
    job: Job,
    _agent_input: AgentInput,
    resolver: DnsResolverFunc | None,
) -> AgentOutput:
    if job.target_id is None:
        raise PermanentWorkflowError("missing_target", "Passive recon requires an associated target_id.")

    stmt = (
        select(Program)
        .where(Program.id == job.program_id)
        .options(selectinload(Program.scope_rules))
    )
    program = db.execute(stmt).scalar_one_or_none()
    if program is None:
        raise PermanentWorkflowError("program_not_found", "Associated program no longer exists.")

    target = db.get(Target, job.target_id)
    if target is None or target.program_id != program.id:
        raise PermanentWorkflowError("target_not_found", "Associated target no longer exists.")

    normalized = normalize_target_url(target.raw_input)
    if normalized.is_ip_literal:
        raise PermanentWorkflowError(
            "ip_literal_not_supported_for_passive_dns",
            "Passive DNS/CT subdomain enumeration requires a domain hostname, not an IP literal.",
        )

    summary = run_passive_recon(
        db,
        program=program,
        target=target,
        root_hostname=normalized.hostname,
        resolver=resolver,
    )
    return AgentOutput(
        agent_code="agent_03_passive_recon",
        status="succeeded",
        summary=(
            f"Passive recon on {summary.root_domain}: saved {summary.in_scope_assets_saved} new "
            f"asset(s), updated {summary.in_scope_assets_updated}, filtered {summary.filtered_out_of_scope} out-of-scope."
        ),
        data=summary.model_dump(mode="json"),
        warnings=summary.warnings,
    )


def _step_attack_planner(
    db: Session,
    job: Job,
    _agent_input: AgentInput,
    _resolver: DnsResolverFunc | None,
) -> AgentOutput:
    program = db.get(Program, job.program_id)
    if program is None:
        raise PermanentWorkflowError("program_not_found", "Associated program no longer exists.")
    summary = build_attack_coverage_plan(db, program=program)
    return AgentOutput(
        agent_code="agent_04_attack_planner",
        status="succeeded",
        summary=(
            f"Agent 04 planned {summary.total_coverage_entries} coverage item(s) "
            f"({summary.entries_created} created, {summary.knowledge_chunks_referenced} playbook ref(s))."
        ),
        data=summary.model_dump(mode="json"),
    )


def _step_static_scan(
    db: Session,
    job: Job,
    _agent_input: AgentInput,
    _resolver: DnsResolverFunc | None,
) -> AgentOutput:
    program = db.get(Program, job.program_id)
    if program is None:
        raise PermanentWorkflowError("program_not_found", "Associated program no longer exists.")
    if program.authorization_status != "verified":
        raise PermanentWorkflowError(
            "program_not_authorized",
            f"Program authorization_status is '{program.authorization_status}'; admin verification is required before WF-04 static scans.",
        )

    cfg = job.config or {}
    repo_name = str(cfg.get("repo_name") or "").strip()
    if not repo_name:
        raise PermanentWorkflowError(
            "missing_repo_name",
            "WF-04 requires config.repo_name pointing to an authorized directory inside storage/repos.",
        )

    raw_scanners = cfg.get("scanners")
    scanners = (
        [s for s in raw_scanners if s in VALID_SCANNERS]
        if isinstance(raw_scanners, list) and raw_scanners
        else list(VALID_SCANNERS)
    )
    trivy_offline = bool(cfg.get("trivy_offline", False))

    step_row = (
        db.execute(
            select(JobStep)
            .where(JobStep.job_id == job.id, JobStep.step_name == "agent_05_static_scan")
            .order_by(desc(JobStep.step_order))
        )
        .scalars()
        .first()
    )

    try:
        summary = run_static_repo_scan(
            db,
            program=program,
            repo_name=repo_name,
            scanners=scanners,  # type: ignore[arg-type]
            job_step_id=step_row.id if step_row else None,
            trivy_offline=trivy_offline,
        )
    except WorkspacePathError as exc:
        raise PermanentWorkflowError(exc.code, exc.message) from exc

    return AgentOutput(
        agent_code="agent_05_static_scan",
        status="succeeded",
        summary=(
            f"Agent 05 scanned '{repo_name}' with {', '.join(summary.scanners_requested)}: "
            f"{summary.total_findings_created} created, {summary.total_findings_deduplicated} deduplicated."
        ),
        data=summary.model_dump(mode="json"),
    )


def _step_surface_discovery(
    db: Session,
    job: Job,
    agent_input: AgentInput,
    resolver: DnsResolverFunc | None,
) -> AgentOutput:
    if job.target_id is None:
        raise PermanentWorkflowError("missing_target", "WF-09 surface discovery requires a target_id.")
    if job.approval_status != "approved" or not agent_input.human_approved:
        raise PermanentWorkflowError(
            "approval_required",
            "Agent 06b requires explicit administrator approval before active surface discovery.",
        )

    program = db.execute(
        select(Program).where(Program.id == job.program_id).options(selectinload(Program.scope_rules))
    ).scalar_one_or_none()
    if program is None:
        raise PermanentWorkflowError("program_not_found", "Associated program no longer exists.")

    target = db.get(Target, job.target_id)
    if target is None or target.program_id != program.id:
        raise PermanentWorkflowError("target_not_found", "Associated target no longer exists.")

    cfg = job.config or {}
    max_js = int(cfg.get("max_js_files", 8))
    try:
        summary = run_surface_discovery(
            db,
            program=program,
            target=target,
            human_approved=True,
            max_js_files=max_js,
            dns_resolver=resolver,
        )
    except ValueError as exc:
        raise PermanentWorkflowError("surface_scope_denied", str(exc)) from exc

    return AgentOutput(
        agent_code="agent_06b_surface_mapper",
        status="succeeded",
        summary=(
            f"Agent 06b discovered {summary.endpoints_discovered} endpoint(s) "
            f"({summary.new_endpoints_count} new in diff, {summary.scripts_analyzed} JS bundle(s), "
            f"WAF={summary.waf_vendors or ['none']})."
        ),
        data=summary.model_dump(mode="json"),
    )


def _step_idor_diff(
    db: Session,
    job: Job,
    agent_input: AgentInput,
    resolver: DnsResolverFunc | None,
) -> AgentOutput:
    if job.approval_status != "approved" or not agent_input.human_approved:
        raise PermanentWorkflowError(
            "approval_required",
            "Agent 08 requires explicit administrator approval before 2-account IDOR replay.",
        )

    program = db.execute(
        select(Program).where(Program.id == job.program_id).options(selectinload(Program.scope_rules))
    ).scalar_one_or_none()
    if program is None:
        raise PermanentWorkflowError("program_not_found", "Associated program no longer exists.")

    target = db.get(Target, job.target_id) if job.target_id else None
    try:
        cfg = decrypt_wf11_credentials(dict(job.config or {}))
    except ValueError as exc:
        scrubbed = dict(job.config or {})
        for credential_key in ("user_a_headers", "user_b_headers"):
            credential_headers = scrubbed.get(credential_key)
            if isinstance(credential_headers, dict):
                scrubbed[credential_key] = {str(name): "[REDACTED]" for name in credential_headers}
        scrubbed["credentials_scrubbed"] = True
        job.config = scrubbed
        db.flush()
        raise PermanentWorkflowError("wf11_credentials_unavailable", str(exc)) from exc
    raw_a = cfg.get("user_a_headers") if isinstance(cfg.get("user_a_headers"), dict) else {}
    raw_b = cfg.get("user_b_headers") if isinstance(cfg.get("user_b_headers"), dict) else {}
    user_a_headers = {str(k): str(v) for k, v in raw_a.items() if k and v}
    user_b_headers = {str(k): str(v) for k, v in raw_b.items() if k and v}
    candidate_urls = [str(u) for u in (cfg.get("candidate_urls") or []) if u]
    include_unauth = bool(cfg.get("include_unauth", True))

    try:
        if not user_a_headers or not user_b_headers:
            raise PermanentWorkflowError(
                "missing_auth_contexts",
                "WF-11 requires both config.user_a_headers and config.user_b_headers.",
            )
        summary = run_idor_diff_scan(
            db,
            program=program,
            target=target,
            candidate_urls=candidate_urls,
            user_a_headers=user_a_headers,
            user_b_headers=user_b_headers,
            include_unauth=include_unauth,
            human_approved=True,
            dns_resolver=resolver,
        )
    finally:
        # Immediately scrub ephemeral auth credentials from persisted job.config
        scrubbed = dict(job.config or {})
        if isinstance(scrubbed.get("user_a_headers"), dict):
            scrubbed["user_a_headers"] = {k: "[REDACTED]" for k in scrubbed["user_a_headers"].keys()}
        if isinstance(scrubbed.get("user_b_headers"), dict):
            scrubbed["user_b_headers"] = {k: "[REDACTED]" for k in scrubbed["user_b_headers"].keys()}
        scrubbed["credentials_scrubbed"] = True
        job.config = scrubbed
        db.flush()

    return AgentOutput(
        agent_code="agent_08_idor_diff",
        status="succeeded",
        summary=(
            f"Agent 08 tested {summary.urls_tested} endpoint(s) "
            f"({summary.findings_created} IDOR/BOLA hypothesis created, "
            f"{summary.urls_blocked_scope} blocked by scope)."
        ),
        data=summary.model_dump(mode="json"),
    )


def _step_safe_http_check(
    db: Session,
    job: Job,
    agent_input: AgentInput,
    resolver: DnsResolverFunc | None,
) -> AgentOutput:
    if job.target_id is None:
        raise PermanentWorkflowError("missing_target", "Safe active HTTP check requires a target_id.")
    if job.approval_status != "approved" or not agent_input.human_approved:
        raise PermanentWorkflowError(
            "approval_required",
            "Agent 06 requires explicit administrator approval before active HTTP inspection.",
        )

    stmt = (
        select(Program)
        .where(Program.id == job.program_id)
        .options(selectinload(Program.scope_rules))
    )
    program = db.execute(stmt).scalar_one_or_none()
    if program is None:
        raise PermanentWorkflowError("program_not_found", "Associated program no longer exists.")

    target = db.get(Target, job.target_id)
    if target is None or target.program_id != program.id:
        raise PermanentWorkflowError("target_not_found", "Associated target no longer exists.")

    try:
        summary = run_safe_active_http_check(
            db,
            program=program,
            target=target,
            resolver=resolver,
        )
    except PermissionError as exc:
        raise PermanentWorkflowError("scope_denied", str(exc)) from exc
    except httpx.TimeoutException as exc:
        raise TransientWorkflowError("tool_timeout", f"HTTP request timed out: {exc}") from exc
    except httpx.HTTPError as exc:
        raise TransientWorkflowError("transient_network_error", f"HTTP connectivity error: {exc}") from exc

    return AgentOutput(
        agent_code="agent_06_safe_http_check",
        status="succeeded",
        summary=(
            f"Safe HTTP check on {summary.final_url} (HTTP {summary.http_status}): "
            f"{summary.findings_created} new hypothesis finding(s), {summary.findings_deduplicated} deduplicated."
        ),
        data=summary.model_dump(mode="json"),
        warnings=summary.warnings,
    )


def _step_finding_triage(
    db: Session,
    job: Job,
    agent_input: AgentInput,
    _resolver: DnsResolverFunc | None,
) -> AgentOutput:
    # Link ModelUsage records to the active AgentRun for full traceability
    step_uuid = uuid.UUID(agent_input.job_step_id)
    active_run = (
        db.execute(
            select(AgentRun)
            .where(AgentRun.job_step_id == step_uuid)
            .order_by(desc(AgentRun.created_at))
            .limit(1)
        )
        .scalars()
        .first()
    )

    findings = list(
        db.execute(
            select(Finding)
            .where(Finding.program_id == job.program_id, Finding.status == "hypothesis")
            .options(selectinload(Finding.evidence_items))
        )
        .scalars()
        .all()
    )

    triaged_ids: list[str] = []
    fallback_count = 0
    total_prompt_tokens = 0
    total_completion_tokens = 0
    warnings: list[str] = []

    for finding in findings:
        ev_meta = [e.metadata_json for e in finding.evidence_items]
        rag_hits = search_knowledge_sync(db, query=f"{finding.title} {finding.description[:160]}", limit=3)
        decision = triage_finding_payload(
            title=finding.title,
            description=finding.description,
            current_severity=finding.severity,
            existing_owasp=finding.owasp_category,
            evidence_metadata=ev_meta,
            knowledge_context=format_rag_context(rag_hits),
        )

        finding.status = decision.recommended_status
        finding.severity = decision.recommended_severity
        finding.owasp_category = decision.owasp_category
        finding.cvss_score = decision.cvss_score
        finding.confidence = decision.confidence
        finding.impact = decision.impact
        finding.remediation = decision.remediation
        finding.validation_limitations = decision.validation_limitations

        db.add(
            ModelUsage(
                agent_run_id=active_run.id if active_run else None,
                provider=decision.provider,
                model_name=decision.model_name,
                prompt_tokens=decision.prompt_tokens,
                completion_tokens=decision.completion_tokens,
                latency_ms=decision.latency_ms,
                is_local=True,
                status="fallback" if decision.used_fallback else "succeeded",
            )
        )

        triaged_ids.append(str(finding.id))
        if decision.used_fallback:
            fallback_count += 1
        total_prompt_tokens += decision.prompt_tokens
        total_completion_tokens += decision.completion_tokens
        warnings.extend(decision.warnings)

    db.flush()
    return AgentOutput(
        agent_code="agent_07_finding_triage",
        status="succeeded",
        summary=(
            f"Agent 07 triaged {len(triaged_ids)} hypothesis finding(s) "
            f"({fallback_count} via deterministic fallback)."
        ),
        data={
            "triaged_count": len(triaged_ids),
            "triaged_finding_ids": triaged_ids,
            "fallback_count": fallback_count,
            "total_prompt_tokens": total_prompt_tokens,
            "total_completion_tokens": total_completion_tokens,
        },
        warnings=warnings[:20],
    )


def _step_report_generation(
    db: Session,
    job: Job,
    agent_input: AgentInput,
    _resolver: DnsResolverFunc | None,
) -> AgentOutput:
    program = db.get(Program, job.program_id)
    if program is None:
        raise PermanentWorkflowError("program_not_found", "Associated program no longer exists.")

    cfg = (agent_input.context or {}).get("config") or {}
    report_format = str(cfg.get("report_format") or "markdown").lower()
    if report_format not in ("markdown", "html"):
        raise PermanentWorkflowError(
            "invalid_report_format",
            f"Unsupported report_format '{report_format}'. Use 'markdown' or 'html'.",
        )
    include_unconfirmed = bool(cfg.get("include_unconfirmed", True))
    custom_title = cfg.get("title")

    findings = list(
        db.execute(select(Finding).where(Finding.program_id == program.id)).scalars().all()
    )
    assets = list(
        db.execute(select(Asset).where(Asset.program_id == program.id)).scalars().all()
    )

    artifact = generate_program_report(
        program=program,
        findings=findings,
        assets=assets,
        report_format=report_format,  # type: ignore[arg-type]
        title=str(custom_title) if custom_title else None,
        include_unconfirmed=include_unconfirmed,
    )

    report = Report(
        program_id=program.id,
        job_id=job.id,
        generated_by=job.initiated_by,
        title=artifact.title,
        report_format=artifact.report_format,
        storage_path=artifact.storage_path,
        sha256_hash=artifact.sha256_hash,
        summary_stats=artifact.summary_stats,
    )
    db.add(report)
    db.flush()

    return AgentOutput(
        agent_code="agent_09_report_generator",
        status="succeeded",
        summary=f"Generated {artifact.report_format} report '{artifact.title}' ({artifact.sha256_hash[:12]}).",
        data={
            "report_id": str(report.id),
            "report_format": report.report_format,
            "storage_path": report.storage_path,
            "sha256_hash": report.sha256_hash,
            "summary_stats": report.summary_stats,
        },
    )


def _step_stale_job_scan(
    db: Session,
    job: Job,
    _agent_input: AgentInput,
    _resolver: DnsResolverFunc | None,
) -> AgentOutput:
    recovered_ids = mark_stale_running_jobs(db, exclude_job_id=str(job.id))
    return AgentOutput(
        agent_code="agent_12_workflow_recovery",
        status="succeeded",
        summary=f"Recovery sweep inspected running jobs; recovered {len(recovered_ids)} stale job(s).",
        data={
            "recovered_count": len(recovered_ids),
            "recovered_job_ids": recovered_ids,
        },
    )


def _step_execution_summary(
    _db: Session,
    job: Job,
    agent_input: AgentInput,
    _resolver: DnsResolverFunc | None,
) -> AgentOutput:
    prior_steps: dict[str, Any] = agent_input.context.get("prior_outputs", {})
    return AgentOutput(
        agent_code="agent_00_orchestrator",
        status="succeeded",
        summary=(
            f"Workflow {job.workflow_code} completed cleanly across "
            f"{len(prior_steps) + 1} stage(s)."
        ),
        data={
            "workflow_code": job.workflow_code,
            "program_id": str(job.program_id),
            "target_id": str(job.target_id) if job.target_id else None,
            "completed_prior_steps": sorted(prior_steps.keys()),
        },
    )




def _step_evidence_integrity(
    db: Session,
    job: Job,
    _agent_input: AgentInput,
    _resolver: DnsResolverFunc | None,
) -> AgentOutput:
    # Evidence is attributable through its Finding and/or Asset. Exclude
    # records whose associations conflict across program boundaries.
    query = (
        select(Evidence)
        .outerjoin(Finding, Evidence.finding_id == Finding.id)
        .outerjoin(Asset, Evidence.asset_id == Asset.id)
        .where(
            or_(
                (Finding.program_id == job.program_id)
                & or_(Asset.id.is_(None), Asset.program_id == job.program_id),
                (Asset.program_id == job.program_id) & Finding.id.is_(None),
            )
        )
        .order_by(Evidence.created_at, Evidence.id)
    )
    evidence_rows = db.execute(query).scalars().all()
    trusted_root = "/app/storage/artifacts"
    results: list[dict[str, Any]] = []
    counts = {"supported": 0, "rejected": 0, "inconclusive": 0}

    for evidence in evidence_rows:
        if not evidence.storage_path:
            verification_status = "inconclusive"
            digest = None
            message = "Evidence has no stored artifact path."
        else:
            verification = verify_artifact(
                evidence.storage_path,
                evidence.sha256_hash,
                trusted_root=trusted_root,
            )
            verification_status = verification.status
            digest = verification.sha256
            message = verification.message
        counts[verification_status] += 1
        results.append(
            {
                "evidence_id": str(evidence.id),
                "artifact_type": evidence.artifact_type,
                "status": verification_status,
                "recorded_sha256": evidence.sha256_hash,
                "computed_sha256": digest,
                "message": message,
            }
        )

    return AgentOutput(
        agent_code="agent_17_evidence_integrity",
        status="succeeded",
        summary=(
            f"Audited {len(results)} program-scoped evidence item(s): "
            f"{counts['supported']} supported, {counts['rejected']} rejected, "
            f"{counts['inconclusive']} inconclusive."
        ),
        data={
            "program_id": str(job.program_id),
            "trusted_root": trusted_root,
            "total": len(results),
            "counts": counts,
            "results": results,
            "finding_mutations": 0,
        },
    )


STEP_HANDLERS: dict[str, StepHandler] = {
    "agent_00_approval_verification": _step_approval_verification,
    "agent_02_scope_validation": _step_scope_validation,
    "agent_03_passive_recon": _step_passive_recon,
    "agent_04_attack_planner": _step_attack_planner,
    "agent_05_static_scan": _step_static_scan,
    "agent_06b_surface_discovery": _step_surface_discovery,
    "agent_08_idor_diff": _step_idor_diff,
    "agent_06_safe_http_check": _step_safe_http_check,
    "agent_07_finding_triage": _step_finding_triage,
    "agent_09_report_generator": _step_report_generation,
    "agent_12_stale_job_scan": _step_stale_job_scan,
    "agent_17_evidence_integrity": _step_evidence_integrity,
    "agent_00_execution_summary": _step_execution_summary,
}


def validate_uuid(raw_id: str) -> uuid.UUID:
    return uuid.UUID(str(raw_id))
