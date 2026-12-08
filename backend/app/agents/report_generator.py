from __future__ import annotations

import hashlib
import html
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from app.db.models import Asset, Finding, Program

ReportFormat = Literal["markdown", "html"]

DEFAULT_REPORTS_DIR = Path("/app/storage/reports")

_SEVERITY_RANK: dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}


@dataclass(frozen=True)
class GeneratedReportArtifact:
    title: str
    report_format: ReportFormat
    content_bytes: bytes
    storage_path: str
    sha256_hash: str
    summary_stats: dict[str, Any]


def _sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda f: (
            0 if f.status == "confirmed" else 1,
            _SEVERITY_RANK.get(f.severity, 99),
            f.title.lower(),
        ),
    )


def _compute_summary_stats(
    findings: list[Finding],
    assets: list[Asset],
    *,
    include_unconfirmed: bool,
) -> dict[str, Any]:
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    status_counts: dict[str, int] = {}
    for f in findings:
        if f.severity in severity_counts:
            severity_counts[f.severity] += 1
        status_counts[f.status] = status_counts.get(f.status, 0) + 1

    return {
        "total_findings_included": len(findings),
        "confirmed_count": status_counts.get("confirmed", 0),
        "needs_review_count": status_counts.get("needs_review", 0),
        "hypothesis_count": status_counts.get("hypothesis", 0),
        "severity_counts": severity_counts,
        "status_counts": status_counts,
        "verified_assets_count": len(assets),
        "include_unconfirmed": include_unconfirmed,
    }


def _render_markdown(
    *,
    title: str,
    program: Program,
    findings: list[Finding],
    assets: list[Asset],
    stats: dict[str, Any],
    generated_at: datetime,
) -> str:
    confirmed = [f for f in findings if f.status == "confirmed"]
    unconfirmed = [f for f in findings if f.status != "confirmed"]

    lines: list[str] = [
        f"# {title}",
        "",
        "## Executive Summary",
        f"- **Program:** {program.name} (`{program.platform}`)",
        f"- **Authorization Reference:** `{program.authorization_reference}` (status: `{program.authorization_status}`)",
        f"- **Generated (UTC):** {generated_at.isoformat()}",
        f"- **Verified In-Scope Assets:** {stats['verified_assets_count']}",
        f"- **Findings Included:** {stats['total_findings_included']} "
        f"(Confirmed: {stats['confirmed_count']}, Needs Review: {stats['needs_review_count']}, "
        f"Hypothesis: {stats['hypothesis_count']})",
        "",
        "### Severity Breakdown",
        "| Critical | High | Medium | Low | Info |",
        "|---:|---:|---:|---:|---:|",
        f"| {stats['severity_counts']['critical']} | {stats['severity_counts']['high']} | "
        f"{stats['severity_counts']['medium']} | {stats['severity_counts']['low']} | "
        f"{stats['severity_counts']['info']} |",
        "",
    ]

    def _append_section(heading: str, items: list[Finding], notice: str | None = None) -> None:
        lines.append(f"## {heading}")
        if notice:
            lines.append(f"> {notice}")
            lines.append("")
        if not items:
            lines.append("_None recorded._")
            lines.append("")
            return

        for idx, f in enumerate(items, start=1):
            cvss_display = f"{f.cvss_score:.1f}" if f.cvss_score is not None else "N/A"
            lines.extend(
                [
                    f"### {idx}. [{f.severity.upper()}] {f.title}",
                    f"- **Status:** `{f.status}` | **Confidence:** `{f.confidence:.2f}` | **CVSS:** `{cvss_display}`",
                    f"- **OWASP Category:** `{f.owasp_category or 'Unclassified'}`",
                    f"- **Fingerprint:** `{f.fingerprint_hash}`",
                    "",
                    "**Description**",
                    f.description,
                    "",
                    "**Impact**",
                    f.impact or "Pending manual impact evaluation.",
                    "",
                    "**Remediation**",
                    f.remediation or "Review affected component and apply defensive controls.",
                    "",
                    "**Validation Limitations**",
                    f.validation_limitations or "Verify manually within authorized scope.",
                    "",
                ]
            )

    _append_section("Confirmed Vulnerabilities", confirmed)
    _append_section(
        "Unconfirmed Candidates (Requires Human Verification)",
        unconfirmed,
        notice="Advisory only: findings below have NOT been human-confirmed and must not be reported as proven exploits without manual verification.",
    )

    lines.append("## Verified In-Scope Assets")
    if not assets:
        lines.append("_No assets discovered yet._")
    else:
        for asset in assets[:100]:
            ips = ", ".join(asset.resolved_ips or []) or "unresolved"
            lines.append(f"- `{asset.asset_type}`: `{asset.normalized_value}` (IPs: {ips})")
    lines.append("")
    return "\n".join(lines)


def _render_html(
    *,
    title: str,
    program: Program,
    findings: list[Finding],
    assets: list[Asset],
    stats: dict[str, Any],
    generated_at: datetime,
) -> str:
    esc = lambda val: html.escape(str(val or ""), quote=True)
    confirmed = [f for f in findings if f.status == "confirmed"]
    unconfirmed = [f for f in findings if f.status != "confirmed"]

    def _render_cards(items: list[Finding]) -> str:
        if not items:
            return "<p class='muted'>None recorded.</p>"
        blocks: list[str] = []
        for idx, f in enumerate(items, start=1):
            cvss_display = f"{f.cvss_score:.1f}" if f.cvss_score is not None else "N/A"
            blocks.append(
                "<article class='card'>"
                f"<h3>{idx}. <span class='badge sev-{esc(f.severity)}'>{esc(f.severity.upper())}</span> "
                f"{esc(f.title)}</h3>"
                f"<p class='meta'><strong>Status:</strong> {esc(f.status)} | "
                f"<strong>Confidence:</strong> {f.confidence:.2f} | "
                f"<strong>CVSS:</strong> {esc(cvss_display)} | "
                f"<strong>OWASP:</strong> {esc(f.owasp_category or 'Unclassified')}</p>"
                f"<p><strong>Description:</strong><br>{esc(f.description)}</p>"
                f"<p><strong>Impact:</strong><br>{esc(f.impact or 'Pending manual impact evaluation.')}</p>"
                f"<p><strong>Remediation:</strong><br>{esc(f.remediation or 'Review affected component and apply defensive controls.')}</p>"
                f"<p class='warn'><strong>Validation Limitations:</strong> "
                f"{esc(f.validation_limitations or 'Verify manually within authorized scope.')}</p>"
                f"<p class='mono'>Fingerprint: {esc(f.fingerprint_hash)}</p>"
                "</article>"
            )
        return "\n".join(blocks)

    asset_rows = (
        "\n".join(
            f"<li><code>{esc(a.asset_type)}</code>: <code>{esc(a.normalized_value)}</code> "
            f"({esc(', '.join(a.resolved_ips or []) or 'unresolved')})</li>"
            for a in assets[:100]
        )
        if assets
        else "<li class='muted'>No assets discovered yet.</li>"
    )

    sev = stats["severity_counts"]
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>{esc(title)}</title>
  <style>
    body {{ font-family: system-ui, -apple-system, sans-serif; max-width: 960px; margin: 2rem auto; padding: 0 1.2rem; color: #1a1f2c; line-height: 1.5; }}
    h1, h2 {{ border-bottom: 1px solid #d8dee9; padding-bottom: 0.35rem; }}
    table {{ border-collapse: collapse; width: 100%; margin: 1rem 0; }}
    th, td {{ border: 1px solid #d8dee9; padding: 0.5rem 0.75rem; text-align: right; }}
    th {{ background: #f3f6fa; }}
    .card {{ border: 1px solid #d8dee9; border-radius: 6px; padding: 1rem; margin: 1rem 0; background: #fff; }}
    .badge {{ display: inline-block; padding: 0.15rem 0.5rem; border-radius: 4px; font-size: 0.8rem; color: #fff; }}
    .sev-critical {{ background: #9b1c1c; }} .sev-high {{ background: #c81e1e; }}
    .sev-medium {{ background: #b45309; }} .sev-low {{ background: #1d4ed8; }} .sev-info {{ background: #4b5563; }}
    .meta {{ font-size: 0.9rem; color: #475569; }}
    .warn {{ background: #fef3c7; border-left: 4px solid #d97706; padding: 0.5rem 0.75rem; }}
    .notice {{ background: #eff6ff; border-left: 4px solid #2563eb; padding: 0.6rem 0.9rem; }}
    .mono {{ font-family: monospace; font-size: 0.8rem; color: #64748b; }}
    .muted {{ color: #64748b; font-style: italic; }}
  </style>
</head>
<body>
  <h1>{esc(title)}</h1>
  <section>
    <h2>Executive Summary</h2>
    <ul>
      <li><strong>Program:</strong> {esc(program.name)} (<code>{esc(program.platform)}</code>)</li>
      <li><strong>Authorization Reference:</strong> <code>{esc(program.authorization_reference)}</code> (status: <code>{esc(program.authorization_status)}</code>)</li>
      <li><strong>Generated (UTC):</strong> {esc(generated_at.isoformat())}</li>
      <li><strong>Verified In-Scope Assets:</strong> {stats['verified_assets_count']}</li>
      <li><strong>Findings Included:</strong> {stats['total_findings_included']} (Confirmed: {stats['confirmed_count']}, Needs Review: {stats['needs_review_count']}, Hypothesis: {stats['hypothesis_count']})</li>
    </ul>
    <table>
      <thead><tr><th>Critical</th><th>High</th><th>Medium</th><th>Low</th><th>Info</th></tr></thead>
      <tbody><tr><td>{sev['critical']}</td><td>{sev['high']}</td><td>{sev['medium']}</td><td>{sev['low']}</td><td>{sev['info']}</td></tr></tbody>
    </table>
  </section>
  <section>
    <h2>Confirmed Vulnerabilities</h2>
    {_render_cards(confirmed)}
  </section>
  <section>
    <h2>Unconfirmed Candidates (Requires Human Verification)</h2>
    <p class="notice">Advisory only: findings below have NOT been human-confirmed and must not be submitted as proven exploits without manual verification.</p>
    {_render_cards(unconfirmed)}
  </section>
  <section>
    <h2>Verified In-Scope Assets</h2>
    <ul>{asset_rows}</ul>
  </section>
</body>
</html>
"""


def generate_program_report(
    *,
    program: Program,
    findings: list[Finding],
    assets: list[Asset],
    report_format: ReportFormat = "markdown",
    title: str | None = None,
    include_unconfirmed: bool = True,
    base_dir: Path = DEFAULT_REPORTS_DIR,
) -> GeneratedReportArtifact:
    """Agent 09: Compiles findings & assets into a SHA-256 verified Markdown or HTML artifact."""
    selected = (
        list(findings)
        if include_unconfirmed
        else [f for f in findings if f.status == "confirmed"]
    )
    ordered = _sort_findings(selected)
    generated_at = datetime.now(timezone.utc)
    report_title = (title or f"Security Assessment Report — {program.name}").strip()[:255]
    stats = _compute_summary_stats(ordered, assets, include_unconfirmed=include_unconfirmed)

    if report_format == "html":
        rendered = _render_html(
            title=report_title,
            program=program,
            findings=ordered,
            assets=assets,
            stats=stats,
            generated_at=generated_at,
        )
        ext = "html"
    else:
        rendered = _render_markdown(
            title=report_title,
            program=program,
            findings=ordered,
            assets=assets,
            stats=stats,
            generated_at=generated_at,
        )
        ext = "md"

    content_bytes = rendered.encode("utf-8")
    digest = hashlib.sha256(content_bytes).hexdigest()

    # Program IDs are normally UUIDs; enforce a safe namespace and resolved
    # containment before creating any report artifact.
    program_namespace = str(program.id)
    if (
        not program_namespace
        or program_namespace in {".", ".."}
        or any(ch not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-" for ch in program_namespace)
    ):
        raise ValueError("Unsafe program identifier for report storage.")

    base_resolved = base_dir.resolve()
    program_dir = (base_resolved / program_namespace).resolve()
    try:
        program_dir.relative_to(base_resolved)
    except ValueError as exc:
        raise ValueError("Report storage path escapes configured root.") from exc
    program_dir.mkdir(parents=True, exist_ok=True)
    file_path = program_dir / f"{digest}.{ext}"
    if not file_path.exists():
        file_path.write_bytes(content_bytes)

    return GeneratedReportArtifact(
        title=report_title,
        report_format=report_format,
        content_bytes=content_bytes,
        storage_path=str(file_path),
        sha256_hash=digest,
        summary_stats=stats,
    )


def verify_and_read_report_artifact(
    storage_path: str,
    expected_sha256: str,
    *,
    allowed_base_dir: Path = DEFAULT_REPORTS_DIR,
) -> bytes:
    """Reads a stored report after enforcing path containment and SHA-256 tamper verification."""
    base_resolved = allowed_base_dir.resolve()
    raw_candidate = Path(storage_path)
    # Reject symlink components before resolving to prevent storage-root
    # symlink substitution from being accepted as a trusted artifact.
    current = raw_candidate if raw_candidate.is_absolute() else base_resolved / raw_candidate
    for component in (current, *current.parents):
        if component.is_symlink():
            raise PermissionError("Report artifact paths may not contain symlinks.")
    candidate = current.resolve()

    if base_resolved not in candidate.parents:
        raise PermissionError("Report path escapes allowed storage directory.")
    if not candidate.is_file():
        raise FileNotFoundError("Stored report artifact is missing from disk.")

    raw_bytes = candidate.read_bytes()
    actual_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    if actual_sha256 != expected_sha256:
        raise ValueError("Report artifact integrity check failed (SHA-256 mismatch).")
    return raw_bytes
