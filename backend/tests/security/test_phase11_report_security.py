from __future__ import annotations

import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest

from app.agents.report_generator import (
    generate_program_report,
    verify_and_read_report_artifact,
)


def _mock_program():
    return SimpleNamespace(
        id=uuid.uuid4(),
        name='Acme <script>alert("prog")</script>',
        platform="local_lab",
        authorization_reference="LAB-AUTH-11",
        authorization_status="verified",
    )


def _mock_findings():
    return [
        SimpleNamespace(
            title='<img src=x onerror=alert(1)> Reflected XSS',
            severity="high",
            status="confirmed",
            confidence=0.95,
            cvss_score=7.4,
            owasp_category="A03:2021-Injection",
            fingerprint_hash="a" * 64,
            description="Payload <script>evil()</script> reflected in response.",
            impact="Session theft via <svg onload=alert(2)>.",
            remediation="Encode output using html.escape().",
            validation_limitations="Verified in local lab only.",
        ),
        SimpleNamespace(
            title="Unverified Static SQLi Hypothesis",
            severity="medium",
            status="needs_review",
            confidence=0.55,
            cvss_score=6.5,
            owasp_category="A03:2021-Injection",
            fingerprint_hash="b" * 64,
            description="Static taint flow only.",
            impact="Potential SQLi.",
            remediation="Parameterize queries.",
            validation_limitations="Not manually reproduced yet.",
        ),
    ]


def test_html_report_escapes_all_xss_payloads_and_separates_confirmed_findings(
    tmp_path: Path,
) -> None:
    artifact = generate_program_report(
        program=_mock_program(),
        findings=_mock_findings(),
        assets=[],
        report_format="html",
        include_unconfirmed=True,
        base_dir=tmp_path,
    )
    html_text = artifact.content_bytes.decode("utf-8")

    # Zero raw XSS tags or event handlers anywhere in rendered HTML
    assert "<script>" not in html_text
    assert "<img src=x" not in html_text
    assert "<svg onload=" not in html_text
    assert "&lt;script&gt;alert(&quot;prog&quot;)&lt;/script&gt;" in html_text
    assert "&lt;img src=x onerror=alert(1)&gt;" in html_text

    # Confirmed vs. unconfirmed sections clearly separated
    assert "Confirmed Vulnerabilities" in html_text
    assert "Unconfirmed Candidates (Requires Human Verification)" in html_text
    assert artifact.summary_stats["confirmed_count"] == 1
    assert artifact.summary_stats["needs_review_count"] == 1


def test_confirmed_only_filter_excludes_hypotheses(tmp_path: Path) -> None:
    artifact = generate_program_report(
        program=_mock_program(),
        findings=_mock_findings(),
        assets=[],
        report_format="markdown",
        include_unconfirmed=False,
        base_dir=tmp_path,
    )
    md_text = artifact.content_bytes.decode("utf-8")
    assert artifact.summary_stats["total_findings_included"] == 1
    assert "Unverified Static SQLi Hypothesis" not in md_text


def test_report_integrity_detects_tampering_and_blocks_path_traversal(tmp_path: Path) -> None:
    artifact = generate_program_report(
        program=_mock_program(),
        findings=_mock_findings(),
        assets=[],
        report_format="markdown",
        base_dir=tmp_path,
    )

    # Valid read succeeds
    raw = verify_and_read_report_artifact(
        artifact.storage_path, artifact.sha256_hash, allowed_base_dir=tmp_path
    )
    assert raw == artifact.content_bytes

    # Path traversal outside allowed_base_dir blocked
    with pytest.raises(PermissionError):
        verify_and_read_report_artifact(
            "/etc/passwd", artifact.sha256_hash, allowed_base_dir=tmp_path
        )

    # Tampering with stored file fails closed on SHA-256 verification
    Path(artifact.storage_path).write_bytes(b"TAMPERED CONTENT")
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        verify_and_read_report_artifact(
            artifact.storage_path, artifact.sha256_hash, allowed_base_dir=tmp_path
        )
