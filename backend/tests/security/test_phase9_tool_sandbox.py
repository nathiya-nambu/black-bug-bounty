from __future__ import annotations

import pytest

from app.tools.parsers import parse_gitleaks_json, parse_sarif_210
from app.tools.runner import (
    ToolSandboxError,
    load_tool_allowlist,
    validate_tool_invocation,
)


def test_allowlist_blocks_unlisted_tools_disallowed_flags_and_injection_chars() -> None:
    al = load_tool_allowlist()

    # Unlisted binary fails closed
    with pytest.raises(ToolSandboxError) as exc1:
        validate_tool_invocation(al, "rm", ["-rf", "/"])
    assert exc1.value.code == "tool_not_allowlisted"

    # Disallowed flag on allowlisted tool fails closed
    with pytest.raises(ToolSandboxError) as exc2:
        validate_tool_invocation(al, "semgrep", ["--evil-flag"])
    assert exc2.value.code == "flag_not_allowlisted"

    # Newline / null-byte injection in argument fails closed
    with pytest.raises(ToolSandboxError) as exc3:
        validate_tool_invocation(al, "semgrep", ["--quiet", "target\n;id"])
    assert exc3.value.code == "unsafe_argument"

    # Active tool requires human approval
    with pytest.raises(ToolSandboxError) as exc4:
        validate_tool_invocation(al, "httpx_probe", ["-silent", "-u", "https://example.test"])
    assert exc4.value.code == "tool_approval_required"

    # Valid static tool invocation succeeds and clamps timeout
    policy, argv, timeout = validate_tool_invocation(
        al, "semgrep", ["--sarif", "--quiet", "/app/storage"], timeout_seconds=9999
    )
    assert policy.name == "semgrep"
    assert argv == ["semgrep", "--sarif", "--quiet", "/app/storage"]
    assert timeout == policy.max_timeout_seconds


def test_gitleaks_parser_redacts_secrets_and_deduplicates() -> None:
    raw_secret = "AKIAIOSFODNN7EXAMPLE999"
    entries = [
        {
            "RuleID": "aws-access-token",
            "Description": "AWS Access Key",
            "File": "config/prod.env",
            "StartLine": 12,
            "Secret": raw_secret,
            "Commit": "abc1234",
        },
        {
            "RuleID": "aws-access-token",
            "Description": "AWS Access Key",
            "File": "config/prod.env",
            "StartLine": 12,
            "Secret": raw_secret,
            "Commit": "abc1234",
        },
    ]
    findings = parse_gitleaks_json("prog-123", entries)
    assert len(findings) == 1
    assert raw_secret not in findings[0].description
    assert findings[0].severity == "high"
    assert findings[0].raw_metadata["secret_redacted"] is True


def test_sarif_210_parser_normalizes_and_deduplicates_results() -> None:
    sample_sarif = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Semgrep OSS",
                        "rules": [
                            {
                                "id": "python.lang.security.audit.sqli",
                                "name": "SQL Injection Risk",
                                "defaultConfiguration": {"level": "error"},
                            }
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": "python.lang.security.audit.sqli",
                        "message": {"text": "Unsanitized user input in SQL query."},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "app/db/query.py"},
                                    "region": {"startLine": 42},
                                }
                            }
                        ],
                    }
                ],
            }
        ],
    }
    findings = parse_sarif_210("prog-123", sample_sarif)
    assert len(findings) == 1
    assert findings[0].title == "SQL Injection Risk"
    assert findings[0].severity == "high"
    assert findings[0].file_path == "app/db/query.py"
    assert findings[0].start_line == 42


def test_allowlist_loader_fails_closed_for_malformed_entry(tmp_path) -> None:
    path = tmp_path / "allowlist.yaml"
    path.write_text(
        "version: '1'\ndefaults: {}\ntools:\n  semgrep:\n    max_timeout_seconds: 0\n",
        encoding="utf-8",
    )
    with pytest.raises(ToolSandboxError) as exc:
        load_tool_allowlist(path)
    assert exc.value.code == "allowlist_invalid"
