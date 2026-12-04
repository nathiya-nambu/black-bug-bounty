from __future__ import annotations

from app.agents.program_intel import analyze_program_policy


def test_agent_01_extracts_scope_exclusions_rate_limits_and_prohibited_techniques() -> None:
    policy = """
    Program: Acme Bug Bounty (https://hackerone.com/acme-lab)
    Testing window: 2026-01-01 to 2026-12-31 UTC

    In Scope:
    - *.app.acme.test
    - api.acme.test
    - https://portal.acme.test/v1

    Out of Scope:
    - payments.app.acme.test
    - https://portal.acme.test/v1/admin

    Rules:
    - Maximum 5 requests per second.
    - No DoS, social engineering, or credential stuffing.
    """
    result = analyze_program_policy(policy)

    assert result.authorization_status == "draft"
    assert result.requires_human_confirmation is True
    assert result.detected_max_rps == 5.0
    assert "denial_of_service" in result.prohibited_techniques
    assert "social_engineering" in result.prohibited_techniques
    assert "credential_stuffing" in result.prohibited_techniques

    includes = {(r.asset_type, r.normalized_pattern) for r in result.proposed_rules if r.rule_type == "include"}
    excludes = {(r.asset_type, r.normalized_pattern) for r in result.proposed_rules if r.rule_type == "exclude"}

    assert ("wildcard", "*.app.acme.test") in includes
    assert ("domain", "api.acme.test") in includes
    assert ("url_prefix", "https://portal.acme.test/v1") in includes
    assert ("domain", "payments.app.acme.test") in excludes
    assert ("url_prefix", "https://portal.acme.test/v1/admin") in excludes
    assert result.missing_information == []


def test_agent_01_flags_missing_authorization_and_never_auto_authorizes() -> None:
    bare_text = "Just look at example.test for bugs."
    result = analyze_program_policy(bare_text)

    assert result.authorization_status == "draft"
    assert result.requires_human_confirmation is True
    assert any("authorization reference" in msg.lower() for msg in result.missing_information)
    assert any("rate limit" in msg.lower() for msg in result.missing_information)
    assert any("testing time window" in msg.lower() for msg in result.missing_information)
