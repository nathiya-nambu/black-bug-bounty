from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from app.scope_engine.evaluator import PolicyRule, ScopeGuardian, ScopePolicy
from app.scope_engine.normalizer import NormalizationError, normalize_scope_pattern, normalize_target_url


def _fake_resolver(dns_map: dict[str, list[str]]):
    def _resolve(hostname: str, _timeout: int) -> list[str]:
        if hostname not in dns_map:
            raise OSError(f"NXDOMAIN: {hostname}")
        return dns_map[hostname]

    return _resolve


def _sample_policy(
    *,
    auth_status: str = "verified",
    allow_private_ips: bool = False,
    window_start: datetime | None = None,
    window_end: datetime | None = None,
) -> ScopePolicy:
    return ScopePolicy(
        program_id="prog-001",
        authorization_status=auth_status,
        max_requests_per_second=2.0,
        allow_private_ips=allow_private_ips,
        require_human_approval_for_active=True,
        testing_window_start=window_start,
        testing_window_end=window_end,
        rules=(
            PolicyRule(
                id="inc-domain",
                rule_type="include",
                asset_type="domain",
                normalized_pattern="example.test",
                allowed_modes=("passive_recon", "active_safe_check"),
            ),
            PolicyRule(
                id="inc-wild",
                rule_type="include",
                asset_type="wildcard",
                normalized_pattern="*.app.example.test",
                allowed_modes=("passive_recon",),
            ),
            PolicyRule(
                id="exc-payments",
                rule_type="exclude",
                asset_type="domain",
                normalized_pattern="payments.app.example.test",
            ),
            PolicyRule(
                id="exc-admin",
                rule_type="exclude",
                asset_type="url_prefix",
                normalized_pattern="https://example.test/admin",
            ),
            PolicyRule(
                id="exc-cidr",
                rule_type="exclude",
                asset_type="ip_cidr",
                normalized_pattern="93.184.216.128/25",
            ),
        ),
    )


def test_url_normalization_and_parser_confusion_defenses() -> None:
    norm = normalize_target_url("HTTPS://Example.Test.:443/public/../api//v1")
    assert norm.canonical_url == "https://example.test/api/v1"
    assert norm.hostname == "example.test"
    assert norm.port is None

    for malicious in (
        "file:///etc/passwd",
        "gopher://127.0.0.1:6379/_INFO",
        "javascript:alert(1)",
        "https://example.test@evil.test/",
        "https://evil.test\\@example.test/",
        "http://2130706433/",
        "http://0x7f000001/",
        "http://127.1/",
        "https://example.test/%00admin",
    ):
        with pytest.raises(NormalizationError):
            normalize_target_url(malicious)


def test_exact_domain_wildcard_and_exclusion_precedence() -> None:
    dns = {
        "example.test": ["93.184.216.34"],
        "api.app.example.test": ["93.184.216.34"],
        "app.example.test": ["93.184.216.34"],
        "evilapp.example.test": ["93.184.216.34"],
        "payments.app.example.test": ["93.184.216.34"],
    }
    guardian = ScopeGuardian(_sample_policy(), resolver=_fake_resolver(dns))

    # Allowed exact domain & wildcard subdomain
    assert guardian.evaluate("https://example.test/login").allowed is True
    assert guardian.evaluate("https://api.app.example.test/v1").allowed is True

    # Strict wildcard boundary: bare apex and suffix-spoofed domains denied
    assert guardian.evaluate("https://app.example.test").reason_code == "not_in_scope"
    assert guardian.evaluate("https://evilapp.example.test").reason_code == "not_in_scope"

    # Explicit domain exclusion beats wildcard include
    excluded_domain = guardian.evaluate("https://payments.app.example.test/checkout")
    assert excluded_domain.allowed is False
    assert excluded_domain.reason_code == "excluded_by_scope_rule"

    # Path traversal cannot bypass /admin url_prefix exclusion
    traversal = guardian.evaluate("https://example.test/public/../admin/users")
    assert traversal.allowed is False
    assert traversal.reason_code == "excluded_by_scope_rule"

    # Non-matching sibling path (/administration) is not falsely excluded by /admin
    assert guardian.evaluate("https://example.test/administration").allowed is True


def test_ssrf_blocks_private_loopback_metadata_ipv6_mapped_and_rebinding() -> None:
    dns = {
        "loopback.app.example.test": ["127.0.0.1"],
        "rfc1918.app.example.test": ["10.0.0.15"],
        "metadata.app.example.test": ["169.254.169.254"],
        "v6loop.app.example.test": ["::1"],
        "v6mapped.app.example.test": ["::ffff:127.0.0.1"],
        "v6meta.app.example.test": ["::ffff:169.254.169.254"],
        "rebind.app.example.test": ["93.184.216.34", "192.168.1.50"],
        "excludedcidr.app.example.test": ["93.184.216.142"],
    }
    guardian = ScopeGuardian(_sample_policy(), resolver=_fake_resolver(dns))

    for host in (
        "loopback.app.example.test",
        "rfc1918.app.example.test",
        "metadata.app.example.test",
        "v6loop.app.example.test",
        "v6mapped.app.example.test",
        "v6meta.app.example.test",
        "rebind.app.example.test",
    ):
        res = guardian.evaluate(f"https://{host}/")
        assert res.allowed is False, f"Expected SSRF block for {host}"
        assert res.reason_code.startswith("ssrf_")

    # Resolved IP matching an explicit exclude CIDR is blocked
    cidr_res = guardian.evaluate("https://excludedcidr.app.example.test/")
    assert cidr_res.allowed is False
    assert cidr_res.reason_code == "excluded_by_ip_cidr"

    # Unresolvable DNS fails closed
    nx = guardian.evaluate("https://missing.app.example.test/")
    assert nx.allowed is False
    assert nx.reason_code == "dns_resolution_failed"

    # Even with allow_private_ips=True (local lab mode), cloud metadata IP stays unconditionally blocked
    lab_guardian = ScopeGuardian(_sample_policy(allow_private_ips=True), resolver=_fake_resolver(dns))
    assert lab_guardian.evaluate("https://loopback.app.example.test/").allowed is True
    meta_blocked = lab_guardian.evaluate("https://metadata.app.example.test/")
    assert meta_blocked.allowed is False
    assert meta_blocked.reason_code == "ssrf_metadata_blocked"


def test_redirect_validation_blocks_out_of_scope_and_ssrf_hops() -> None:
    dns = {
        "example.test": ["93.184.216.34"],
        "api.app.example.test": ["93.184.216.34"],
        "evil.other.test": ["93.184.216.34"],
    }
    guardian = ScopeGuardian(_sample_policy(), resolver=_fake_resolver(dns))

    # Relative in-scope redirect allowed
    ok = guardian.validate_redirect("https://example.test/start", "/dashboard")
    assert ok.allowed is True
    assert ok.normalized_url == "https://example.test/dashboard"

    # Relative redirect into excluded /admin blocked
    to_admin = guardian.validate_redirect("https://example.test/start", "../admin/panel")
    assert to_admin.allowed is False
    assert "excluded_by_scope_rule" in to_admin.reason_code

    # Cross-domain out-of-scope redirect blocked
    to_evil = guardian.validate_redirect("https://example.test/start", "https://evil.other.test/steal")
    assert to_evil.allowed is False
    assert "not_in_scope" in to_evil.reason_code

    # Redirect to AWS/GCP metadata IP blocked
    to_meta = guardian.validate_redirect(
        "https://example.test/start", "http://169.254.169.254/latest/meta-data/"
    )
    assert to_meta.allowed is False
    assert "ssrf_metadata_blocked" in to_meta.reason_code


def test_authorization_window_mode_and_human_approval_gates() -> None:
    dns = {"example.test": ["93.184.216.34"], "api.app.example.test": ["93.184.216.34"]}
    now = datetime.now(timezone.utc)

    # Draft program fails closed
    draft = ScopeGuardian(_sample_policy(auth_status="draft"), resolver=_fake_resolver(dns))
    assert draft.evaluate("https://example.test").reason_code == "program_not_authorized"

    # Expired window fails closed
    expired = ScopeGuardian(
        _sample_policy(window_start=now - timedelta(days=5), window_end=now - timedelta(days=1)),
        resolver=_fake_resolver(dns),
    )
    assert expired.evaluate("https://example.test", now_utc=now).reason_code == "outside_testing_window"

    # Active mode on passive-only rule denied
    guardian = ScopeGuardian(_sample_policy(), resolver=_fake_resolver(dns))
    mode_denied = guardian.evaluate("https://api.app.example.test", execution_mode="active_safe_check")
    assert mode_denied.allowed is False
    assert mode_denied.reason_code == "execution_mode_not_permitted"

    # Active mode on rule permitting active_safe_check still requires human approval
    needs_approval = guardian.evaluate("https://example.test", execution_mode="active_safe_check")
    assert needs_approval.allowed is False
    assert needs_approval.reason_code == "human_approval_required"
    assert needs_approval.requires_human_approval is True

    # Explicitly approved active check passes
    approved = guardian.evaluate(
        "https://example.test", execution_mode="active_safe_check", human_approved=True
    )
    assert approved.allowed is True


def test_scope_pattern_normalization_validation() -> None:
    assert normalize_scope_pattern("domain", "App.Example.TEST.") == "app.example.test"
    assert normalize_scope_pattern("wildcard", "*.Sub.Example.TEST") == "*.sub.example.test"
    assert normalize_scope_pattern("url_prefix", "HTTPS://Example.Test:443/admin/") == "https://example.test/admin"
    assert normalize_scope_pattern("ip_cidr", "198.51.100.5/24") == "198.51.100.0/24"

    with pytest.raises(NormalizationError):
        normalize_scope_pattern("domain", "*.example.test")
    with pytest.raises(NormalizationError):
        normalize_scope_pattern("wildcard", "example.test")
    with pytest.raises(NormalizationError):
        normalize_scope_pattern("url_prefix", "example.test/admin")
