from __future__ import annotations

import httpx

from app.agents.active_safe_check import (
    _analyze_http_response,
    _fetch_with_scope_checks,
    redact_http_headers,
    redact_set_cookie_header,
)
from app.scope_engine.evaluator import PolicyRule, ScopeGuardian, ScopePolicy


def _guardian_with_dns(dns_map: dict[str, list[str]]) -> ScopeGuardian:
    def _resolve(hostname: str, _timeout: int) -> list[str]:
        if hostname not in dns_map:
            raise OSError(f"NXDOMAIN: {hostname}")
        return dns_map[hostname]

    policy = ScopePolicy(
        program_id="prog-13",
        authorization_status="verified",
        max_requests_per_second=5.0,
        allow_private_ips=False,
        require_human_approval_for_active=True,
        rules=(
            PolicyRule(
                id="r1",
                rule_type="include",
                asset_type="domain",
                normalized_pattern="app.safe-lab.test",
                allowed_modes=("passive_recon", "active_safe_check"),
            ),
        ),
    )
    return ScopeGuardian(policy=policy, resolver=_resolve)


def test_agent_06_blocks_ssrf_and_out_of_scope_redirects_before_following() -> None:
    requested_urls: list[str] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        requested_urls.append(str(request.url))
        if request.url.path == "/to-meta":
            return httpx.Response(302, headers={"Location": "http://169.254.169.254/latest/meta-data/"})
        if request.url.path == "/to-evil":
            return httpx.Response(302, headers={"Location": "https://evil.outside.test/steal"})
        return httpx.Response(200, text="ok")

    guardian = _guardian_with_dns(
        {"app.safe-lab.test": ["93.184.216.34"], "evil.outside.test": ["93.184.216.34"]}
    )

    with httpx.Client(transport=httpx.MockTransport(_handler)) as client:
        resp_meta, hops_meta, warnings_meta = _fetch_with_scope_checks(
            client, guardian, "https://app.safe-lab.test/to-meta"
        )
        assert resp_meta.status_code == 302
        assert len(hops_meta) == 1
        assert any("ssrf_metadata_blocked" in w for w in warnings_meta)

        resp_evil, hops_evil, warnings_evil = _fetch_with_scope_checks(
            client, guardian, "https://app.safe-lab.test/to-evil"
        )
        assert resp_evil.status_code == 302
        assert len(hops_evil) == 1
        assert any("not_in_scope" in w for w in warnings_evil)

    assert all("169.254.169.254" not in u and "evil.outside.test" not in u for u in requested_urls)


def test_agent_06_redacts_sensitive_headers_and_cookie_tokens() -> None:
    raw_secret_cookie = "session_id=SUPER_SECRET_JWT_999; Path=/; HttpOnly"
    redacted_cookie = redact_set_cookie_header(raw_secret_cookie)
    assert "SUPER_SECRET_JWT_999" not in redacted_cookie
    assert redacted_cookie == "session_id=[REDACTED]; Path=/; HttpOnly"

    headers = httpx.Headers(
        [
            ("Authorization", "Bearer top-secret-token"),
            ("X-Api-Key", "api-key-12345"),
            ("Set-Cookie", raw_secret_cookie),
            ("Server", "nginx/1.27.5"),
        ]
    )
    scrubbed = redact_http_headers(headers)
    assert scrubbed["authorization"] == "[REDACTED]"
    assert scrubbed["x-api-key"] == "[REDACTED]"
    assert scrubbed["set-cookie"] == ["session_id=[REDACTED]; Path=/; HttpOnly"]
    assert scrubbed["server"] == "nginx/1.27.5"


def test_agent_06_detects_insecure_headers_cors_and_cookies_as_hypotheses() -> None:
    headers = httpx.Headers(
        [
            ("Server", "Express/4.18.2"),
            ("X-Powered-By", "Express"),
            ("Access-Control-Allow-Origin", "*"),
            ("Access-Control-Allow-Credentials", "true"),
            ("Set-Cookie", "sid=secret_val_abc; Path=/"),
        ]
    )
    findings = _analyze_http_response(
        final_url="https://app.safe-lab.test/",
        scheme="https",
        headers=headers,
    )
    rule_ids = {f["rule_id"] for f in findings}
    assert "http.header.missing_csp" in rule_ids
    assert "http.header.missing_nosniff" in rule_ids
    assert "http.header.missing_clickjacking_defense" in rule_ids
    assert "http.header.missing_hsts" in rule_ids
    assert "http.cors.wildcard_with_credentials" in rule_ids
    assert "http.cookie.insecure_flags.sid" in rule_ids
    assert "http.header.tech_banner_disclosure" in rule_ids

    cookie_finding = next(f for f in findings if f["rule_id"] == "http.cookie.insecure_flags.sid")
    assert "secret_val_abc" not in cookie_finding["description"]
