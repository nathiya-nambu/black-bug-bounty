from __future__ import annotations

from app.agents.surface_extractors import (
    ReplaySnapshot,
    evaluate_idor_differential,
    extract_routes_from_js,
    fingerprint_waf,
    parse_har_entries,
    parse_openapi_spec,
)


def test_js_and_openapi_extractors_normalize_ids_and_wstg_tags() -> None:
    js_bundle = """
        const a = '/rest/basket/42';
        const b = `/api/Users/${userId}?include=profile`;
        axios.post('/api/Feedbacks', body);
        const img = '/assets/logo.png';
    """
    routes = extract_routes_from_js(js_bundle)
    norm_paths = {r.normalized_path for r in routes}
    assert "/rest/basket/{id}" in norm_paths
    assert "/api/Users/{param}" in norm_paths
    assert "/api/Feedbacks" in norm_paths
    assert all(not p.endswith(".png") for p in norm_paths)

    basket = next(r for r in routes if r.normalized_path == "/rest/basket/{id}")
    assert "WSTG-ATHZ-04-IDOR" in basket.owasp_wstg_categories
    assert basket.parameters["sample_paths"] == ["/rest/basket/42"]

    spec = {
        "openapi": "3.0.3",
        "security": [{"bearerAuth": []}],
        "paths": {
            "/api/v1/invoices/{invoiceId}": {
                "get": {"parameters": [{"name": "invoiceId", "in": "path"}]},
            },
            "/api/v1/health": {
                "get": {"security": []},
            },
        },
    }
    oa_routes = parse_openapi_spec(spec)
    assert len(oa_routes) == 2
    inv = next(r for r in oa_routes if "invoices" in r.normalized_path)
    hlth = next(r for r in oa_routes if "health" in r.normalized_path)
    assert inv.auth_boundary == "authenticated"
    assert hlth.auth_boundary == "public"


def test_har_parser_rejects_userinfo_and_canonicalizes_ipv6_origin() -> None:
    from app.agents.surface_extractors import parse_har_entries

    payload = [
        {"request": {"method": "GET", "url": "https://alice:secret@example.test/api/me", "headers": []}},
        {"request": {"method": "GET", "url": "https://[2001:db8::1]:8443/api/items", "headers": []}},
        {"request": {"method": "GET", "url": "https://example.test:99999/api/bad", "headers": []}},
    ]
    parsed = parse_har_entries(payload)
    assert len(parsed) == 1
    assert parsed[0].origin == "https://[2001:db8::1]:8443"
    assert "alice" not in parsed[0].origin and "secret" not in parsed[0].origin


def test_har_parser_caps_entry_count() -> None:
    from app.agents.surface_extractors import parse_har_entries

    payload = [{"request": {"method": "GET", "url": f"https://example.test/api/{i}", "headers": []}} for i in range(10001)]
    with pytest.raises(ValueError, match="maximum 10000"):
        parse_har_entries(payload)


def test_har_parser_scrubs_secrets_and_filters_static_assets() -> None:
    secret_jwt = "Bearer eyJhbGciOiJIUzI1NiJ9.SUPER_SECRET_PAYLOAD.SIG"
    har = {
        "log": {
            "version": "1.2",
            "entries": [
                {
                    "request": {
                        "method": "POST",
                        "url": "https://shop.example.test/api/v1/orders/987?expand=items",
                        "headers": [
                            {"name": "Authorization", "value": secret_jwt},
                            {"name": "Cookie", "value": "session=SECRET_COOKIE_999"},
                        ],
                        "postData": {"text": '{"amount": 100, "shippingAddress": "123 Secret St"}'},
                    }
                },
                {
                    "request": {
                        "method": "GET",
                        "url": "https://shop.example.test/static/app.png",
                        "headers": [],
                    }
                },
            ],
        }
    }
    parsed = parse_har_entries(har)
    assert len(parsed) == 1
    ep = parsed[0].endpoint
    assert ep.normalized_path == "/api/v1/orders/{id}"
    assert ep.auth_boundary == "authenticated"
    assert ep.parameters["json_keys"] == ["amount", "shippingAddress"]
    # Secrets and values must NEVER appear anywhere in parsed output
    serialized = str(ep.parameters)
    assert "SUPER_SECRET_PAYLOAD" not in serialized
    assert "SECRET_COOKIE_999" not in serialized
    assert "123 Secret St" not in serialized


def test_waf_fingerprinter_detects_major_vendors() -> None:
    vendors = fingerprint_waf(
        {"Server": "cloudflare", "CF-Ray": "8a12345-MAA", "Set-Cookie": "__cf_bm=abc"},
        "",
    )
    assert vendors == ["Cloudflare"]

    imperva = fingerprint_waf({"X-Iinfo": "12-345", "X-CDN": "Imperva"}, "")
    assert imperva == ["Imperva / Incapsula"]


def test_idor_differential_engine_catches_bola_and_rejects_false_positives() -> None:
    # 1. Gold-standard Horizontal IDOR/BOLA (Unauth=401, User A=200, User B=200 same basket)
    v_bola = evaluate_idor_differential(
        url="https://shop.example.test/rest/basket/6",
        user_a=ReplaySnapshot(200, "application/json", '{"id":6,"email":"alice@test","items":["apple"]}'),
        user_b=ReplaySnapshot(200, "application/json", '{"id":6,"email":"alice@test","items":["apple"]}'),
        unauth=ReplaySnapshot(401, "application/json", '{"error":"Unauthorized"}'),
    )
    assert v_bola.is_vulnerable is True
    assert v_bola.finding_kind == "horizontal_idor_bola"
    assert v_bola.severity == "high"
    assert "email" in v_bola.sensitive_keys_matched

    # 2. Properly isolated endpoint (User B=403) -> NOT vulnerable
    v_safe = evaluate_idor_differential(
        url="https://shop.example.test/rest/basket/6",
        user_a=ReplaySnapshot(200, "application/json", '{"id":6,"email":"alice@test"}'),
        user_b=ReplaySnapshot(403, "application/json", '{"error":"Forbidden"}'),
        unauth=ReplaySnapshot(401, "application/json", '{"error":"Unauthorized"}'),
    )
    assert v_safe.is_vulnerable is False

    # 3. Public catalog (non-sensitive, identical for everyone incl. unauth) -> NOT false positive
    v_pub = evaluate_idor_differential(
        url="https://shop.example.test/api/Products",
        user_a=ReplaySnapshot(200, "application/json", '{"products":[{"name":"Apple Juice","price":1.99}]}'),
        user_b=ReplaySnapshot(200, "application/json", '{"products":[{"name":"Apple Juice","price":1.99}]}'),
        unauth=ReplaySnapshot(200, "application/json", '{"products":[{"name":"Apple Juice","price":1.99}]}'),
    )
    assert v_pub.is_vulnerable is False

    # 4. Login HTML fallback on JSON API -> NOT false positive
    v_login = evaluate_idor_differential(
        url="https://shop.example.test/api/Users/6",
        user_a=ReplaySnapshot(200, "application/json", '{"id":6,"email":"alice@test"}'),
        user_b=ReplaySnapshot(200, "text/html", "<html><body><form>Please Sign In</form></body></html>"),
        unauth=ReplaySnapshot(401, "application/json", '{"error":"Unauthorized"}'),
    )
    assert v_login.is_vulnerable is False
