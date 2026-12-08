from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from typing import Any, Literal
from urllib.parse import parse_qs, urljoin, urlsplit

from pydantic import BaseModel, Field

_SCRIPT_SRC_RE = re.compile(r"""<script[^>]+src=["']([^"']+)["']""", re.IGNORECASE)
_HREF_ACTION_RE = re.compile(r"""(?:href|action)=["']([^"'#]+)["']""", re.IGNORECASE)

# Mines API, GraphQL, Auth, Admin, and REST endpoints from JS/SPA bundles
_JS_ROUTE_RE = re.compile(
    r"""["'`](/(?:api|rest|graphql|gql|v[0-9]+|auth|oauth|oidc|admin|internal|swagger|openapi|metrics|actuator|ftp|well-known|\.well-known)[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%${}-]{0,220})["'`]""",
    re.IGNORECASE,
)
_JS_FETCH_CALL_RE = re.compile(
    r"""(?:fetch|axios\.(?:get|post|put|patch|delete)|http\.(?:get|post|put|patch|delete))\(\s*["'`]([^"'`\s]{2,220})["'`]""",
    re.IGNORECASE,
)
_TEMPLATE_VAR_RE = re.compile(r"\$\{[^}]+\}")
_UUID_SEG_RE = re.compile(r"(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_INT_SEG_RE = re.compile(r"^\d{1,12}$")
_STATIC_EXT_RE = re.compile(
    r"(?i)\.(?:png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|otf|css|map|mp4|mp3|pdf)$"
)

_SENSITIVE_HEADER_KEYS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
        "x-access-token",
        "x-csrf-token",
        "x-xsrf-token",
    }
)

_OBJECT_PATH_HINTS = (
    "/user",
    "/users",
    "/account",
    "/accounts",
    "/profile",
    "/basket",
    "/baskets",
    "/cart",
    "/order",
    "/orders",
    "/invoice",
    "/invoices",
    "/address",
    "/addresses",
    "/card",
    "/cards",
    "/wallet",
    "/ticket",
    "/tickets",
    "/message",
    "/messages",
    "/document",
    "/documents",
    "/me",
    "/private",
    "/admin",
    "/rest/basket",
    "/api/users",
    "/api/cards",
    "/api/address",
    "/api/quantity",
)

_SENSITIVE_JSON_KEYS = frozenset(
    {
        "email",
        "userid",
        "user_id",
        "owner",
        "ownerid",
        "owner_id",
        "account",
        "accountid",
        "account_id",
        "address",
        "phone",
        "mobile",
        "role",
        "password",
        "passwordhash",
        "totpsecret",
        "token",
        "apikey",
        "api_key",
        "ssn",
        "cardnum",
        "card_number",
        "balance",
        "basketid",
        "orderid",
        "invoice",
        "secret",
    }
)


@dataclass(frozen=True)
class DiscoveredEndpoint:
    http_method: str
    normalized_path: str
    sample_path: str
    parameters: dict[str, Any] = field(default_factory=dict)
    auth_boundary: str = "unknown"
    owasp_wstg_categories: list[str] = field(default_factory=list)
    discovery_source: str = "js_crawler"


@dataclass(frozen=True)
class HarParsedEndpoint:
    origin: str
    host: str
    endpoint: DiscoveredEndpoint


@dataclass(frozen=True)
class ReplaySnapshot:
    status_code: int
    content_type: str
    body_text: str
    headers: dict[str, str] = field(default_factory=dict)


class IdorDiffVerdict(BaseModel):
    url: str
    http_method: str = "GET"
    is_vulnerable: bool = False
    finding_kind: Literal[
        "none",
        "horizontal_idor_bola",
        "unauth_sensitive_exposure",
        "weak_access_control_candidate",
    ] = "none"
    severity: Literal["info", "low", "medium", "high", "critical"] = "info"
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    owasp_category: str = "A01:2025-Broken Access Control"
    user_a_status: int
    user_b_status: int | None = None
    unauth_status: int | None = None
    similarity_user_b: float | None = None
    similarity_unauth: float | None = None
    sensitive_keys_matched: list[str] = Field(default_factory=list)
    rationale: str


def normalize_endpoint_path(raw_path: str) -> tuple[str, list[str], dict[str, list[str]]]:
    """Normalizes concrete IDs/UUIDs/template vars into parameterized paths for deduplication."""
    split = urlsplit(raw_path.strip())
    path = split.path or "/"
    if not path.startswith("/"):
        path = "/" + path

    # Convert JS template vars `${id}` into `{param}`
    path = _TEMPLATE_VAR_RE.sub("{param}", path)

    path_params: list[str] = []
    norm_segments: list[str] = []
    for seg in path.split("/"):
        if not seg:
            continue
        if seg.startswith(":") and len(seg) > 1:
            pname = seg[1:]
            path_params.append(pname)
            norm_segments.append(f"{{{pname}}}")
        elif seg.startswith("{") and seg.endswith("}") and len(seg) > 2:
            path_params.append(seg[1:-1])
            norm_segments.append(seg)
        elif _UUID_SEG_RE.match(seg):
            path_params.append("uuid")
            norm_segments.append("{uuid}")
        elif _INT_SEG_RE.match(seg):
            path_params.append("id")
            norm_segments.append("{id}")
        else:
            norm_segments.append(seg)

    normalized = "/" + "/".join(norm_segments)
    query_keys = sorted(parse_qs(split.query, keep_blank_values=True).keys())
    params: dict[str, list[str]] = {}
    if path_params:
        params["path"] = sorted(set(path_params))
    if query_keys:
        params["query"] = query_keys
    return normalized[:1000], path_params, params


def infer_wstg_categories(path: str, method: str, auth_boundary: str) -> list[str]:
    low = path.lower()
    cats: set[str] = set()
    if any(h in low for h in _OBJECT_PATH_HINTS) or "{id}" in low or "{uuid}" in low:
        cats.add("WSTG-ATHZ-04-IDOR")
    if any(k in low for k in ("/login", "/auth", "/oauth", "/token", "/jwt", "/session", "/password")):
        cats.add("WSTG-ATHN-01-AUTH")
    if "/graphql" in low or "/gql" in low:
        cats.add("WSTG-APIT-01-GRAPHQL")
    if "/admin" in low or auth_boundary == "admin":
        cats.add("WSTG-ATHZ-02-BFLA")
    if method in ("POST", "PUT", "PATCH", "DELETE"):
        cats.add("WSTG-INPV-05-INPUT")
    if not cats:
        cats.add("WSTG-INFO-05-SURFACE")
    return sorted(cats)


def extract_html_links_and_scripts(html_text: str, base_url: str) -> tuple[list[str], list[str]]:
    """Extracts resolved script URLs and page/form links from an HTML document."""
    scripts: list[str] = []
    seen_s: set[str] = set()
    for m in _SCRIPT_SRC_RE.finditer(html_text):
        raw = m.group(1).strip()
        if not raw or raw.startswith(("javascript:", "data:", "mailto:")):
            continue
        full = urljoin(base_url, raw)
        if full not in seen_s:
            seen_s.add(full)
            scripts.append(full)

    links: list[str] = []
    seen_l: set[str] = set()
    for m in _HREF_ACTION_RE.finditer(html_text):
        raw = m.group(1).strip()
        if not raw or raw.startswith(("javascript:", "data:", "mailto:", "tel:")):
            continue
        full = urljoin(base_url, raw)
        if full not in seen_l:
            seen_l.add(full)
            links.append(full)
    return scripts, links


def extract_routes_from_js(js_text: str, *, source: str = "js_bundle") -> list[DiscoveredEndpoint]:
    """Mines hidden REST, GraphQL, and SPA API routes from JavaScript source bundles."""
    seen: set[tuple[str, str]] = set()
    results: list[DiscoveredEndpoint] = []

    raw_candidates: list[tuple[str, str]] = []
    for m in _JS_ROUTE_RE.finditer(js_text):
        raw_candidates.append(("GET", m.group(1)))
    for m in _JS_FETCH_CALL_RE.finditer(js_text):
        candidate = m.group(1).strip()
        if candidate.startswith("/") or "://" in candidate:
            # Infer method if axios.post / http.delete etc. appeared in prefix
            prefix = m.group(0).split("(", 1)[0].lower()
            method = "GET"
            for verb in ("post", "put", "patch", "delete"):
                if f".{verb}" in prefix:
                    method = verb.upper()
                    break
            raw_candidates.append((method, candidate))

    for method, raw_target in raw_candidates:
        split = urlsplit(raw_target)
        sample_path = split.path or "/"
        if split.query:
            sample_path = f"{sample_path}?{split.query}"
        if not sample_path.startswith("/") or _STATIC_EXT_RE.search(split.path):
            continue
        norm_path, _pp, params = normalize_endpoint_path(sample_path)
        if norm_path in ("/", "/api", "/rest"):
            continue
        key = (method, norm_path)
        if key in seen:
            continue
        seen.add(key)

        auth_boundary = "admin" if "/admin" in norm_path.lower() else "unknown"
        params_with_sample = {**params, "sample_paths": [sample_path[:512]]}
        results.append(
            DiscoveredEndpoint(
                http_method=method,
                normalized_path=norm_path,
                sample_path=sample_path[:512],
                parameters=params_with_sample,
                auth_boundary=auth_boundary,
                owasp_wstg_categories=infer_wstg_categories(norm_path, method, auth_boundary),
                discovery_source=source,
            )
        )
    return results


def parse_openapi_spec(spec: dict[str, Any], *, source: str = "openapi_spec") -> list[DiscoveredEndpoint]:
    """Parses OpenAPI 3.x or Swagger 2.0 JSON into normalized DiscoveredEndpoint records."""
    if not isinstance(spec, dict) or not isinstance(spec.get("paths"), dict):
        return []

    base_path = str(spec.get("basePath") or "").rstrip("/")
    global_secured = bool(spec.get("security"))
    valid_methods = {"get", "post", "put", "patch", "delete", "head", "options"}
    results: list[DiscoveredEndpoint] = []

    for raw_path, ops in spec["paths"].items():
        if not isinstance(raw_path, str) or not isinstance(ops, dict):
            continue
        full_raw = f"{base_path}{raw_path}" if raw_path.startswith("/") else f"{base_path}/{raw_path}"
        norm_path, _, base_params = normalize_endpoint_path(full_raw)

        for method_key, op_obj in ops.items():
            if method_key.lower() not in valid_methods or not isinstance(op_obj, dict):
                continue
            method = method_key.upper()
            op_params: dict[str, list[str]] = {k: list(v) for k, v in base_params.items()}
            for param in op_obj.get("parameters") or []:
                if not isinstance(param, dict):
                    continue
                loc = str(param.get("in") or "query").lower()
                name = str(param.get("name") or "").strip()
                if name:
                    op_params.setdefault(loc, [])
                    if name not in op_params[loc]:
                        op_params[loc].append(name)

            op_sec = op_obj.get("security")
            if op_sec == []:
                auth_boundary = "public"
            elif op_sec or global_secured:
                auth_boundary = "admin" if "/admin" in norm_path.lower() else "authenticated"
            else:
                auth_boundary = "admin" if "/admin" in norm_path.lower() else "public"

            op_params["sample_paths"] = [full_raw[:512]]
            results.append(
                DiscoveredEndpoint(
                    http_method=method,
                    normalized_path=norm_path,
                    sample_path=full_raw[:512],
                    parameters=op_params,
                    auth_boundary=auth_boundary,
                    owasp_wstg_categories=infer_wstg_categories(norm_path, method, auth_boundary),
                    discovery_source=source,
                )
            )
    return results


def fingerprint_waf(headers: dict[str, str], body_excerpt: str = "") -> list[str]:
    """Identifies WAF / CDN vendors from response headers, cookies, and block signatures."""
    low_headers = {k.lower(): str(v).lower() for k, v in headers.items()}
    server = low_headers.get("server", "")
    set_cookie = low_headers.get("set-cookie", "")
    low_body = body_excerpt[:1500].lower()

    vendors: list[str] = []
    if "cf-ray" in low_headers or "cloudflare" in server or "__cf_bm" in set_cookie:
        vendors.append("Cloudflare")
    if (
        "x-amzn-waf" in " ".join(low_headers.keys())
        or "awselb" in set_cookie
        or ("x-amz-cf-id" in low_headers and "cloudfront" in server)
        or "request blocked by aws waf" in low_body
    ):
        vendors.append("AWS WAF / CloudFront")
    if "akamai-grn" in low_headers or "x-akamai-transformed" in low_headers or "ak_bmsc" in set_cookie or "akamai" in server:
        vendors.append("Akamai")
    if "x-iinfo" in low_headers or "imperva" in low_headers.get("x-cdn", "") or "visid_incap" in set_cookie:
        vendors.append("Imperva / Incapsula")
    if "x-sucuri-id" in low_headers or "sucuri" in server:
        vendors.append("Sucuri")
    if "bigipserver" in set_cookie or "x-wa-info" in low_headers:
        vendors.append("F5 BIG-IP")
    if "fastly-debug-digest" in low_headers or "fastly" in low_headers.get("x-served-by", ""):
        vendors.append("Fastly")
    if "mod_security" in server or "modsecurity" in low_body:
        vendors.append("ModSecurity")
    return sorted(set(vendors))


def parse_har_entries(payload: dict[str, Any] | list[dict[str, Any]]) -> list[HarParsedEndpoint]:
    """Parses Burp Suite / Browser HAR 1.2 exports or JSON request lists with strict secret scrubbing."""
    raw_entries: list[dict[str, Any]] = []
    if isinstance(payload, dict) and isinstance(payload.get("log"), dict):
        entries = payload["log"].get("entries") or []
        if not isinstance(entries, list):
            raise ValueError("Invalid HAR: log.entries must be an array.")
        raw_entries = [e for e in entries if isinstance(e, dict)]
    elif isinstance(payload, list):
        raw_entries = [e for e in payload if isinstance(e, dict)]
    else:
        raise ValueError("Invalid HAR: expected a HAR log object or an array of request entries.")
    if len(raw_entries) > 10000:
        raise ValueError("HAR ingestion limit exceeded: maximum 10000 entries.")

    parsed: list[HarParsedEndpoint] = []
    seen: set[tuple[str, str, str]] = set()
    if len(raw_entries) > 10000:
        raise ValueError("HAR ingestion limit exceeded: maximum 10000 entries.")

    for entry in raw_entries:
        req = entry.get("request") if isinstance(entry.get("request"), dict) else entry
        url = str(req.get("url") or "").strip()
        method = str(req.get("method") or "GET").upper().strip()
        if not url.startswith(("http://", "https://")) or method not in {
            "GET",
            "POST",
            "PUT",
            "PATCH",
            "DELETE",
            "HEAD",
            "OPTIONS",
        }:
            continue

        try:
            split = urlsplit(url)
            hostname = split.hostname
            port = split.port  # validates malformed/out-of-range ports
        except ValueError:
            continue
        if (
            split.scheme.lower() not in {"http", "https"}
            or not hostname
            or split.username is not None
            or split.password is not None
            or _STATIC_EXT_RE.search(split.path)
        ):
            continue

        # Rebuild authority without userinfo and canonicalize IPv6 literals.
        host_for_netloc = f"[{hostname.lower()}]" if ":" in hostname else hostname.lower()
        default_port = 443 if split.scheme.lower() == "https" else 80
        netloc = host_for_netloc if port in (None, default_port) else f"{host_for_netloc}:{port}"
        origin = f"{split.scheme.lower()}://{netloc}"
        sample_path = split.path or "/"
        if split.query:
            sample_path = f"{sample_path}?{split.query}"
        norm_path, _, params = normalize_endpoint_path(sample_path)

        # Inspect headers ONLY for auth boundary & safe header names (NEVER store values)
        raw_headers = req.get("headers") or []
        header_names: set[str] = set()
        if isinstance(raw_headers, list):
            for h in raw_headers:
                if isinstance(h, dict) and h.get("name"):
                    header_names.add(str(h["name"]).lower().strip())
        elif isinstance(raw_headers, dict):
            header_names = {str(k).lower().strip() for k in raw_headers.keys()}

        has_auth = bool(header_names & _SENSITIVE_HEADER_KEYS)
        if "/admin" in norm_path.lower():
            auth_boundary = "admin"
        elif has_auth:
            auth_boundary = "authenticated"
        else:
            auth_boundary = "public"

        # Extract JSON body key names only (never values, preventing PII/password capture)
        post_data = req.get("postData") if isinstance(req.get("postData"), dict) else {}
        body_text = str(post_data.get("text") or req.get("body") or "").strip()
        if body_text.startswith("{"):
            try:
                body_obj = json.loads(body_text)
                if isinstance(body_obj, dict) and body_obj:
                    params["json_keys"] = sorted(str(k)[:64] for k in body_obj.keys())[:30]
            except json.JSONDecodeError:
                pass

        key = (origin, method, norm_path)
        if key in seen:
            continue
        seen.add(key)

        params["sample_paths"] = [sample_path[:512]]
        params["auth_headers_present"] = sorted(header_names & _SENSITIVE_HEADER_KEYS)

        parsed.append(
            HarParsedEndpoint(
                origin=origin,
                host=split.hostname.lower(),
                endpoint=DiscoveredEndpoint(
                    http_method=method,
                    normalized_path=norm_path,
                    sample_path=sample_path[:512],
                    parameters=params,
                    auth_boundary=auth_boundary,
                    owasp_wstg_categories=infer_wstg_categories(norm_path, method, auth_boundary),
                    discovery_source="har_burp_import",
                ),
            )
        )
    return parsed


def _extract_json_keys(body_text: str) -> set[str]:
    try:
        parsed = json.loads(body_text)
    except (ValueError, TypeError):
        return set()
    keys: set[str] = set()

    def _walk(obj: Any, depth: int = 0) -> None:
        if depth > 4:
            return
        if isinstance(obj, dict):
            for k, v in obj.items():
                keys.add(str(k).lower())
                _walk(v, depth + 1)
        elif isinstance(obj, list):
            for item in obj[:5]:
                _walk(item, depth + 1)

    _walk(parsed)
    return keys


def _is_login_or_error_html(snapshot: ReplaySnapshot) -> bool:
    ct = snapshot.content_type.lower()
    if "html" not in ct:
        return False
    low = snapshot.body_text[:1500].lower()
    return any(tok in low for tok in ("<form", "login", "sign in", "unauthorized", "access denied"))


def _body_similarity(a: str, b: str) -> float:
    sa = a.strip()[:4000]
    sb = b.strip()[:4000]
    if not sa and not sb:
        return 1.0
    if not sa or not sb:
        return 0.0
    return round(SequenceMatcher(None, sa, sb).ratio(), 3)


def evaluate_idor_differential(
    *,
    url: str,
    http_method: str = "GET",
    user_a: ReplaySnapshot,
    user_b: ReplaySnapshot | None = None,
    unauth: ReplaySnapshot | None = None,
) -> IdorDiffVerdict:
    """
    Deterministic 2-Account IDOR/BOLA Differential Classifier.
    Compares User A (owner baseline) vs User B (cross-account) vs Unauthenticated responses
    with anti-false-positive filters for public catalogs and login HTML redirects.
    """
    if not (200 <= user_a.status_code < 300) or not user_a.body_text.strip():
        return IdorDiffVerdict(
            url=url,
            http_method=http_method,
            is_vulnerable=False,
            user_a_status=user_a.status_code,
            user_b_status=user_b.status_code if user_b else None,
            unauth_status=unauth.status_code if unauth else None,
            rationale=f"Baseline User A request did not return a non-empty 2xx response (HTTP {user_a.status_code}).",
        )

    split = urlsplit(url)
    norm_path, path_params, _ = normalize_endpoint_path(split.path or "/")
    low_path = (split.path or "/").lower()
    looks_object_scoped = bool(path_params) or any(h in low_path for h in _OBJECT_PATH_HINTS)

    a_json_keys = _extract_json_keys(user_a.body_text)
    sensitive_keys = sorted(a_json_keys & _SENSITIVE_JSON_KEYS)
    a_is_json = "json" in user_a.content_type.lower() or bool(a_json_keys)

    sim_b = _body_similarity(user_a.body_text, user_b.body_text) if user_b else None
    sim_u = _body_similarity(user_a.body_text, unauth.body_text) if unauth else None

    unauth_blocked = unauth is not None and (
        unauth.status_code in (401, 403, 404, 301, 302, 303, 307, 308)
        or (a_is_json and _is_login_or_error_html(unauth))
        or (sim_u is not None and sim_u < 0.45)
    )
    user_b_succeeded = user_b is not None and (200 <= user_b.status_code < 300) and not (
        a_is_json and _is_login_or_error_html(user_b)
    )
    unauth_succeeded = unauth is not None and (200 <= unauth.status_code < 300) and not (
        a_is_json and _is_login_or_error_html(unauth)
    )

    # Case 1 (Gold-standard Horizontal IDOR/BOLA): Unauth is blocked, yet User B reads User A's object
    if user_b_succeeded and unauth_blocked and sim_b is not None and sim_b >= 0.80:
        return IdorDiffVerdict(
            url=url,
            http_method=http_method,
            is_vulnerable=True,
            finding_kind="horizontal_idor_bola",
            severity="high",
            confidence=0.88 if (looks_object_scoped or sensitive_keys) else 0.78,
            user_a_status=user_a.status_code,
            user_b_status=user_b.status_code if user_b else None,
            unauth_status=unauth.status_code if unauth else None,
            similarity_user_b=sim_b,
            similarity_unauth=sim_u,
            sensitive_keys_matched=sensitive_keys,
            rationale=(
                f"Unauthenticated access was rejected (HTTP {unauth.status_code if unauth else 'N/A'}), "
                f"proving authentication is enforced, yet User B received HTTP {user_b.status_code if user_b else 'N/A'} "
                f"with {int(sim_b * 100)}% body similarity to User A's response."
            ),
        )

    # Case 2: Unauthenticated exposure of object-scoped or PII-bearing resource
    if unauth_succeeded and sim_u is not None and sim_u >= 0.80 and (looks_object_scoped and sensitive_keys):
        return IdorDiffVerdict(
            url=url,
            http_method=http_method,
            is_vulnerable=True,
            finding_kind="unauth_sensitive_exposure",
            severity="high",
            confidence=0.82,
            user_a_status=user_a.status_code,
            user_b_status=user_b.status_code if user_b else None,
            unauth_status=unauth.status_code if unauth else None,
            similarity_user_b=sim_b,
            similarity_unauth=sim_u,
            sensitive_keys_matched=sensitive_keys,
            rationale=(
                f"Object-scoped endpoint returned sensitive fields ({', '.join(sensitive_keys[:5])}) "
                f"to an unauthenticated caller (HTTP {unauth.status_code if unauth else 'N/A'}, "
                f"{int(sim_u * 100)}% match with User A)."
            ),
        )

    # Case 3: User B matched User A when unauth wasn't run, on an object-scoped sensitive endpoint
    if user_b_succeeded and unauth is None and sim_b is not None and sim_b >= 0.85 and (looks_object_scoped or sensitive_keys):
        return IdorDiffVerdict(
            url=url,
            http_method=http_method,
            is_vulnerable=True,
            finding_kind="weak_access_control_candidate",
            severity="medium",
            confidence=0.68,
            user_a_status=user_a.status_code,
            user_b_status=user_b.status_code if user_b else None,
            unauth_status=None,
            similarity_user_b=sim_b,
            similarity_unauth=None,
            sensitive_keys_matched=sensitive_keys,
            rationale=(
                f"User B received HTTP {user_b.status_code if user_b else 'N/A'} matching User A "
                f"({int(sim_b * 100)}%) on object-scoped endpoint '{norm_path}'; verify whether resource is intended to be shared."
            ),
        )

    # Otherwise clean (properly isolated or public non-sensitive catalog)
    return IdorDiffVerdict(
        url=url,
        http_method=http_method,
        is_vulnerable=False,
        user_a_status=user_a.status_code,
        user_b_status=user_b.status_code if user_b else None,
        unauth_status=unauth.status_code if unauth else None,
        similarity_user_b=sim_b,
        similarity_unauth=sim_u,
        sensitive_keys_matched=sensitive_keys,
        rationale=(
            "No IDOR/BOLA anomaly detected: cross-account access was denied, returned distinct user data, "
            "or endpoint serves public non-sensitive catalog content."
        ),
    )
