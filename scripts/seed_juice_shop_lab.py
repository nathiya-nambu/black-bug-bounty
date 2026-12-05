#!/usr/bin/env python3
"""Seeds an authorized local OWASP Juice Shop lab program via the authenticated FastAPI API."""
from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request

API_BASE = os.environ.get("BBB_API_URL", "http://127.0.0.1:8000")
USERNAME = os.environ.get("BBB_ADMIN_USER", "blackx")
PASSWORD = os.environ.get("BBB_ADMIN_PASSWORD", "ChangeThis!LocalAdmin2026")
PROGRAM_NAME = "OWASP Juice Shop Local Lab"
TARGET_URL = "http://juice-shop:3000/"


def _req(method: str, path: str, body: dict | None = None, token: str | None = None) -> tuple[int, dict | list]:
    headers = {"Accept": "application/json"}
    data = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode("utf-8")
    if token:
        headers["Authorization"] = f"Bearer {token}"

    req = urllib.request.Request(f"{API_BASE}{path}", data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError:
            payload = {"detail": raw}
        return exc.code, payload


def main() -> int:
    status, login = _req("POST", "/api/v1/auth/login", {"identifier": USERNAME, "password": PASSWORD})
    if status != 200:
        print(f"Login failed ({status}): {login}", file=sys.stderr)
        return 1
    token = login["access_token"]
    print(f"[1/4] Authenticated as {USERNAME} (role={login['user']['role']})")

    # Find or create program
    _, programs = _req("GET", "/api/v1/programs", token=token)
    program = next((p for p in programs if p["name"] == PROGRAM_NAME), None)
    if program is None:
        status, program = _req(
            "POST",
            "/api/v1/programs",
            {
                "name": PROGRAM_NAME,
                "platform": "local_lab",
                "authorization_reference": "LOCAL-ISOLATED-JUICE-SHOP-2026",
                "max_requests_per_second": 5.0,
                "allow_private_ips": True,
                "policy_notes": "Isolated localhost OWASP Juice Shop container for safe workflow testing.",
            },
            token=token,
        )
        if status != 201:
            print(f"Create program failed ({status}): {program}", file=sys.stderr)
            return 1
        print(f"[2/4] Created program '{PROGRAM_NAME}' (id={program['id']})")
    else:
        print(f"[2/4] Reusing existing program '{PROGRAM_NAME}' (id={program['id']})")

    program_id = program["id"]

    # Verify authorization as admin
    if program["authorization_status"] != "verified":
        status, updated = _req(
            "PATCH",
            f"/api/v1/programs/{program_id}/authorization",
            {"authorization_status": "verified", "reason": "Isolated local lab verified by admin"},
            token=token,
        )
        if status != 200:
            print(f"Authorization update failed ({status}): {updated}", file=sys.stderr)
            return 1
    print("[3/4] Program authorization status: verified (allow_private_ips=True)")

    # Add include scope rule (idempotent on 409)
    r_status, r_body = _req(
        "POST",
        f"/api/v1/programs/{program_id}/scope-rules",
        {
            "rule_type": "include",
            "asset_type": "url_prefix",
            "raw_pattern": TARGET_URL,
            "allowed_modes": ["passive_recon", "active_safe_check"],
        },
        token=token,
    )
    if r_status not in (201, 409):
        print(f"Scope rule failed ({r_status}): {r_body}", file=sys.stderr)
        return 1

    # Register target via WF-00/WF-01 (idempotent on 409)
    t_status, t_body = _req(
        "POST",
        f"/api/v1/programs/{program_id}/targets",
        {"raw_input": TARGET_URL, "target_type": "web_domain", "execution_mode": "passive_recon"},
        token=token,
    )
    if t_status == 201:
        print(f"[4/4] Registered target {t_body['normalized_root']} (status={t_body['status']})")
    elif t_status == 409:
        print(f"[4/4] Target {TARGET_URL} already registered.")
    else:
        print(f"Target intake failed ({t_status}): {t_body}", file=sys.stderr)
        return 1

    print("\nReady! Open http://127.0.0.1:5173 -> Select 'OWASP Juice Shop Local Lab' -> Jobs tab:")
    print("  1. Dispatch WF-05 (Safe Active HTTP Inspection) -> click Approve as admin")
    print("  2. Open Findings tab -> click 'Run Agent 07 Triage' (live Ollama qwen2.5:1.5b)")
    print("  3. Confirm a finding as human analyst -> Open Reports tab -> Generate & Download HTML/MD")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
