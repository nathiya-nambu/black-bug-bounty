from __future__ import annotations

import csv
import io
import json
import re
from dataclasses import dataclass, field
from typing import Any

from app.scope_engine.normalizer import NormalizationError, normalize_scope_pattern


@dataclass(frozen=True)
class ImportedScopeRule:
    rule_type: str  # "include" | "exclude"
    asset_type: str  # "domain" | "wildcard" | "url_prefix" | "ip_cidr"
    raw_pattern: str
    normalized_pattern: str
    allowed_modes: list[str] = field(default_factory=lambda: ["passive_recon", "active_safe_check"])


@dataclass
class ScopeImportResult:
    rules: list[ImportedScopeRule] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)


def _infer_asset_type(pattern: str) -> str:
    p = pattern.strip()
    if p.startswith(("http://", "https://")):
        return "url_prefix"
    if p.startswith("*."):
        return "wildcard"
    if "/" in p and all(c in "0123456789abcdefABCDEF:./" for c in p):
        return "ip_cidr"
    return "domain"


def _add_candidate(
    result: ScopeImportResult,
    seen: set[tuple[str, str, str]],
    *,
    rule_type: str,
    raw_pattern: str,
) -> None:
    pattern = raw_pattern.strip()
    if not pattern or len(pattern) > 255:
        return
    # Skip non-web asset labels (mobile apps, hardware, source bundles without domain)
    if " " in pattern or pattern.startswith(("com.", "org.android")):
        if not pattern.startswith(("http://", "https://")) and "." in pattern and " " in pattern:
            result.skipped.append(f"Skipped non-host entry: {pattern[:60]}")
            return
    asset_type = _infer_asset_type(pattern)
    try:
        normalized = normalize_scope_pattern(asset_type, pattern)
    except NormalizationError as exc:
        result.skipped.append(f"Rejected '{pattern[:60]}' ({exc.code})")
        return

    key = (rule_type, asset_type, normalized)
    if key in seen:
        return
    seen.add(key)
    result.rules.append(
        ImportedScopeRule(
            rule_type=rule_type,
            asset_type=asset_type,
            raw_pattern=pattern,
            normalized_pattern=normalized,
        )
    )


def parse_platform_scope(raw_payload: str, *, format_hint: str = "auto") -> ScopeImportResult:
    """Parses HackerOne JSON/CSV or Bugcrowd/newline scope exports into validated ScopeRule proposals."""
    result = ScopeImportResult()
    seen: set[tuple[str, str, str]] = set()
    trimmed = raw_payload.strip()
    if not trimmed:
        return result

    fmt = format_hint.lower()
    if fmt == "auto":
        if trimmed.startswith(("{", "[")):
            fmt = "hackerone_json"
        elif "identifier" in trimmed.splitlines()[0].lower() and "," in trimmed.splitlines()[0]:
            fmt = "hackerone_csv"
        else:
            fmt = "text_lines"

    if fmt == "hackerone_json":
        data = json.loads(trimmed)
        items: list[dict[str, Any]] = []
        if isinstance(data, list):
            items = [i for i in data if isinstance(i, dict)]
        elif isinstance(data, dict):
            # Supports HackerOne API structured_scopes or targets.in_scope / targets.out_of_scope
            if isinstance(data.get("targets"), dict):
                for entry in data["targets"].get("in_scope") or []:
                    if isinstance(entry, dict):
                        entry = {**entry, "_in_scope": True}
                        items.append(entry)
                for entry in data["targets"].get("out_of_scope") or []:
                    if isinstance(entry, dict):
                        entry = {**entry, "_in_scope": False}
                        items.append(entry)
            elif isinstance(data.get("data"), list):
                items = [
                    (i.get("attributes") if isinstance(i.get("attributes"), dict) else i)
                    for i in data["data"]
                    if isinstance(i, dict)
                ]
            elif isinstance(data.get("structured_scopes"), list):
                items = [i for i in data["structured_scopes"] if isinstance(i, dict)]

        for item in items:
            ident = str(
                item.get("asset_identifier")
                or item.get("identifier")
                or item.get("target")
                or ""
            ).strip()
            if not ident:
                continue
            in_scope = item.get("_in_scope")
            if in_scope is None:
                in_scope = item.get("eligible_for_submission", True)
            rule_type = "include" if bool(in_scope) else "exclude"
            _add_candidate(result, seen, rule_type=rule_type, raw_pattern=ident)
        return result

    if fmt == "hackerone_csv":
        reader = csv.DictReader(io.StringIO(trimmed))
        for row in reader:
            norm_row = {k.strip().lower(): (v or "").strip() for k, v in row.items() if k}
            ident = norm_row.get("identifier") or norm_row.get("asset_identifier") or norm_row.get("target") or ""
            if not ident:
                continue
            eligible = norm_row.get("eligible_for_submission", "true").lower()
            rule_type = "exclude" if eligible in ("false", "0", "no", "out_of_scope") else "include"
            _add_candidate(result, seen, rule_type=rule_type, raw_pattern=ident)
        return result

    # Plaintext / Bugcrowd line-by-line mode (supports "In Scope:" / "Out of Scope:" headers)
    current_mode = "include"
    for line in trimmed.splitlines():
        clean = re.sub(r"^(?:[-•]\s*|\*\s+)", "", line.strip()).strip()
        if not clean or clean.startswith("#"):
            continue
        low = clean.lower()
        if low.startswith(("out of scope", "excluded", "exclusions")):
            current_mode = "exclude"
            continue
        if low.startswith(("in scope", "included", "targets")):
            current_mode = "include"
            continue
        _add_candidate(result, seen, rule_type=current_mode, raw_pattern=clean)

    return result
