from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, Field

from app.scope_engine.normalizer import NormalizationError, normalize_scope_pattern

_SECTION_OUT_OF_SCOPE_RE = re.compile(
    r"(?i)^\s*(?:#+\s*)?(?:out[- ]of[- ]scope|exclusions?|excluded\s+assets?|not\s+in\s+scope)\b"
)
_SECTION_IN_SCOPE_RE = re.compile(
    r"(?i)^\s*(?:#+\s*)?(?:in[- ]scope|eligible\s+assets?|authorized\s+assets?|target\s+scope)\b"
)

_URL_TOKEN_RE = re.compile(r"https?://[^\s,;)>\]]+", re.IGNORECASE)
_WILDCARD_TOKEN_RE = re.compile(r"\*\.[a-z0-9-]+(?:\.[a-z0-9-]+)+", re.IGNORECASE)
_DOMAIN_TOKEN_RE = re.compile(
    r"(?<![@/\w*.-])([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)(?![\w.-])",
    re.IGNORECASE,
)
_RATE_LIMIT_RE = re.compile(
    r"(?i)(?:max(?:imum)?\s+)?(\d+(?:\.\d+)?)\s*(?:requests?|req)\s*(?:/|per)\s*(second|sec|s|minute|min|m)\b"
)
_AUTH_REF_RE = re.compile(
    r"(?i)\b(?:hackerone\.com|bugcrowd\.com|intigriti\.com|yeswehack\.com|security\.txt|authorization\s+ref|signed\s+roe|rules\s+of\s+engagement)\b"
)
_WINDOW_RE = re.compile(
    r"(?i)\b(?:testing\s+window|20\d{2}-\d{2}-\d{2}|utc|valid\s+until|expires?)\b"
)

_PROHIBITED_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("denial_of_service", re.compile(r"(?i)\b(?:dos|ddos|denial\s+of\s+service|stress\s+test|load\s+test)\b")),
    ("social_engineering", re.compile(r"(?i)\b(?:social\s+engineering|phishing|vishing|smishing)\b")),
    ("physical_testing", re.compile(r"(?i)\b(?:physical\s+security|physical\s+testing|tailgating)\b")),
    ("automated_scanners", re.compile(r"(?i)\b(?:no\s+automated\s+scanners?|automated\s+scanning\s+prohibited)\b")),
    ("credential_stuffing", re.compile(r"(?i)\b(?:brute[- ]?force|credential\s+stuffing|password\s+spraying)\b")),
    ("data_exfiltration", re.compile(r"(?i)\b(?:data\s+exfiltration|access\s+real\s+user\s+data|pii\s+download)\b")),
)


class ProposedScopeRule(BaseModel):
    rule_type: Literal["include", "exclude"]
    asset_type: Literal["domain", "wildcard", "url_prefix"]
    raw_pattern: str
    normalized_pattern: str
    allowed_modes: list[str] = Field(default_factory=lambda: ["passive_recon"])


class ProgramIntelligenceResult(BaseModel):
    agent_code: Literal["agent_01_program_intelligence"] = "agent_01_program_intelligence"
    authorization_status: Literal["draft"] = "draft"
    requires_human_confirmation: Literal[True] = True
    proposed_rules: list[ProposedScopeRule] = Field(default_factory=list)
    detected_max_rps: float | None = None
    prohibited_techniques: list[str] = Field(default_factory=list)
    missing_information: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


def _extract_rules_from_line(
    line: str,
    rule_type: Literal["include", "exclude"],
    seen: set[tuple[str, str, str]],
) -> list[ProposedScopeRule]:
    extracted: list[ProposedScopeRule] = []
    remaining = line

    # 1. Extract explicit URL prefixes first so their hostnames aren't double-counted as bare domains
    for match in _URL_TOKEN_RE.finditer(line):
        raw = match.group(0).rstrip(".,;)")
        try:
            norm = normalize_scope_pattern("url_prefix", raw)
        except NormalizationError:
            continue
        key = (rule_type, "url_prefix", norm)
        if key not in seen:
            seen.add(key)
            extracted.append(
                ProposedScopeRule(
                    rule_type=rule_type,
                    asset_type="url_prefix",
                    raw_pattern=raw,
                    normalized_pattern=norm,
                )
            )
        remaining = remaining.replace(match.group(0), " ")

    # 2. Extract wildcards (*.example.com)
    for match in _WILDCARD_TOKEN_RE.finditer(remaining):
        raw = match.group(0).rstrip(".,;)")
        try:
            norm = normalize_scope_pattern("wildcard", raw)
        except NormalizationError:
            continue
        key = (rule_type, "wildcard", norm)
        if key not in seen:
            seen.add(key)
            extracted.append(
                ProposedScopeRule(
                    rule_type=rule_type,
                    asset_type="wildcard",
                    raw_pattern=raw,
                    normalized_pattern=norm,
                )
            )
        remaining = remaining.replace(match.group(0), " ")

    # 3. Extract bare domains
    for match in _DOMAIN_TOKEN_RE.finditer(remaining):
        raw = match.group(1).rstrip(".,;)")
        # Skip common version numbers like v1.2 or file extensions like security.txt
        if raw.lower().endswith((".txt", ".pdf", ".md", ".json", ".yaml", ".yml")):
            continue
        try:
            norm = normalize_scope_pattern("domain", raw)
        except NormalizationError:
            continue
        key = (rule_type, "domain", norm)
        if key not in seen:
            seen.add(key)
            extracted.append(
                ProposedScopeRule(
                    rule_type=rule_type,
                    asset_type="domain",
                    raw_pattern=raw,
                    normalized_pattern=norm,
                )
            )

    return extracted


def analyze_program_policy(policy_text: str) -> ProgramIntelligenceResult:
    """Agent 01: Parses raw bug bounty policy text into a draft authorization & scope proposal."""
    current_section: Literal["include", "exclude"] = "include"
    proposed: list[ProposedScopeRule] = []
    seen: set[tuple[str, str, str]] = set()

    for raw_line in policy_text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if _SECTION_OUT_OF_SCOPE_RE.match(line):
            current_section = "exclude"
            continue
        if _SECTION_IN_SCOPE_RE.match(line):
            current_section = "include"
            continue

        line_rule_type = current_section
        if re.search(r"(?i)\b(?:exclude|out\s+of\s+scope|do\s+not\s+test)\b", line):
            line_rule_type = "exclude"

        proposed.extend(_extract_rules_from_line(line, line_rule_type, seen))

    # Extract rate limit (convert req/min to req/sec if needed)
    detected_rps: float | None = None
    rate_match = _RATE_LIMIT_RE.search(policy_text)
    if rate_match:
        value = float(rate_match.group(1))
        unit = rate_match.group(2).lower()
        detected_rps = round(value / 60.0, 3) if unit.startswith("m") else round(value, 3)

    # Extract prohibited techniques
    prohibited = [
        name for name, pattern in _PROHIBITED_PATTERNS if pattern.search(policy_text)
    ]

    # Identify missing governance information (fail-closed)
    missing: list[str] = []
    if not any(r.rule_type == "include" for r in proposed):
        missing.append("No explicit in-scope domains, wildcards, or URL prefixes were detected.")
    if not _AUTH_REF_RE.search(policy_text):
        missing.append(
            "No explicit authorization reference or program policy URL detected; never infer authorization from domain ownership alone."
        )
    if detected_rps is None:
        missing.append("No explicit request rate limit detected; defaulting to conservative system limit (2.0 RPS).")
    if not _WINDOW_RE.search(policy_text):
        missing.append("No explicit testing time window detected; verify program is currently active.")

    warnings = [
        "Draft policy only: an administrator must verify authorization and confirm scope rules before running scans."
    ]
    if "automated_scanners" in prohibited:
        warnings.append("Program text indicates automated scanning is restricted or prohibited.")

    return ProgramIntelligenceResult(
        proposed_rules=proposed,
        detected_max_rps=detected_rps,
        prohibited_techniques=prohibited,
        missing_information=missing,
        warnings=warnings,
    )
