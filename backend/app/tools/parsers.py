from __future__ import annotations

import hashlib
from typing import Any, Literal

from pydantic import BaseModel, Field

SeverityLevel = Literal["critical", "high", "medium", "low", "info"]

_SARIF_LEVEL_MAP: dict[str, SeverityLevel] = {
    "error": "high",
    "warning": "medium",
    "note": "low",
    "none": "info",
}


class NormalizedFinding(BaseModel):
    tool_name: str
    rule_id: str
    title: str
    description: str
    severity: SeverityLevel
    owasp_category: str | None = None
    file_path: str | None = None
    start_line: int | None = None
    dedup_hash: str
    raw_metadata: dict[str, Any] = Field(default_factory=dict)


def compute_finding_dedup_hash(
    program_id: str,
    rule_id: str,
    file_path: str | None,
    start_line: int | None,
) -> str:
    key = f"{program_id}|{rule_id.strip().lower()}|{(file_path or '').strip()}|{start_line or 0}"
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def parse_sarif_210(program_id: str, sarif_payload: dict[str, Any]) -> list[NormalizedFinding]:
    """Parses a SARIF 2.1.0 JSON document into deduplicated NormalizedFinding objects."""
    if not isinstance(sarif_payload, dict) or "runs" not in sarif_payload:
        raise ValueError("Invalid SARIF 2.1.0 document: missing top-level 'runs' array.")

    runs = sarif_payload.get("runs")
    if not isinstance(runs, list):
        raise ValueError("Invalid SARIF 2.1.0 document: 'runs' must be a list.")

    findings: list[NormalizedFinding] = []
    seen_hashes: set[str] = set()

    for run in runs:
        if not isinstance(run, dict):
            continue
        driver = (run.get("tool") or {}).get("driver") or {}
        tool_name = str(driver.get("name") or "sarif_scanner")

        # Index rule metadata by rule id for richer titles and severity
        rule_meta: dict[str, dict[str, Any]] = {}
        for rule in driver.get("rules") or []:
            if isinstance(rule, dict) and rule.get("id"):
                rule_meta[str(rule["id"])] = rule

        for result in run.get("results") or []:
            if not isinstance(result, dict):
                continue
            rule_id = str(result.get("ruleId") or "unknown-rule")
            meta = rule_meta.get(rule_id, {})

            msg_obj = result.get("message") or {}
            description = str(msg_obj.get("text") or meta.get("shortDescription", {}).get("text") or rule_id)
            title = str(meta.get("name") or rule_id)[:250]

            raw_level = str(
                result.get("level")
                or (meta.get("defaultConfiguration") or {}).get("level")
                or "warning"
            ).lower()
            severity: SeverityLevel = _SARIF_LEVEL_MAP.get(raw_level, "medium")

            # Extract first physical location if present
            file_path: str | None = None
            start_line: int | None = None
            locations = result.get("locations") or []
            if locations and isinstance(locations[0], dict):
                phys = locations[0].get("physicalLocation") or {}
                artifact_loc = phys.get("artifactLocation") or {}
                if artifact_loc.get("uri"):
                    file_path = str(artifact_loc["uri"])
                region = phys.get("region") or {}
                if isinstance(region.get("startLine"), int):
                    start_line = region["startLine"]

            dedup_hash = compute_finding_dedup_hash(program_id, rule_id, file_path, start_line)
            if dedup_hash in seen_hashes:
                continue
            seen_hashes.add(dedup_hash)

            findings.append(
                NormalizedFinding(
                    tool_name=tool_name,
                    rule_id=rule_id,
                    title=title,
                    description=description,
                    severity=severity,
                    file_path=file_path,
                    start_line=start_line,
                    dedup_hash=dedup_hash,
                    raw_metadata={
                        "sarif_level": raw_level,
                        "file_path": file_path,
                        "start_line": start_line,
                    },
                )
            )

    return findings


def parse_gitleaks_json(program_id: str, entries: list[dict[str, Any]]) -> list[NormalizedFinding]:
    """Parses Gitleaks JSON output while redacting raw secret values from descriptions."""
    if not isinstance(entries, list):
        raise ValueError("Gitleaks JSON payload must be a list of leak objects.")

    findings: list[NormalizedFinding] = []
    seen_hashes: set[str] = set()

    for item in entries:
        if not isinstance(item, dict):
            continue
        rule_id = str(item.get("RuleID") or "gitleaks-secret")
        file_path = str(item.get("File") or "") or None
        start_line = item.get("StartLine") if isinstance(item.get("StartLine"), int) else None
        desc = str(item.get("Description") or f"Potential hardcoded secret detected ({rule_id})")

        dedup_hash = compute_finding_dedup_hash(program_id, rule_id, file_path, start_line)
        if dedup_hash in seen_hashes:
            continue
        seen_hashes.add(dedup_hash)

        findings.append(
            NormalizedFinding(
                tool_name="gitleaks",
                rule_id=rule_id,
                title=f"Potential Secret Exposure: {rule_id}"[:250],
                description=f"{desc} in {file_path or 'unknown file'}:{start_line or 0} (secret value redacted).",
                severity="high",
                owasp_category="A02:2021-Cryptographic Failures",
                file_path=file_path,
                start_line=start_line,
                dedup_hash=dedup_hash,
                raw_metadata={
                    "commit": item.get("Commit"),
                    "file_path": file_path,
                    "start_line": start_line,
                    "secret_redacted": True,
                },
            )
        )

    return findings
