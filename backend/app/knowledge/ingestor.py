from __future__ import annotations

import hashlib
import re
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import KnowledgeChunk

# Tier 3 red-team / post-exploitation skills strictly excluded from automated bug bounty workflows
QUARANTINED_SKILLS: frozenset[str] = frozenset(
    {
        "offensive-edr-evasion",
        "offensive-keylogger-arch",
        "offensive-initial-access",
        "offensive-advanced-redteam",
        "offensive-shellcode",
        "offensive-exploit-development",
        "offensive-exploit-dev-course",
        "offensive-basic-exploitation",
        "enterprise-vpn-attack",
        "m365-entra-attack",
        "okta-attack",
        "redteam-mindset",
        "apk-redteam-pipeline",
        "ios-redteam-pipeline",
    }
)

# Out-of-scope red-team / internal-network / post-exploitation categories & tokens
QUARANTINED_CATEGORIES: frozenset[str] = frozenset(
    {
        "active-directory",
        "ad",
        "post-exploitation",
        "lateral-movement",
        "persistence",
        "evasion",
        "edr-evasion",
        "av-evasion",
        "c2",
        "command-and-control",
        "malware",
        "phishing",
        "social-engineering",
        "initial-access",
        "redteam",
        "red-team",
        "exploit-dev",
        "exploit-development",
        "shellcode",
        "wireless",
        "physical",
        "privesc",
        "privilege-escalation",
        "windows-internals",
        "mobile-redteam",
    }
)

_QUARANTINED_TOKENS: frozenset[str] = frozenset(
    {
        "edr",
        "av",
        "evasion",
        "keylogger",
        "shellcode",
        "netexec",
        "bloodhound",
        "mimikatz",
        "kerberos",
        "c2",
        "cobalt",
        "sliver",
        "phishing",
        "ransomware",
        "rootkit",
        "lateral",
        "persistence",
        "redteam",
        "impacket",
        "rubeus",
        "adcs",
    }
)

_TIER2_CATEGORIES: frozenset[str] = frozenset(
    {"ai", "llm", "fuzzing", "binary", "crash-analysis", "web3", "blockchain"}
)


def is_quarantined_skill(member_path: str, skill_name: str) -> bool:
    """Enforces fail-closed RoE quarantine by skill name, category folder, or red-team token."""
    norm_skill = skill_name.lower()
    if norm_skill in QUARANTINED_SKILLS:
        return True
    parts = [seg.lower() for seg in member_path.replace("\\", "/").split("/") if seg]
    if "skills" in parts:
        idx = parts.index("skills")
        intermediate = parts[idx + 1 : -1]
        if any(seg in QUARANTINED_CATEGORIES for seg in intermediate):
            return True
    tokens = set(re.split(r"[-_]", norm_skill))
    if tokens & _QUARANTINED_TOKENS:
        return True
    if "active-directory" in norm_skill or "initial-access" in norm_skill:
        return True
    return False


# Tier 2: specialized AI/LLM and OSS binary/fuzzing vulnerability research tracks
TIER2_AI_OSS_SKILLS: frozenset[str] = frozenset(
    {
        "hunt-llm-ai",
        "hunt-rag-vector",
        "offensive-ai-security",
        "offensive-fuzzing",
        "offensive-fuzzing-course",
        "offensive-crash-analysis",
        "offensive-mitigations",
        "offensive-windows-boundaries",
        "offensive-windows-mitigations",
        "meme-coin-audit",
    }
)

_VULN_CLASS_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("idor", re.compile(r"(?i)\b(?:idor|bola|bfla|broken[-_ ]access|object[-_ ]level)\b")),
    ("sqli", re.compile(r"(?i)\b(?:sqli|sql[-_ ]injection)\b")),
    ("nosqli", re.compile(r"(?i)\b(?:nosqli|nosql)\b")),
    ("xss", re.compile(r"(?i)\b(?:xss|cross[-_ ]site[-_ ]script|dom[-_ ]xss)\b")),
    ("ssrf", re.compile(r"(?i)\b(?:ssrf|server[-_ ]side[-_ ]request)\b")),
    ("ssti", re.compile(r"(?i)\b(?:ssti|template[-_ ]injection)\b")),
    ("xxe", re.compile(r"(?i)\b(?:xxe|xml[-_ ]external)\b")),
    ("rce", re.compile(r"(?i)\b(?:rce|command[-_ ]injection|code[-_ ]execution)\b")),
    ("oauth", re.compile(r"(?i)\b(?:oauth|oidc|openid)\b")),
    ("jwt", re.compile(r"(?i)\b(?:jwt|jwks|json[-_ ]web[-_ ]token)\b")),
    ("saml", re.compile(r"(?i)\bsaml\b")),
    ("mfa_auth", re.compile(r"(?i)\b(?:mfa|ato|auth[-_ ]bypass|forgot[-_ ]password|session|brute[-_ ]force)\b")),
    ("graphql", re.compile(r"(?i)\bgraphql\b")),
    ("cors", re.compile(r"(?i)\bcors\b")),
    ("csrf", re.compile(r"(?i)\bcsrf\b")),
    ("race_condition", re.compile(r"(?i)\b(?:race[-_ ]condition|toctou|single[-_ ]packet)\b")),
    ("request_smuggling", re.compile(r"(?i)\b(?:smuggling|desync|cl\.te|te\.cl)\b")),
    ("cache_poison", re.compile(r"(?i)\b(?:cache[-_ ]poison|web[-_ ]cache)\b")),
    ("file_upload", re.compile(r"(?i)\bfile[-_ ]upload\b")),
    ("lfi_traversal", re.compile(r"(?i)\b(?:lfi|path[-_ ]traversal|directory[-_ ]traversal)\b")),
    ("deserialization", re.compile(r"(?i)\bdeserialization\b")),
    ("open_redirect", re.compile(r"(?i)\bopen[-_ ]redirect\b")),
    ("waf_bypass", re.compile(r"(?i)\bwaf[-_ ]bypass\b")),
    ("parameter_pollution", re.compile(r"(?i)\b(?:parameter[-_ ]pollution|hpp)\b")),
    ("business_logic", re.compile(r"(?i)\bbusiness[-_ ]logic\b")),
    ("exceptional_conditions", re.compile(r"(?i)\bexceptional[-_ ]conditions\b")),
    ("cloud_misconfig", re.compile(r"(?i)\b(?:cloud|k8s|kubernetes|s3|iam|cicd)\b")),
    ("subdomain_takeover", re.compile(r"(?i)\b(?:subdomain|takeover|dns)\b")),
    ("ai_security", re.compile(r"(?i)\b(?:llm|rag|prompt[-_ ]injection|ai[-_ ]security|vector)\b")),
    ("fuzzing_crash", re.compile(r"(?i)\b(?:fuzzing|crash[-_ ]analysis|asan|mitigations|windows[-_ ]boundaries)\b")),
    ("fast_checking", re.compile(r"(?i)\b(?:fast[-_ ]checking|bug[-_ ]identification|vuln[-_ ]classes)\b")),
)

_TECH_TAG_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("express", re.compile(r"(?i)\bexpress(?:\.js)?\b")),
    ("nodejs", re.compile(r"(?i)\bnode(?:\.js|js)\b")),
    ("nextjs", re.compile(r"(?i)\bnext(?:\.js|js)\b")),
    ("springboot", re.compile(r"(?i)\bspring\s*boot\b")),
    ("laravel", re.compile(r"(?i)\blaravel\b")),
    ("aspnet", re.compile(r"(?i)\basp\.?net\b")),
    ("graphql", re.compile(r"(?i)\bgraphql\b")),
    ("grpc", re.compile(r"(?i)\bgrpc\b")),
    ("websocket", re.compile(r"(?i)\bwebsocket\b")),
    ("jwt", re.compile(r"(?i)\bjwt\b")),
    ("oauth", re.compile(r"(?i)\boauth\b")),
    ("saml", re.compile(r"(?i)\bsaml\b")),
    ("nginx", re.compile(r"(?i)\bnginx\b")),
    ("apache", re.compile(r"(?i)\bapache\b")),
    ("cloudflare", re.compile(r"(?i)\bcloudflare\b")),
    ("waf", re.compile(r"(?i)\bwaf\b")),
    ("cors", re.compile(r"(?i)\bcors\b")),
    ("cookie", re.compile(r"(?i)\b(?:set-cookie|httponly|samesite|cookie)\b")),
    ("rest_api", re.compile(r"(?i)\b(?:openapi|swagger|rest\s*api|/api/)\b")),
    ("k8s", re.compile(r"(?i)\b(?:kubernetes|k8s)\b")),
    ("aws", re.compile(r"(?i)\b(?:aws|s3|imds|169\.254\.169\.254)\b")),
    ("llm", re.compile(r"(?i)\b(?:llm|prompt\s+injection|rag|openai|ollama)\b")),
    ("c_cpp_fuzz", re.compile(r"(?i)\b(?:afl\+\+|libfuzzer|asan|addresssanitizer|heap\s+overflow)\b")),
)

_HEADING_RE = re.compile(r"^(#{1,3})\s+(.+?)\s*$", re.MULTILINE)
_YAML_FRONTMATTER_RE = re.compile(r"^---\s*\n.*?\n---\s*\n", re.DOTALL)


@dataclass
class IngestStats:
    archives_processed: int = 0
    files_scanned: int = 0
    chunks_created: int = 0
    chunks_deduplicated: int = 0
    skills_quarantined: int = 0
    quarantined_names: list[str] = field(default_factory=list)


def classify_skill_and_corpus(member_path: str) -> tuple[str, str, str] | None:
    """Returns (source_corpus, skill_name, roe_tier) or None if the archive entry should be skipped."""
    norm = member_path.replace("\\", "/")
    lower = norm.lower()
    if not lower.endswith(".md") or "__macosx/" in lower or "/.ds_store" in lower:
        return None

    parts = [p for p in norm.split("/") if p]
    if len(parts) < 2:
        return None

    # 1. Claude-BugHunter disclosed reports: .../docs/disclosed-reports/hunt-*.md
    if "disclosed-reports" in parts:
        filename = Path(norm).stem.lower()
        if filename == "readme":
            return None
        skill_name = filename
        roe_tier = "tier2_ai_oss" if skill_name in TIER2_AI_OSS_SKILLS else "tier1_web_api"
        return ("disclosed_report", skill_name, roe_tier)

    # 2. Flat (skills/<skill>/SKILL.md) OR nested (Skills/<category>/<skill>/SKILL.md)
    lower_parts = [seg.lower() for seg in parts]
    if Path(norm).name.lower() == "skill.md" and "skills" in lower_parts[:-2]:
        skills_idx = lower_parts.index("skills")
        skill_name = lower_parts[-2]
        category = lower_parts[skills_idx + 1] if (len(lower_parts) - skills_idx) >= 4 else ""
        if (
            "red-snail" in lower_parts[0]
            or "claude-red" in lower_parts[0]
            or skill_name.startswith("offensive-")
        ):
            corpus = "claude_red_snail"
        else:
            corpus = "claude_bughunter"
        roe_tier = (
            "tier2_ai_oss"
            if (skill_name in TIER2_AI_OSS_SKILLS or category in _TIER2_CATEGORIES)
            else "tier1_web_api"
        )
        return (corpus, skill_name, roe_tier)

    return None


def infer_vuln_class(skill_name: str, heading: str, content: str) -> str:
    combined_title = f"{skill_name} {heading}"
    for label, pattern in _VULN_CLASS_PATTERNS:
        if pattern.search(combined_title):
            return label
    sample = content[:800]
    for label, pattern in _VULN_CLASS_PATTERNS:
        if pattern.search(sample):
            return label
    return "general"


def extract_tech_tags(skill_name: str, heading: str, content: str) -> list[str]:
    sample = f"{skill_name}\n{heading}\n{content[:1200]}"
    tags = [tag for tag, pattern in _TECH_TAG_PATTERNS if pattern.search(sample)]
    return sorted(set(tags))[:12]


def chunk_markdown(
    raw_text: str,
    *,
    default_heading: str,
    max_chars: int = 1600,
    min_chars: int = 120,
) -> list[tuple[str, str]]:
    """Splits Markdown into compact heading-scoped chunks (~400 tokens) ideal for small local LLMs."""
    cleaned = _YAML_FRONTMATTER_RE.sub("", raw_text).replace("\x00", "").strip()
    if not cleaned:
        return []

    matches = list(_HEADING_RE.finditer(cleaned))
    sections: list[tuple[str, str]] = []
    if not matches:
        sections.append((default_heading, cleaned))
    else:
        if matches[0].start() > min_chars:
            sections.append((default_heading, cleaned[: matches[0].start()].strip()))
        for idx, m in enumerate(matches):
            heading = m.group(2).strip()[:255]
            end = matches[idx + 1].start() if idx + 1 < len(matches) else len(cleaned)
            body = cleaned[m.end() : end].strip()
            if body:
                sections.append((heading, body))

    chunks: list[tuple[str, str]] = []
    for heading, body in sections:
        if len(body) < min_chars:
            continue
        if len(body) <= max_chars:
            chunks.append((heading, body))
            continue

        # Split long sections on paragraph boundaries
        buf: list[str] = []
        buf_len = 0
        part_num = 1
        for para in re.split(r"\n{2,}", body):
            para = para.strip()
            if not para:
                continue
            if len(para) > max_chars:
                para = para[:max_chars]
            if buf and buf_len + len(para) + 2 > max_chars:
                part_heading = f"{heading} (part {part_num})"[:255]
                chunks.append((part_heading, "\n\n".join(buf)))
                buf = [para]
                buf_len = len(para)
                part_num += 1
            else:
                buf.append(para)
                buf_len += len(para) + 2
        if buf:
            part_heading = (f"{heading} (part {part_num})" if part_num > 1 else heading)[:255]
            joined = "\n\n".join(buf)
            if len(joined) >= min_chars:
                chunks.append((part_heading, joined))
    return chunks


def ingest_zip_archive(
    db: Session,
    zip_path: Path,
    *,
    max_chunks_per_file: int = 40,
) -> IngestStats:
    """Ingests Tier 1 & Tier 2 playbooks from a zip archive while strictly quarantining Tier 3 skills."""
    stats = IngestStats()
    if not zip_path.is_file():
        raise FileNotFoundError(f"Archive not found: {zip_path}")

    existing_hashes: set[str] = set(
        db.execute(select(KnowledgeChunk.content_sha256)).scalars().all()
    )
    quarantined_seen: set[str] = set()

    with zipfile.ZipFile(zip_path, "r") as zf:
        stats.archives_processed = 1
        for info in zf.infolist():
            if info.is_dir():
                continue
            classified = classify_skill_and_corpus(info.filename)
            if classified is None:
                continue

            corpus, skill_name, roe_tier = classified
            if is_quarantined_skill(info.filename, skill_name):
                if skill_name not in quarantined_seen:
                    quarantined_seen.add(skill_name)
                    stats.skills_quarantined += 1
                    stats.quarantined_names.append(skill_name)
                continue

            stats.files_scanned += 1
            raw_bytes = zf.read(info.filename)
            raw_text = raw_bytes.decode("utf-8", errors="ignore")
            chunks = chunk_markdown(raw_text, default_heading=skill_name)[:max_chunks_per_file]

            for heading, body in chunks:
                digest = hashlib.sha256(
                    f"{corpus}|{skill_name}|{heading}|{body}".encode("utf-8")
                ).hexdigest()
                if digest in existing_hashes:
                    stats.chunks_deduplicated += 1
                    continue

                vuln_class = infer_vuln_class(skill_name, heading, body)
                tech_tags = extract_tech_tags(skill_name, heading, body)
                db.add(
                    KnowledgeChunk(
                        source_corpus=corpus,
                        source_path=info.filename[:512],
                        skill_name=skill_name[:128],
                        section_heading=heading[:255],
                        vuln_class=vuln_class[:64],
                        roe_tier=roe_tier,
                        tech_tags=tech_tags,
                        content=body,
                        content_sha256=digest,
                        token_estimate=max(1, len(body) // 4),
                    )
                )
                existing_hashes.add(digest)
                stats.chunks_created += 1

    db.commit()
    return stats
