from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session


@dataclass(frozen=True)
class KnowledgeHit:
    id: str
    source_corpus: str
    skill_name: str
    section_heading: str
    vuln_class: str
    roe_tier: str
    tech_tags: list[str]
    excerpt: str
    rank_score: float


def _build_search_sql(
    *,
    has_query: bool,
    vuln_class: str | None,
    roe_tier: str | None,
    corpus: str | None,
) -> str:
    where_clauses: list[str] = []
    if has_query:
        where_clauses.append("search_tsv @@ websearch_to_tsquery('english', :q)")
    if vuln_class:
        where_clauses.append("vuln_class = :vuln_class")
    if roe_tier:
        where_clauses.append("roe_tier = :roe_tier")
    if corpus:
        where_clauses.append("source_corpus = :corpus")

    where_sql = f"WHERE {' AND '.join(where_clauses)}" if where_clauses else ""
    rank_expr = (
        "ts_rank_cd(search_tsv, websearch_to_tsquery('english', :q))"
        if has_query
        else "1.0"
    )
    return f"""
        SELECT
            id::text,
            source_corpus,
            skill_name,
            section_heading,
            vuln_class,
            roe_tier,
            tech_tags,
            left(content, 700) AS excerpt,
            ({rank_expr})::float AS rank_score
        FROM knowledge_chunks
        {where_sql}
        ORDER BY rank_score DESC, created_at DESC
        LIMIT :limit
    """


def _rows_to_hits(rows: Any) -> list[KnowledgeHit]:
    return [
        KnowledgeHit(
            id=str(r[0]),
            source_corpus=str(r[1]),
            skill_name=str(r[2]),
            section_heading=str(r[3]),
            vuln_class=str(r[4]),
            roe_tier=str(r[5]),
            tech_tags=list(r[6] or []),
            excerpt=str(r[7]),
            rank_score=round(float(r[8]), 4),
        )
        for r in rows
    ]


def search_knowledge_sync(
    db: Session,
    query: str = "",
    *,
    vuln_class: str | None = None,
    roe_tier: str | None = None,
    corpus: str | None = None,
    limit: int = 5,
) -> list[KnowledgeHit]:
    q_clean = query.strip()
    params: dict[str, Any] = {
        "q": q_clean,
        "vuln_class": vuln_class,
        "roe_tier": roe_tier,
        "corpus": corpus,
        "limit": max(1, min(limit, 25)),
    }
    sql = _build_search_sql(
        has_query=bool(q_clean),
        vuln_class=vuln_class,
        roe_tier=roe_tier,
        corpus=corpus,
    )
    rows = db.execute(text(sql), params).fetchall()

    # Fallback to broad OR-based ILIKE if strict websearch returned 0 hits
    if not rows and q_clean:
        tokens = [t for t in q_clean.split() if len(t) >= 3][:4]
        if tokens:
            like_clauses = [f"(skill_name ILIKE :t{i} OR section_heading ILIKE :t{i} OR content ILIKE :t{i})" for i in range(len(tokens))]
            fb_params: dict[str, Any] = {"limit": params["limit"]}
            for i, tok in enumerate(tokens):
                fb_params[f"t{i}"] = f"%{tok}%"
            fb_sql = f"""
                SELECT id::text, source_corpus, skill_name, section_heading, vuln_class,
                       roe_tier, tech_tags, left(content, 700) AS excerpt, 0.25::float AS rank_score
                FROM knowledge_chunks
                WHERE {' OR '.join(like_clauses)}
                ORDER BY created_at DESC
                LIMIT :limit
            """
            rows = db.execute(text(fb_sql), fb_params).fetchall()
    return _rows_to_hits(rows)


async def search_knowledge_async(
    db: AsyncSession,
    query: str = "",
    *,
    vuln_class: str | None = None,
    roe_tier: str | None = None,
    corpus: str | None = None,
    limit: int = 5,
) -> list[KnowledgeHit]:
    q_clean = query.strip()
    params: dict[str, Any] = {
        "q": q_clean,
        "vuln_class": vuln_class,
        "roe_tier": roe_tier,
        "corpus": corpus,
        "limit": max(1, min(limit, 25)),
    }
    sql = _build_search_sql(
        has_query=bool(q_clean),
        vuln_class=vuln_class,
        roe_tier=roe_tier,
        corpus=corpus,
    )
    rows = (await db.execute(text(sql), params)).fetchall()
    if not rows and q_clean:
        tokens = [t for t in q_clean.split() if len(t) >= 3][:4]
        if tokens:
            like_clauses = [f"(skill_name ILIKE :t{i} OR section_heading ILIKE :t{i} OR content ILIKE :t{i})" for i in range(len(tokens))]
            fb_params: dict[str, Any] = {"limit": params["limit"]}
            for i, tok in enumerate(tokens):
                fb_params[f"t{i}"] = f"%{tok}%"
            fb_sql = f"""
                SELECT id::text, source_corpus, skill_name, section_heading, vuln_class,
                       roe_tier, tech_tags, left(content, 700) AS excerpt, 0.25::float AS rank_score
                FROM knowledge_chunks
                WHERE {' OR '.join(like_clauses)}
                ORDER BY created_at DESC
                LIMIT :limit
            """
            rows = (await db.execute(text(fb_sql), fb_params)).fetchall()
    return _rows_to_hits(rows)


def format_rag_context(hits: list[KnowledgeHit], *, max_chars: int = 1400) -> list[str]:
    """Formats retrieved playbook excerpts compactly for small local LLM prompts (qwen2.5:1.5b)."""
    snippets: list[str] = []
    used = 0
    for h in hits:
        block = f"[{h.source_corpus}/{h.skill_name} :: {h.section_heading}] {h.excerpt[:380]}"
        if used + len(block) > max_chars:
            break
        snippets.append(block)
        used += len(block)
    return snippets
