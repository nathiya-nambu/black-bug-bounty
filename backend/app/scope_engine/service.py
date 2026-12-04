from __future__ import annotations

from app.core.config import settings
from app.db.models import Program
from app.scope_engine.dns_ssrf import DnsResolverFunc
from app.scope_engine.evaluator import PolicyRule, ScopeGuardian, ScopePolicy


def build_scope_guardian_for_program(
    program: Program,
    *,
    resolver: DnsResolverFunc | None = None,
) -> ScopeGuardian:
    """Builds a fail-closed ScopeGuardian from a PostgreSQL Program and its active ScopeRules."""
    # Private IPs are permitted ONLY if BOTH the program AND system-level .env explicitly allow it
    effective_allow_private = bool(program.allow_private_ips and settings.scope_allow_private_ips)

    policy_rules = tuple(
        PolicyRule(
            id=str(rule.id),
            rule_type=rule.rule_type,
            asset_type=rule.asset_type,
            normalized_pattern=rule.normalized_pattern,
            allowed_modes=tuple(rule.allowed_modes or ("passive_recon",)),
            is_active=rule.is_active,
        )
        for rule in program.scope_rules
    )

    policy = ScopePolicy(
        program_id=str(program.id),
        authorization_status=program.authorization_status,
        max_requests_per_second=program.max_requests_per_second,
        allow_private_ips=effective_allow_private,
        require_human_approval_for_active=settings.scope_require_human_approval_active,
        testing_window_start=program.testing_window_start,
        testing_window_end=program.testing_window_end,
        rules=policy_rules,
    )
    return ScopeGuardian(policy=policy, resolver=resolver)
