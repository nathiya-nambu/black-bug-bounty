from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urljoin, urlsplit

from app.scope_engine.dns_ssrf import DnsResolverFunc, unwrap_ip, validate_host_dns_safety
from app.scope_engine.normalizer import (
    NormalizationError,
    NormalizedTarget,
    normalize_target_url,
)

ACTIVE_MODES_REQUIRING_APPROVAL = frozenset(
    {"active_safe_check", "authenticated_check", "active_scan"}
)


@dataclass(frozen=True)
class PolicyRule:
    id: str
    rule_type: str  # "include" | "exclude"
    asset_type: str  # "domain" | "wildcard" | "url_prefix" | "ip_cidr" | "repository"
    normalized_pattern: str
    allowed_modes: tuple[str, ...] = ("passive_recon",)
    is_active: bool = True


@dataclass(frozen=True)
class ScopePolicy:
    program_id: str
    authorization_status: str  # Only "verified" permits execution
    max_requests_per_second: float = 2.0
    allow_private_ips: bool = False
    require_human_approval_for_active: bool = True
    testing_window_start: datetime | None = None
    testing_window_end: datetime | None = None
    rules: tuple[PolicyRule, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class ScopeDecision:
    allowed: bool
    reason_code: str
    reason_message: str
    normalized_url: str | None = None
    hostname: str | None = None
    matched_rule_id: str | None = None
    matched_pattern: str | None = None
    resolved_ips: list[str] = field(default_factory=list)
    effective_max_rps: float = 0.0
    requires_human_approval: bool = False


def _matches_rule(
    rule: PolicyRule,
    target: NormalizedTarget,
    resolved_ips: list[str],
) -> bool:
    pattern = rule.normalized_pattern

    if rule.asset_type == "domain":
        return not target.is_ip_literal and target.hostname == pattern

    if rule.asset_type == "wildcard":
        if target.is_ip_literal or not pattern.startswith("*."):
            return False
        suffix = pattern[1:]  # ".app.example.com"
        # Strict subdomain match: "*.example.com" matches "a.example.com", not "example.com" or "evilexample.com"
        return target.hostname.endswith(suffix) and len(target.hostname) > len(suffix)

    if rule.asset_type == "url_prefix":
        parsed_rule = urlsplit(pattern)
        rule_scheme = parsed_rule.scheme.lower()
        rule_host = (parsed_rule.hostname or "").lower()
        rule_port = parsed_rule.port
        if (rule_scheme == "http" and rule_port == 80) or (rule_scheme == "https" and rule_port == 443):
            rule_port = None
        rule_path = parsed_rule.path or "/"

        if target.scheme != rule_scheme or target.hostname != rule_host or target.port != rule_port:
            return False

        if rule_path == "/":
            return True
        clean_prefix = rule_path.rstrip("/")
        return target.path == clean_prefix or target.path.startswith(clean_prefix + "/")

    if rule.asset_type == "ip_cidr":
        try:
            network = ipaddress.ip_network(pattern, strict=False)
        except ValueError:
            return False

        candidates = list(resolved_ips)
        if target.is_ip_literal and target.hostname not in candidates:
            candidates.append(target.hostname)

        for ip_str in candidates:
            try:
                ip_obj = unwrap_ip(ip_str)
            except ValueError:
                continue
            if ip_obj.version == network.version and ip_obj in network:
                return True
        return False

    return False


class ScopeGuardian:
    """Agent 02: Deterministic, fail-closed policy enforcement engine."""

    def __init__(self, policy: ScopePolicy, resolver: DnsResolverFunc | None = None) -> None:
        self.policy = policy
        self.resolver = resolver

    def evaluate(
        self,
        raw_target: str,
        *,
        execution_mode: str = "passive_recon",
        human_approved: bool = False,
        now_utc: datetime | None = None,
        check_dns: bool = True,
    ) -> ScopeDecision:
        # 1. Fail closed unless program authorization is explicitly verified
        if self.policy.authorization_status != "verified":
            return ScopeDecision(
                allowed=False,
                reason_code="program_not_authorized",
                reason_message=(
                    f"Program authorization status is '{self.policy.authorization_status}'. "
                    "Only 'verified' programs may be evaluated for testing."
                ),
            )

        # 2. Enforce testing time window if configured
        current_time = now_utc or datetime.now(timezone.utc)
        if self.policy.testing_window_start and current_time < self.policy.testing_window_start:
            return ScopeDecision(
                allowed=False,
                reason_code="outside_testing_window",
                reason_message="Current UTC time is before the authorized testing window start.",
            )
        if self.policy.testing_window_end and current_time > self.policy.testing_window_end:
            return ScopeDecision(
                allowed=False,
                reason_code="outside_testing_window",
                reason_message="Current UTC time is past the authorized testing window end.",
            )

        # 3. Normalize URL / hostname with parser-confusion defenses
        try:
            target = normalize_target_url(raw_target)
        except NormalizationError as exc:
            return ScopeDecision(
                allowed=False,
                reason_code=exc.code,
                reason_message=exc.message,
            )

        active_rules = [r for r in self.policy.rules if r.is_active]
        exclude_rules = [r for r in active_rules if r.rule_type == "exclude"]
        include_rules = [r for r in active_rules if r.rule_type == "include"]

        if not include_rules:
            return ScopeDecision(
                allowed=False,
                reason_code="no_active_include_rules",
                reason_message="Program has no active include scope rules (fail-closed).",
                normalized_url=target.canonical_url,
                hostname=target.hostname,
            )

        # 4. Pre-DNS exclude check (catches domain/wildcard/url_prefix exclusions immediately)
        for rule in exclude_rules:
            if rule.asset_type != "ip_cidr" and _matches_rule(rule, target, []):
                return ScopeDecision(
                    allowed=False,
                    reason_code="excluded_by_scope_rule",
                    reason_message=f"Target matches explicit exclusion rule '{rule.normalized_pattern}'.",
                    normalized_url=target.canonical_url,
                    hostname=target.hostname,
                    matched_rule_id=rule.id,
                    matched_pattern=rule.normalized_pattern,
                )

        # 5. DNS resolution & SSRF safety check
        resolved_ips: list[str] = []
        if check_dns:
            dns_result = validate_host_dns_safety(
                target.hostname,
                is_ip_literal=target.is_ip_literal,
                allow_private_ips=self.policy.allow_private_ips,
                resolver=self.resolver,
            )
            resolved_ips = dns_result.resolved_ips
            if not dns_result.safe:
                return ScopeDecision(
                    allowed=False,
                    reason_code=dns_result.reason_code or "ssrf_blocked",
                    reason_message=dns_result.reason_message or "Host failed DNS/SSRF safety checks.",
                    normalized_url=target.canonical_url,
                    hostname=target.hostname,
                    resolved_ips=resolved_ips,
                )

        # 6. Post-DNS IP CIDR exclude check (blocks targets resolving into excluded IP ranges)
        for rule in exclude_rules:
            if rule.asset_type == "ip_cidr" and _matches_rule(rule, target, resolved_ips):
                return ScopeDecision(
                    allowed=False,
                    reason_code="excluded_by_ip_cidr",
                    reason_message=f"Resolved IP matches explicit exclusion CIDR '{rule.normalized_pattern}'.",
                    normalized_url=target.canonical_url,
                    hostname=target.hostname,
                    matched_rule_id=rule.id,
                    matched_pattern=rule.normalized_pattern,
                    resolved_ips=resolved_ips,
                )

        # 7. Include allowlist check
        matched_include: PolicyRule | None = None
        for rule in include_rules:
            if _matches_rule(rule, target, resolved_ips):
                matched_include = rule
                break

        if matched_include is None:
            return ScopeDecision(
                allowed=False,
                reason_code="not_in_scope",
                reason_message="Target does not match any active include scope rule.",
                normalized_url=target.canonical_url,
                hostname=target.hostname,
                resolved_ips=resolved_ips,
            )

        # 8. Execution mode permission & human approval gate
        if execution_mode not in matched_include.allowed_modes:
            return ScopeDecision(
                allowed=False,
                reason_code="execution_mode_not_permitted",
                reason_message=(
                    f"Execution mode '{execution_mode}' is not allowed for scope rule "
                    f"'{matched_include.normalized_pattern}'."
                ),
                normalized_url=target.canonical_url,
                hostname=target.hostname,
                matched_rule_id=matched_include.id,
                matched_pattern=matched_include.normalized_pattern,
                resolved_ips=resolved_ips,
            )

        needs_approval = (
            self.policy.require_human_approval_for_active
            and execution_mode in ACTIVE_MODES_REQUIRING_APPROVAL
        )
        if needs_approval and not human_approved:
            return ScopeDecision(
                allowed=False,
                reason_code="human_approval_required",
                reason_message=(
                    f"Execution mode '{execution_mode}' requires explicit human approval before running."
                ),
                normalized_url=target.canonical_url,
                hostname=target.hostname,
                matched_rule_id=matched_include.id,
                matched_pattern=matched_include.normalized_pattern,
                resolved_ips=resolved_ips,
                requires_human_approval=True,
            )

        return ScopeDecision(
            allowed=True,
            reason_code="scope_allowed",
            reason_message=f"Target authorized under include rule '{matched_include.normalized_pattern}'.",
            normalized_url=target.canonical_url,
            hostname=target.hostname,
            matched_rule_id=matched_include.id,
            matched_pattern=matched_include.normalized_pattern,
            resolved_ips=resolved_ips,
            effective_max_rps=self.policy.max_requests_per_second,
            requires_human_approval=needs_approval,
        )

    def validate_redirect(
        self,
        source_url: str,
        location_header: str,
        *,
        execution_mode: str = "passive_recon",
        human_approved: bool = False,
        now_utc: datetime | None = None,
        check_dns: bool = True,
    ) -> ScopeDecision:
        """Resolves a relative or absolute HTTP Location header and enforces full Scope Guardian checks."""
        if not location_header or not location_header.strip():
            return ScopeDecision(
                allowed=False,
                reason_code="empty_redirect_location",
                reason_message="Redirect Location header is empty.",
            )
        try:
            normalized_source = normalize_target_url(source_url)
        except NormalizationError as exc:
            return ScopeDecision(
                allowed=False,
                reason_code=exc.code,
                reason_message=f"Invalid redirect source URL: {exc.message}",
            )

        next_url = urljoin(normalized_source.canonical_url, location_header.strip())
        decision = self.evaluate(
            next_url,
            execution_mode=execution_mode,
            human_approved=human_approved,
            now_utc=now_utc,
            check_dns=check_dns,
        )
        if not decision.allowed:
            return ScopeDecision(
                allowed=False,
                reason_code=f"redirect_blocked:{decision.reason_code}",
                reason_message=f"Redirect to '{next_url}' blocked: {decision.reason_message}",
                normalized_url=decision.normalized_url,
                hostname=decision.hostname,
                matched_rule_id=decision.matched_rule_id,
                matched_pattern=decision.matched_pattern,
                resolved_ips=decision.resolved_ips,
                requires_human_approval=decision.requires_human_approval,
            )
        return decision
