export interface UserProfile {
  id: string;
  email: string;
  username: string;
  role: "admin" | "analyst" | "viewer";
  is_active: boolean;
}

export interface LoginResponse {
  access_token: string;
  refresh_token: string;
  token_type: string;
  expires_in_seconds: number;
  user: UserProfile;
}

export interface ReadyHealth {
  status: string;
  version: string;
  dependencies: {
    postgres: { status: string; latency_ms: number; detail: string };
    redis: { status: string; latency_ms: number; detail: string };
  };
}

export interface OrchestratorHealth {
  status: "ok" | "degraded";
  broker: string;
  queue_depth: number;
  workers_online: number;
  worker_names: string[];
  jobs_by_status: Record<string, number>;
}

export interface LLMHealth {
  status: "ok" | "degraded";
  provider: string;
  base_url: string;
  default_model: string;
  default_model_available: boolean;
  installed_models: string[];
  latency_ms: number;
  detail?: string | null;
}

export interface ModelUsageSummary {
  total_calls: number;
  total_prompt_tokens: number;
  total_completion_tokens: number;
  avg_latency_ms: number;
}

export interface ScopeRule {
  id: string;
  program_id: string;
  rule_type: "include" | "exclude";
  asset_type: "domain" | "wildcard" | "url_prefix" | "ip_cidr" | "repository";
  raw_pattern: string;
  normalized_pattern: string;
  allowed_modes: string[];
  is_active: boolean;
  created_at: string;
}

export interface TargetItem {
  id: string;
  program_id: string;
  raw_input: string;
  normalized_root: string;
  target_type: string;
  status: string;
  validation_summary: Record<string, unknown>;
  created_at: string;
}

export interface ProgramSummary {
  id: string;
  name: string;
  platform: string;
  program_url: string | null;
  authorization_reference: string;
  authorization_status: "draft" | "verified" | "suspended" | "expired";
  max_requests_per_second: number;
  allow_private_ips: boolean;
  created_at: string;
}

export interface ProgramDetail extends ProgramSummary {
  scope_rules: ScopeRule[];
  targets: TargetItem[];
}

export interface ScopeDecision {
  allowed: boolean;
  reason_code: string;
  reason_message: string;
  normalized_url: string | null;
  hostname: string | null;
  matched_pattern: string | null;
  resolved_ips: string[];
  effective_max_rps: number;
  requires_human_approval: boolean;
}

export interface PolicyProposal {
  authorization_status: "draft";
  requires_human_confirmation: boolean;
  proposed_rules: Array<{
    rule_type: "include" | "exclude";
    asset_type: "domain" | "wildcard" | "url_prefix";
    raw_pattern: string;
    normalized_pattern: string;
    allowed_modes: string[];
  }>;
  detected_max_rps: number | null;
  prohibited_techniques: string[];
  missing_information: string[];
  warnings: string[];
}

export interface AssetItem {
  id: string;
  asset_type: string;
  normalized_value: string;
  resolved_ips: string[];
  in_scope_verified: boolean;
  last_seen_at: string;
}

export interface AgentRunItem {
  id: string;
  agent_code: string;
  status: string;
  latency_ms: number | null;
  error_message: string | null;
  output_payload: Record<string, unknown>;
}

export interface JobStepItem {
  id: string;
  step_order: number;
  step_name: string;
  status: string;
  retry_count: number;
  error_detail: string | null;
  agent_runs: AgentRunItem[];
}

export interface JobItem {
  id: string;
  program_id: string;
  target_id: string | null;
  workflow_code: string;
  status: string;
  approval_status: string;
  budget_seconds: number;
  error_message: string | null;
  created_at: string;
  steps?: JobStepItem[];
}

export interface FindingItem {
  id: string;
  program_id: string;
  title: string;
  description: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  status: "hypothesis" | "needs_review" | "confirmed" | "false_positive" | "duplicate" | "remediated";
  owasp_category: string | null;
  fingerprint_hash: string;
  cvss_score: number | null;
  confidence: number;
  impact: string | null;
  remediation: string | null;
  validation_limitations: string | null;
  created_at: string;
}

export interface TriageActionResponse {
  finding: FindingItem;
  used_fallback: boolean;
  model_name: string;
  prompt_tokens: number;
  completion_tokens: number;
  latency_ms: number;
  rationale: string;
  warnings: string[];
}

export interface ReportItem {
  id: string;
  program_id: string;
  title: string;
  report_format: "markdown" | "html";
  sha256_hash: string;
  summary_stats: {
    total_findings_included?: number;
    confirmed_count?: number;
    needs_review_count?: number;
    verified_assets_count?: number;
  };
  created_at: string;
}

export interface AllowlistedTool {
  name: string;
  binary: string;
  installed: boolean;
  category: string;
  execution_mode: string;
  requires_human_approval: boolean;
  max_timeout_seconds: number;
  allowed_flags: string[];
  description: string;
}

export interface KnowledgeStats {
  total_chunks: number;
  by_corpus: Record<string, number>;
  by_roe_tier: Record<string, number>;
  top_vuln_classes: Record<string, number>;
}

export interface KnowledgeSearchHit {
  id: string;
  source_corpus: string;
  skill_name: string;
  section_heading: string;
  vuln_class: string;
  roe_tier: string;
  tech_tags: string[];
  excerpt: string;
  rank_score: number;
}

export interface CoverageEntry {
  id: string;
  program_id: string;
  vuln_class: string;
  playbook_skill: string;
  owasp_2025_category: string | null;
  status: "planned" | "in_progress" | "tested_clean" | "finding_flagged" | "not_applicable";
  priority: "low" | "medium" | "high" | "critical";
  matched_tech_tags: string[];
  notes: string | null;
  last_tested_at: string | null;
}

export interface WorkspaceReposResponse {
  workspace_root: string;
  repos: string[];
  available_scanners: string[];
}

export interface SurfaceEndpointItem {
  id: string;
  asset_id: string;
  origin: string;
  http_method: string;
  normalized_path: string;
  sample_paths: string[];
  auth_boundary: string;
  owasp_wstg_categories: string[];
  discovery_source: string;
  created_at: string;
}

export interface SurfaceTargetItem {
  id: string;
  raw_input: string;
  normalized_root: string;
  status: string;
}

export interface SurfaceOverviewResponse {
  program_id: string;
  endpoints: SurfaceEndpointItem[];
  targets: SurfaceTargetItem[];
  waf_vendors: string[];
}
