import type {
  AllowlistedTool,
  AssetItem,
  FindingItem,
  JobItem,
  LLMHealth,
  LoginResponse,
  ModelUsageSummary,
  OrchestratorHealth,
  PolicyProposal,
  ProgramDetail,
  ProgramSummary,
  ReadyHealth,
  ReportItem,
  ScopeDecision,
  ScopeRule,
  TargetItem,
  TriageActionResponse,
  CoverageEntry,
  KnowledgeSearchHit,
  KnowledgeStats,
  SurfaceOverviewResponse,
  UserProfile,
  WorkspaceReposResponse,
} from "./types";

const BASE = "";

export class ApiError extends Error {
  status: number;
  code: string;

  constructor(message: string, status: number, code = "api_error") {
    super(message);
    this.status = status;
    this.code = code;
  }
}

async function request<T>(
  path: string,
  options: RequestInit = {},
  token?: string | null
): Promise<T> {
  const headers = new Headers(options.headers);
  if (options.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }

  const resp = await fetch(`${BASE}${path}`, { ...options, headers });
  if (resp.status === 204) {
    return undefined as T;
  }

  const contentType = resp.headers.get("content-type") || "";
  const data = contentType.includes("application/json") ? await resp.json() : await resp.text();

  if (!resp.ok) {
    const errObj = typeof data === "object" && data !== null ? (data as Record<string, unknown>) : {};
    const nested = errObj.error as Record<string, unknown> | undefined;
    const msg =
      (nested && typeof nested.message === "string" && nested.message) ||
      (typeof errObj.detail === "string" && errObj.detail) ||
      `Request failed (${resp.status})`;
    const code = (nested && typeof nested.code === "string" && nested.code) || "http_error";
    throw new ApiError(msg, resp.status, code);
  }
  return data as T;
}

export const api = {
  // Auth
  login: (identifier: string, password: string) =>
    request<LoginResponse>("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({ identifier, password }),
    }),
  me: (token: string) => request<UserProfile>("/api/v1/auth/me", {}, token),
  logout: (token: string, refreshToken: string) =>
    request<void>(
      "/api/v1/auth/logout",
      { method: "POST", body: JSON.stringify({ refresh_token: refreshToken }) },
      token
    ),

  // Health & Telemetry
  readyHealth: () => request<ReadyHealth>("/health/ready"),
  orchestratorHealth: (token: string) =>
    request<OrchestratorHealth>("/api/v1/orchestrator/health", {}, token),
  llmHealth: (token: string) => request<LLMHealth>("/api/v1/llm/health", {}, token),
  llmUsage: (token: string) => request<ModelUsageSummary>("/api/v1/llm/usage", {}, token),

  // Programs, Scope & Intake
  listPrograms: (token: string) => request<ProgramSummary[]>("/api/v1/programs", {}, token),
  getProgram: (token: string, id: string) =>
    request<ProgramDetail>(`/api/v1/programs/${id}`, {}, token),
  createProgram: (
    token: string,
    body: {
      name: string;
      platform: string;
      authorization_reference: string;
      max_requests_per_second: number;
    }
  ) =>
    request<ProgramSummary>(
      "/api/v1/programs",
      { method: "POST", body: JSON.stringify(body) },
      token
    ),
  updateAuthorization: (
    token: string,
    programId: string,
    authorization_status: "verified" | "suspended" | "draft",
    reason: string
  ) =>
    request<ProgramSummary>(
      `/api/v1/programs/${programId}/authorization`,
      { method: "PATCH", body: JSON.stringify({ authorization_status, reason }) },
      token
    ),
  analyzePolicy: (token: string, policy_text: string) =>
    request<PolicyProposal>(
      "/api/v1/programs/analyze-policy",
      { method: "POST", body: JSON.stringify({ policy_text }) },
      token
    ),
  addScopeRule: (
    token: string,
    programId: string,
    body: {
      rule_type: "include" | "exclude";
      asset_type: "domain" | "wildcard" | "url_prefix" | "ip_cidr";
      raw_pattern: string;
      allowed_modes: string[];
    }
  ) =>
    request<ScopeRule>(
      `/api/v1/programs/${programId}/scope-rules`,
      { method: "POST", body: JSON.stringify(body) },
      token
    ),
  deleteScopeRule: (token: string, programId: string, ruleId: string) =>
    request<void>(
      `/api/v1/programs/${programId}/scope-rules/${ruleId}`,
      { method: "DELETE" },
      token
    ),
  validateScope: (
    token: string,
    programId: string,
    body: {
      target: string;
      execution_mode: string;
      human_approved: boolean;
      redirect_location?: string | null;
    }
  ) =>
    request<ScopeDecision>(
      `/api/v1/programs/${programId}/scope/validate`,
      { method: "POST", body: JSON.stringify(body) },
      token
    ),
  intakeTarget: (token: string, programId: string, raw_input: string) =>
    request<TargetItem>(
      `/api/v1/programs/${programId}/targets`,
      { method: "POST", body: JSON.stringify({ raw_input, target_type: "web_domain" }) },
      token
    ),
  listAssets: (token: string, programId: string) =>
    request<AssetItem[]>(`/api/v1/programs/${programId}/assets`, {}, token),

  // Jobs & Orchestrator
  listJobs: (token: string, programId: string) =>
    request<JobItem[]>(`/api/v1/jobs?program_id=${encodeURIComponent(programId)}`, {}, token),
  getJob: (token: string, jobId: string) => request<JobItem>(`/api/v1/jobs/${jobId}`, {}, token),
  createJob: (
    token: string,
    body: {
      program_id: string;
      target_id?: string | null;
      workflow_code: "WF-01" | "WF-02" | "WF-03" | "WF-05" | "WF-06" | "WF-07" | "WF-08" | "WF-10";
      config?: Record<string, unknown>;
    }
  ) =>
    request<JobItem>("/api/v1/jobs", { method: "POST", body: JSON.stringify(body) }, token),
  approveJob: (token: string, jobId: string, approved: boolean, reason: string) =>
    request<JobItem>(
      `/api/v1/jobs/${jobId}/approve`,
      { method: "POST", body: JSON.stringify({ approved, reason }) },
      token
    ),
  resumeJob: (token: string, jobId: string) =>
    request<JobItem>(`/api/v1/jobs/${jobId}/resume`, { method: "POST" }, token),
  cancelJob: (token: string, jobId: string) =>
    request<JobItem>(`/api/v1/jobs/${jobId}/cancel`, { method: "POST" }, token),

  // Findings, SARIF & AI Triage
  listTools: (token: string) => request<AllowlistedTool[]>("/api/v1/tools/allowlist", {}, token),
  listFindings: (token: string, programId: string) =>
    request<FindingItem[]>(`/api/v1/programs/${programId}/findings`, {}, token),
  ingestSarif: (token: string, programId: string, sarif_payload: Record<string, unknown>) =>
    request<{ findings_created: number; findings_deduplicated: number; artifact_sha256: string }>(
      `/api/v1/programs/${programId}/sarif/ingest`,
      {
        method: "POST",
        body: JSON.stringify({ sarif_payload, source_label: "dashboard_upload" }),
      },
      token
    ),
  triageFinding: (token: string, findingId: string) =>
    request<TriageActionResponse>(`/api/v1/findings/${findingId}/triage`, { method: "POST" }, token),
  reviewFindingStatus: (
    token: string,
    findingId: string,
    status: FindingItem["status"],
    reason: string
  ) =>
    request<FindingItem>(
      `/api/v1/findings/${findingId}/status`,
      { method: "PATCH", body: JSON.stringify({ status, reason }) },
      token
    ),

  // Knowledge Base, Coverage Ledger & Scope Import
  knowledgeStats: (token: string) =>
    request<KnowledgeStats>("/api/v1/knowledge/stats", {}, token),
  searchKnowledge: (token: string, q: string) =>
    request<KnowledgeSearchHit[]>(
      `/api/v1/knowledge/search?q=${encodeURIComponent(q)}&limit=6`,
      {},
      token
    ),
  listCoverage: (token: string, programId: string) =>
    request<CoverageEntry[]>(`/api/v1/programs/${programId}/coverage`, {}, token),
  planCoverage: (token: string, programId: string) =>
    request<{ total_coverage_entries: number; entries_created: number; knowledge_chunks_referenced: number }>(
      `/api/v1/programs/${programId}/coverage/plan`,
      { method: "POST" },
      token
    ),
  updateCoverage: (token: string, entryId: string, status: CoverageEntry["status"]) =>
    request<CoverageEntry>(
      `/api/v1/coverage/${entryId}`,
      { method: "PATCH", body: JSON.stringify({ status }) },
      token
    ),
  importScope: (token: string, programId: string, raw_payload: string) =>
    request<{ rules_created: number; rules_deduplicated: number; skipped: string[] }>(
      `/api/v1/programs/${programId}/import-scope`,
      { method: "POST", body: JSON.stringify({ raw_payload, format_hint: "auto" }) },
      token
    ),

  // Static Analysis (WF-04)
  listStaticRepos: (token: string) =>
    request<WorkspaceReposResponse>("/api/v1/static-scan/repos", {}, token),
  createStaticScanJob: (
    token: string,
    program_id: string,
    repo_name: string,
    scanners: string[],
    trivy_offline: boolean
  ) =>
    request<{ id: string; status: string }>(
      "/api/v1/jobs",
      {
        method: "POST",
        body: JSON.stringify({
          program_id,
          workflow_code: "WF-04",
          config: { repo_name, scanners, trivy_offline },
        }),
      },
      token
    ),

  // Surface Discovery (WF-09), HAR Bridge & 2-Account IDOR Diff (WF-11)
  getProgramSurface: (token: string, programId: string) =>
    request<SurfaceOverviewResponse>(`/api/v1/programs/${programId}/surface`, {}, token),
  ingestHarTraffic: (token: string, programId: string, raw_har_json: string) =>
    request<{
      endpoints_created: number;
      endpoints_deduplicated: number;
      out_of_scope_skipped: number;
      hosts_ingested: string[];
    }>(
      `/api/v1/programs/${programId}/traffic/ingest`,
      { method: "POST", body: JSON.stringify({ raw_har_json }) },
      token
    ),
  createSurfaceDiscoveryJob: (token: string, program_id: string, target_id: string) =>
    request<{ id: string; status: string }>(
      "/api/v1/jobs",
      {
        method: "POST",
        body: JSON.stringify({ program_id, target_id, workflow_code: "WF-09", config: { max_js_files: 8 } }),
      },
      token
    ),
  createIdorDiffJob: (
    token: string,
    program_id: string,
    params: {
      target_id: string | null;
      candidate_urls: string[];
      user_a_headers: Record<string, string>;
      user_b_headers: Record<string, string>;
      include_unauth: boolean;
    }
  ) =>
    request<{ id: string; status: string }>(
      "/api/v1/jobs",
      {
        method: "POST",
        body: JSON.stringify({
          program_id,
          target_id: params.target_id,
          workflow_code: "WF-11",
          config: {
            candidate_urls: params.candidate_urls,
            user_a_headers: params.user_a_headers,
            user_b_headers: params.user_b_headers,
            include_unauth: params.include_unauth,
          },
        }),
      },
      token
    ),

  // Reports
  listReports: (token: string, programId: string) =>
    request<ReportItem[]>(`/api/v1/programs/${programId}/reports`, {}, token),
  createReport: (
    token: string,
    programId: string,
    report_format: "markdown" | "html",
    include_unconfirmed: boolean
  ) =>
    request<ReportItem>(
      `/api/v1/programs/${programId}/reports`,
      { method: "POST", body: JSON.stringify({ report_format, include_unconfirmed }) },
      token
    ),
  downloadReport: async (token: string, reportId: string, ext: string) => {
    const resp = await fetch(`${BASE}/api/v1/reports/${reportId}/download`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    if (!resp.ok) {
      throw new ApiError(`Download failed (${resp.status})`, resp.status);
    }
    const blob = await resp.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `bbb_report_${reportId}.${ext}`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  },
};
