import { type FormEvent, useCallback, useEffect, useState } from "react";
import { api, ApiError } from "./api";
import { KnowledgeCoveragePanel } from "./KnowledgeCoveragePanel";
import { StaticScanPanel } from "./StaticScanPanel";
import { SurfaceIdorPanel } from "./SurfaceIdorPanel";
import type {
  AllowlistedTool,
  AssetItem,
  FindingItem,
  JobItem,
  LLMHealth,
  ModelUsageSummary,
  OrchestratorHealth,
  PolicyProposal,
  ProgramDetail,
  ProgramSummary,
  ReadyHealth,
  ReportItem,
  ScopeDecision,
  UserProfile,
} from "./types";

type TabKey = "scope" | "jobs" | "findings" | "surface" | "static_scan" | "knowledge" | "reports";

const SAMPLE_SARIF = JSON.stringify(
  {
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "Semgrep OSS",
            rules: [
              {
                id: "python.lang.security.audit.sqli",
                name: "SQL Injection Risk",
                defaultConfiguration: { level: "error" },
              },
            ],
          },
        },
        results: [
          {
            ruleId: "python.lang.security.audit.sqli",
            message: { text: "Unsanitized user input concatenated into SQL query." },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: "app/routes/search.py" },
                  region: { startLine: 47 },
                },
              },
            ],
          },
        ],
      },
    ],
  },
  null,
  2
);

export default function App() {
  const [token, setToken] = useState<string | null>(() => sessionStorage.getItem("bbb_access_token"));
  const [refreshToken, setRefreshToken] = useState<string | null>(() =>
    sessionStorage.getItem("bbb_refresh_token")
  );
  const [user, setUser] = useState<UserProfile | null>(null);

  // Login form state
  const [loginId, setLoginId] = useState("blackx");
  const [loginPass, setLoginPass] = useState("");
  const [authBusy, setAuthBusy] = useState(false);

  // Global notifications & telemetry
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [noticeMsg, setNoticeMsg] = useState<string | null>(null);
  const [readyHealth, setReadyHealth] = useState<ReadyHealth | null>(null);
  const [orchHealth, setOrchHealth] = useState<OrchestratorHealth | null>(null);
  const [llmHealth, setLlmHealth] = useState<LLMHealth | null>(null);
  const [llmUsage, setLlmUsage] = useState<ModelUsageSummary | null>(null);

  // Programs & active selection
  const [programs, setPrograms] = useState<ProgramSummary[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [programDetail, setProgramDetail] = useState<ProgramDetail | null>(null);
  const [assets, setAssets] = useState<AssetItem[]>([]);
  const [jobs, setJobs] = useState<JobItem[]>([]);
  const [selectedJob, setSelectedJob] = useState<JobItem | null>(null);
  const [findings, setFindings] = useState<FindingItem[]>([]);
  const [reports, setReports] = useState<ReportItem[]>([]);
  const [tools, setTools] = useState<AllowlistedTool[]>([]);
  const [activeTab, setActiveTab] = useState<TabKey>("scope");
  const [busyAction, setBusyAction] = useState<string | null>(null);

  // Form states
  const [newProgName, setNewProgName] = useState("");
  const [newProgRef, setNewProgRef] = useState("LAB-AUTH-2026");
  const [policyText, setPolicyText] = useState("");
  const [policyProposal, setPolicyProposal] = useState<PolicyProposal | null>(null);
  const [ruleType, setRuleType] = useState<"include" | "exclude">("include");
  const [ruleAssetType, setRuleAssetType] = useState<"domain" | "wildcard" | "url_prefix" | "ip_cidr">("domain");
  const [rulePattern, setRulePattern] = useState("");
  const [dryRunUrl, setDryRunUrl] = useState("");
  const [dryRunRedirect, setDryRunRedirect] = useState("");
  const [dryRunMode, setDryRunMode] = useState("passive_recon");
  const [dryRunResult, setDryRunResult] = useState<ScopeDecision | null>(null);
  const [newTargetInput, setNewTargetInput] = useState("");

  const [jobWorkflow, setJobWorkflow] = useState<"WF-01" | "WF-02" | "WF-03" | "WF-05" | "WF-06" | "WF-07" | "WF-08" | "WF-10">("WF-01");
  const [jobTargetId, setJobTargetId] = useState("");

  const [sarifText, setSarifText] = useState("");
  const [reportFormat, setReportFormat] = useState<"markdown" | "html">("html");
  const [includeUnconfirmed, setIncludeUnconfirmed] = useState(true);

  const flashError = (err: unknown) => {
    setNoticeMsg(null);
    if (err instanceof ApiError) {
      if (err.status === 401) {
        sessionStorage.removeItem("bbb_access_token");
        sessionStorage.removeItem("bbb_refresh_token");
        setToken(null);
        setUser(null);
      }
      setErrorMsg(`${err.message} [${err.code}]`);
    } else {
      setErrorMsg(err instanceof Error ? err.message : "Unexpected error occurred.");
    }
  };

  const flashNotice = (msg: string) => {
    setErrorMsg(null);
    setNoticeMsg(msg);
  };

  const loadTelemetryAndPrograms = useCallback(async (activeToken: string) => {
    try {
      const [me, ready, orch, llm, usage, progs, allowlist] = await Promise.all([
        api.me(activeToken),
        api.readyHealth(),
        api.orchestratorHealth(activeToken),
        api.llmHealth(activeToken),
        api.llmUsage(activeToken),
        api.listPrograms(activeToken),
        api.listTools(activeToken),
      ]);
      setUser(me);
      setReadyHealth(ready);
      setOrchHealth(orch);
      setLlmHealth(llm);
      setLlmUsage(usage);
      setPrograms(progs);
      setTools(allowlist);
      setSelectedId((prev) => (prev && progs.some((p) => p.id === prev) ? prev : progs[0]?.id ?? null));
    } catch (err) {
      flashError(err);
    }
  }, []);

  const loadSelectedProgram = useCallback(async (activeToken: string, progId: string) => {
    try {
      const [detail, progAssets, progJobs, progFindings, progReports] = await Promise.all([
        api.getProgram(activeToken, progId),
        api.listAssets(activeToken, progId),
        api.listJobs(activeToken, progId),
        api.listFindings(activeToken, progId),
        api.listReports(activeToken, progId),
      ]);
      setProgramDetail(detail);
      setAssets(progAssets);
      setJobs(progJobs);
      setFindings(progFindings);
      setReports(progReports);
      setJobTargetId((prev) =>
        prev && detail.targets.some((t) => t.id === prev) ? prev : detail.targets[0]?.id ?? ""
      );
    } catch (err) {
      flashError(err);
    }
  }, []);

  useEffect(() => {
    if (token) {
      void loadTelemetryAndPrograms(token);
    }
  }, [token, loadTelemetryAndPrograms]);

  useEffect(() => {
    if (token && selectedId) {
      void loadSelectedProgram(token, selectedId);
    } else {
      setProgramDetail(null);
    }
  }, [token, selectedId, loadSelectedProgram]);

  const handleLogin = async (e: FormEvent) => {
    e.preventDefault();
    setAuthBusy(true);
    setErrorMsg(null);
    try {
      const res = await api.login(loginId.trim(), loginPass);
      sessionStorage.setItem("bbb_access_token", res.access_token);
      sessionStorage.setItem("bbb_refresh_token", res.refresh_token);
      setToken(res.access_token);
      setRefreshToken(res.refresh_token);
      setUser(res.user);
      setLoginPass("");
    } catch (err) {
      flashError(err);
    } finally {
      setAuthBusy(false);
    }
  };

  const handleLogout = async () => {
    if (token && refreshToken) {
      try {
        await api.logout(token, refreshToken);
      } catch {
        // Ignore revoke failure on local logout
      }
    }
    sessionStorage.removeItem("bbb_access_token");
    sessionStorage.removeItem("bbb_refresh_token");
    setToken(null);
    setRefreshToken(null);
    setUser(null);
  };

  const handleCreateProgram = async (e: FormEvent) => {
    e.preventDefault();
    if (!token || !newProgName.trim()) return;
    setBusyAction("create_program");
    try {
      const created = await api.createProgram(token, {
        name: newProgName.trim(),
        platform: "local_lab",
        authorization_reference: newProgRef.trim(),
        max_requests_per_second: 2.0,
      });
      setNewProgName("");
      await loadTelemetryAndPrograms(token);
      setSelectedId(created.id);
      flashNotice(`Program '${created.name}' created in draft status.`);
    } catch (err) {
      flashError(err);
    } finally {
      setBusyAction(null);
    }
  };

  const handleVerifyAuth = async (newStatus: "verified" | "suspended") => {
    if (!token || !programDetail) return;
    setBusyAction("auth_update");
    try {
      await api.updateAuthorization(
        token,
        programDetail.id,
        newStatus,
        `Updated to ${newStatus} via Operator Dashboard`
      );
      await Promise.all([loadTelemetryAndPrograms(token), loadSelectedProgram(token, programDetail.id)]);
      flashNotice(`Program authorization set to '${newStatus}'.`);
    } catch (err) {
      flashError(err);
    } finally {
      setBusyAction(null);
    }
  };

  const handleAnalyzePolicy = async () => {
    if (!token || policyText.trim().length < 10) return;
    setBusyAction("analyze_policy");
    try {
      const proposal = await api.analyzePolicy(token, policyText);
      setPolicyProposal(proposal);
      flashNotice(`Agent 01 extracted ${proposal.proposed_rules.length} draft rule(s).`);
    } catch (err) {
      flashError(err);
    } finally {
      setBusyAction(null);
    }
  };

  const handleAddRule = async (
    rType: "include" | "exclude",
    aType: "domain" | "wildcard" | "url_prefix" | "ip_cidr",
    pattern: string
  ) => {
    if (!token || !programDetail || !pattern.trim()) return;
    setBusyAction("add_rule");
    try {
      await api.addScopeRule(token, programDetail.id, {
        rule_type: rType,
        asset_type: aType,
        raw_pattern: pattern.trim(),
        allowed_modes: ["passive_recon", "active_safe_check"],
      });
      setRulePattern("");
      await loadSelectedProgram(token, programDetail.id);
      flashNotice(`Added ${rType} rule: ${pattern.trim()}`);
    } catch (err) {
      flashError(err);
    } finally {
      setBusyAction(null);
    }
  };

  const handleDeleteRule = async (ruleId: string) => {
    if (!token || !programDetail) return;
    setBusyAction("delete_rule");
    try {
      await api.deleteScopeRule(token, programDetail.id, ruleId);
      await loadSelectedProgram(token, programDetail.id);
      flashNotice("Scope rule removed.");
    } catch (err) {
      flashError(err);
    } finally {
      setBusyAction(null);
    }
  };

  const handleDryRunScope = async (e: FormEvent) => {
    e.preventDefault();
    if (!token || !programDetail || !dryRunUrl.trim()) return;
    setBusyAction("dry_run");
    try {
      const res = await api.validateScope(token, programDetail.id, {
        target: dryRunUrl.trim(),
        execution_mode: dryRunMode,
        human_approved: false,
        redirect_location: dryRunRedirect.trim() || null,
      });
      setDryRunResult(res);
    } catch (err) {
      flashError(err);
    } finally {
      setBusyAction(null);
    }
  };

  const handleIntakeTarget = async (e: FormEvent) => {
    e.preventDefault();
    if (!token || !programDetail || !newTargetInput.trim()) return;
    setBusyAction("intake_target");
    try {
      const created = await api.intakeTarget(token, programDetail.id, newTargetInput.trim());
      setNewTargetInput("");
      await loadSelectedProgram(token, programDetail.id);
      flashNotice(`Target '${created.normalized_root}' stored with status '${created.status}'.`);
    } catch (err) {
      flashError(err);
    } finally {
      setBusyAction(null);
    }
  };

  const handleDispatchJob = async (e: FormEvent) => {
    e.preventDefault();
    if (!token || !programDetail) return;
    setBusyAction("dispatch_job");
    try {
      const needsTarget = ["WF-01", "WF-02", "WF-05", "WF-06"].includes(jobWorkflow);
      const created = await api.createJob(token, {
        program_id: programDetail.id,
        target_id: needsTarget ? jobTargetId || null : null,
        workflow_code: jobWorkflow,
        config: jobWorkflow === "WF-08" ? { report_format: reportFormat } : {},
      });
      await loadSelectedProgram(token, programDetail.id);
      setSelectedJob(created);
      flashNotice(`Dispatched ${created.workflow_code} (status: ${created.status}).`);
    } catch (err) {
      flashError(err);
    } finally {
      setBusyAction(null);
    }
  };

  const handleJobAction = async (jobId: string, action: "approve" | "deny" | "resume" | "cancel") => {
    if (!token || !programDetail) return;
    setBusyAction(`job_${action}`);
    try {
      let updated: JobItem;
      if (action === "approve") {
        updated = await api.approveJob(token, jobId, true, "Approved by admin in Operator Dashboard");
      } else if (action === "deny") {
        updated = await api.approveJob(token, jobId, false, "Denied by admin in Operator Dashboard");
      } else if (action === "resume") {
        updated = await api.resumeJob(token, jobId);
      } else {
        updated = await api.cancelJob(token, jobId);
      }
      setSelectedJob(updated);
      await loadSelectedProgram(token, programDetail.id);
      flashNotice(`Job updated: ${updated.status}`);
    } catch (err) {
      flashError(err);
    } finally {
      setBusyAction(null);
    }
  };

  const handleIngestSarif = async () => {
    if (!token || !programDetail || !sarifText.trim()) return;
    setBusyAction("ingest_sarif");
    try {
      const parsed = JSON.parse(sarifText) as Record<string, unknown>;
      const res = await api.ingestSarif(token, programDetail.id, parsed);
      await loadSelectedProgram(token, programDetail.id);
      flashNotice(
        `SARIF ingested: ${res.findings_created} created, ${res.findings_deduplicated} deduplicated (SHA-256 ${res.artifact_sha256.slice(0, 12)}).`
      );
    } catch (err) {
      flashError(err);
    } finally {
      setBusyAction(null);
    }
  };

  const handleTriageFinding = async (findingId: string) => {
    if (!token || !programDetail) return;
    setBusyAction(`triage_${findingId}`);
    try {
      const res = await api.triageFinding(token, findingId);
      await Promise.all([
        loadSelectedProgram(token, programDetail.id),
        api.llmUsage(token).then(setLlmUsage),
      ]);
      flashNotice(
        `Agent 07 triaged via ${res.used_fallback ? "deterministic fallback" : res.model_name} (${res.latency_ms}ms) -> status '${res.finding.status}'.`
      );
    } catch (err) {
      flashError(err);
    } finally {
      setBusyAction(null);
    }
  };

  const handleHumanReview = async (
    findingId: string,
    newStatus: "confirmed" | "false_positive" | "remediated"
  ) => {
    if (!token || !programDetail) return;
    setBusyAction(`review_${findingId}`);
    try {
      await api.reviewFindingStatus(
        token,
        findingId,
        newStatus,
        `Human analyst marked '${newStatus}' from Operator Dashboard`
      );
      await loadSelectedProgram(token, programDetail.id);
      flashNotice(`Finding updated to '${newStatus}'.`);
    } catch (err) {
      flashError(err);
    } finally {
      setBusyAction(null);
    }
  };

  const handleGenerateReport = async () => {
    if (!token || !programDetail) return;
    setBusyAction("generate_report");
    try {
      const rep = await api.createReport(token, programDetail.id, reportFormat, includeUnconfirmed);
      await loadSelectedProgram(token, programDetail.id);
      flashNotice(`Generated ${rep.report_format.toUpperCase()} report (${rep.sha256_hash.slice(0, 12)}).`);
    } catch (err) {
      flashError(err);
    } finally {
      setBusyAction(null);
    }
  };

  // --- Unauthenticated Login View ---
  if (!token) {
    return (
      <div className="login-wrap">
        <form className="login-card stack" onSubmit={handleLogin}>
          <h1>Black Bug Bounty AI</h1>
          <p className="muted">Fail-closed operator console · Localhost only</p>
          {errorMsg && <div className="banner err">{errorMsg}</div>}
          <label className="stack">
            <span className="muted">Username or Email</span>
            <input value={loginId} onChange={(e) => setLoginId(e.target.value)} required />
          </label>
          <label className="stack">
            <span className="muted">Password</span>
            <input
              type="password"
              value={loginPass}
              onChange={(e) => setLoginPass(e.target.value)}
              placeholder="Enter operator password"
              required
            />
          </label>
          <button className="primary" type="submit" disabled={authBusy}>
            {authBusy ? "Signing in..." : "Sign In"}
          </button>
        </form>
      </div>
    );
  }

  return (
    <div>
      <header className="topbar">
        <div className="brand">
          <span>Black Bug Bounty AI</span>
          <span className="pill info">v{readyHealth?.version ?? "0.9.0"}</span>
        </div>

        <div className="pills">
          <span className={`pill ${readyHealth?.dependencies.postgres.status === "ok" ? "ok" : "err"}`}>
            PG: {readyHealth?.dependencies.postgres.status ?? "..."}
          </span>
          <span className={`pill ${readyHealth?.dependencies.redis.status === "ok" ? "ok" : "err"}`}>
            Redis: {readyHealth?.dependencies.redis.status ?? "..."}
          </span>
          <span className={`pill ${orchHealth?.workers_online ? "ok" : "warn"}`}>
            Celery: {orchHealth?.workers_online ?? 0} worker(s)
          </span>
          <span className={`pill ${llmHealth?.default_model_available ? "ok" : "warn"}`}>
            Ollama: {llmHealth?.default_model_available ? llmHealth.default_model : "degraded"}
          </span>
          {user && (
            <span className="pill info">
              {user.username} ({user.role})
            </span>
          )}
          <button
            className="sm"
            onClick={() => {
              void loadTelemetryAndPrograms(token);
              if (selectedId) void loadSelectedProgram(token, selectedId);
            }}
          >
            Refresh
          </button>
          <button className="sm danger" onClick={handleLogout}>
            Logout
          </button>
        </div>
      </header>

      <div className="layout">
        <aside className="sidebar">
          <div className="stack">
            <strong>Programs ({programs.length})</strong>
            <div>
              {programs.map((p) => (
                <button
                  key={p.id}
                  className={`prog-item ${p.id === selectedId ? "active" : ""}`}
                  onClick={() => setSelectedId(p.id)}
                >
                  <span className="prog-name">{p.name}</span>
                  <span className="prog-meta">
                    {p.authorization_status} · {p.max_requests_per_second} RPS
                  </span>
                </button>
              ))}
              {programs.length === 0 && <p className="muted">No programs registered yet.</p>}
            </div>
          </div>

          {user && user.role !== "viewer" && (
            <form className="card stack" onSubmit={handleCreateProgram}>
              <h3>Register Program</h3>
              <input
                placeholder="Program name"
                value={newProgName}
                onChange={(e) => setNewProgName(e.target.value)}
                required
              />
              <input
                placeholder="Authorization reference"
                value={newProgRef}
                onChange={(e) => setNewProgRef(e.target.value)}
                required
              />
              <button className="primary sm" type="submit" disabled={busyAction === "create_program"}>
                Create Draft Program
              </button>
            </form>
          )}
        </aside>

        <main className="main">
          {errorMsg && <div className="banner err">{errorMsg}</div>}
          {noticeMsg && <div className="banner ok">{noticeMsg}</div>}

          {!programDetail ? (
            <div className="card">
              <h2>Select or Register a Program</h2>
              <p className="muted">
                Create a draft program in the sidebar to configure Scope Guardian rules, launch workflows, triage findings with local Ollama, and generate SHA-256 verified reports.
              </p>
            </div>
          ) : (
            <>
              <div className="card row" style={{ justifyContent: "space-between" }}>
                <div>
                  <h2 style={{ marginBottom: "0.2rem" }}>{programDetail.name}</h2>
                  <div className="muted mono">
                    Ref: {programDetail.authorization_reference} · Status:{" "}
                    <strong>{programDetail.authorization_status}</strong> · Limit:{" "}
                    {programDetail.max_requests_per_second} RPS
                  </div>
                </div>
                {user?.role === "admin" && (
                  <div className="row">
                    {programDetail.authorization_status !== "verified" ? (
                      <button
                        className="success sm"
                        disabled={busyAction === "auth_update"}
                        onClick={() => handleVerifyAuth("verified")}
                      >
                        Admin: Verify Authorization
                      </button>
                    ) : (
                      <button
                        className="danger sm"
                        disabled={busyAction === "auth_update"}
                        onClick={() => handleVerifyAuth("suspended")}
                      >
                        Suspend Program
                      </button>
                    )}
                  </div>
                )}
              </div>

              <div className="tabs">
                <button
                  className={`tab ${activeTab === "scope" ? "active" : ""}`}
                  onClick={() => setActiveTab("scope")}
                >
                  Scope & Recon ({programDetail.scope_rules.length} rules · {assets.length} assets)
                </button>
                <button
                  className={`tab ${activeTab === "jobs" ? "active" : ""}`}
                  onClick={() => setActiveTab("jobs")}
                >
                  Jobs & Orchestrator ({jobs.length})
                </button>
                <button
                  className={`tab ${activeTab === "findings" ? "active" : ""}`}
                  onClick={() => setActiveTab("findings")}
                >
                  Findings & AI Triage ({findings.length})
                </button>
                <button
                  className={`tab ${activeTab === "surface" ? "active" : ""}`}
                  onClick={() => setActiveTab("surface")}
                >
                  Surface &amp; IDOR (WF-09/11)
                </button>
                <button
                  className={`tab ${activeTab === "static_scan" ? "active" : ""}`}
                  onClick={() => setActiveTab("static_scan")}
                >
                  Static Scan (WF-04)
                </button>
                <button
                  className={`tab ${activeTab === "knowledge" ? "active" : ""}`}
                  onClick={() => setActiveTab("knowledge")}
                >
                  Knowledge & Coverage
                </button>
                <button
                  className={`tab ${activeTab === "reports" ? "active" : ""}`}
                  onClick={() => setActiveTab("reports")}
                >
                  Reports & Tools ({reports.length})
                </button>
              </div>

              {activeTab === "scope" && (
                <div className="stack">
                  <div className="grid-2">
                    <div className="card stack">
                      <h3>Scope Rules (Agent 02 Policy)</h3>
                      <table>
                        <thead>
                          <tr>
                            <th>Type</th>
                            <th>Asset</th>
                            <th>Pattern</th>
                            <th />
                          </tr>
                        </thead>
                        <tbody>
                          {programDetail.scope_rules.map((r) => (
                            <tr key={r.id}>
                              <td>
                                <span className={`pill ${r.rule_type === "include" ? "ok" : "err"}`}>
                                  {r.rule_type}
                                </span>
                              </td>
                              <td className="mono">{r.asset_type}</td>
                              <td className="mono">{r.normalized_pattern}</td>
                              <td>
                                {user?.role !== "viewer" && (
                                  <button className="sm danger" onClick={() => handleDeleteRule(r.id)}>
                                    Remove
                                  </button>
                                )}
                              </td>
                            </tr>
                          ))}
                          {programDetail.scope_rules.length === 0 && (
                            <tr>
                              <td colSpan={4} className="muted">
                                No scope rules defined (fail-closed).
                              </td>
                            </tr>
                          )}
                        </tbody>
                      </table>

                      {user?.role !== "viewer" && (
                        <div className="row">
                          <select
                            style={{ width: "auto" }}
                            value={ruleType}
                            onChange={(e) => setRuleType(e.target.value as "include" | "exclude")}
                          >
                            <option value="include">include</option>
                            <option value="exclude">exclude</option>
                          </select>
                          <select
                            style={{ width: "auto" }}
                            value={ruleAssetType}
                            onChange={(e) =>
                              setRuleAssetType(
                                e.target.value as "domain" | "wildcard" | "url_prefix" | "ip_cidr"
                              )
                            }
                          >
                            <option value="domain">domain</option>
                            <option value="wildcard">wildcard</option>
                            <option value="url_prefix">url_prefix</option>
                            <option value="ip_cidr">ip_cidr</option>
                          </select>
                          <input
                            style={{ flex: 1 }}
                            placeholder="e.g. *.example.com or example.com"
                            value={rulePattern}
                            onChange={(e) => setRulePattern(e.target.value)}
                          />
                          <button
                            className="primary sm"
                            disabled={busyAction === "add_rule"}
                            onClick={() => handleAddRule(ruleType, ruleAssetType, rulePattern)}
                          >
                            Add Rule
                          </button>
                        </div>
                      )}
                    </div>

                    <div className="card stack">
                      <h3>Agent 02 Dry-Run Scope & SSRF Tester</h3>
                      <form className="stack" onSubmit={handleDryRunScope}>
                        <input
                          placeholder="Target URL (e.g. https://example.com/app)"
                          value={dryRunUrl}
                          onChange={(e) => setDryRunUrl(e.target.value)}
                          required
                        />
                        <div className="row">
                          <input
                            style={{ flex: 1 }}
                            placeholder="Optional redirect Location header"
                            value={dryRunRedirect}
                            onChange={(e) => setDryRunRedirect(e.target.value)}
                          />
                          <select
                            style={{ width: "auto" }}
                            value={dryRunMode}
                            onChange={(e) => setDryRunMode(e.target.value)}
                          >
                            <option value="passive_recon">passive_recon</option>
                            <option value="active_safe_check">active_safe_check</option>
                          </select>
                          <button className="primary sm" type="submit" disabled={busyAction === "dry_run"}>
                            Validate
                          </button>
                        </div>
                      </form>
                      {dryRunResult && (
                        <div className={`banner ${dryRunResult.allowed ? "ok" : "err"}`}>
                          <strong>{dryRunResult.allowed ? "ALLOWED" : "DENIED"}</strong> (
                          <code>{dryRunResult.reason_code}</code>): {dryRunResult.reason_message}
                          {dryRunResult.resolved_ips.length > 0 && (
                            <div className="mono">IPs: {dryRunResult.resolved_ips.join(", ")}</div>
                          )}
                        </div>
                      )}
                    </div>
                  </div>

                  <div className="grid-2">
                    <div className="card stack">
                      <h3>Agent 01: Policy Text Analyzer (Draft Only)</h3>
                      <textarea
                        rows={4}
                        placeholder="Paste bug bounty policy text (In Scope / Out of Scope / rate limits)..."
                        value={policyText}
                        onChange={(e) => setPolicyText(e.target.value)}
                      />
                      <div className="row">
                        <button
                          className="primary sm"
                          disabled={busyAction === "analyze_policy"}
                          onClick={handleAnalyzePolicy}
                        >
                          Extract Draft Policy
                        </button>
                      </div>
                      {policyProposal && (
                        <div className="stack">
                          {policyProposal.missing_information.map((m, i) => (
                            <div key={i} className="muted">
                              ! {m}
                            </div>
                          ))}
                          {policyProposal.proposed_rules.map((pr, idx) => (
                            <div key={idx} className="row" style={{ justifyContent: "space-between" }}>
                              <span className="mono">
                                [{pr.rule_type}] ({pr.asset_type}) {pr.normalized_pattern}
                              </span>
                              <button
                                className="sm"
                                onClick={() =>
                                  handleAddRule(pr.rule_type, pr.asset_type, pr.normalized_pattern)
                                }
                              >
                                + Apply Rule
                              </button>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>

                    <div className="card stack">
                      <h3>Targets ({programDetail.targets.length}) & Discovered Assets ({assets.length})</h3>
                      {user?.role !== "viewer" && (
                        <form className="row" onSubmit={handleIntakeTarget}>
                          <input
                            style={{ flex: 1 }}
                            placeholder="Register target URL (WF-00 / WF-01)"
                            value={newTargetInput}
                            onChange={(e) => setNewTargetInput(e.target.value)}
                            required
                          />
                          <button className="primary sm" type="submit" disabled={busyAction === "intake_target"}>
                            Intake Target
                          </button>
                        </form>
                      )}
                      <table>
                        <thead>
                          <tr>
                            <th>Target</th>
                            <th>Status</th>
                          </tr>
                        </thead>
                        <tbody>
                          {programDetail.targets.map((t) => (
                            <tr key={t.id}>
                              <td className="mono">{t.normalized_root}</td>
                              <td>
                                <span className={`pill ${t.status === "authorized" ? "ok" : "err"}`}>
                                  {t.status}
                                </span>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                      {assets.length > 0 && (
                        <div className="stack">
                          <strong>Verified In-Scope Assets (Agent 03)</strong>
                          <div className="mono muted">
                            {assets.map((a) => `${a.normalized_value} (${a.asset_type})`).join(" · ")}
                          </div>
                        </div>
                      )}
                    </div>
                  </div>
                </div>
              )}

              {activeTab === "jobs" && (
                <div className="stack">
                  {user?.role !== "viewer" && (
                    <form className="card row" onSubmit={handleDispatchJob}>
                      <select
                        style={{ width: "auto" }}
                        value={jobWorkflow}
                        onChange={(e) =>
                          setJobWorkflow(
                            e.target.value as "WF-01" | "WF-02" | "WF-03" | "WF-05" | "WF-06" | "WF-07" | "WF-08" | "WF-10"
                          )
                        }
                      >
                        <option value="WF-01">WF-01 · Scope Validation</option>
                        <option value="WF-02">WF-02 · Passive Recon (DNS + CT)</option>
                        <option value="WF-03">WF-03 · Attack Planner & Playbook Router (Agent 04)</option>
                        <option value="WF-05">WF-05 · Safe Active HTTP Inspection (Admin Approval)</option>
                        <option value="WF-06">WF-06 · Active Check Pre-Flight (Admin Approval)</option>
                        <option value="WF-07">WF-07 · AI Batch Finding Triage (Ollama)</option>
                        <option value="WF-08">WF-08 · Report Generation</option>
                        <option value="WF-10">WF-10 · Agent 12 Stale-Job Sweep</option>
                      </select>

                      {["WF-01", "WF-02", "WF-05", "WF-06"].includes(jobWorkflow) && (
                        <select
                          style={{ flex: 1 }}
                          value={jobTargetId}
                          onChange={(e) => setJobTargetId(e.target.value)}
                        >
                          <option value="">-- Select target --</option>
                          {programDetail.targets.map((t) => (
                            <option key={t.id} value={t.id}>
                              {t.normalized_root} ({t.status})
                            </option>
                          ))}
                        </select>
                      )}

                      <button className="primary sm" type="submit" disabled={busyAction === "dispatch_job"}>
                        Dispatch Workflow
                      </button>
                    </form>
                  )}

                  <div className="card">
                    <h3>Workflow Jobs</h3>
                    <table>
                      <thead>
                        <tr>
                          <th>Workflow</th>
                          <th>Status</th>
                          <th>Approval</th>
                          <th>Error</th>
                          <th>Actions</th>
                        </tr>
                      </thead>
                      <tbody>
                        {jobs.map((j) => (
                          <tr key={j.id}>
                            <td className="mono">{j.workflow_code}</td>
                            <td>
                              <span
                                className={`pill ${
                                  j.status === "completed"
                                    ? "ok"
                                    : j.status === "failed"
                                      ? "err"
                                      : "warn"
                                }`}
                              >
                                {j.status}
                              </span>
                            </td>
                            <td className="mono">{j.approval_status}</td>
                            <td className="muted">{j.error_message ?? "—"}</td>
                            <td className="row">
                              <button
                                className="sm"
                                onClick={() => api.getJob(token, j.id).then(setSelectedJob).catch(flashError)}
                              >
                                Inspect
                              </button>
                              {j.status === "awaiting_approval" && user?.role === "admin" && (
                                <>
                                  <button
                                    className="sm success"
                                    onClick={() => handleJobAction(j.id, "approve")}
                                  >
                                    Approve
                                  </button>
                                  <button
                                    className="sm danger"
                                    onClick={() => handleJobAction(j.id, "deny")}
                                  >
                                    Deny
                                  </button>
                                </>
                              )}
                              {j.status === "failed" && user?.role !== "viewer" && (
                                <button className="sm primary" onClick={() => handleJobAction(j.id, "resume")}>
                                  Resume
                                </button>
                              )}
                              {["queued", "awaiting_approval"].includes(j.status) && user?.role !== "viewer" && (
                                <button className="sm" onClick={() => handleJobAction(j.id, "cancel")}>
                                  Cancel
                                </button>
                              )}
                            </td>
                          </tr>
                        ))}
                        {jobs.length === 0 && (
                          <tr>
                            <td colSpan={5} className="muted">
                              No jobs executed for this program yet.
                            </td>
                          </tr>
                        )}
                      </tbody>
                    </table>
                  </div>

                  {selectedJob && selectedJob.steps && (
                    <div className="card stack">
                      <h3>
                        Job Trace: {selectedJob.workflow_code} ({selectedJob.id.slice(0, 8)})
                      </h3>
                      {selectedJob.steps.map((s) => (
                        <div key={s.id} className="card">
                          <div className="row" style={{ justifyContent: "space-between" }}>
                            <strong className="mono">
                              {s.step_order}. {s.step_name}
                            </strong>
                            <span className={`pill ${s.status === "completed" ? "ok" : "warn"}`}>
                              {s.status} (retries: {s.retry_count})
                            </span>
                          </div>
                          {s.error_detail && <div className="banner err" style={{ marginTop: "0.5rem" }}>{s.error_detail}</div>}
                          {s.agent_runs.map((ar) => (
                            <pre key={ar.id} className="codebox">
                              {`${ar.agent_code} [${ar.status}${ar.latency_ms !== null ? ` · ${ar.latency_ms}ms` : ""}]\n${JSON.stringify(ar.output_payload, null, 2)}`}
                            </pre>
                          ))}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}

              {activeTab === "findings" && (
                <div className="stack">
                  {llmUsage && (
                    <div className="card row" style={{ justifyContent: "space-between" }}>
                      <strong>Local LLM Telemetry (Agent 07)</strong>
                      <div className="mono muted">
                        Calls: {llmUsage.total_calls} · Prompt tokens: {llmUsage.total_prompt_tokens} ·
                        Completion tokens: {llmUsage.total_completion_tokens} · Avg latency:{" "}
                        {llmUsage.avg_latency_ms}ms
                      </div>
                    </div>
                  )}

                  {user?.role !== "viewer" && (
                    <div className="card stack">
                      <div className="row" style={{ justifyContent: "space-between" }}>
                        <h3>Ingest SARIF 2.1.0 Scan Output</h3>
                        <button className="sm" onClick={() => setSarifText(SAMPLE_SARIF)}>
                          Load Sample SARIF
                        </button>
                      </div>
                      <textarea
                        rows={5}
                        className="mono"
                        placeholder="Paste SARIF 2.1.0 JSON..."
                        value={sarifText}
                        onChange={(e) => setSarifText(e.target.value)}
                      />
                      <div>
                        <button
                          className="primary sm"
                          disabled={busyAction === "ingest_sarif"}
                          onClick={handleIngestSarif}
                        >
                          Ingest & Deduplicate SARIF
                        </button>
                      </div>
                    </div>
                  )}

                  <div className="card stack">
                    <h3>Findings ({findings.length})</h3>
                    {findings.map((f) => (
                      <div key={f.id} className="card stack">
                        <div className="row" style={{ justifyContent: "space-between" }}>
                          <div>
                            <span className={`sev-${f.severity}`}>[{f.severity.toUpperCase()}]</span>{" "}
                            <strong>{f.title}</strong>
                          </div>
                          <div className="pills">
                            <span className={`pill ${f.status === "confirmed" ? "ok" : "warn"}`}>
                              {f.status}
                            </span>
                            <span className="pill info">
                              CVSS: {f.cvss_score !== null ? f.cvss_score.toFixed(1) : "N/A"}
                            </span>
                            <span className="pill">Conf: {f.confidence.toFixed(2)}</span>
                          </div>
                        </div>
                        <div className="muted">{f.description}</div>
                        {f.owasp_category && <div className="mono">OWASP: {f.owasp_category}</div>}
                        {f.impact && (
                          <div className="muted">
                            <strong>Impact:</strong> {f.impact}
                          </div>
                        )}
                        {f.remediation && (
                          <div className="muted">
                            <strong>Remediation:</strong> {f.remediation}
                          </div>
                        )}
                        {f.validation_limitations && (
                          <div className="muted">
                            <strong>Limitations:</strong> {f.validation_limitations}
                          </div>
                        )}
                        {user?.role !== "viewer" && (
                          <div className="row">
                            <button
                              className="primary sm"
                              disabled={busyAction === `triage_${f.id}`}
                              onClick={() => handleTriageFinding(f.id)}
                            >
                              {busyAction === `triage_${f.id}`
                                ? "Triaging via Ollama..."
                                : "Run Agent 07 Triage"}
                            </button>
                            <button
                              className="success sm"
                              onClick={() => handleHumanReview(f.id, "confirmed")}
                            >
                              Human: Confirm
                            </button>
                            <button
                              className="sm"
                              onClick={() => handleHumanReview(f.id, "false_positive")}
                            >
                              False Positive
                            </button>
                            <button
                              className="sm"
                              onClick={() => handleHumanReview(f.id, "remediated")}
                            >
                              Remediated
                            </button>
                          </div>
                        )}
                      </div>
                    ))}
                    {findings.length === 0 && (
                      <p className="muted">No findings yet. Paste or load a sample SARIF above to ingest.</p>
                    )}
                  </div>
                </div>
              )}

              {activeTab === "surface" && (
                <SurfaceIdorPanel
                  token={token}
                  programId={programDetail.id}
                  authorizationStatus={programDetail.authorization_status}
                  user={user}
                  onNotice={flashNotice}
                  onError={flashError}
                  onJobQueued={() => loadSelectedProgram(token, programDetail.id)}
                />
              )}

              {activeTab === "static_scan" && (
                <StaticScanPanel
                  token={token}
                  programId={programDetail.id}
                  authorizationStatus={programDetail.authorization_status}
                  user={user}
                  onNotice={flashNotice}
                  onError={flashError}
                  onScanQueued={() => loadSelectedProgram(token, programDetail.id)}
                />
              )}

              {activeTab === "knowledge" && (
                <KnowledgeCoveragePanel
                  token={token}
                  programId={programDetail.id}
                  user={user}
                  onNotice={flashNotice}
                  onError={flashError}
                  onScopeImported={() => loadSelectedProgram(token, programDetail.id)}
                />
              )}

              {activeTab === "reports" && (
                <div className="stack">
                  {user?.role !== "viewer" && (
                    <div className="card row">
                      <select
                        style={{ width: "auto" }}
                        value={reportFormat}
                        onChange={(e) => setReportFormat(e.target.value as "markdown" | "html")}
                      >
                        <option value="html">Standalone HTML (XSS-escaped)</option>
                        <option value="markdown">Markdown (.md)</option>
                      </select>
                      <label className="row" style={{ gap: "0.35rem" }}>
                        <input
                          type="checkbox"
                          style={{ width: "auto" }}
                          checked={includeUnconfirmed}
                          onChange={(e) => setIncludeUnconfirmed(e.target.checked)}
                        />
                        <span className="muted">Include unconfirmed candidates</span>
                      </label>
                      <button
                        className="primary sm"
                        disabled={busyAction === "generate_report"}
                        onClick={handleGenerateReport}
                      >
                        Generate Report (Agent 09)
                      </button>
                    </div>
                  )}

                  <div className="card">
                    <h3>Generated Reports (SHA-256 Verified)</h3>
                    <table>
                      <thead>
                        <tr>
                          <th>Title</th>
                          <th>Format</th>
                          <th>Findings</th>
                          <th>SHA-256</th>
                          <th />
                        </tr>
                      </thead>
                      <tbody>
                        {reports.map((r) => (
                          <tr key={r.id}>
                            <td>{r.title}</td>
                            <td className="mono">{r.report_format}</td>
                            <td className="mono">
                              {r.summary_stats.total_findings_included ?? 0} (confirmed:{" "}
                              {r.summary_stats.confirmed_count ?? 0})
                            </td>
                            <td className="mono">{r.sha256_hash.slice(0, 16)}…</td>
                            <td>
                              <button
                                className="primary sm"
                                onClick={() =>
                                  api
                                    .downloadReport(token, r.id, r.report_format === "html" ? "html" : "md")
                                    .catch(flashError)
                                }
                              >
                                Download
                              </button>
                            </td>
                          </tr>
                        ))}
                        {reports.length === 0 && (
                          <tr>
                            <td colSpan={5} className="muted">
                              No reports generated for this program yet.
                            </td>
                          </tr>
                        )}
                      </tbody>
                    </table>
                  </div>

                  <div className="card">
                    <h3>Allowlisted Sandboxed Tools (`configs/tool_allowlist.yaml`)</h3>
                    <table>
                      <thead>
                        <tr>
                          <th>Tool</th>
                          <th>Category</th>
                          <th>Approval</th>
                          <th>Timeout</th>
                          <th>Installed</th>
                        </tr>
                      </thead>
                      <tbody>
                        {tools.map((t) => (
                          <tr key={t.name}>
                            <td className="mono">{t.name}</td>
                            <td>{t.category}</td>
                            <td>{t.requires_human_approval ? "Admin required" : "Standard"}</td>
                            <td className="mono">{t.max_timeout_seconds}s</td>
                            <td>
                              <span className={`pill ${t.installed ? "ok" : "warn"}`}>
                                {t.installed ? "installed" : "not installed"}
                              </span>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
            </>
          )}
        </main>
      </div>
    </div>
  );
}
