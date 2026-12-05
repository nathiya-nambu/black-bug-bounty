import { useEffect, useState } from "react";
import { api } from "./api";
import type {
  CoverageEntry,
  KnowledgeSearchHit,
  KnowledgeStats,
  UserProfile,
} from "./types";

interface Props {
  token: string;
  programId: string;
  user: UserProfile | null;
  onNotice: (msg: string) => void;
  onError: (err: unknown) => void;
  onScopeImported: () => Promise<void>;
}

export function KnowledgeCoveragePanel({
  token,
  programId,
  user,
  onNotice,
  onError,
  onScopeImported,
}: Props) {
  const [stats, setStats] = useState<KnowledgeStats | null>(null);
  const [query, setQuery] = useState("idor oauth jwt");
  const [hits, setHits] = useState<KnowledgeSearchHit[]>([]);
  const [coverage, setCoverage] = useState<CoverageEntry[]>([]);
  const [importText, setImportText] = useState("");
  const [busy, setBusy] = useState<string | null>(null);

  const loadData = async () => {
    try {
      const [s, c] = await Promise.all([
        api.knowledgeStats(token),
        api.listCoverage(token, programId),
      ]);
      setStats(s);
      setCoverage(c);
    } catch (err) {
      onError(err);
    }
  };

  useEffect(() => {
    void loadData();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [programId, token]);

  const handleSearch = async () => {
    setBusy("search");
    try {
      const results = await api.searchKnowledge(token, query);
      setHits(results);
    } catch (err) {
      onError(err);
    } finally {
      setBusy(null);
    }
  };

  const handlePlan = async () => {
    setBusy("plan");
    try {
      const res = await api.planCoverage(token, programId);
      await loadData();
      onNotice(
        `Agent 04 updated coverage ledger: ${res.total_coverage_entries} items (${res.entries_created} new, ${res.knowledge_chunks_referenced} playbook refs).`
      );
    } catch (err) {
      onError(err);
    } finally {
      setBusy(null);
    }
  };

  const handleStatus = async (
    entryId: string,
    nextStatus: CoverageEntry["status"]
  ) => {
    setBusy(`st_${entryId}`);
    try {
      await api.updateCoverage(token, entryId, nextStatus);
      await loadData();
      onNotice(`Coverage status updated to '${nextStatus}'.`);
    } catch (err) {
      onError(err);
    } finally {
      setBusy(null);
    }
  };

  const handleImportScope = async () => {
    if (!importText.trim()) return;
    setBusy("import_scope");
    try {
      const res = await api.importScope(token, programId, importText);
      setImportText("");
      await onScopeImported();
      onNotice(
        `Scope import complete: ${res.rules_created} rules added, ${res.rules_deduplicated} deduplicated, ${res.skipped.length} skipped.`
      );
    } catch (err) {
      onError(err);
    } finally {
      setBusy(null);
    }
  };

  return (
    <div className="stack">
      <div className="card row" style={{ justifyContent: "space-between" }}>
        <div>
          <strong>Unified Knowledge Base (BugHunter + Red-Snail · RoE Filtered)</strong>
          <div className="muted mono">
            {stats
              ? `Total chunks: ${stats.total_chunks} | Corpora: ${
                  Object.entries(stats.by_corpus)
                    .map(([k, v]) => `${k}=${v}`)
                    .join(", ") || "none ingested yet"
                }`
              : "Loading corpus statistics..."}
          </div>
        </div>
        {user?.role !== "viewer" && (
          <button
            className="primary sm"
            disabled={busy === "plan"}
            onClick={handlePlan}
          >
            {busy === "plan" ? "Planning..." : "Run Agent 04 Attack Planner"}
          </button>
        )}
      </div>

      <div className="card stack">
        <h3>Autopilot Attack Coverage Matrix ({coverage.length} · OWASP Top 10:2025)</h3>
        <table>
          <thead>
            <tr>
              <th>Vuln Class</th>
              <th>Playbook Skill</th>
              <th>OWASP 2025</th>
              <th>Priority</th>
              <th>Status</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {coverage.map((c) => (
              <tr key={c.id}>
                <td className="mono">{c.vuln_class}</td>
                <td className="mono">{c.playbook_skill}</td>
                <td className="muted">{c.owasp_2025_category ?? "—"}</td>
                <td className={`sev-${c.priority}`}>{c.priority}</td>
                <td>
                  <span
                    className={`pill ${
                      c.status === "tested_clean"
                        ? "ok"
                        : c.status === "finding_flagged"
                          ? "err"
                          : "warn"
                    }`}
                  >
                    {c.status}
                  </span>
                </td>
                <td className="row">
                  {user?.role !== "viewer" && (
                    <>
                      <button
                        className="sm"
                        disabled={busy === `st_${c.id}`}
                        onClick={() => handleStatus(c.id, "in_progress")}
                      >
                        In Progress
                      </button>
                      <button
                        className="sm success"
                        disabled={busy === `st_${c.id}`}
                        onClick={() => handleStatus(c.id, "tested_clean")}
                      >
                        Tested Clean
                      </button>
                      <button
                        className="sm"
                        disabled={busy === `st_${c.id}`}
                        onClick={() => handleStatus(c.id, "not_applicable")}
                      >
                        N/A
                      </button>
                    </>
                  )}
                </td>
              </tr>
            ))}
            {coverage.length === 0 && (
              <tr>
                <td colSpan={6} className="muted">
                  Click "Run Agent 04 Attack Planner" (or dispatch WF-03) to generate your coverage matrix.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      <div className="grid-2">
        <div className="card stack">
          <h3>Search Playbooks & Disclosed Reports</h3>
          <div className="row">
            <input
              style={{ flex: 1 }}
              placeholder="e.g. graphql introspection, waf bypass, oauth redirect..."
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
            <button
              className="primary sm"
              disabled={busy === "search"}
              onClick={handleSearch}
            >
              Search
            </button>
          </div>
          {hits.map((h) => (
            <div key={h.id} className="card stack">
              <div className="row" style={{ justifyContent: "space-between" }}>
                <strong className="mono">
                  {h.skill_name} · {h.section_heading}
                </strong>
                <span className="pill info">
                  {h.source_corpus} ({h.vuln_class})
                </span>
              </div>
              <div className="muted" style={{ whiteSpace: "pre-wrap" }}>
                {h.excerpt}
              </div>
            </div>
          ))}
        </div>

        {user?.role !== "viewer" && (
          <div className="card stack">
            <h3>HackerOne / Bugcrowd Scope Importer</h3>
            <p className="muted">
              Paste HackerOne JSON/CSV or newline scope blocks. Imported rules stay fail-closed until an admin verifies authorization.
            </p>
            <textarea
              rows={5}
              className="mono"
              placeholder={"In Scope:\n*.example.com\nhttps://api.example.com/\n\nOut of Scope:\nadmin.example.com"}
              value={importText}
              onChange={(e) => setImportText(e.target.value)}
            />
            <div>
              <button
                className="primary sm"
                disabled={busy === "import_scope"}
                onClick={handleImportScope}
              >
                Import Scope Rules
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
