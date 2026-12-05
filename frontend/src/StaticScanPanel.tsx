import { useEffect, useState } from "react";
import { api } from "./api";
import type { UserProfile, WorkspaceReposResponse } from "./types";

interface Props {
  token: string;
  programId: string;
  authorizationStatus: string;
  user: UserProfile | null;
  onNotice: (msg: string) => void;
  onError: (err: unknown) => void;
  onScanQueued: () => Promise<void>;
}

const ALL_SCANNERS = ["gitleaks", "semgrep", "trivy"] as const;

export function StaticScanPanel({
  token,
  programId,
  authorizationStatus,
  user,
  onNotice,
  onError,
  onScanQueued,
}: Props) {
  const [workspace, setWorkspace] = useState<WorkspaceReposResponse | null>(null);
  const [selectedRepo, setSelectedRepo] = useState("");
  const [scanners, setScanners] = useState<string[]>(["gitleaks", "semgrep", "trivy"]);
  const [trivyOffline, setTrivyOffline] = useState(false);
  const [busy, setBusy] = useState(false);

  const loadRepos = async () => {
    try {
      const data = await api.listStaticRepos(token);
      setWorkspace(data);
      if (!selectedRepo && data.repos.length > 0) {
        setSelectedRepo(data.repos[0]);
      }
    } catch (err) {
      onError(err);
    }
  };

  useEffect(() => {
    void loadRepos();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [token]);

  const toggleScanner = (name: string) => {
    setScanners((prev) =>
      prev.includes(name) ? prev.filter((s) => s !== name) : [...prev, name]
    );
  };

  const handleLaunch = async () => {
    if (!selectedRepo.trim() || scanners.length === 0) return;
    setBusy(true);
    try {
      const job = await api.createStaticScanJob(
        token,
        programId,
        selectedRepo.trim(),
        scanners,
        trivyOffline
      );
      await onScanQueued();
      onNotice(
        `WF-04 static scan queued (${job.id.slice(0, 8)}) for '${selectedRepo}' using ${scanners.join(", ")}.`
      );
    } catch (err) {
      onError(err);
    } finally {
      setBusy(false);
    }
  };

  const isVerified = authorizationStatus === "verified";

  return (
    <div className="stack">
      <div className="card stack">
        <div className="row" style={{ justifyContent: "space-between" }}>
          <div>
            <strong>Agent 05 · Live Static Analysis, Secret &amp; CVE Scanner (WF-04)</strong>
            <div className="muted mono">
              Workspace: {workspace?.workspace_root ?? "/app/storage/repos"} · Sandboxed shell=False
            </div>
          </div>
          <button className="sm" onClick={() => void loadRepos()}>
            Refresh Repos
          </button>
        </div>

        {!isVerified && (
          <div className="pill warn">
            Program authorization_status is "{authorizationStatus}". Admin verification is required before WF-04 will run.
          </div>
        )}

        <div className="grid-2">
          <div className="stack">
            <label className="muted">Target Repository (inside storage/repos/)</label>
            <select
              value={selectedRepo}
              onChange={(e) => setSelectedRepo(e.target.value)}
            >
              <option value="">-- Select mounted repository --</option>
              {(workspace?.repos ?? []).map((r) => (
                <option key={r} value={r}>
                  {r}
                </option>
              ))}
            </select>

            <div className="muted" style={{ fontSize: "0.85rem" }}>
              Clone any authorized repo into <span className="mono">~/black-bug-bounty/storage/repos/</span> and click Refresh.
              Example lab test:
              <div className="mono" style={{ marginTop: "0.25rem" }}>
                git clone --depth 1 https://github.com/juice-shop/juice-shop.git storage/repos/juice-shop
              </div>
            </div>
          </div>

          <div className="stack">
            <label className="muted">Enabled Allowlisted Scanners</label>
            <div className="row">
              {ALL_SCANNERS.map((sc) => (
                <label key={sc} className="row" style={{ gap: "0.35rem" }}>
                  <input
                    type="checkbox"
                    checked={scanners.includes(sc)}
                    onChange={() => toggleScanner(sc)}
                  />
                  <span className="mono">{sc}</span>
                </label>
              ))}
            </div>

            <label className="row muted" style={{ gap: "0.35rem" }}>
              <input
                type="checkbox"
                checked={trivyOffline}
                onChange={(e) => setTrivyOffline(e.target.checked)}
              />
              <span>Trivy offline mode (IaC/misconfig only, skip online CVE DB pull)</span>
            </label>

            {user?.role !== "viewer" && (
              <div>
                <button
                  className="primary sm"
                  disabled={busy || !isVerified || !selectedRepo || scanners.length === 0}
                  onClick={() => void handleLaunch()}
                >
                  {busy ? "Dispatching WF-04..." : "Run WF-04 Static Scan"}
                </button>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
