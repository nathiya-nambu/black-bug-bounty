import { useEffect, useState } from "react";
import { api } from "./api";
import type { SurfaceOverviewResponse, UserProfile } from "./types";

interface Props {
  token: string;
  programId: string;
  authorizationStatus: string;
  user: UserProfile | null;
  onNotice: (msg: string) => void;
  onError: (err: unknown) => void;
  onJobQueued: () => Promise<void>;
}

export function SurfaceIdorPanel({
  token,
  programId,
  authorizationStatus,
  user,
  onNotice,
  onError,
  onJobQueued,
}: Props) {
  const [surface, setSurface] = useState<SurfaceOverviewResponse | null>(null);
  const [selectedTargetId, setSelectedTargetId] = useState("");
  const [harText, setHarText] = useState("");
  const [candidateUrls, setCandidateUrls] = useState("");
  const [userAHeaderName, setUserAHeaderName] = useState("Authorization");
  const [userAHeaderVal, setUserAHeaderVal] = useState("");
  const [userBHeaderName, setUserBHeaderName] = useState("Authorization");
  const [userBHeaderVal, setUserBHeaderVal] = useState("");
  const [includeUnauth, setIncludeUnauth] = useState(true);
  const [busy, setBusy] = useState<string | null>(null);

  const loadSurface = async () => {
    try {
      const data = await api.getProgramSurface(token, programId);
      setSurface(data);
      if (!selectedTargetId && data.targets.length > 0) {
        setSelectedTargetId(data.targets[0].id);
      }
    } catch (err) {
      onError(err);
    }
  };

  useEffect(() => {
    void loadSurface();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [programId, token]);

  const handleLaunchWf09 = async () => {
    if (!selectedTargetId) return;
    setBusy("wf09");
    try {
      const job = await api.createSurfaceDiscoveryJob(token, programId, selectedTargetId);
      await onJobQueued();
      onNotice(
        `WF-09 surface discovery queued (${job.id.slice(0, 8)}, status=${job.status}). Admin approval is required before execution.`
      );
    } catch (err) {
      onError(err);
    } finally {
      setBusy(null);
    }
  };

  const handleIngestHar = async () => {
    if (!harText.trim()) return;
    setBusy("har");
    try {
      const res = await api.ingestHarTraffic(token, programId, harText);
      setHarText("");
      await loadSurface();
      onNotice(
        `HAR ingested: ${res.endpoints_created} new endpoints, ${res.endpoints_deduplicated} deduplicated, ${res.out_of_scope_skipped} out-of-scope skipped.`
      );
    } catch (err) {
      onError(err);
    } finally {
      setBusy(null);
    }
  };

  const handleLaunchWf11 = async () => {
    if (!userAHeaderVal.trim() || !userBHeaderVal.trim()) return;
    setBusy("wf11");
    try {
      const urls = candidateUrls
        .split("\n")
        .map((s) => s.trim())
        .filter(Boolean);
      const job = await api.createIdorDiffJob(token, programId, {
        target_id: selectedTargetId || null,
        candidate_urls: urls,
        user_a_headers: { [userAHeaderName.trim() || "Authorization"]: userAHeaderVal.trim() },
        user_b_headers: { [userBHeaderName.trim() || "Authorization"]: userBHeaderVal.trim() },
        include_unauth: includeUnauth,
      });
      // Immediately clear sensitive tokens from browser state
      setUserAHeaderVal("");
      setUserBHeaderVal("");
      await onJobQueued();
      onNotice(
        `WF-11 2-account IDOR diff queued (${job.id.slice(0, 8)}, status=${job.status}). Tokens will be scrubbed automatically after execution.`
      );
    } catch (err) {
      onError(err);
    } finally {
      setBusy(null);
    }
  };

  const appendCandidateUrl = (origin: string, samplePath: string) => {
    const full = `${origin.replace(/\/$/, "")}/${samplePath.replace(/^\//, "")}`;
    setCandidateUrls((prev) => {
      const existing = prev
        .split("\n")
        .map((s) => s.trim())
        .filter(Boolean);
      if (existing.includes(full)) return prev;
      return [...existing, full].join("\n");
    });
  };

  const isVerified = authorizationStatus === "verified";

  return (
    <div className="stack">
      <div className="card row" style={{ justifyContent: "space-between" }}>
        <div>
          <strong>Live Web/JS/API Surface &amp; 2-Account IDOR Engine (WF-09 / WF-11)</strong>
          <div className="muted mono">
            Endpoints: {surface?.endpoints.length ?? 0} · Detected WAFs:{" "}
            {surface?.waf_vendors.length ? surface.waf_vendors.join(", ") : "none detected"}
          </div>
        </div>
        <button className="sm" onClick={() => void loadSurface()}>
          Refresh Surface
        </button>
      </div>

      {!isVerified && (
        <div className="pill warn">
          Program authorization_status is "{authorizationStatus}". Admin verification &amp; job approval are required for WF-09 / WF-11.
        </div>
      )}

      <div className="grid-2">
        <div className="card stack">
          <h3>Agent 06b · Surface Discovery &amp; JS Route Mining (WF-09)</h3>
          <select
            value={selectedTargetId}
            onChange={(e) => setSelectedTargetId(e.target.value)}
          >
            <option value="">-- Select Target --</option>
            {(surface?.targets ?? []).map((t) => (
              <option key={t.id} value={t.id}>
                {t.raw_input} ({t.status})
              </option>
            ))}
          </select>
          {user?.role !== "viewer" && (
            <div>
              <button
                className="primary sm"
                disabled={busy === "wf09" || !isVerified || !selectedTargetId}
                onClick={() => void handleLaunchWf09()}
              >
                {busy === "wf09" ? "Queueing WF-09..." : "Queue WF-09 Surface Scan"}
              </button>
            </div>
          )}
        </div>

        {user?.role !== "viewer" && (
          <div className="card stack">
            <h3>Burp Suite / Browser HAR Traffic Bridge</h3>
            <textarea
              rows={4}
              className="mono"
              placeholder='Paste HAR 1.2 JSON ({"log":{"entries":[...]}}) or request list. Auth tokens & body values are scrubbed before storage.'
              value={harText}
              onChange={(e) => setHarText(e.target.value)}
            />
            <div>
              <button
                className="primary sm"
                disabled={busy === "har" || !harText.trim()}
                onClick={() => void handleIngestHar()}
              >
                {busy === "har" ? "Ingesting HAR..." : "Ingest HAR into Endpoints"}
              </button>
            </div>
          </div>
        )}
      </div>

      {user?.role !== "viewer" && (
        <div className="card stack">
          <h3>Agent 08 · 2-Account IDOR / BOLA Differential Engine (WF-11)</h3>
          <p className="muted">
            Provide two test-account session headers (User A owner vs User B attacker). Leave Candidate URLs blank to auto-test discovered IDOR-tagged GET endpoints.
          </p>
          <div className="grid-2">
            <div className="stack">
              <label className="muted">User A (Owner Baseline) Header</label>
              <div className="row">
                <input
                  style={{ width: "38%" }}
                  value={userAHeaderName}
                  onChange={(e) => setUserAHeaderName(e.target.value)}
                />
                <input
                  style={{ flex: 1 }}
                  type="password"
                  placeholder="Bearer <user_a_token> or session=..."
                  value={userAHeaderVal}
                  onChange={(e) => setUserAHeaderVal(e.target.value)}
                />
              </div>
              <label className="muted">User B (Cross-Account) Header</label>
              <div className="row">
                <input
                  style={{ width: "38%" }}
                  value={userBHeaderName}
                  onChange={(e) => setUserBHeaderName(e.target.value)}
                />
                <input
                  style={{ flex: 1 }}
                  type="password"
                  placeholder="Bearer <user_b_token> or session=..."
                  value={userBHeaderVal}
                  onChange={(e) => setUserBHeaderVal(e.target.value)}
                />
              </div>
              <label className="row muted" style={{ gap: "0.35rem" }}>
                <input
                  type="checkbox"
                  checked={includeUnauth}
                  onChange={(e) => setIncludeUnauth(e.target.checked)}
                />
                <span>Also replay unauthenticated baseline (recommended anti-FP check)</span>
              </label>
            </div>

            <div className="stack">
              <label className="muted">Candidate URLs (one per line, optional)</label>
              <textarea
                rows={4}
                className="mono"
                placeholder="http://juice-shop:3000/rest/basket/1"
                value={candidateUrls}
                onChange={(e) => setCandidateUrls(e.target.value)}
              />
              <div>
                <button
                  className="primary sm"
                  disabled={
                    busy === "wf11" ||
                    !isVerified ||
                    !userAHeaderVal.trim() ||
                    !userBHeaderVal.trim()
                  }
                  onClick={() => void handleLaunchWf11()}
                >
                  {busy === "wf11" ? "Queueing WF-11..." : "Queue WF-11 IDOR Diff"}
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      <div className="card stack">
        <h3>Discovered Endpoints ({surface?.endpoints.length ?? 0})</h3>
        <table>
          <thead>
            <tr>
              <th>Method</th>
              <th>Normalized Path</th>
              <th>Auth Boundary</th>
              <th>WSTG Tags</th>
              <th>Source</th>
              <th>Action</th>
            </tr>
          </thead>
          <tbody>
            {(surface?.endpoints ?? []).map((ep) => (
              <tr key={ep.id}>
                <td className="mono">{ep.http_method}</td>
                <td className="mono">{ep.normalized_path}</td>
                <td>
                  <span className="pill info">{ep.auth_boundary}</span>
                </td>
                <td className="muted mono">{ep.owasp_wstg_categories.join(", ")}</td>
                <td className="muted">{ep.discovery_source}</td>
                <td>
                  {ep.http_method === "GET" && ep.sample_paths.length > 0 && (
                    <button
                      className="sm"
                      onClick={() => appendCandidateUrl(ep.origin, ep.sample_paths[0])}
                    >
                      + Test IDOR
                    </button>
                  )}
                </td>
              </tr>
            ))}
            {(surface?.endpoints.length ?? 0) === 0 && (
              <tr>
                <td colSpan={6} className="muted">
                  Run WF-09 Surface Discovery or ingest a Burp/DevTools HAR export to populate endpoints.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
