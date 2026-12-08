import { X } from "lucide-react";
import type { IntegrityResponse, PolicyResponse } from "../types";

interface Props {
  tab: "integrity" | "policy" | null;
  integrity: IntegrityResponse | null;
  policyData: PolicyResponse | null;
  onChangeTab: (tab: "integrity" | "policy") => void;
  onClose: () => void;
}

export function IntegrityAndPolicyModal({ tab, integrity, policyData, onChangeTab, onClose }: Props) {
  if (!tab) return null;

  return (
    <div className="overlay center" onClick={onClose}>
      <div className="modal" onClick={(e) => e.stopPropagation()}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 12 }}>
          <div style={{ display: "flex", gap: 8 }}>
            <button
              type="button"
              className={`toggle-btn ${tab === "integrity" ? "active" : ""}`}
              onClick={() => onChangeTab("integrity")}
            >
              Audit Integrity Verification
            </button>
            <button
              type="button"
              className={`toggle-btn ${tab === "policy" ? "active" : ""}`}
              onClick={() => onChangeTab("policy")}
            >
              Active Policy &amp; Reloads
            </button>
          </div>
          <button type="button" className="btn" onClick={onClose}>
            <X size={15} />
          </button>
        </div>

        {tab === "integrity" && integrity ? (
          <div>
            <div className="kv-grid">
              <div className="kv-key">Chain Status</div>
              <div>
                <span className={`badge ${integrity.valid ? "badge-ALLOW" : "badge-BLOCK"}`}>
                  {integrity.valid ? "INTACT & VERIFIED" : "TAMPER DETECTED"}
                </span>
              </div>
              <div className="kv-key">Records Checked</div>
              <div className="mono">{integrity.records_checked}</div>
              <div className="kv-key">Head Sidecar (.head)</div>
              <div className="mono">{integrity.head_checked ? "Verified (anti-truncation active)" : "Not present"}</div>
              <div className="kv-key">HMAC Key Source</div>
              <div className="mono">{integrity.key_source}</div>
              {!integrity.valid ? (
                <>
                  <div className="kv-key">First Bad Record</div>
                  <div className="mono" style={{ color: "#f87171" }}>
                    seq={integrity.first_bad_seq ?? "?"}, line={integrity.first_bad_line ?? "?"} — {integrity.error}
                  </div>
                </>
              ) : null}
            </div>
            {integrity.head ? (
              <>
                <h3 style={{ fontSize: 13 }}>Anchored Chain Head</h3>
                <pre className="code-box">{JSON.stringify(integrity.head, null, 2)}</pre>
              </>
            ) : null}
          </div>
        ) : null}

        {tab === "policy" && policyData ? (
          <div>
            <div className="kv-grid">
              <div className="kv-key">Policy Version</div>
              <div className="mono">v{policyData.policy.version}</div>
              <div className="kv-key">Corporate Domain</div>
              <div className="mono">{policyData.policy.corporate_domain}</div>
              <div className="kv-key">Globally Denied</div>
              <div className="pill-list">
                {policyData.policy.denied_tools.map((t) => (
                  <span className="tag" key={t}>
                    {t}
                  </span>
                ))}
              </div>
              <div className="kv-key">Resource Rules</div>
              <div className="mono">{JSON.stringify(policyData.policy.resource_rules)}</div>
            </div>

            <h3 style={{ fontSize: 13, marginTop: 12 }}>Per-Agent Least-Privilege Boundaries (Sanitized)</h3>
            <div className="table-wrap">
              <table className="soc-table">
                <thead>
                  <tr>
                    <th>Agent</th>
                    <th>Max Class / Doc</th>
                    <th>Allowed Tools</th>
                    <th>Step-Up Tools</th>
                  </tr>
                </thead>
                <tbody>
                  {Object.entries(policyData.policy.agents).map(([id, cfg]) => (
                    <tr key={id}>
                      <td className="mono">{id}</td>
                      <td className="mono">
                        {cfg.max_resource_classification} / {cfg.max_doc_classification}
                      </td>
                      <td className="mono">{cfg.allowed_tools.join(", ")}</td>
                      <td className="mono">{cfg.step_up_tools.join(", ") || "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <h3 style={{ fontSize: 13, marginTop: 12 }}>
              Recent Policy / Catalog Reload Events ({policyData.reload_events.length})
            </h3>
            <pre className="code-box">
              {policyData.reload_events.length === 0
                ? "No runtime policy reload events logged yet."
                : policyData.reload_events
                    .map((r) => `[${r.seq}] ${r.ts} | ${r.decision} | ${r.event_type ?? r.tool} — ${r.reason}`)
                    .join("\n")}
            </pre>
          </div>
        ) : null}
      </div>
    </div>
  );
}
