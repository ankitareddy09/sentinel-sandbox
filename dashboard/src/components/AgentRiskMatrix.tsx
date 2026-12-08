import type { AgentSummary } from "../types";

interface Props {
  agents: AgentSummary[];
  selectedAgent: string;
  onSelectAgent: (agent: string) => void;
}

function trustColor(score: number): string {
  if (score >= 75) return "#22c55e";
  if (score >= 50) return "#f59e0b";
  return "#ef4444";
}

export function AgentRiskMatrix({ agents, selectedAgent, onSelectAgent }: Props) {
  return (
    <div className="panel">
      <h2 className="panel-title">
        <span>Agent Trust &amp; Enforcement Matrix</span>
        {selectedAgent ? (
          <button type="button" className="btn" onClick={() => onSelectAgent("")}>
            Clear ({selectedAgent})
          </button>
        ) : null}
      </h2>

      {agents.length === 0 ? (
        <div style={{ color: "#94a3b8", fontSize: 12.5 }}>No agent records observed yet.</div>
      ) : (
        <div className="agent-grid">
          {agents.map((a) => {
            const isSelected = selectedAgent === a.agent;
            return (
              <button
                type="button"
                key={a.agent}
                className={`agent-card ${isSelected ? "selected" : ""}`}
                onClick={() => onSelectAgent(isSelected ? "" : a.agent)}
              >
                <div className="agent-top">
                  <span className="mono">{a.agent}</span>
                  <span style={{ color: trustColor(a.latest_trust_score), fontSize: 12 }}>
                    T:{a.latest_trust_score} · R:{a.latest_risk_score}
                  </span>
                </div>
                <div className="trust-bar">
                  <div
                    className="trust-fill"
                    style={{
                      width: `${Math.max(4, Math.min(100, a.latest_trust_score))}%`,
                      background: trustColor(a.latest_trust_score),
                    }}
                  />
                </div>
                <div className="agent-counts">
                  <span style={{ color: "#4ade80" }}>A:{a.ALLOW}</span>
                  <span style={{ color: "#38bdf8" }}>M:{a.MONITOR}</span>
                  <span style={{ color: "#fbbf24" }}>S:{a.STEP_UP}</span>
                  <span style={{ color: "#f87171" }}>B:{a.BLOCK}</span>
                  <span>({a.total})</span>
                </div>
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
}
