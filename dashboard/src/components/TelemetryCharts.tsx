import type { SummaryResponse } from "../types";

interface Props {
  summary: SummaryResponse | null;
}

export function TelemetryCharts({ summary }: Props) {
  const total = Math.max(1, summary?.total_events ?? 0);
  const dec = summary?.decisions ?? { ALLOW: 0, MONITOR: 0, STEP_UP: 0, BLOCK: 0 };
  const topSignals = summary?.top_signals.slice(0, 6) ?? [];
  const maxSig = Math.max(1, ...topSignals.map((s) => s.count));
  const timeline = summary?.risk_timeline ?? [];

  const svgWidth = 420;
  const svgHeight = 76;
  const points =
    timeline.length > 1
      ? timeline
          .map((pt, idx) => {
            const x = (idx / (timeline.length - 1)) * (svgWidth - 12) + 6;
            const y = svgHeight - 8 - (Math.min(100, Math.max(0, pt.risk_score)) / 100) * (svgHeight - 16);
            return `${x.toFixed(1)},${y.toFixed(1)}`;
          })
          .join(" ")
      : "";

  return (
    <div className="panel">
      <h2 className="panel-title">
        <span>Decision Distribution &amp; Threat Signals</span>
        <span className="mono" style={{ color: "#94a3b8", fontSize: 11 }}>
          Last {timeline.length} calls
        </span>
      </h2>

      <div className="stacked-bar" title="ALLOW / MONITOR / STEP_UP / BLOCK share">
        <div style={{ width: `${(dec.ALLOW / total) * 100}%`, background: "#22c55e" }} />
        <div style={{ width: `${(dec.MONITOR / total) * 100}%`, background: "#38bdf8" }} />
        <div style={{ width: `${(dec.STEP_UP / total) * 100}%`, background: "#f59e0b" }} />
        <div style={{ width: `${(dec.BLOCK / total) * 100}%`, background: "#ef4444" }} />
      </div>

      {timeline.length > 1 ? (
        <div style={{ marginBottom: 10 }}>
          <svg
            viewBox={`0 0 ${svgWidth} ${svgHeight}`}
            width="100%"
            height={svgHeight}
            style={{ background: "#08101d", borderRadius: 6, border: "1px solid #1e2e4a" }}
          >
            <line x1="0" y1={svgHeight - 8 - 0.7 * (svgHeight - 16)} x2={svgWidth} y2={svgHeight - 8 - 0.7 * (svgHeight - 16)} stroke="#334155" strokeDasharray="3 3" />
            <polyline fill="none" stroke="#38bdf8" strokeWidth="1.8" points={points} />
            {timeline.map((pt, idx) => {
              const x = (idx / (timeline.length - 1)) * (svgWidth - 12) + 6;
              const y = svgHeight - 8 - (Math.min(100, Math.max(0, pt.risk_score)) / 100) * (svgHeight - 16);
              const color = pt.decision === "BLOCK" ? "#ef4444" : pt.decision === "STEP_UP" ? "#f59e0b" : "#38bdf8";
              return <circle key={pt.seq} cx={x} cy={y} r="2.3" fill={color} />;
            })}
          </svg>
        </div>
      ) : null}

      {topSignals.map((sig) => (
        <div className="bar-row" key={sig.name}>
          <span className="bar-label" title={sig.name}>
            {sig.name}
          </span>
          <div className="bar-track">
            <div className="bar-fill" style={{ width: `${(sig.count / maxSig) * 100}%` }} />
          </div>
          <span className="bar-num">{sig.count}</span>
        </div>
      ))}
    </div>
  );
}
