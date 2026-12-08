import { Activity, AlertTriangle, CheckCircle2, Lock, ShieldOff } from "lucide-react";
import type { SummaryResponse } from "../types";

interface Props {
  summary: SummaryResponse | null;
}

export function KpiSummaryRow({ summary }: Props) {
  const total = summary?.total_events ?? 0;
  const blocked = summary?.decisions.BLOCK ?? 0;
  const monitored = summary?.decisions.MONITOR ?? 0;
  const stepUps = summary?.decisions.STEP_UP ?? 0;
  const allowed = summary?.decisions.ALLOW ?? 0;
  const flagged = summary?.flagged_events ?? 0;
  const probes = summary?.unverified_probes ?? 0;

  return (
    <section className="kpi-grid">
      <div className="kpi-card">
        <div className="kpi-head">
          <span>Total Intercepts</span>
          <Activity size={15} />
        </div>
        <div className="kpi-val">{total}</div>
        <div className="kpi-sub">
          {allowed} ALLOW · {monitored} MONITOR
        </div>
      </div>

      <div className="kpi-card">
        <div className="kpi-head">
          <span>Blocked Threats</span>
          <ShieldOff size={15} color="#f87171" />
        </div>
        <div className="kpi-val" style={{ color: "#f87171" }}>
          {blocked}
        </div>
        <div className="kpi-sub">
          {total > 0 ? `${((blocked / total) * 100).toFixed(1)}% block rate` : "No events yet"}
        </div>
      </div>

      <div className="kpi-card">
        <div className="kpi-head">
          <span>Flagged / Sanitized</span>
          <AlertTriangle size={15} color="#fbbf24" />
        </div>
        <div className="kpi-val" style={{ color: "#38bdf8" }}>
          {flagged}
        </div>
        <div className="kpi-sub">
          {stepUps} STEP_UP · {summary?.policy_reloads ?? 0} policy reloads
        </div>
      </div>

      <div className="kpi-card">
        <div className="kpi-head">
          <span>Identity Probes</span>
          <Lock size={15} color="#fbbf24" />
        </div>
        <div className="kpi-val">{probes}</div>
        <div className="kpi-sub">Unverified tokens blocked at gate</div>
      </div>

      <div className="kpi-card">
        <div className="kpi-head">
          <span>Mean Trust / Risk</span>
          <CheckCircle2 size={15} color="#4ade80" />
        </div>
        <div className="kpi-val">
          {summary ? `${summary.mean_trust_score}` : "—"}
          <span style={{ fontSize: 14, color: "#94a3b8", fontWeight: 500 }}>
            {" "}
            / {summary ? `${summary.mean_risk_score}` : "—"}
          </span>
        </div>
        <div className="kpi-sub">Trust (higher safer) / Risk (0–100)</div>
      </div>
    </section>
  );
}
