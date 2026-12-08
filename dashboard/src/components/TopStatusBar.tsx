import { Pause, Play, RefreshCw, ShieldAlert, ShieldCheck, FileText } from "lucide-react";
import type { HealthResponse, IntegrityResponse } from "../types";

interface Props {
  health: HealthResponse | null;
  integrity: IntegrityResponse | null;
  livePolling: boolean;
  loading: boolean;
  onToggleLive: () => void;
  onRefresh: () => void;
  onOpenModal: (tab: "integrity" | "policy") => void;
}

export function TopStatusBar({
  health,
  integrity,
  livePolling,
  loading,
  onToggleLive,
  onRefresh,
  onOpenModal,
}: Props) {
  const intact = integrity ? integrity.valid : null;

  return (
    <header className="topbar">
      <div className="brand">
        <div className="brand-icon">
          <ShieldCheck size={20} />
        </div>
        <div>
          <h1>SentinelGuard AI — ZeroTrust SOC</h1>
          <div className="brand-sub">
            Read-Only Telemetry · Log: <span className="mono">{health?.audit_log_name ?? "audit.jsonl"}</span> · Policy{" "}
            <span className="mono">v{health?.policy_version ?? "—"}</span>
          </div>
        </div>
      </div>

      <div className="topbar-controls">
        <button
          type="button"
          className={`status-chip ${intact === null ? "" : intact ? "ok" : "bad"}`}
          onClick={() => onOpenModal("integrity")}
          title="Inspect cryptographic audit chain & HMAC status"
        >
          {intact === false ? <ShieldAlert size={15} /> : <ShieldCheck size={15} />}
          {intact === null
            ? "Audit: Checking..."
            : intact
              ? `Chain Verified (${integrity?.records_checked ?? 0})`
              : `Tamper Alert (seq ${integrity?.first_bad_seq ?? "?"})`}
        </button>

        <button type="button" className="btn" onClick={() => onOpenModal("policy")}>
          <FileText size={14} />
          Policy &amp; Reloads
        </button>

        <button
          type="button"
          className={`status-chip ${livePolling ? "live" : ""}`}
          onClick={onToggleLive}
          title="Toggle incremental polling every 2s"
        >
          {livePolling ? <span className="pulse-dot" /> : null}
          {livePolling ? <Pause size={14} /> : <Play size={14} />}
          {livePolling ? "Live (2s)" : "Paused"}
        </button>

        <button type="button" className="btn" onClick={onRefresh} disabled={loading}>
          <RefreshCw size={14} />
          Refresh
        </button>
      </div>
    </header>
  );
}
