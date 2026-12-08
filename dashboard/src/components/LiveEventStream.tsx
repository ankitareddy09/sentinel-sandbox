import type { AuditEvent } from "../types";

interface Props {
  events: AuditEvent[];
  totalMatched: number;
  selectedSeq: number | null;
  onSelectEvent: (ev: AuditEvent) => void;
}

export function LiveEventStream({ events, totalMatched, selectedSeq, onSelectEvent }: Props) {
  return (
    <div>
      <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 8, color: "#94a3b8", fontSize: 12 }}>
        <span>
          Showing <strong>{events.length}</strong> of <strong>{totalMatched}</strong> matching audit events (click row for forensic details)
        </span>
      </div>

      <div className="table-wrap">
        <table className="soc-table">
          <thead>
            <tr>
              <th>Seq</th>
              <th>Time (UTC)</th>
              <th>Decision</th>
              <th>Agent</th>
              <th>Tool</th>
              <th>Resource</th>
              <th>Class</th>
              <th>Risk / Trust</th>
              <th>Reason</th>
            </tr>
          </thead>
          <tbody>
            {events.length === 0 ? (
              <tr>
                <td colSpan={9} style={{ textAlign: "center", padding: 24, color: "#64748b" }}>
                  No audit events match the active filters.
                </td>
              </tr>
            ) : (
              events.map((ev) => (
                <tr
                  key={ev.seq}
                  onClick={() => onSelectEvent(ev)}
                  style={selectedSeq === ev.seq ? { background: "#17253e" } : undefined}
                >
                  <td className="mono">{ev.seq}</td>
                  <td className="mono">{String(ev.ts || "").replace("T", " ").slice(0, 19)}</td>
                  <td>
                    <span className={`badge badge-${ev.decision}`}>{ev.decision}</span>
                  </td>
                  <td className="mono">
                    {ev.agent}
                    {ev.claimed_agent ? ` (claimed:${ev.claimed_agent})` : ""}
                  </td>
                  <td className="mono">{ev.tool}</td>
                  <td className="mono">{ev.resource}</td>
                  <td className="mono">{ev.classification}</td>
                  <td className="mono">
                    {ev.risk_score} / {ev.trust_score}
                  </td>
                  <td className="reason-cell" title={ev.reason}>
                    {ev.reason}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
