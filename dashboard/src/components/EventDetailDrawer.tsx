import { useEffect, useState } from "react";
import { X } from "lucide-react";
import { fetchRunTimeline, fetchSiemExport } from "../api";
import type { AuditEvent } from "../types";

interface Props {
  event: AuditEvent | null;
  onClose: () => void;
  onFilterRun: (runId: string) => void;
}

export function EventDetailDrawer({ event, onClose, onFilterRun }: Props) {
  const [runEvents, setRunEvents] = useState<AuditEvent[]>([]);
  const [siemPreview, setSiemPreview] = useState<string>("");

  useEffect(() => {
    setRunEvents([]);
    setSiemPreview("");
    if (event?.run_id) {
      fetchRunTimeline(event.run_id)
        .then((res) => setRunEvents(res.events))
        .catch(() => setRunEvents([]));
    }
  }, [event]);

  if (!event) return null;

  const loadSiem = async (fmt: "ecs" | "ocsf") => {
    try {
      const data = await fetchSiemExport(fmt, 25);
      const match =
        data.records.find((r) => {
          const obj = r as Record<string, unknown>;
          const ev = obj.event as Record<string, unknown> | undefined;
          return ev?.sequence === event.seq || JSON.stringify(obj).includes(event.hash ?? "__none__");
        }) ?? data.records[data.records.length - 1];
      setSiemPreview(JSON.stringify(match ?? data, null, 2));
    } catch (err) {
      setSiemPreview(String(err));
    }
  };

  return (
    <div className="overlay" onClick={onClose}>
      <aside className="drawer" onClick={(e) => e.stopPropagation()}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 12 }}>
          <div>
            <span className={`badge badge-${event.decision}`}>{event.decision}</span>{" "}
            <strong className="mono" style={{ marginLeft: 6 }}>
              seq #{event.seq} · {event.tool}
            </strong>
          </div>
          <button type="button" className="btn" onClick={onClose}>
            <X size={15} />
          </button>
        </div>

        <div className="kv-grid">
          <div className="kv-key">Timestamp</div>
          <div className="mono">{event.ts}</div>
          <div className="kv-key">Agent</div>
          <div className="mono">
            {event.agent}
            {event.claimed_agent ? ` (claimed: ${event.claimed_agent})` : ""}
          </div>
          <div className="kv-key">Run ID</div>
          <div className="mono">
            {event.run_id || "— (unscoped probe/admin)"}
            {event.run_id ? (
              <button
                type="button"
                className="btn"
                style={{ marginLeft: 8, padding: "2px 7px", fontSize: 11 }}
                onClick={() => {
                  onFilterRun(event.run_id);
                  onClose();
                }}
              >
                Filter Run
              </button>
            ) : null}
          </div>
          <div className="kv-key">Resource / Class</div>
          <div className="mono">
            {event.resource} ({event.classification}, {event.action})
          </div>
          <div className="kv-key">Scores</div>
          <div className="mono">
            Risk {event.risk_score}/100 · Trust {event.trust_score}/100 · Executed: {String(event.executed)}
          </div>
          <div className="kv-key">Reason</div>
          <div>{event.reason}</div>
          {event.remediation ? (
            <>
              <div className="kv-key">Remediation</div>
              <div style={{ color: "#93c5fd" }}>{event.remediation}</div>
            </>
          ) : null}
          {event.flag ? (
            <>
              <div className="kv-key">Inspect Flag</div>
              <div style={{ color: "#fcd34d" }}>{event.flag}</div>
            </>
          ) : null}
          <div className="kv-key">Policy IDs</div>
          <div className="pill-list">
            {(event.policy_ids || []).map((p) => (
              <span className="tag" key={p}>
                {p}
              </span>
            ))}
          </div>
          <div className="kv-key">Signals</div>
          <div className="pill-list">
            {(event.signals || []).map((s) => (
              <span className="tag" key={s}>
                {s}
              </span>
            ))}
          </div>
        </div>

        <h3 style={{ marginTop: 14, marginBottom: 6, fontSize: 13 }}>Sanitized Arguments</h3>
        <pre className="code-box">{JSON.stringify(event.args ?? {}, null, 2)}</pre>

        <h3 style={{ marginTop: 14, marginBottom: 6, fontSize: 13 }}>Cryptographic Chain Metadata</h3>
        <pre className="code-box">
          {`seq:       ${event.seq}\nprev_hash: ${event.prev_hash ?? "—"}\nhash:      ${event.hash ?? "—"}\nhmac:      ${event.hmac ?? "—"}`}
        </pre>

        {runEvents.length > 0 ? (
          <>
            <h3 style={{ marginTop: 14, marginBottom: 6, fontSize: 13 }}>
              Run Session Timeline ({runEvents.length} calls)
            </h3>
            <div className="code-box">
              {runEvents.map((r) => (
                <div key={r.seq} style={{ marginBottom: 4 }}>
                  [{r.seq}] {r.decision} · {r.tool} ({r.resource}) — R:{r.risk_score} T:{r.trust_score}
                </div>
              ))}
            </div>
          </>
        ) : null}

        <div style={{ display: "flex", gap: 8, marginTop: 14 }}>
          <button type="button" className="btn" onClick={() => loadSiem("ecs")}>
            Preview SIEM ECS
          </button>
          <button type="button" className="btn" onClick={() => loadSiem("ocsf")}>
            Preview SIEM OCSF
          </button>
        </div>
        {siemPreview ? <pre className="code-box" style={{ marginTop: 8 }}>{siemPreview}</pre> : null}
      </aside>
    </div>
  );
}
