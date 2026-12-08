import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { fetchEvents, fetchHealth, fetchIntegrity, fetchPolicy, fetchSummary } from "./api";
import { AgentRiskMatrix } from "./components/AgentRiskMatrix";
import { EventDetailDrawer } from "./components/EventDetailDrawer";
import { EventFilterBar } from "./components/EventFilterBar";
import { IntegrityAndPolicyModal } from "./components/IntegrityAndPolicyModal";
import { KpiSummaryRow } from "./components/KpiSummaryRow";
import { LiveEventStream } from "./components/LiveEventStream";
import { TelemetryCharts } from "./components/TelemetryCharts";
import { TopStatusBar } from "./components/TopStatusBar";
import type {
  AuditEvent,
  EventFilters,
  HealthResponse,
  IntegrityResponse,
  PolicyResponse,
  SummaryResponse,
} from "./types";

const EMPTY_FILTERS: EventFilters = {
  decision: "",
  agent: "",
  tool: "",
  run_id: "",
  flagged_only: false,
  q: "",
};

export function App() {
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [summary, setSummary] = useState<SummaryResponse | null>(null);
  const [integrity, setIntegrity] = useState<IntegrityResponse | null>(null);
  const [policyData, setPolicyData] = useState<PolicyResponse | null>(null);
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [totalMatched, setTotalMatched] = useState(0);
  const [filters, setFilters] = useState<EventFilters>(EMPTY_FILTERS);
  const [selectedEvent, setSelectedEvent] = useState<AuditEvent | null>(null);
  const [modalTab, setModalTab] = useState<"integrity" | "policy" | null>(null);
  const [livePolling, setLivePolling] = useState(true);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string>("");

  const lastSeqRef = useRef<number>(-1);

  const loadFull = useCallback(async () => {
    setLoading(true);
    try {
      const [h, s, i, p, ev] = await Promise.all([
        fetchHealth(),
        fetchSummary(),
        fetchIntegrity(),
        fetchPolicy(),
        fetchEvents(filters, { limit: 150 }),
      ]);
      setHealth(h);
      setSummary(s);
      setIntegrity(i);
      setPolicyData(p);
      setEvents(ev.events);
      setTotalMatched(ev.total_matched);
      lastSeqRef.current = s.last_seq;
      setError("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to reach Dashboard API");
    } finally {
      setLoading(false);
    }
  }, [filters]);

  const pollIncremental = useCallback(async () => {
    try {
      const [s, i] = await Promise.all([fetchSummary(), fetchIntegrity()]);
      setSummary(s);
      setIntegrity(i);

      if (s.last_seq < lastSeqRef.current) {
        // Log rotated or reset: reload full snapshot.
        await loadFull();
        return;
      }

      if (s.last_seq > lastSeqRef.current) {
        const inc = await fetchEvents(filters, { afterSeq: lastSeqRef.current, limit: 200 });
        lastSeqRef.current = s.last_seq;
        if (inc.events.length > 0) {
          setEvents((prev) => {
            const seen = new Set(prev.map((e) => e.seq));
            const fresh = [...inc.events].reverse().filter((e) => !seen.has(e.seq));
            return [...fresh, ...prev].slice(0, 200);
          });
          setTotalMatched((prev) => prev + inc.events.length);
        }
        const [h, p] = await Promise.all([fetchHealth(), fetchPolicy()]);
        setHealth(h);
        setPolicyData(p);
      }
      setError("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Polling error");
    }
  }, [filters, loadFull]);

  useEffect(() => {
    void loadFull();
  }, [loadFull]);

  useEffect(() => {
    if (!livePolling) return;
    const id = window.setInterval(() => {
      void pollIncremental();
    }, 2000);
    return () => window.clearInterval(id);
  }, [livePolling, pollIncremental]);

  const agentOptions = useMemo(() => (summary?.agents ?? []).map((a) => a.agent).sort(), [summary]);
  const toolOptions = useMemo(() => (summary?.top_tools ?? []).map((t) => t.name).sort(), [summary]);

  return (
    <div className="app-shell">
      <TopStatusBar
        health={health}
        integrity={integrity}
        livePolling={livePolling}
        loading={loading}
        onToggleLive={() => setLivePolling((v) => !v)}
        onRefresh={() => void loadFull()}
        onOpenModal={(tab) => setModalTab(tab)}
      />

      {error ? <div className="error-banner">Dashboard API unreachable: {error}</div> : null}

      <KpiSummaryRow summary={summary} />

      <div className="two-col">
        <AgentRiskMatrix
          agents={summary?.agents ?? []}
          selectedAgent={filters.agent}
          onSelectAgent={(agent) => setFilters((prev) => ({ ...prev, agent }))}
        />
        <TelemetryCharts summary={summary} />
      </div>

      <section className="panel">
        <h2 className="panel-title">
          <span>Live Security Event Stream</span>
        </h2>
        <EventFilterBar
          filters={filters}
          agents={agentOptions}
          tools={toolOptions}
          onChange={setFilters}
          onReset={() => setFilters(EMPTY_FILTERS)}
        />
        <LiveEventStream
          events={events}
          totalMatched={totalMatched}
          selectedSeq={selectedEvent?.seq ?? null}
          onSelectEvent={setSelectedEvent}
        />
      </section>

      <EventDetailDrawer
        event={selectedEvent}
        onClose={() => setSelectedEvent(null)}
        onFilterRun={(runId) => setFilters((prev) => ({ ...prev, run_id: runId }))}
      />

      <IntegrityAndPolicyModal
        tab={modalTab}
        integrity={integrity}
        policyData={policyData}
        onChangeTab={setModalTab}
        onClose={() => setModalTab(null)}
      />
    </div>
  );
}
