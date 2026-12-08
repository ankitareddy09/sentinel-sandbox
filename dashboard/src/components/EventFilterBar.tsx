import type { EventFilters } from "../types";

interface Props {
  filters: EventFilters;
  agents: string[];
  tools: string[];
  onChange: (next: EventFilters) => void;
  onReset: () => void;
}

export function EventFilterBar({ filters, agents, tools, onChange, onReset }: Props) {
  return (
    <div className="filter-bar">
      <input
        className="input"
        type="text"
        placeholder="Search reason, tool, resource, policy ID, signal, or run ID..."
        value={filters.q}
        onChange={(e) => onChange({ ...filters, q: e.target.value })}
      />

      <select
        className="select"
        value={filters.decision}
        onChange={(e) => onChange({ ...filters, decision: e.target.value })}
      >
        <option value="">All Decisions</option>
        <option value="BLOCK">BLOCK</option>
        <option value="STEP_UP">STEP_UP</option>
        <option value="MONITOR">MONITOR</option>
        <option value="ALLOW">ALLOW</option>
      </select>

      <select
        className="select"
        value={filters.agent}
        onChange={(e) => onChange({ ...filters, agent: e.target.value })}
      >
        <option value="">All Agents</option>
        {agents.map((a) => (
          <option key={a} value={a}>
            {a}
          </option>
        ))}
      </select>

      <select
        className="select"
        value={filters.tool}
        onChange={(e) => onChange({ ...filters, tool: e.target.value })}
      >
        <option value="">All Tools</option>
        {tools.map((t) => (
          <option key={t} value={t}>
            {t}
          </option>
        ))}
      </select>

      <button
        type="button"
        className={`toggle-btn ${filters.flagged_only ? "active" : ""}`}
        onClick={() => onChange({ ...filters, flagged_only: !filters.flagged_only })}
      >
        Flagged Only
      </button>

      {filters.run_id ? (
        <button
          type="button"
          className="toggle-btn active"
          onClick={() => onChange({ ...filters, run_id: "" })}
        >
          Run: {filters.run_id.slice(0, 10)}… ×
        </button>
      ) : null}

      <button type="button" className="btn" onClick={onReset}>
        Reset Filters
      </button>
    </div>
  );
}
