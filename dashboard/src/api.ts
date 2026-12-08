import type {
  AuditEvent,
  EventFilters,
  HealthResponse,
  IntegrityResponse,
  PolicyResponse,
  SummaryResponse,
} from "./types";

async function fetchJson<T>(url: string): Promise<T> {
  const res = await fetch(url, { method: "GET" });
  if (!res.ok) {
    throw new Error(`HTTP ${res.status} on ${url}`);
  }
  return (await res.json()) as T;
}

export function fetchHealth(): Promise<HealthResponse> {
  return fetchJson<HealthResponse>("/api/health");
}

export function fetchSummary(): Promise<SummaryResponse> {
  return fetchJson<SummaryResponse>("/api/summary");
}

export function fetchIntegrity(): Promise<IntegrityResponse> {
  return fetchJson<IntegrityResponse>("/api/integrity");
}

export function fetchPolicy(): Promise<PolicyResponse> {
  return fetchJson<PolicyResponse>("/api/policy");
}

export function fetchEvents(
  filters: EventFilters,
  opts: { limit?: number; afterSeq?: number } = {},
): Promise<{ total_matched: number; count: number; events: AuditEvent[] }> {
  const params = new URLSearchParams();
  if (opts.limit) params.set("limit", String(opts.limit));
  if (opts.afterSeq !== undefined) params.set("after_seq", String(opts.afterSeq));
  if (filters.decision) params.set("decision", filters.decision);
  if (filters.agent) params.set("agent", filters.agent);
  if (filters.tool) params.set("tool", filters.tool);
  if (filters.run_id) params.set("run_id", filters.run_id);
  if (filters.flagged_only) params.set("flagged_only", "1");
  if (filters.q.trim()) params.set("q", filters.q.trim());
  const qs = params.toString();
  return fetchJson(`/api/events${qs ? `?${qs}` : ""}`);
}

export function fetchRunTimeline(
  runId: string,
): Promise<{ run_id: string; count: number; events: AuditEvent[] }> {
  return fetchJson(`/api/runs/${encodeURIComponent(runId)}`);
}

export function fetchSiemExport(
  format: "ecs" | "ocsf",
  limit = 50,
): Promise<{ format: string; count: number; records: unknown[] }> {
  return fetchJson(`/api/export?format=${format}&limit=${limit}`);
}
