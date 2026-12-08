export type Decision = "ALLOW" | "MONITOR" | "STEP_UP" | "BLOCK";

export interface AuditEvent {
  seq: number;
  ts: string;
  run_id: string;
  agent: string;
  tool: string;
  args?: Record<string, unknown>;
  action: string;
  resource: string;
  classification: string;
  decision: Decision;
  reason: string;
  executed: boolean;
  is_error: boolean;
  signals: string[];
  policy_ids: string[];
  risk_score: number;
  trust_score: number;
  remediation: string;
  policy_version: string;
  prev_hash?: string;
  hash?: string;
  hmac?: string;
  claimed_agent?: string;
  flag?: string;
  approved?: boolean;
  event_type?: string;
}

export interface AgentSummary {
  agent: string;
  total: number;
  ALLOW: number;
  MONITOR: number;
  STEP_UP: number;
  BLOCK: number;
  flagged: number;
  latest_trust_score: number;
  latest_risk_score: number;
  avg_trust_score: number;
  avg_risk_score: number;
  last_ts: string;
}

export interface TimelinePoint {
  seq: number;
  ts: string;
  agent: string;
  tool: string;
  decision: Decision;
  risk_score: number;
  trust_score: number;
}

export interface NamedCount {
  name: string;
  count: number;
}

export interface SummaryResponse {
  total_events: number;
  last_seq: number;
  decisions: Record<Decision, number>;
  flagged_events: number;
  unverified_probes: number;
  policy_reloads: number;
  mean_risk_score: number;
  mean_trust_score: number;
  classifications: Record<string, number>;
  top_signals: NamedCount[];
  top_policies: NamedCount[];
  top_tools: NamedCount[];
  agents: AgentSummary[];
  risk_timeline: TimelinePoint[];
}

export interface IntegrityResponse {
  valid: boolean;
  records_checked: number;
  head_checked: boolean;
  key_source: string;
  first_bad_line: number | null;
  first_bad_seq: number | null;
  error: string;
  head: {
    seq: number;
    count: number;
    hash: string;
  } | null;
}

export interface PolicyAgentView {
  name: string;
  duties: string;
  allowed_tools: string[];
  monitored_tools: string[];
  step_up_tools: string[];
  max_resource_classification: string;
  max_doc_classification: string;
  email_scope?: string | null;
  denied_resources: string[];
}

export interface PolicyResponse {
  policy: {
    version: string;
    corporate_domain: string;
    denied_tools: string[];
    hr_editable_fields: string[];
    resource_rules: Record<string, unknown>;
    agents: Record<string, PolicyAgentView>;
  };
  reload_events: AuditEvent[];
}

export interface HealthResponse {
  status: string;
  mode: string;
  audit_log_name: string;
  audit_log_exists: boolean;
  total_events: number;
  policy_version: string;
}

export interface EventFilters {
  decision: string;
  agent: string;
  tool: string;
  run_id: string;
  flagged_only: boolean;
  q: string;
}
