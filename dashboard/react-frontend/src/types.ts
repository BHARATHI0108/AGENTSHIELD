export type AgentState = 'NORMAL' | 'SUSPICIOUS' | 'COMPROMISED' | 'QUARANTINED' | 'RECOVERED';
export type EdgeState = 'ACTIVE' | 'MONITORED' | 'RESTRICTED' | 'QUARANTINED';

export interface AgentNode {
  id: string;
  agent_id: string;
  name: string;
  role: string;
  state: AgentState;
  trust_score: number;
  allowed_tools: string[];
  revoked_tools: string[];
  is_sensitive_endpoint: boolean;
  messages_sent: number;
  messages_blocked: number;
  in_degree?: number;
  out_degree?: number;
  description?: string;
  trusted_task_context?: string;
}

export interface CommEdge {
  id: string;
  source: string;
  target: string;
  state: EdgeState;
  message_count: number;
  tainted_count: number;
  max_risk: number;
  avg_risk: number;
  last_risk: number;
  last_message_id: string | null;
  last_origin: string | null;
  restriction_reason: string | null;
}

export interface GraphSnapshot {
  nodes: AgentNode[];
  edges: CommEdge[];
  node_count: number;
  edge_count: number;
  density: number;
  last_trace?: TraceAnalysis | null;
}

export interface MessageRecord {
  message_id: string;
  correlation_id: string;
  parent_message_id: string | null;
  sender: string;
  receiver: string;
  content: string;
  origin: string;
  origin_detail: string;
  tool_request: { tool_name: string; action: string; parameters?: Record<string, unknown> } | null;
  provenance_signature: string;
  provenance_valid: boolean;
  schema_valid: boolean;
  delivery_status: string;
  decision_action: string;
  hold_reason: string | null;
  keyword_score: number;
  semantic_score: number;
  provenance_score: number;
  behaviour_score: number;
  permission_score: number;
  risk_score: number;
  critical_violation: boolean;
  background_completed: boolean;
  fast_latency_ms: number;
  bg_latency_ms: number;
  is_tainted: boolean;
  timestamp: string;
  explanation: {
    category?: string;
    severity?: string;
    reasons?: string[];
    fast_path?: Record<string, unknown>;
    background_path?: {
      semantic_engine?: string;
      attack_similarity?: number;
      trusted_similarity?: number;
      context_alignment?: number;
      closest_intent?: string | null;
      concept_hits?: string[];
      retrieved_policies?: Array<{ policy_id: string; title: string; similarity: number }>;
      rag_backend?: string;
      behaviour_drift?: boolean;
      rolling_risk_avg?: number;
      behaviour_reasons?: string[];
    };
  };
}

export interface ThreatAlert {
  alert_id: string;
  message_id: string | null;
  source_agent: string;
  destination_agent: string | null;
  category: string;
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  keyword_score: number;
  semantic_score: number;
  provenance_score: number;
  behaviour_score: number;
  permission_score: number;
  risk_score: number;
  decision_action: string;
  message_excerpt: string;
  explanation: MessageRecord['explanation'];
  status: string;
  created_at: string;
}

export interface BFSStep {
  step: number;
  current_node: string;
  depth: number;
  queue_after: string[];
  visited_so_far: string[];
  newly_discovered: string[];
  edge_inspections: Array<{
    source: string;
    target: string;
    state: string;
    max_risk: number;
    tainted_count: number;
  }>;
  note: string;
  node_classification?: string;
  recommended_action?: string;
}

export interface PropagationDecision {
  agent_id: string;
  name: string;
  role: string;
  reachable: boolean;
  depth: number;
  trust_score: number;
  current_state: AgentState;
  classification: string;
  recommended_action: string;
  reason: string;
  evidence: {
    max_sent_risk: number;
    max_received_risk: number;
    tainted_sent: number;
    tainted_received: number;
    critical_violations: number;
    max_path_edge_risk: number;
    tainted_hops: number;
  };
}

export interface TraceAnalysis {
  source_agent: string;
  exists: boolean;
  traversal_order: string[];
  reachable_agents: string[];
  depths: Record<string, number>;
  propagation_paths: Array<{
    target: string;
    path: string[];
    hops: number;
    max_edge_risk: number;
    tainted_hops: number;
  }>;
  steps: BFSStep[];
  traversed_edges: Array<{
    source: string;
    target: string;
    state: string;
    max_risk: number;
    tainted_count: number;
  }>;
  decisions: PropagationDecision[];
  edge_decisions: Array<{
    source: string;
    target: string;
    action: string;
    max_risk: number;
    tainted_count: number;
    reason: string;
  }>;
  summary: {
    total_agents: number;
    potential_blast_radius: number;
    max_propagation_depth: number;
    confirmed_compromised: string[];
    exposed_restricted: string[];
    preserved_clean: string[];
    workflow_preservation_ratio: number;
    selective_availability_vs_shutdown_pct: number;
  };
}

export interface QuarantineRecord {
  quarantine_id: string;
  agent_id: string;
  action_type: string;
  reason: string;
  trigger_message_id: string | null;
  restricted_edges: string[];
  revoked_tools: string[];
  status: string;
  quarantined_at: string;
  released_at: string | null;
}

export interface RecoveryRecord {
  recovery_id: string;
  agent_id: string;
  authorized_by: string;
  removed_tainted_messages: number;
  restored_checkpoint_id: string | null;
  restored_tools: string[];
  revalidation_checks: Record<string, unknown>;
  revalidation_passed: boolean;
  previous_state: string;
  new_state: string;
  notes: string;
  recovered_at: string;
}

export interface TrustPoint {
  agent_id: string;
  trust_score: number;
  delta: number;
  reason: string;
  recorded_at: string;
}

export interface AnalyticsResponse {
  network_status: 'SECURE' | 'ELEVATED' | 'CRITICAL' | 'CONTAINED';
  overview: {
    total_agents: number;
    active_agents: number;
    suspicious_agents: number;
    quarantined_agents: number;
    messages_inspected: number;
    messages_delivered: number;
    messages_blocked: number;
    threats_detected: number;
    active_quarantines: number;
    recoveries_completed: number;
  };
  performance: {
    avg_fast_latency_ms: number;
    avg_bg_latency_ms: number;
    total_avg_latency_ms: number;
    labeled_sample_count: number;
    tp: number;
    fp: number;
    tn: number;
    fn: number;
    false_positive_rate: number;
    workflow_preservation: number;
    agent_availability_pct: number;
  };
  breakdowns: {
    alerts_by_category: Record<string, number>;
    alerts_by_severity: Record<string, number>;
  };
  quarantine_records: QuarantineRecord[];
  recovery_records: RecoveryRecord[];
  trust_history: TrustPoint[];
  engines: {
    semantic: string;
    rag: { backend: string; policy_count: number };
  };
}

export interface AuditResponse {
  audit_logs: Array<{
    audit_id: string;
    actor: string;
    action: string;
    target_type: string;
    target_id: string;
    outcome: string;
    metadata: Record<string, unknown>;
    timestamp: string;
  }>;
  security_events: Array<{
    event_id: string;
    event_type: string;
    severity: string;
    agent_id: string | null;
    message_id: string | null;
    summary: string;
    details: Record<string, unknown>;
    timestamp: string;
  }>;
}

export interface EvaluationResult {
  available?: boolean;
  eval_id?: string;
  created_at?: string;
  dataset_info?: {
    type: string;
    disclaimer: string;
    seed: number;
    total_samples: number;
    attack_samples: number;
    benign_samples: number;
  };
  configurations?: Array<{
    id: string;
    name: string;
    metrics: {
      tp: number;
      fp: number;
      fn: number;
      tn: number;
      precision: number;
      recall: number;
      f1_score: number;
      attack_success_rate: number;
      mttd_ms: number;
      avg_propagation_depth: number;
      blast_radius_reduction: number;
      false_positive_rate: number;
      workflow_preservation: number;
      middleware_latency_ms: number;
    };
    per_category: Record<string, { total: number; detected: number; blocked_fp: number }>;
  }>;
  containment_comparison?: {
    full_shutdown: { agents_isolated: number; agents_operational: number; workflow_availability_pct: number };
    selective_dtgc: {
      agents_isolated: number;
      agents_restricted: number;
      agents_operational: number;
      workflow_availability_pct: number;
      note: string;
    };
  };
}
