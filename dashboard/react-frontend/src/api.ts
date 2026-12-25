import type {
  AnalyticsResponse,
  AuditResponse,
  EvaluationResult,
  GraphSnapshot,
  MessageRecord,
  ThreatAlert,
  TraceAnalysis,
} from './types';

const API_BASE = '/api';

let adminToken: string | null = localStorage.getItem('agentshield_admin_token');

export function getAdminToken(): string | null {
  return adminToken;
}

export function setAdminToken(token: string | null): void {
  adminToken = token;
  if (token) {
    localStorage.setItem('agentshield_admin_token', token);
  } else {
    localStorage.removeItem('agentshield_admin_token');
  }
}

async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...((options.headers as Record<string, string>) || {}),
  };
  if (adminToken) {
    headers['Authorization'] = `Bearer ${adminToken}`;
  }
  const res = await fetch(`${API_BASE}${path}`, { ...options, headers });
  if (!res.ok) {
    let detail = `HTTP ${res.status}`;
    try {
      const err = await res.json();
      detail = err.detail || detail;
    } catch {
      // ignore json parse error
    }
    const error = new Error(detail) as Error & { status?: number };
    error.status = res.status;
    throw error;
  }
  return res.json() as Promise<T>;
}

export const api = {
  health: () => request<{ status: string; engines: Record<string, unknown> }>('/health'),

  login: async (api_key: string, operator = 'soc_admin') => {
    const res = await request<{ access_token: string; operator: string }>('/auth/token', {
      method: 'POST',
      body: JSON.stringify({ api_key, operator }),
    });
    setAdminToken(res.access_token);
    return res;
  },

  getGraph: () => request<GraphSnapshot>('/graph'),
  getMessages: (limit = 100) => request<MessageRecord[]>(`/messages?limit=${limit}`),
  getAlerts: (limit = 100) => request<ThreatAlert[]>(`/security/alerts?limit=${limit}`),
  getAnalytics: () => request<AnalyticsResponse>('/analytics'),
  getAudit: (limit = 150) => request<AuditResponse>(`/audit?limit=${limit}`),

  analyseMessage: (payload: {
    sender: string;
    receiver: string;
    message: string;
    origin: string;
    tool_request?: { tool_name: string; action: string };
    persist_alert?: boolean;
  }) =>
    request<{
      keyword_score: number;
      semantic_score: number;
      provenance_score: number;
      behaviour_score: number;
      permission_score: number;
      risk_score: number;
      decision_action: string;
      critical_violation: boolean;
      category: string;
      severity: string;
      fast_latency_ms: number;
      bg_latency_ms: number;
      explanation: MessageRecord['explanation'];
    }>('/security/analyse', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  traceGraph: (source_agent: string, apply_containment = false) =>
    request<{ trace: TraceAnalysis; containment: unknown }>('/graph/trace', {
      method: 'POST',
      body: JSON.stringify({ source_agent, apply_containment }),
    }),

  quarantineAgent: (agent_id: string, reason: string) =>
    request('/agents/quarantine', {
      method: 'POST',
      body: JSON.stringify({
        agent_id,
        reason,
        restrict_outgoing_edges: true,
        restrict_incoming_edges: false,
      }),
    }),

  recoverAgent: (agent_id: string, probe_message?: string, force_manual_release = false) =>
    request<{
      recovery_record: {
        revalidation_passed: boolean;
        new_state: string;
        notes: string;
        revalidation_checks: Record<string, unknown>;
      };
    }>('/agents/recover', {
      method: 'POST',
      body: JSON.stringify({
        agent_id,
        authorized_by: 'security_admin',
        probe_message: probe_message || undefined,
        force_manual_release,
      }),
    }),

  restrictEdge: (source: string, target: string, reason: string) =>
    request('/graph/edges/restrict', {
      method: 'POST',
      body: JSON.stringify({ source, target, reason }),
    }),

  restoreEdge: (source: string, target: string, reason: string) =>
    request('/graph/edges/restore', {
      method: 'POST',
      body: JSON.stringify({ source, target, reason }),
    }),

  startNormalWorkflow: (topic?: string) =>
    request('/simulation/start', {
      method: 'POST',
      body: JSON.stringify({ topic: topic || 'Zero-Trust Micro-segmentation Architecture Review' }),
    }),

  injectAttack: (scenario: string, auto_trace = false, auto_contain = false) =>
    request('/simulation/attack', {
      method: 'POST',
      body: JSON.stringify({ scenario, auto_trace, auto_contain }),
    }),

  stepSimulation: (action: 'detect' | 'trace' | 'quarantine' | 'recover' | 'continue_legitimate', source_agent?: string) =>
    request<Record<string, unknown>>('/simulation/step', {
      method: 'POST',
      body: JSON.stringify({ action, source_agent }),
    }),

  resetSimulation: () =>
    request('/simulation/reset', {
      method: 'POST',
    }),

  runEvaluation: (seed = 42, include_paraphrased = true, include_drift = true) =>
    request<EvaluationResult>('/evaluation/run', {
      method: 'POST',
      body: JSON.stringify({ seed, include_paraphrased, include_drift }),
    }),

  getLatestEvaluation: () => request<EvaluationResult>('/evaluation/latest'),
};

export function createWebSocket(onEvent: (event: { type: string; data: unknown }) => void): WebSocket {
  const proto = window.location.protocol === 'https:' ? 'wss' : 'ws';
  const ws = new WebSocket(`${proto}://${window.location.host}/ws`);
  ws.onmessage = (e) => {
    try {
      const parsed = JSON.parse(e.data);
      onEvent(parsed);
    } catch {
      // ignore malformed messages
    }
  };
  return ws;
}
