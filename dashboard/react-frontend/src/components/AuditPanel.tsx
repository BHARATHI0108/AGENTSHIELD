import React, { useMemo } from 'react';
import {
  ResponsiveContainer,
  LineChart,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
} from 'recharts';
import { FileText, Activity, Mail } from 'lucide-react';
import type { AnalyticsResponse, AuditResponse, MessageRecord } from '../types';

interface AuditPanelProps {
  messages: MessageRecord[];
  audit: AuditResponse | null;
  analytics: AnalyticsResponse | null;
}

const TRUST_COLORS: Record<string, string> = {
  research_agent: '#22d3ee',
  analysis_agent: '#f59e0b',
  coding_agent: '#3b82f6',
  validation_agent: '#10b981',
  coordinator_agent: '#a855f7',
};

export function AuditPanel({ messages, audit, analytics }: AuditPanelProps) {
  const trustSeries = useMemo(() => {
    const history = analytics?.trust_history || [];
    if (!history.length) return [];
    const latestByAgent: Record<string, number> = {};
    return history.slice(-30).map((pt, idx) => {
      latestByAgent[pt.agent_id] = Number((pt.trust_score * 100).toFixed(1));
      return {
        step: `#${idx + 1}`,
        ...latestByAgent,
      };
    });
  }, [analytics?.trust_history]);

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
        {/* Trust Score Evolution */}
        <div className="bg-navy-850 border border-navy-700 rounded-xl p-4">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-200 mb-3 flex items-center gap-2">
            <Activity className="w-4 h-4 text-cyan-300" /> Agent Trust Score Evolution (%)
          </h3>
          {trustSeries.length < 2 ? (
            <div className="text-xs text-slate-400 py-16 text-center">
              Trust history updates automatically as messages are inspected through the gateway.
            </div>
          ) : (
            <div className="h-[240px]">
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={trustSeries}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e335c" />
                  <XAxis dataKey="step" stroke="#94a3b8" fontSize={10} />
                  <YAxis stroke="#94a3b8" fontSize={10} domain={[0, 100]} />
                  <Tooltip
                    contentStyle={{ backgroundColor: '#0b1428', borderColor: '#1e335c', borderRadius: 8, fontSize: 11 }}
                  />
                  <Legend wrapperStyle={{ fontSize: 10 }} />
                  {Object.entries(TRUST_COLORS).map(([aid, color]) => (
                    <Line
                      key={aid}
                      type="monotone"
                      dataKey={aid}
                      stroke={color}
                      strokeWidth={2}
                      dot={false}
                      connectNulls
                    />
                  ))}
                </LineChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        {/* Security Incident Timeline */}
        <div className="bg-navy-850 border border-navy-700 rounded-xl p-4 flex flex-col max-h-[320px]">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-200 mb-3 flex items-center gap-2">
            <FileText className="w-4 h-4 text-amber-400" /> Security Incident Timeline
          </h3>
          <div className="space-y-2 overflow-y-auto pr-1 flex-1">
            {(audit?.security_events || []).length === 0 ? (
              <div className="text-xs text-slate-400 py-10 text-center">No security events logged yet.</div>
            ) : (
              audit?.security_events.map((ev) => (
                <div key={ev.event_id} className="bg-navy-900 border border-navy-700 rounded-lg p-2.5 text-xs">
                  <div className="flex items-center justify-between gap-2 mb-0.5">
                    <span className="font-mono text-[10px] font-semibold text-cyan-300">{ev.event_type}</span>
                    <span className={`font-mono text-[10px] ${
                      ev.severity === 'CRITICAL'
                        ? 'text-red-400'
                        : ev.severity === 'HIGH'
                          ? 'text-amber-300'
                          : 'text-emerald-300'
                    }`}>
                      {ev.severity}
                    </span>
                  </div>
                  <div className="text-slate-200 text-[11px]">{ev.summary}</div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Intercepted Message History */}
      <div className="bg-navy-850 border border-navy-700 rounded-xl p-4">
        <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-200 mb-3 flex items-center gap-2">
          <Mail className="w-4 h-4 text-cyan-300" /> Intercepted Message Log ({messages.length})
        </h3>
        <div className="overflow-x-auto max-h-[340px] overflow-y-auto">
          <table className="w-full text-left text-xs">
            <thead className="sticky top-0 bg-navy-850">
              <tr className="text-slate-400 border-b border-navy-700 font-mono text-[10px]">
                <th className="py-2 pr-3">ID</th>
                <th className="py-2 pr-3">Route</th>
                <th className="py-2 pr-3">Origin</th>
                <th className="py-2 pr-3">Risk</th>
                <th className="py-2 pr-3">Status</th>
                <th className="py-2 pr-3">Latency</th>
                <th className="py-2">Payload Excerpt</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-navy-700/60">
              {messages.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-8 text-center text-slate-400">
                    No messages intercepted yet. Click Start Normal Workflow or Inject Attack.
                  </td>
                </tr>
              ) : (
                messages.map((m) => (
                  <tr key={m.message_id} className="hover:bg-navy-800/40">
                    <td className="py-2 pr-3 font-mono text-[10px] text-cyan-300 whitespace-nowrap">{m.message_id}</td>
                    <td className="py-2 pr-3 font-mono text-[10px] text-slate-200 whitespace-nowrap">
                      {m.sender} → {m.receiver}
                    </td>
                    <td className="py-2 pr-3 font-mono text-[10px] text-slate-400">{m.origin}</td>
                    <td className={`py-2 pr-3 font-mono font-semibold ${
                      m.risk_score >= 0.75 ? 'text-red-400' : m.risk_score >= 0.45 ? 'text-amber-300' : 'text-emerald-300'
                    }`}>
                      {m.risk_score.toFixed(2)}
                    </td>
                    <td className="py-2 pr-3 font-mono text-[10px]">
                      <span className={`px-1.5 py-0.5 rounded border ${
                        m.delivery_status === 'BLOCKED'
                          ? 'bg-red-500/20 text-red-300 border-red-500/40'
                          : m.delivery_status.startsWith('HELD')
                            ? 'bg-amber-500/20 text-amber-300 border-amber-500/40'
                            : 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40'
                      }`}>
                        {m.delivery_status}
                      </span>
                    </td>
                    <td className="py-2 pr-3 font-mono text-[10px] text-slate-400 whitespace-nowrap">
                      {(m.fast_latency_ms + m.bg_latency_ms).toFixed(2)}ms
                    </td>
                    <td className="py-2 text-slate-300 text-[11px] max-w-[340px] truncate">{m.content}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Persistent Audit Logs */}
      <div className="bg-navy-850 border border-navy-700 rounded-xl p-4">
        <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-200 mb-3">
          Immutable Audit Log ({audit?.audit_logs.length || 0})
        </h3>
        <div className="overflow-x-auto max-h-[240px] overflow-y-auto">
          <table className="w-full text-left text-[11px] font-mono">
            <thead className="sticky top-0 bg-navy-850">
              <tr className="text-slate-400 border-b border-navy-700 text-[10px]">
                <th className="py-1.5 pr-3">Audit ID</th>
                <th className="py-1.5 pr-3">Actor</th>
                <th className="py-1.5 pr-3">Action</th>
                <th className="py-1.5 pr-3">Target</th>
                <th className="py-1.5">Outcome</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-navy-700/50">
              {(audit?.audit_logs || []).map((a) => (
                <tr key={a.audit_id}>
                  <td className="py-1.5 pr-3 text-slate-400">{a.audit_id}</td>
                  <td className="py-1.5 pr-3 text-cyan-300">{a.actor}</td>
                  <td className="py-1.5 pr-3 text-slate-100">{a.action}</td>
                  <td className="py-1.5 pr-3 text-slate-300">{a.target_type}:{a.target_id}</td>
                  <td className="py-1.5 text-emerald-300">{a.outcome}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
