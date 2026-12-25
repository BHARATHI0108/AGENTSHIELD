import React, { useState } from 'react';
import { Lock, Unlock, ShieldCheck, AlertOctagon, RotateCcw } from 'lucide-react';
import type { AgentNode, AnalyticsResponse, GraphSnapshot } from '../types';

interface QuarantinePanelProps {
  graph: GraphSnapshot | null;
  analytics: AnalyticsResponse | null;
  adminAuthenticated: boolean;
  onRequestAdmin: () => void;
  onQuarantine: (agentId: string, reason: string) => Promise<void>;
  onRecover: (agentId: string, probe?: string) => Promise<void>;
  onRestoreEdge: (source: string, target: string) => Promise<void>;
}

export function QuarantinePanel({
  graph,
  analytics,
  adminAuthenticated,
  onRequestAdmin,
  onQuarantine,
  onRecover,
  onRestoreEdge,
}: QuarantinePanelProps) {
  const [probeMsg, setProbeMsg] = useState('');
  const [feedback, setFeedback] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  const quarantinedAgents = (graph?.nodes || []).filter(
    (n) => n.state === 'QUARANTINED' || n.state === 'SUSPICIOUS' || n.state === 'COMPROMISED'
  );
  const restrictedEdges = (graph?.edges || []).filter(
    (e) => e.state === 'QUARANTINED' || e.state === 'RESTRICTED'
  );

  const handleRecover = async (agent: AgentNode) => {
    if (!adminAuthenticated) {
      onRequestAdmin();
      return;
    }
    setBusyId(agent.agent_id);
    setFeedback(null);
    try {
      await onRecover(agent.agent_id, probeMsg.trim() || undefined);
      setFeedback(`Recovery workflow executed for ${agent.name}. Check Recovery History for revalidation result.`);
    } catch (e) {
      setFeedback(`Error: ${(e as Error).message}`);
    } finally {
      setBusyId(null);
    }
  };

  const handleManualQuarantine = async (agent: AgentNode) => {
    if (!adminAuthenticated) {
      onRequestAdmin();
      return;
    }
    setBusyId(agent.agent_id);
    setFeedback(null);
    try {
      await onQuarantine(agent.agent_id, 'Manual administrative isolation from Quarantine Manager.');
      setFeedback(`Isolated ${agent.name} and quarantined outbound communication edges.`);
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="space-y-4">
      {!adminAuthenticated && (
        <div className="bg-amber-950/30 border border-amber-500/40 rounded-xl p-3.5 flex flex-wrap items-center justify-between gap-2 text-xs">
          <div className="text-amber-200 flex items-center gap-2">
            <Lock className="w-4 h-4" />
            Administrative authentication is enforced for quarantine, edge restore, and recovery release.
          </div>
          <button
            onClick={onRequestAdmin}
            className="px-3 py-1 rounded-lg bg-amber-500/20 border border-amber-400/50 text-amber-200 hover:bg-amber-500/30 font-semibold"
          >
            Unlock Admin Session
          </button>
        </div>
      )}

      {feedback && (
        <div className="bg-cyan-950/40 border border-cyan-500/40 rounded-lg px-3.5 py-2 text-xs text-cyan-200">
          {feedback}
        </div>
      )}

      {/* Agent Security Controls */}
      <div className="bg-navy-850 border border-navy-700 rounded-xl p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-200">
            Agent Containment & Revalidation Controls
          </h3>
          <input
            type="text"
            value={probeMsg}
            onChange={(e) => setProbeMsg(e.target.value)}
            placeholder="Optional revalidation probe message (try an attack to test rejection!)"
            className="w-full md:w-[390px] bg-navy-950 border border-navy-600 rounded-lg px-3 py-1.5 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-400"
          />
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">
          {(graph?.nodes || []).map((agent) => {
            const isIso = agent.state === 'QUARANTINED';
            const isSusp = agent.state === 'SUSPICIOUS' || agent.state === 'COMPROMISED';
            return (
              <div
                key={agent.agent_id}
                className={`rounded-xl border p-3.5 ${
                  isIso
                    ? 'bg-slate-900/90 border-slate-500 border-dashed'
                    : isSusp
                      ? 'bg-red-950/20 border-red-500/40'
                      : 'bg-navy-900/80 border-navy-700'
                }`}
              >
                <div className="flex items-center justify-between mb-1.5">
                  <div>
                    <div className="text-xs font-semibold text-white">{agent.name}</div>
                    <div className="text-[10px] font-mono text-slate-400">{agent.agent_id}</div>
                  </div>
                  <span className="text-[10px] font-mono font-semibold px-2 py-0.5 rounded-full bg-navy-950 border border-navy-600 text-cyan-200">
                    {agent.state}
                  </span>
                </div>
                <div className="text-[11px] font-mono text-slate-400 mb-2">
                  Trust: {Math.round(agent.trust_score * 100)}% · Revoked tools:{' '}
                  <span className={agent.revoked_tools.length ? 'text-red-300' : 'text-emerald-300'}>
                    {agent.revoked_tools.length ? agent.revoked_tools.join(', ') : 'none'}
                  </span>
                </div>
                <div className="flex gap-2">
                  {!isIso && (
                    <button
                      onClick={() => handleManualQuarantine(agent)}
                      disabled={busyId === agent.agent_id}
                      className="flex-1 px-2.5 py-1.5 rounded-lg bg-red-500/15 border border-red-500/40 text-red-200 hover:bg-red-500/25 text-[11px] font-semibold flex items-center justify-center gap-1"
                    >
                      <AlertOctagon className="w-3 h-3" /> Isolate
                    </button>
                  )}
                  {(isIso || isSusp) && (
                    <button
                      onClick={() => handleRecover(agent)}
                      disabled={busyId === agent.agent_id}
                      className="flex-1 px-2.5 py-1.5 rounded-lg bg-emerald-500/15 border border-emerald-500/40 text-emerald-200 hover:bg-emerald-500/25 text-[11px] font-semibold flex items-center justify-center gap-1"
                    >
                      <RotateCcw className="w-3 h-3" /> Revalidate & Recover
                    </button>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* Restricted Edges */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
        <div className="bg-navy-850 border border-navy-700 rounded-xl p-4">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-200 mb-3 flex items-center gap-2">
            <Lock className="w-4 h-4 text-amber-400" /> Restricted & Quarantined Edges ({restrictedEdges.length})
          </h3>
          {restrictedEdges.length === 0 ? (
            <div className="text-xs text-slate-400 py-6 text-center">All communication edges are currently open.</div>
          ) : (
            <div className="space-y-2">
              {restrictedEdges.map((edge) => (
                <div key={edge.id} className="bg-navy-900 border border-navy-700 rounded-lg p-3 flex items-center justify-between gap-2">
                  <div>
                    <div className="text-xs font-mono text-white font-semibold">
                      {edge.source} → {edge.target}{' '}
                      <span className="text-[10px] text-red-300">[{edge.state}]</span>
                    </div>
                    <div className="text-[10px] text-slate-400 mt-0.5">{edge.restriction_reason || 'Isolated due to threat risk.'}</div>
                  </div>
                  <button
                    onClick={() => (adminAuthenticated ? onRestoreEdge(edge.source, edge.target) : onRequestAdmin())}
                    className="px-2.5 py-1 rounded bg-cyan-500/15 border border-cyan-500/40 text-cyan-200 text-[10px] font-semibold flex items-center gap-1 shrink-0 hover:bg-cyan-500/25"
                  >
                    <Unlock className="w-3 h-3" /> Restore
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Recovery Records */}
        <div className="bg-navy-850 border border-navy-700 rounded-xl p-4">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-200 mb-3 flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-emerald-400" /> Recovery & Revalidation History
          </h3>
          <div className="space-y-2 max-h-[260px] overflow-y-auto">
            {(analytics?.recovery_records || []).length === 0 ? (
              <div className="text-xs text-slate-400 py-6 text-center">No recovery events logged yet.</div>
            ) : (
              analytics?.recovery_records.map((rec) => (
                <div key={rec.recovery_id} className="bg-navy-900 border border-navy-700 rounded-lg p-3 text-xs">
                  <div className="flex items-center justify-between mb-1">
                    <span className="font-mono font-semibold text-white">{rec.agent_id}</span>
                    <span className={`text-[10px] font-mono px-2 py-0.5 rounded border ${
                      rec.revalidation_passed
                        ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40'
                        : 'bg-red-500/20 text-red-300 border-red-500/40'
                    }`}>
                      {rec.revalidation_passed ? 'PASSED → RECOVERED' : 'REJECTED (STILL ISOLATED)'}
                    </span>
                  </div>
                  <div className="text-[11px] text-slate-400">{rec.notes}</div>
                  <div className="text-[10px] font-mono text-slate-500 mt-1">
                    by {rec.authorized_by} · tainted purged: {rec.removed_tainted_messages} · ckp: {rec.restored_checkpoint_id || 'none'}
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Active Quarantine Log */}
      <div className="bg-navy-850 border border-navy-700 rounded-xl p-4">
        <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-200 mb-3">
          Quarantine Audit Records ({quarantinedAgents.length} currently elevated/isolated)
        </h3>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="text-slate-400 border-b border-navy-700 font-mono text-[10px]">
                <th className="py-2 pr-3">ID</th>
                <th className="py-2 pr-3">Agent</th>
                <th className="py-2 pr-3">Status</th>
                <th className="py-2 pr-3">Edges Isolated</th>
                <th className="py-2 pr-3">Revoked Tools</th>
                <th className="py-2">Reason</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-navy-700/60">
              {(analytics?.quarantine_records || []).length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-6 text-center text-slate-400">
                    No quarantine actions executed yet.
                  </td>
                </tr>
              ) : (
                analytics?.quarantine_records.map((q) => (
                  <tr key={q.quarantine_id}>
                    <td className="py-2 pr-3 font-mono text-[10px] text-cyan-300">{q.quarantine_id}</td>
                    <td className="py-2 pr-3 font-mono text-white">{q.agent_id}</td>
                    <td className="py-2 pr-3 font-mono text-[10px]">
                      <span className={q.status === 'ACTIVE' ? 'text-red-300' : 'text-emerald-300'}>{q.status}</span>
                    </td>
                    <td className="py-2 pr-3 font-mono text-[10px] text-slate-300">{q.restricted_edges.join(', ') || '—'}</td>
                    <td className="py-2 pr-3 font-mono text-[10px] text-amber-300">{q.revoked_tools.join(', ') || '—'}</td>
                    <td className="py-2 text-slate-300 text-[11px]">{q.reason}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
