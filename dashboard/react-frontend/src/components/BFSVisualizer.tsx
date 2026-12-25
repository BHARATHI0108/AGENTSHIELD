import React, { useEffect, useState } from 'react';
import {
  Play,
  Pause,
  SkipForward,
  SkipBack,
  GitBranch,
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  CheckCircle2,
} from 'lucide-react';
import type { GraphSnapshot, TraceAnalysis } from '../types';
import { AgentGraph } from './AgentGraph';

interface BFSVisualizerProps {
  graph: GraphSnapshot | null;
  trace: TraceAnalysis | null;
  onRunTrace: (sourceAgent: string, applyContainment: boolean) => Promise<void>;
  adminAuthenticated: boolean;
}

export function BFSVisualizer({
  graph,
  trace,
  onRunTrace,
  adminAuthenticated,
}: BFSVisualizerProps) {
  const [sourceAgent, setSourceAgent] = useState('research_agent');
  const [stepIdx, setStepIdx] = useState(0);
  const [playing, setPlaying] = useState(false);
  const [loading, setLoading] = useState(false);

  const steps = trace?.steps || [];
  const currentStep = steps[Math.min(stepIdx, Math.max(0, steps.length - 1))];

  useEffect(() => {
    setStepIdx(0);
    setPlaying(false);
  }, [trace?.source_agent, trace?.steps?.length]);

  useEffect(() => {
    if (!playing || steps.length === 0) return;
    const timer = window.setInterval(() => {
      setStepIdx((prev) => {
        if (prev + 1 >= steps.length) {
          setPlaying(false);
          return prev;
        }
        return prev + 1;
      });
    }, 1150);
    return () => window.clearInterval(timer);
  }, [playing, steps.length]);

  const handleTrace = async (contain = false) => {
    setLoading(true);
    try {
      await onRunTrace(sourceAgent, contain);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="bg-navy-850 border border-navy-700 rounded-xl p-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <div className="p-2 rounded-lg bg-cyan-500/15 text-cyan-300 border border-cyan-500/30">
            <GitBranch className="w-5 h-5" />
          </div>
          <div>
            <h2 className="text-sm font-semibold text-white">BFS Propagation Tracer & Blast-Radius Analyser</h2>
            <p className="text-xs text-slate-400">
              Reachability identifies <span className="text-amber-300">potential</span> exposure; evidence-based trust scoring decides selective isolation.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            value={sourceAgent}
            onChange={(e) => setSourceAgent(e.target.value)}
            className="bg-navy-900 border border-navy-600 rounded-lg px-3 py-1.5 text-xs text-slate-200 font-mono focus:outline-none focus:border-cyan-400"
          >
            {(graph?.nodes || []).map((n) => (
              <option key={n.agent_id} value={n.agent_id}>
                {n.name} ({n.agent_id})
              </option>
            ))}
          </select>
          <button
            onClick={() => handleTrace(false)}
            disabled={loading}
            className="px-3.5 py-1.5 rounded-lg bg-cyan-500/20 border border-cyan-400/50 text-cyan-200 hover:bg-cyan-500/30 text-xs font-semibold transition disabled:opacity-50"
          >
            {loading ? 'Tracing...' : 'Run BFS Trace'}
          </button>
          <button
            onClick={() => handleTrace(true)}
            disabled={loading || !adminAuthenticated}
            title={adminAuthenticated ? 'Trace and apply selective quarantine' : 'Unlock Admin to apply containment'}
            className="px-3.5 py-1.5 rounded-lg bg-red-500/20 border border-red-400/50 text-red-200 hover:bg-red-500/30 text-xs font-semibold transition disabled:opacity-40"
          >
            Trace + Contain
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
        <div className="xl:col-span-2 space-y-3">
          <AgentGraph
            graph={graph}
            height="410px"
            bfsHighlight={
              currentStep
                ? {
                    source: trace?.source_agent,
                    current: currentStep.current_node,
                    visited: currentStep.visited_so_far,
                    queued: currentStep.queue_after,
                  }
                : undefined
            }
          />

          {/* Step-by-step playback controls */}
          <div className="bg-navy-850 border border-navy-700 rounded-xl p-3.5 flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <button
                onClick={() => { setPlaying(false); setStepIdx((i) => Math.max(0, i - 1)); }}
                disabled={!steps.length || stepIdx === 0}
                className="p-1.5 rounded-lg bg-navy-900 border border-navy-600 text-slate-300 hover:text-cyan-300 disabled:opacity-40"
              >
                <SkipBack className="w-4 h-4" />
              </button>
              <button
                onClick={() => setPlaying((p) => !p)}
                disabled={!steps.length}
                className="px-3 py-1.5 rounded-lg bg-blue-500/20 border border-blue-400/40 text-blue-200 hover:bg-blue-500/30 text-xs font-semibold flex items-center gap-1.5 disabled:opacity-40"
              >
                {playing ? <Pause className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}
                {playing ? 'Pause' : 'Play BFS'}
              </button>
              <button
                onClick={() => { setPlaying(false); setStepIdx((i) => Math.min(steps.length - 1, i + 1)); }}
                disabled={!steps.length || stepIdx >= steps.length - 1}
                className="p-1.5 rounded-lg bg-navy-900 border border-navy-600 text-slate-300 hover:text-cyan-300 disabled:opacity-40"
              >
                <SkipForward className="w-4 h-4" />
              </button>
              <span className="text-xs font-mono text-slate-400 ml-2">
                Step {steps.length ? stepIdx + 1 : 0} / {steps.length}
              </span>
            </div>

            {currentStep && (
              <p className="text-xs text-cyan-200 font-mono truncate max-w-[460px]">
                {currentStep.note}
              </p>
            )}
          </div>
        </div>

        {/* Live BFS State Inspector */}
        <div className="space-y-3">
          <div className="bg-navy-850 border border-navy-700 rounded-xl p-4 space-y-3">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
              BFS Execution State
            </h3>
            {!trace ? (
              <div className="text-xs text-slate-400 py-8 text-center">
                Select a source agent and click <span className="text-cyan-300">Run BFS Trace</span> to inspect queue contents, visited nodes, and blast radius.
              </div>
            ) : (
              <>
                <div className="grid grid-cols-2 gap-2 text-xs">
                  <div className="bg-navy-900 border border-navy-700 rounded-lg p-2.5">
                    <div className="text-[10px] text-slate-400">Source Node</div>
                    <div className="font-mono text-red-300 font-semibold mt-0.5">{trace.source_agent}</div>
                  </div>
                  <div className="bg-navy-900 border border-navy-700 rounded-lg p-2.5">
                    <div className="text-[10px] text-slate-400">Max Depth</div>
                    <div className="font-mono text-cyan-300 font-semibold mt-0.5">
                      {trace.summary.max_propagation_depth} hops
                    </div>
                  </div>
                  <div className="bg-navy-900 border border-navy-700 rounded-lg p-2.5">
                    <div className="text-[10px] text-slate-400">Reachable Nodes</div>
                    <div className="font-mono text-amber-300 font-semibold mt-0.5">
                      {trace.summary.potential_blast_radius} / {trace.summary.total_agents}
                    </div>
                  </div>
                  <div className="bg-navy-900 border border-navy-700 rounded-lg p-2.5">
                    <div className="text-[10px] text-slate-400">Availability vs Shutdown</div>
                    <div className="font-mono text-emerald-300 font-semibold mt-0.5">
                      {trace.summary.selective_availability_vs_shutdown_pct}%
                    </div>
                  </div>
                </div>

                <div>
                  <div className="text-[10px] uppercase tracking-wider text-slate-400 mb-1">
                    Active Queue Contents
                  </div>
                  <div className="flex flex-wrap gap-1.5 min-h-[28px] bg-navy-900 border border-navy-700 rounded-lg p-2">
                    {currentStep?.queue_after.length ? (
                      currentStep.queue_after.map((q) => (
                        <span key={q} className="px-2 py-0.5 rounded bg-amber-500/20 text-amber-200 border border-amber-500/30 font-mono text-[10px]">
                          {q}
                        </span>
                      ))
                    ) : (
                      <span className="text-[10px] font-mono text-slate-500">Queue empty</span>
                    )}
                  </div>
                </div>

                <div>
                  <div className="text-[10px] uppercase tracking-wider text-slate-400 mb-1">
                    Visited Traversal Sequence
                  </div>
                  <div className="flex flex-wrap gap-1.5 bg-navy-900 border border-navy-700 rounded-lg p-2">
                    {(currentStep?.visited_so_far || trace.traversal_order).map((v, i) => (
                      <span key={v} className="px-2 py-0.5 rounded bg-cyan-500/15 text-cyan-200 border border-cyan-500/30 font-mono text-[10px]">
                        {i + 1}. {v}
                      </span>
                    ))}
                  </div>
                </div>

                <div>
                  <div className="text-[10px] uppercase tracking-wider text-slate-400 mb-1">
                    Propagation Paths
                  </div>
                  <div className="space-y-1.5 max-h-[120px] overflow-y-auto">
                    {trace.propagation_paths.length ? (
                      trace.propagation_paths.map((p) => (
                        <div key={p.target} className="bg-navy-900 border border-navy-700 rounded-lg px-2.5 py-1.5 text-[10px] font-mono flex items-center justify-between gap-2">
                          <span className="text-slate-200 truncate">{p.path.join(' → ')}</span>
                          <span className={p.tainted_hops > 0 ? 'text-red-300 shrink-0' : 'text-emerald-300 shrink-0'}>
                            risk {p.max_edge_risk.toFixed(2)}
                          </span>
                        </div>
                      ))
                    ) : (
                      <div className="text-[10px] text-slate-500">No outgoing paths from source yet.</div>
                    )}
                  </div>
                </div>
              </>
            )}
          </div>
        </div>
      </div>

      {/* Evidence-based Node Containment Decisions Table */}
      {trace && trace.decisions.length > 0 && (
        <div className="bg-navy-850 border border-navy-700 rounded-xl p-4">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300 mb-3">
            Risk-Aware Selective Containment Decisions (Evidence vs Reachability)
          </h3>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="text-slate-400 border-b border-navy-700 font-mono text-[10px]">
                  <th className="py-2 pr-3">Agent</th>
                  <th className="py-2 pr-3">Reachable</th>
                  <th className="py-2 pr-3">Depth</th>
                  <th className="py-2 pr-3">Trust</th>
                  <th className="py-2 pr-3">Classification</th>
                  <th className="py-2 pr-3">Decision</th>
                  <th className="py-2">Evidence Reason</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-navy-700/60">
                {trace.decisions.map((d) => {
                  const isQ = d.recommended_action === 'QUARANTINE_NODE';
                  const isR = d.recommended_action === 'RESTRICT_AND_REVALIDATE';
                  return (
                    <tr key={d.agent_id} className="hover:bg-navy-800/40">
                      <td className="py-2.5 pr-3 font-mono font-semibold text-slate-100">{d.name}</td>
                      <td className="py-2.5 pr-3 font-mono">{d.reachable ? 'Yes' : 'No'}</td>
                      <td className="py-2.5 pr-3 font-mono">{d.depth >= 0 ? d.depth : '—'}</td>
                      <td className="py-2.5 pr-3 font-mono">{Math.round(d.trust_score * 100)}%</td>
                      <td className="py-2.5 pr-3 font-mono text-[10px] text-slate-300">{d.classification}</td>
                      <td className="py-2.5 pr-3">
                        <span className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-semibold border ${
                          isQ
                            ? 'bg-red-500/20 text-red-300 border-red-500/40'
                            : isR
                              ? 'bg-amber-500/20 text-amber-300 border-amber-500/40'
                              : 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40'
                        }`}>
                          {isQ ? <ShieldAlert className="w-3 h-3" /> : isR ? <AlertTriangle className="w-3 h-3" /> : <CheckCircle2 className="w-3 h-3" />}
                          {d.recommended_action}
                        </span>
                      </td>
                      <td className="py-2.5 text-slate-300 text-[11px]">{d.reason}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
