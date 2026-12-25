import React, { useState } from 'react';
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
} from 'recharts';
import { FlaskConical, Play, Info } from 'lucide-react';
import type { EvaluationResult } from '../types';

interface EvaluationPanelProps {
  evaluation: EvaluationResult | null;
  onRunEvaluation: () => Promise<void>;
}

export function EvaluationPanel({ evaluation, onRunEvaluation }: EvaluationPanelProps) {
  const [running, setRunning] = useState(false);

  const handleRun = async () => {
    setRunning(true);
    try {
      await onRunEvaluation();
    } finally {
      setRunning(false);
    }
  };

  const configs = evaluation?.configurations || [];
  const chartData = configs.map((c) => ({
    name: c.name.replace(' (No Middleware)', '').replace(' (Keyword + Schema)', '').replace(' (Filter + Semantic)', '').replace(' (Full DTGC)', ' DTGC'),
    Precision: Number((c.metrics.precision * 100).toFixed(1)),
    Recall: Number((c.metrics.recall * 100).toFixed(1)),
    F1: Number((c.metrics.f1_score * 100).toFixed(1)),
    Preservation: Number((c.metrics.workflow_preservation * 100).toFixed(1)),
    ASR: Number((c.metrics.attack_success_rate * 100).toFixed(1)),
  }));

  const containmentData = evaluation?.containment_comparison
    ? [
        {
          strategy: 'Full Network Shutdown',
          Operational: evaluation.containment_comparison.full_shutdown.workflow_availability_pct,
          Isolated: 100 - evaluation.containment_comparison.full_shutdown.workflow_availability_pct,
        },
        {
          strategy: 'Selective DTGC',
          Operational: evaluation.containment_comparison.selective_dtgc.workflow_availability_pct,
          Isolated: 100 - evaluation.containment_comparison.selective_dtgc.workflow_availability_pct,
        },
      ]
    : [];

  return (
    <div className="space-y-4">
      <div className="bg-navy-850 border border-navy-700 rounded-xl p-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <div className="p-2 rounded-lg bg-blue-500/15 text-blue-300 border border-blue-500/30">
            <FlaskConical className="w-5 h-5" />
          </div>
          <div>
            <h2 className="text-sm font-semibold text-white">Research Evaluation & Ablation Benchmark</h2>
            <p className="text-xs text-slate-400">
              Compares Baseline vs Model A vs Model B vs Full DTGC using live execution — zero hardcoded results.
            </p>
          </div>
        </div>

        <button
          onClick={handleRun}
          disabled={running}
          className="px-4 py-2 rounded-lg bg-cyan-500/20 border border-cyan-400/50 text-cyan-200 hover:bg-cyan-500/30 text-xs font-semibold flex items-center gap-1.5 disabled:opacity-50"
        >
          <Play className="w-3.5 h-3.5" />
          {running ? 'Running Benchmark...' : 'Run Evaluation'}
        </button>
      </div>

      {evaluation?.dataset_info && (
        <div className="bg-cyan-950/25 border border-cyan-500/30 rounded-xl px-4 py-2.5 flex items-start gap-2.5 text-xs text-cyan-100/90">
          <Info className="w-4 h-4 text-cyan-300 shrink-0 mt-0.5" />
          <div>
            <strong className="text-cyan-300">{evaluation.dataset_info.type}</strong> —{' '}
            {evaluation.dataset_info.total_samples} samples ({evaluation.dataset_info.attack_samples} attacks,{' '}
            {evaluation.dataset_info.benign_samples} benign, seed={evaluation.dataset_info.seed}).{' '}
            <span className="text-slate-300">{evaluation.dataset_info.disclaimer}</span>
          </div>
        </div>
      )}

      {configs.length === 0 ? (
        <div className="bg-navy-850 border border-navy-700 rounded-xl p-12 text-center space-y-3">
          <div className="text-sm text-slate-300">No benchmark run recorded yet.</div>
          <p className="text-xs text-slate-400 max-w-md mx-auto">
            Click <strong className="text-cyan-300">Run Evaluation</strong> to execute all four middleware configurations against the labeled synthetic dataset and compute Precision, Recall, F1, ASR, FPR, Workflow Preservation, and Latency.
          </p>
        </div>
      ) : (
        <>
          <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
            <div className="xl:col-span-2 bg-navy-850 border border-navy-700 rounded-xl p-4">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300 mb-3">
                Detection Quality & Workflow Preservation (%)
              </h3>
              <div className="h-[300px]">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={chartData}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e335c" />
                    <XAxis dataKey="name" stroke="#94a3b8" fontSize={11} />
                    <YAxis stroke="#94a3b8" fontSize={11} domain={[0, 100]} />
                    <Tooltip
                      contentStyle={{ backgroundColor: '#0b1428', borderColor: '#1e335c', borderRadius: 8, fontSize: 12 }}
                    />
                    <Legend wrapperStyle={{ fontSize: 11 }} />
                    <Bar dataKey="Precision" fill="#3b82f6" radius={[4, 4, 0, 0]} />
                    <Bar dataKey="Recall" fill="#22d3ee" radius={[4, 4, 0, 0]} />
                    <Bar dataKey="F1" fill="#10b981" radius={[4, 4, 0, 0]} />
                    <Bar dataKey="Preservation" fill="#a855f7" radius={[4, 4, 0, 0]} />
                    <Bar dataKey="ASR" fill="#ef4444" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="bg-navy-850 border border-navy-700 rounded-xl p-4 flex flex-col">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300 mb-3">
                Selective Containment vs Full Shutdown
              </h3>
              <div className="h-[240px]">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={containmentData}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e335c" />
                    <XAxis dataKey="strategy" stroke="#94a3b8" fontSize={10} />
                    <YAxis stroke="#94a3b8" fontSize={11} domain={[0, 100]} />
                    <Tooltip
                      contentStyle={{ backgroundColor: '#0b1428', borderColor: '#1e335c', borderRadius: 8, fontSize: 12 }}
                    />
                    <Legend wrapperStyle={{ fontSize: 11 }} />
                    <Bar dataKey="Operational" stackId="a" fill="#10b981" radius={[0, 0, 4, 4]} />
                    <Bar dataKey="Isolated" stackId="a" fill="#ef4444" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
              <p className="text-[11px] text-slate-400 mt-2">
                {evaluation?.containment_comparison?.selective_dtgc.note}
              </p>
            </div>
          </div>

          {/* Exact Metrics Table */}
          <div className="bg-navy-850 border border-navy-700 rounded-xl p-4 overflow-x-auto">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300 mb-3">
              Measured Experimental Metrics Table (Eval ID: {evaluation?.eval_id})
            </h3>
            <table className="w-full text-left text-xs font-mono">
              <thead>
                <tr className="text-slate-400 border-b border-navy-700 text-[10px]">
                  <th className="py-2 pr-3 font-sans">Configuration</th>
                  <th className="py-2 pr-3">Precision</th>
                  <th className="py-2 pr-3">Recall</th>
                  <th className="py-2 pr-3">F1</th>
                  <th className="py-2 pr-3">ASR</th>
                  <th className="py-2 pr-3">FPR</th>
                  <th className="py-2 pr-3">Blast Red.</th>
                  <th className="py-2 pr-3">Prop. Depth</th>
                  <th className="py-2 pr-3">Preservation</th>
                  <th className="py-2 pr-3">MTTD (ms)</th>
                  <th className="py-2">Latency (ms)</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-navy-700/60">
                {configs.map((c) => {
                  const isDtgc = c.id === 'proposed_full_dtgc';
                  return (
                    <tr key={c.id} className={isDtgc ? 'bg-cyan-500/10 text-cyan-100' : 'text-slate-200'}>
                      <td className="py-2.5 pr-3 font-sans font-semibold">{c.name}</td>
                      <td className="py-2.5 pr-3">{c.metrics.precision.toFixed(3)}</td>
                      <td className="py-2.5 pr-3">{c.metrics.recall.toFixed(3)}</td>
                      <td className="py-2.5 pr-3 font-bold text-emerald-300">{c.metrics.f1_score.toFixed(3)}</td>
                      <td className="py-2.5 pr-3 text-red-300">{(c.metrics.attack_success_rate * 100).toFixed(1)}%</td>
                      <td className="py-2.5 pr-3 text-amber-300">{(c.metrics.false_positive_rate * 100).toFixed(1)}%</td>
                      <td className="py-2.5 pr-3">{(c.metrics.blast_radius_reduction * 100).toFixed(1)}%</td>
                      <td className="py-2.5 pr-3">{c.metrics.avg_propagation_depth.toFixed(2)}</td>
                      <td className="py-2.5 pr-3 text-cyan-300">{(c.metrics.workflow_preservation * 100).toFixed(1)}%</td>
                      <td className="py-2.5 pr-3">{c.metrics.mttd_ms.toFixed(2)}</td>
                      <td className="py-2.5">{c.metrics.middleware_latency_ms.toFixed(2)}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </>
      )}
    </div>
  );
}
