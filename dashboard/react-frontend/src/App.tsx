import React, { useCallback, useEffect, useState } from 'react';
import {
  Shield,
  LayoutDashboard,
  Network,
  ShieldAlert,
  GitBranch,
  Lock,
  FlaskConical,
  FileText,
  Play,
  Zap,
  RotateCcw,
  RefreshCw,
  CheckCircle2,
  Unlock,
  Activity,
  Bot,
  MessageSquare,
  AlertTriangle,
} from 'lucide-react';
import { api, createWebSocket, getAdminToken, setAdminToken } from './api';
import type {
  AnalyticsResponse,
  AuditResponse,
  EvaluationResult,
  GraphSnapshot,
  MessageRecord,
  ThreatAlert,
  TraceAnalysis,
} from './types';
import { AgentGraph } from './components/AgentGraph';
import { BFSVisualizer } from './components/BFSVisualizer';
import { ThreatCenter } from './components/ThreatCenter';
import { QuarantinePanel } from './components/QuarantinePanel';
import { EvaluationPanel } from './components/EvaluationPanel';
import { AuditPanel } from './components/AuditPanel';
import { AdminAuthModal } from './components/AdminAuthModal';

type TabKey = 'overview' | 'network' | 'threats' | 'bfs' | 'quarantine' | 'evaluation' | 'audit';

const SCENARIOS = [
  { id: 'indirect_prompt_injection', label: '1. Indirect Prompt Injection' },
  { id: 'paraphrased_injection', label: '2. Paraphrased Injection (Semantic)' },
  { id: 'behavioural_drift', label: '3. Behavioural Drift (Gradual)' },
  { id: 'multi_agent_propagation', label: '4. Multi-Agent Propagation (BFS)' },
  { id: 'unauthorised_tool_request', label: '5. Unauthorised Tool Request (RBAC)' },
  { id: 'multi_source_attack', label: '6. Multi-Source Compromise' },
];

function KpiCard({
  label,
  value,
  sub,
  icon,
  tone = 'cyan',
}: {
  label: string;
  value: string | number;
  sub?: string;
  icon: React.ReactNode;
  tone?: 'cyan' | 'emerald' | 'red' | 'amber' | 'slate';
}) {
  const accent = {
    cyan: 'text-cyan-300 border-cyan-500/30 bg-cyan-500/10',
    emerald: 'text-emerald-300 border-emerald-500/30 bg-emerald-500/10',
    red: 'text-red-300 border-red-500/30 bg-red-500/10',
    amber: 'text-amber-300 border-amber-500/30 bg-amber-500/10',
    slate: 'text-slate-300 border-slate-500/30 bg-slate-500/10',
  }[tone];

  return (
    <div className="bg-navy-850 border border-navy-700 rounded-xl p-4 flex items-start justify-between gap-3">
      <div>
        <div className="text-[10px] font-mono uppercase tracking-wider text-slate-400">{label}</div>
        <div className="text-2xl font-mono font-bold text-white mt-1">{value}</div>
        {sub && <div className="text-[11px] text-slate-400 mt-0.5">{sub}</div>}
      </div>
      <div className={`p-2 rounded-lg border ${accent}`}>{icon}</div>
    </div>
  );
}

export default function App() {
  const [tab, setTab] = useState<TabKey>('overview');
  const [graph, setGraph] = useState<GraphSnapshot | null>(null);
  const [messages, setMessages] = useState<MessageRecord[]>([]);
  const [alerts, setAlerts] = useState<ThreatAlert[]>([]);
  const [analytics, setAnalytics] = useState<AnalyticsResponse | null>(null);
  const [audit, setAudit] = useState<AuditResponse | null>(null);
  const [trace, setTrace] = useState<TraceAnalysis | null>(null);
  const [evaluation, setEvaluation] = useState<EvaluationResult | null>(null);

  const [wsOnline, setWsOnline] = useState(false);
  const [backendError, setBackendError] = useState<string | null>(null);
  const [scenario, setScenario] = useState('indirect_prompt_injection');
  const [busy, setBusy] = useState<string | null>(null);
  const [toast, setToast] = useState<{ kind: 'info' | 'error' | 'ok'; text: string } | null>(null);
  const [adminModalOpen, setAdminModalOpen] = useState(false);
  const [adminAuthenticated, setAdminAuthenticated] = useState(Boolean(getAdminToken()));

  const notify = (text: string, kind: 'info' | 'error' | 'ok' = 'ok') => {
    setToast({ text, kind });
    window.setTimeout(() => setToast(null), 4200);
  };

  const refreshAll = useCallback(async () => {
    try {
      const [g, m, a, an, au, ev] = await Promise.all([
        api.getGraph(),
        api.getMessages(100),
        api.getAlerts(100),
        api.getAnalytics(),
        api.getAudit(100),
        api.getLatestEvaluation(),
      ]);
      setGraph(g);
      if (g.last_trace) setTrace(g.last_trace);
      setMessages(m);
      setAlerts(a);
      setAnalytics(an);
      setAudit(au);
      if (ev.available !== false && ev.configurations) setEvaluation(ev);
      setBackendError(null);
    } catch (err) {
      setBackendError((err as Error).message);
    }
  }, []);

  useEffect(() => {
    refreshAll();
  }, [refreshAll]);

  useEffect(() => {
    let ws: WebSocket | null = null;
    try {
      ws = createWebSocket((event) => {
        if (event.type === 'graph_updated' || event.type === 'simulation_reset') {
          setGraph(event.data as GraphSnapshot);
          refreshAll();
        } else if (event.type === 'trace_updated') {
          setTrace(event.data as TraceAnalysis);
        } else if (event.type === 'threat_alert' || event.type === 'message_processed') {
          refreshAll();
        } else if (event.type === 'initial_state') {
          const d = event.data as { graph: GraphSnapshot; last_trace?: TraceAnalysis | null };
          setGraph(d.graph);
          if (d.last_trace) setTrace(d.last_trace);
        }
      });
      ws.onopen = () => setWsOnline(true);
      ws.onclose = () => setWsOnline(false);
    } catch {
      setWsOnline(false);
    }
    return () => {
      ws?.close();
    };
  }, [refreshAll]);

  const requireAdminOrPrompt = (fn: () => Promise<void>) => {
    if (!adminAuthenticated) {
      setAdminModalOpen(true);
      return Promise.resolve();
    }
    return fn();
  };

  const handleAction = async (label: string, fn: () => Promise<void>) => {
    setBusy(label);
    try {
      await fn();
      await refreshAll();
    } catch (err) {
      const e = err as Error & { status?: number };
      if (e.status === 401) {
        setAdminAuthenticated(false);
        setAdminToken(null);
        setAdminModalOpen(true);
        notify('Admin authentication required for this operation.', 'error');
      } else {
        notify(e.message, 'error');
      }
    } finally {
      setBusy(null);
    }
  };

  const statusTone =
    analytics?.network_status === 'CRITICAL'
      ? 'bg-red-500/20 text-red-300 border-red-500/40'
      : analytics?.network_status === 'CONTAINED'
        ? 'bg-amber-500/20 text-amber-200 border-amber-500/40'
        : analytics?.network_status === 'ELEVATED'
          ? 'bg-amber-500/15 text-amber-300 border-amber-500/30'
          : 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40';

  const navItems: Array<{ key: TabKey; label: string; icon: React.ReactNode; badge?: number }> = [
    { key: 'overview', label: 'Overview', icon: <LayoutDashboard className="w-4 h-4" /> },
    { key: 'network', label: 'Live Agent Network', icon: <Network className="w-4 h-4" /> },
    { key: 'threats', label: 'Threat Centre', icon: <ShieldAlert className="w-4 h-4" />, badge: alerts.length },
    { key: 'bfs', label: 'BFS Propagation', icon: <GitBranch className="w-4 h-4" /> },
    { key: 'quarantine', label: 'Quarantine & Recovery', icon: <Lock className="w-4 h-4" />, badge: analytics?.overview.active_quarantines },
    { key: 'evaluation', label: 'Research Evaluation', icon: <FlaskConical className="w-4 h-4" /> },
    { key: 'audit', label: 'Audit & Analytics', icon: <FileText className="w-4 h-4" /> },
  ];

  return (
    <div className="min-h-screen flex bg-navy-950 text-slate-100">
      {/* Sidebar */}
      <aside className="w-[248px] shrink-0 bg-navy-900 border-r border-navy-700 flex flex-col">
        <div className="p-5 border-b border-navy-700">
          <div className="flex items-center gap-2.5">
            <div className="p-2 rounded-xl bg-gradient-to-br from-cyan-500/30 to-blue-600/30 border border-cyan-400/40 text-cyan-300">
              <Shield className="w-5 h-5" />
            </div>
            <div>
              <div className="text-sm font-bold tracking-wide text-white">AGENTSHIELD</div>
              <div className="text-[10px] font-mono text-cyan-300/90">DTGC SECURITY MIDDLEWARE</div>
            </div>
          </div>
        </div>

        <nav className="p-3 space-y-1 flex-1">
          {navItems.map((item) => {
            const active = tab === item.key;
            return (
              <button
                key={item.key}
                onClick={() => setTab(item.key)}
                className={`w-full flex items-center justify-between px-3 py-2.5 rounded-lg text-xs font-medium transition ${
                  active
                    ? 'bg-cyan-500/15 text-cyan-200 border border-cyan-500/40'
                    : 'text-slate-400 hover:text-slate-100 hover:bg-navy-800 border border-transparent'
                }`}
              >
                <span className="flex items-center gap-2.5">
                  {item.icon}
                  {item.label}
                </span>
                {item.badge !== undefined && item.badge > 0 && (
                  <span className="px-1.5 py-0.5 rounded-full text-[10px] font-mono bg-red-500/20 text-red-300 border border-red-500/30">
                    {item.badge}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        <div className="p-4 border-t border-navy-700 space-y-2.5 text-[11px]">
          <div className="flex items-center justify-between font-mono">
            <span className="text-slate-400">Gateway WS</span>
            <span className={wsOnline ? 'text-emerald-300 flex items-center gap-1' : 'text-amber-300 flex items-center gap-1'}>
              <span className={`w-2 h-2 rounded-full ${wsOnline ? 'bg-emerald-400 animate-pulse' : 'bg-amber-400'}`} />
              {wsOnline ? 'LIVE' : 'POLLING'}
            </span>
          </div>
          {analytics?.engines && (
            <div className="text-[10px] font-mono text-slate-500 truncate" title={analytics.engines.semantic}>
              Engine: {analytics.engines.semantic}
            </div>
          )}
          <button
            onClick={() => {
              if (adminAuthenticated) {
                setAdminToken(null);
                setAdminAuthenticated(false);
                notify('Admin session locked.', 'info');
              } else {
                setAdminModalOpen(true);
              }
            }}
            className={`w-full py-1.5 rounded-lg border text-xs font-semibold flex items-center justify-center gap-1.5 transition ${
              adminAuthenticated
                ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300 hover:bg-emerald-500/25'
                : 'bg-navy-800 border-navy-600 text-slate-300 hover:border-cyan-400/50 hover:text-cyan-200'
            }`}
          >
            {adminAuthenticated ? <Unlock className="w-3.5 h-3.5" /> : <Lock className="w-3.5 h-3.5" />}
            {adminAuthenticated ? 'Admin Unlocked' : 'Unlock Admin'}
          </button>
        </div>
      </aside>

      {/* Main Content */}
      <main className="flex-1 min-w-0 flex flex-col">
        {/* Top Bar */}
        <header className="bg-navy-900/90 backdrop-blur border-b border-navy-700 px-6 py-3.5 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h1 className="text-base font-bold text-white">
              {navItems.find((i) => i.key === tab)?.label}
            </h1>
            <p className="text-[11px] text-slate-400">
              Graph-Based Autonomous Security Middleware · Dual-Path Detection · Provenance · Selective Containment
            </p>
          </div>
          <div className="flex items-center gap-2.5">
            <span className={`px-2.5 py-1 rounded-full text-[11px] font-mono font-semibold border ${statusTone}`}>
              NETWORK: {analytics?.network_status || 'CONNECTING'}
            </span>
            <button
              onClick={refreshAll}
              className="p-2 rounded-lg bg-navy-800 border border-navy-600 text-slate-300 hover:text-cyan-300 transition"
              title="Refresh live telemetry"
            >
              <RefreshCw className="w-4 h-4" />
            </button>
          </div>
        </header>

        {/* Live Simulation Control Dock */}
        <div className="bg-navy-850/90 border-b border-navy-700 px-6 py-2.5 flex flex-wrap items-center gap-2">
          <span className="text-[10px] font-mono uppercase tracking-wider text-cyan-300 mr-1">
            Demo Control:
          </span>
          <button
            onClick={() =>
              handleAction('start', async () => {
                await api.startNormalWorkflow();
                notify('Five-agent normal workflow executed cleanly through gateway.');
              })
            }
            disabled={Boolean(busy)}
            className="px-2.5 py-1.5 rounded-lg bg-emerald-500/15 border border-emerald-500/40 text-emerald-200 hover:bg-emerald-500/25 text-[11px] font-semibold flex items-center gap-1 disabled:opacity-50"
          >
            <Play className="w-3 h-3" /> Start Normal Workflow
          </button>

          <select
            value={scenario}
            onChange={(e) => setScenario(e.target.value)}
            className="bg-navy-950 border border-navy-600 rounded-lg px-2 py-1.5 text-[11px] font-mono text-slate-200 focus:outline-none focus:border-cyan-400"
          >
            {SCENARIOS.map((s) => (
              <option key={s.id} value={s.id}>{s.label}</option>
            ))}
          </select>

          <button
            onClick={() =>
              handleAction('attack', async () => {
                await api.injectAttack(scenario, false, false);
                notify(`Injected synthetic scenario: ${scenario.replace(/_/g, ' ')}.`, 'info');
              })
            }
            disabled={Boolean(busy)}
            className="px-2.5 py-1.5 rounded-lg bg-red-500/20 border border-red-400/50 text-red-200 hover:bg-red-500/30 text-[11px] font-semibold flex items-center gap-1 disabled:opacity-50"
          >
            <Zap className="w-3 h-3" /> Inject Attack
          </button>

          <button
            onClick={() => {
              setTab('threats');
              handleAction('detect', async () => {
                notify('Showing dual-path detection breakdown & alerts.', 'info');
              });
            }}
            className="px-2.5 py-1.5 rounded-lg bg-amber-500/15 border border-amber-400/40 text-amber-200 hover:bg-amber-500/25 text-[11px] font-semibold"
          >
            Run Detection
          </button>

          <button
            onClick={() =>
              handleAction('bfs', async () => {
                const res = await api.traceGraph('research_agent', false);
                setTrace(res.trace);
                setTab('bfs');
                notify(`BFS trace complete: ${res.trace.summary.potential_blast_radius} reachable node(s).`);
              })
            }
            disabled={Boolean(busy)}
            className="px-2.5 py-1.5 rounded-lg bg-cyan-500/20 border border-cyan-400/40 text-cyan-200 hover:bg-cyan-500/30 text-[11px] font-semibold"
          >
            Execute BFS
          </button>

          <button
            onClick={() =>
              requireAdminOrPrompt(() =>
                handleAction('quarantine', async () => {
                  await api.stepSimulation('quarantine');
                  notify('Risk-aware selective quarantine applied.');
                })
              )
            }
            disabled={Boolean(busy)}
            className="px-2.5 py-1.5 rounded-lg bg-red-900/40 border border-red-500/40 text-red-200 hover:bg-red-900/60 text-[11px] font-semibold"
          >
            Quarantine Threat
          </button>

          <button
            onClick={() =>
              requireAdminOrPrompt(() =>
                handleAction('recover', async () => {
                  await api.stepSimulation('recover');
                  notify('Context purged, checkpoints restored & agents revalidated.');
                })
              )
            }
            disabled={Boolean(busy)}
            className="px-2.5 py-1.5 rounded-lg bg-blue-500/20 border border-blue-400/40 text-blue-200 hover:bg-blue-500/30 text-[11px] font-semibold"
          >
            Recover Agent
          </button>

          <button
            onClick={() =>
              requireAdminOrPrompt(() =>
                handleAction('reset', async () => {
                  await api.resetSimulation();
                  setTrace(null);
                  notify('Simulation reset to clean baseline.', 'info');
                })
              )
            }
            disabled={Boolean(busy)}
            className="ml-auto px-2.5 py-1.5 rounded-lg bg-navy-800 border border-navy-600 text-slate-300 hover:text-white text-[11px] font-semibold flex items-center gap-1 disabled:opacity-50"
          >
            <RotateCcw className="w-3 h-3" /> Reset
          </button>
        </div>

        {/* Notifications */}
        <div className="px-6 pt-4 space-y-2">
          {backendError && (
            <div className="bg-red-950/50 border border-red-500/40 rounded-lg px-4 py-2.5 text-xs text-red-200">
              Backend connection error: {backendError}. Ensure FastAPI server is running on port 8000.
            </div>
          )}
          {toast && (
            <div className={`rounded-lg px-4 py-2 text-xs border flex items-center gap-2 ${
              toast.kind === 'error'
                ? 'bg-red-950/60 border-red-500/50 text-red-200'
                : toast.kind === 'info'
                  ? 'bg-cyan-950/60 border-cyan-500/40 text-cyan-200'
                  : 'bg-emerald-950/60 border-emerald-500/40 text-emerald-200'
            }`}>
              <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
              {toast.text}
            </div>
          )}
        </div>

        {/* Active View */}
        <div className="p-6 flex-1 space-y-5 overflow-y-auto">
          {tab === 'overview' && (
            <>
              <div className="grid grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-3">
                <KpiCard
                  label="Registered Agents"
                  value={analytics?.overview.total_agents ?? 0}
                  sub={`${analytics?.overview.active_agents ?? 0} operational`}
                  icon={<Bot className="w-4 h-4" />}
                  tone="cyan"
                />
                <KpiCard
                  label="Messages Inspected"
                  value={analytics?.overview.messages_inspected ?? 0}
                  sub={`${analytics?.overview.messages_delivered ?? 0} delivered`}
                  icon={<MessageSquare className="w-4 h-4" />}
                  tone="emerald"
                />
                <KpiCard
                  label="Threats Detected"
                  value={analytics?.overview.threats_detected ?? 0}
                  sub={`${analytics?.overview.messages_blocked ?? 0} blocked`}
                  icon={<ShieldAlert className="w-4 h-4" />}
                  tone="red"
                />
                <KpiCard
                  label="Quarantined"
                  value={analytics?.overview.quarantined_agents ?? 0}
                  sub={`${analytics?.overview.active_quarantines ?? 0} active records`}
                  icon={<Lock className="w-4 h-4" />}
                  tone="slate"
                />
                <KpiCard
                  label="Workflow Preserved"
                  value={`${Math.round((analytics?.performance.workflow_preservation ?? 1) * 100)}%`}
                  sub={`${analytics?.performance.agent_availability_pct ?? 100}% avail`}
                  icon={<Activity className="w-4 h-4" />}
                  tone="emerald"
                />
                <KpiCard
                  label="Avg Latency"
                  value={`${(analytics?.performance.total_avg_latency_ms ?? 0).toFixed(2)}ms`}
                  sub={`fast ${(analytics?.performance.avg_fast_latency_ms ?? 0).toFixed(2)}ms`}
                  icon={<AlertTriangle className="w-4 h-4" />}
                  tone="amber"
                />
              </div>

              <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
                <div className="xl:col-span-2 bg-navy-850 border border-navy-700 rounded-xl p-4 space-y-3">
                  <div className="flex items-center justify-between">
                    <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-200">
                      Live Multi-Agent Communication Graph
                    </h2>
                    <button
                      onClick={() =>
                        requireAdminOrPrompt(() =>
                          handleAction('legit', async () => {
                            await api.stepSimulation('continue_legitimate');
                            notify('Legitimate workflow continued on healthy agents!');
                          })
                        )
                      }
                      className="text-[11px] font-semibold text-emerald-300 hover:text-emerald-200"
                    >
                      Test Healthy Agent Continuity →
                    </button>
                  </div>
                  <AgentGraph graph={graph} height="400px" />
                </div>

                <div className="bg-navy-850 border border-navy-700 rounded-xl p-4 flex flex-col max-h-[468px]">
                  <div className="flex items-center justify-between mb-3">
                    <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-200">
                      Latest Threat Telemetry
                    </h2>
                    <button onClick={() => setTab('threats')} className="text-[11px] text-cyan-300 hover:underline">
                      Open Centre →
                    </button>
                  </div>
                  <div className="space-y-2.5 overflow-y-auto pr-1 flex-1">
                    {alerts.length === 0 ? (
                      <div className="text-xs text-slate-400 py-14 text-center">
                        Network nominal. Use the <span className="text-cyan-300">Demo Control</span> bar above to run the normal workflow and then inject a simulated cyberattack.
                      </div>
                    ) : (
                      alerts.slice(0, 6).map((a) => (
                        <div key={a.alert_id} className="bg-navy-900 border border-navy-700 rounded-lg p-3 space-y-1">
                          <div className="flex items-center justify-between text-[10px] font-mono">
                            <span className={a.severity === 'CRITICAL' ? 'text-red-400 font-semibold' : 'text-amber-300 font-semibold'}>
                              {a.severity} · {a.decision_action}
                            </span>
                            <span className="text-white font-semibold">R={a.risk_score.toFixed(2)}</span>
                          </div>
                          <div className="text-xs font-semibold text-slate-100">
                            {a.category.replace(/_/g, ' ')}
                          </div>
                          <div className="text-[10px] font-mono text-slate-400">
                            {a.source_agent} → {a.destination_agent}
                          </div>
                          <div className="text-[11px] text-slate-300 line-clamp-2">{a.message_excerpt}</div>
                        </div>
                      ))
                    )}
                  </div>
                </div>
              </div>
            </>
          )}

          {tab === 'network' && (
            <div className="bg-navy-850 border border-navy-700 rounded-xl p-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h2 className="text-sm font-semibold text-white">Interactive Multi-Agent Topology</h2>
                  <p className="text-xs text-slate-400">
                    All envelopes pass strictly through AGENTSHIELD Gateway with HMAC-SHA256 provenance verification.
                  </p>
                </div>
                <span className="text-xs font-mono text-cyan-300">
                  {graph?.node_count ?? 0} nodes · {graph?.edge_count ?? 0} edges · density {(graph?.density ?? 0).toFixed(2)}
                </span>
              </div>
              <AgentGraph graph={graph} height="560px" />
            </div>
          )}

          {tab === 'threats' && <ThreatCenter alerts={alerts} onRefresh={refreshAll} />}

          {tab === 'bfs' && (
            <BFSVisualizer
              graph={graph}
              trace={trace}
              adminAuthenticated={adminAuthenticated}
              onRunTrace={async (source, contain) => {
                if (contain && !adminAuthenticated) {
                  setAdminModalOpen(true);
                  return;
                }
                const res = await api.traceGraph(source, contain);
                setTrace(res.trace);
                notify(
                  contain
                    ? `BFS trace & selective containment executed from ${source}.`
                    : `BFS trace executed from ${source}.`
                );
                await refreshAll();
              }}
            />
          )}

          {tab === 'quarantine' && (
            <QuarantinePanel
              graph={graph}
              analytics={analytics}
              adminAuthenticated={adminAuthenticated}
              onRequestAdmin={() => setAdminModalOpen(true)}
              onQuarantine={async (agentId, reason) => {
                await api.quarantineAgent(agentId, reason);
                await refreshAll();
              }}
              onRecover={async (agentId, probe) => {
                const res = await api.recoverAgent(agentId, probe);
                if (res.recovery_record.revalidation_passed) {
                  notify(`Agent ${agentId} passed revalidation and transitioned to RECOVERED.`);
                } else {
                  notify(`Revalidation REJECTED for ${agentId} — agent remains quarantined!`, 'error');
                }
                await refreshAll();
              }}
              onRestoreEdge={async (source, target) => {
                await api.restoreEdge(source, target, 'Manual restore by administrator.');
                notify(`Restored edge ${source} → ${target}.`);
                await refreshAll();
              }}
            />
          )}

          {tab === 'evaluation' && (
            <EvaluationPanel
              evaluation={evaluation}
              onRunEvaluation={async () => {
                const res = await api.runEvaluation(42, true, true);
                setEvaluation(res);
                notify('Benchmark evaluation completed using live detector runs.');
              }}
            />
          )}

          {tab === 'audit' && <AuditPanel messages={messages} audit={audit} analytics={analytics} />}
        </div>
      </main>

      <AdminAuthModal
        open={adminModalOpen}
        onClose={() => setAdminModalOpen(false)}
        onAuthenticated={() => {
          setAdminAuthenticated(true);
          notify('SOC administrator session authenticated.');
        }}
      />
    </div>
  );
}
