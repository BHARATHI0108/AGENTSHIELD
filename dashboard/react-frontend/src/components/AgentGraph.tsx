import React, { useMemo } from 'react';
import {
  ReactFlow,
  Background,
  Controls,
  Handle,
  Position,
  MarkerType,
  type Node,
  type Edge,
  type NodeProps,
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import {
  ShieldAlert,
  ShieldCheck,
  Lock,
  Activity,
  Bot,
  Code2,
  Search,
  BarChart3,
  Network,
} from 'lucide-react';
import type { AgentNode, CommEdge, GraphSnapshot } from '../types';

interface AgentNodeData extends Record<string, unknown> {
  agent: AgentNode;
  isBfsCurrent?: boolean;
  isBfsVisited?: boolean;
  isBfsQueued?: boolean;
  isBfsSource?: boolean;
  onSelect?: (agent: AgentNode) => void;
}

const NODE_POSITIONS: Record<string, { x: number; y: number }> = {
  coordinator_agent: { x: 360, y: 20 },
  research_agent: { x: 40, y: 185 },
  analysis_agent: { x: 360, y: 185 },
  coding_agent: { x: 680, y: 185 },
  validation_agent: { x: 520, y: 345 },
};

function getRoleIcon(role: string) {
  const r = role.toLowerCase();
  if (r.includes('research')) return <Search className="w-4 h-4" />;
  if (r.includes('analysis')) return <BarChart3 className="w-4 h-4" />;
  if (r.includes('coding')) return <Code2 className="w-4 h-4" />;
  if (r.includes('validation')) return <ShieldCheck className="w-4 h-4" />;
  if (r.includes('coordinator')) return <Network className="w-4 h-4" />;
  return <Bot className="w-4 h-4" />;
}

function stateStyles(state: AgentNode['state']) {
  switch (state) {
    case 'COMPROMISED':
      return {
        border: 'border-red-500',
        bg: 'bg-red-950/50',
        badge: 'bg-red-500/20 text-red-300 border-red-500/40',
        dot: 'bg-red-400',
        glow: 'animate-pulse-threat',
      };
    case 'SUSPICIOUS':
      return {
        border: 'border-amber-400',
        bg: 'bg-amber-950/40',
        badge: 'bg-amber-500/20 text-amber-300 border-amber-500/40',
        dot: 'bg-amber-400',
        glow: '',
      };
    case 'QUARANTINED':
      return {
        border: 'border-slate-500 border-dashed',
        bg: 'bg-slate-900/90 opacity-85',
        badge: 'bg-slate-600/30 text-slate-300 border-slate-500/50',
        dot: 'bg-slate-400',
        glow: '',
      };
    case 'RECOVERED':
      return {
        border: 'border-cyan-400',
        bg: 'bg-cyan-950/35',
        badge: 'bg-cyan-500/20 text-cyan-300 border-cyan-500/40',
        dot: 'bg-cyan-400',
        glow: '',
      };
    default:
      return {
        border: 'border-emerald-500/70',
        bg: 'bg-navy-850/95',
        badge: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40',
        dot: 'bg-emerald-400',
        glow: '',
      };
  }
}

function AgentFlowNode({ data }: NodeProps<Node<AgentNodeData>>) {
  const { agent, isBfsCurrent, isBfsVisited, isBfsQueued, isBfsSource, onSelect } = data;
  const st = stateStyles(agent.state);
  const trustPct = Math.round(agent.trust_score * 100);
  const ring = isBfsCurrent
    ? 'ring-2 ring-cyan-400 animate-pulse-bfs'
    : isBfsSource
      ? 'ring-2 ring-red-400'
      : isBfsQueued
        ? 'ring-2 ring-amber-400/80'
        : isBfsVisited
          ? 'ring-1 ring-cyan-500/60'
          : '';

  return (
    <div
      onClick={() => onSelect?.(agent)}
      className={`w-[215px] rounded-xl border-2 px-3.5 py-3 backdrop-blur-md cursor-pointer transition-all hover:scale-[1.02] ${st.border} ${st.bg} ${st.glow} ${ring}`}
    >
      <Handle type="target" position={Position.Left} className="!bg-cyan-400 !w-2.5 !h-2.5 !border-navy-950" />
      <Handle type="target" position={Position.Top} className="!bg-cyan-400 !w-2.5 !h-2.5 !border-navy-950" />

      <div className="flex items-center justify-between gap-2 mb-2">
        <div className="flex items-center gap-2 text-cyan-300">
          <div className="p-1.5 rounded-lg bg-navy-900/90 border border-navy-600/80">
            {getRoleIcon(agent.role)}
          </div>
          <div>
            <div className="text-xs font-semibold text-slate-100 leading-tight">{agent.name}</div>
            <div className="text-[10px] font-mono text-slate-400">{agent.agent_id}</div>
          </div>
        </div>
        {agent.state === 'QUARANTINED' && <Lock className="w-3.5 h-3.5 text-slate-400" />}
        {agent.state === 'COMPROMISED' && <ShieldAlert className="w-3.5 h-3.5 text-red-400" />}
        {agent.state === 'SUSPICIOUS' && <Activity className="w-3.5 h-3.5 text-amber-400" />}
      </div>

      <div className="flex items-center justify-between mb-1.5">
        <span className={`inline-flex items-center gap-1.5 text-[10px] font-semibold px-2 py-0.5 rounded-full border ${st.badge}`}>
          <span className={`w-1.5 h-1.5 rounded-full ${st.dot}`} />
          {agent.state}
        </span>
        <span className="text-[11px] font-mono font-semibold text-slate-200">
          Trust {trustPct}%
        </span>
      </div>

      <div className="w-full h-1.5 bg-navy-950 rounded-full overflow-hidden mb-2">
        <div
          className={`h-full transition-all duration-500 ${
            trustPct >= 75 ? 'bg-emerald-400' : trustPct >= 45 ? 'bg-amber-400' : 'bg-red-500'
          }`}
          style={{ width: `${trustPct}%` }}
        />
      </div>

      <div className="flex items-center justify-between text-[10px] text-slate-400 font-mono">
        <span>sent: {agent.messages_sent}</span>
        <span className={agent.messages_blocked > 0 ? 'text-red-300' : ''}>
          blk: {agent.messages_blocked}
        </span>
        {agent.is_sensitive_endpoint && (
          <span className="text-cyan-300 font-sans font-medium">Sensitive</span>
        )}
      </div>

      {(isBfsCurrent || isBfsQueued || isBfsSource) && (
        <div className="mt-2 pt-1.5 border-t border-navy-600/70 flex gap-1 flex-wrap">
          {isBfsSource && (
            <span className="text-[9px] font-mono px-1.5 py-0.5 rounded bg-red-500/20 text-red-300">
              SOURCE
            </span>
          )}
          {isBfsCurrent && (
            <span className="text-[9px] font-mono px-1.5 py-0.5 rounded bg-cyan-500/25 text-cyan-200">
              BFS ACTIVE
            </span>
          )}
          {isBfsQueued && !isBfsCurrent && (
            <span className="text-[9px] font-mono px-1.5 py-0.5 rounded bg-amber-500/20 text-amber-200">
              IN QUEUE
            </span>
          )}
        </div>
      )}

      <Handle type="source" position={Position.Right} className="!bg-cyan-400 !w-2.5 !h-2.5 !border-navy-950" />
      <Handle type="source" position={Position.Bottom} className="!bg-cyan-400 !w-2.5 !h-2.5 !border-navy-950" />
    </div>
  );
}

const nodeTypes = { agentNode: AgentFlowNode };

interface AgentGraphProps {
  graph: GraphSnapshot | null;
  height?: string;
  bfsHighlight?: {
    source?: string;
    current?: string;
    visited?: string[];
    queued?: string[];
  };
  onSelectAgent?: (agent: AgentNode) => void;
}

export function AgentGraph({ graph, height = '430px', bfsHighlight, onSelectAgent }: AgentGraphProps) {
  const { nodes, edges } = useMemo(() => {
    const rawNodes = graph?.nodes || [];
    const rawEdges = graph?.edges || [];

    const flowNodes: Node<AgentNodeData>[] = rawNodes.map((agent, idx) => {
      const pos = NODE_POSITIONS[agent.agent_id] || {
        x: 120 + (idx % 3) * 260,
        y: 80 + Math.floor(idx / 3) * 180,
      };
      return {
        id: agent.agent_id,
        type: 'agentNode',
        position: pos,
        data: {
          agent,
          isBfsSource: bfsHighlight?.source === agent.agent_id,
          isBfsCurrent: bfsHighlight?.current === agent.agent_id,
          isBfsVisited: bfsHighlight?.visited?.includes(agent.agent_id),
          isBfsQueued: bfsHighlight?.queued?.includes(agent.agent_id),
          onSelect: onSelectAgent,
        },
      };
    });

    const flowEdges: Edge[] = rawEdges.map((edge: CommEdge) => {
      const isQuarantined = edge.state === 'QUARANTINED';
      const isRestricted = edge.state === 'RESTRICTED';
      const isMonitored = edge.state === 'MONITORED';
      const stroke = isQuarantined
        ? '#ef4444'
        : isRestricted
          ? '#f59e0b'
          : isMonitored
            ? '#22d3ee'
            : '#10b981';

      return {
        id: edge.id,
        source: edge.source,
        target: edge.target,
        animated: !isQuarantined,
        label:
          edge.tainted_count > 0
            ? `${edge.state} · risk ${edge.max_risk.toFixed(2)}`
            : `${edge.message_count} msg`,
        labelStyle: { fill: '#e2e8f0', fontSize: 10, fontFamily: 'JetBrains Mono, monospace' },
        labelBgStyle: { fill: '#0b1428', fillOpacity: 0.92, stroke: '#1e335c' },
        labelBgPadding: [5, 3] as [number, number],
        labelBgBorderRadius: 4,
        style: {
          stroke,
          strokeWidth: edge.tainted_count > 0 ? 2.6 : 1.8,
          strokeDasharray: isQuarantined ? '6 4' : isRestricted ? '4 3' : undefined,
        },
        markerEnd: {
          type: MarkerType.ArrowClosed,
          color: stroke,
          width: 18,
          height: 18,
        },
      };
    });

    return { nodes: flowNodes, edges: flowEdges };
  }, [graph, bfsHighlight, onSelectAgent]);

  return (
    <div style={{ height }} className="w-full rounded-xl overflow-hidden border border-navy-700 bg-navy-950 soc-grid-bg relative">
      <ReactFlow
        nodes={nodes}
        edges={edges}
        nodeTypes={nodeTypes}
        fitView
        fitViewOptions={{ padding: 0.2 }}
        proOptions={{ hideAttribution: true }}
      >
        <Background color="#1e335c" gap={28} size={1} />
        <Controls />
      </ReactFlow>

      <div className="absolute bottom-3 left-3 flex flex-wrap gap-2 bg-navy-900/90 backdrop-blur border border-navy-700 rounded-lg px-3 py-1.5 text-[10px] font-mono">
        <span className="flex items-center gap-1.5 text-emerald-300"><span className="w-2 h-2 rounded-full bg-emerald-400" />Normal</span>
        <span className="flex items-center gap-1.5 text-amber-300"><span className="w-2 h-2 rounded-full bg-amber-400" />Suspicious</span>
        <span className="flex items-center gap-1.5 text-red-300"><span className="w-2 h-2 rounded-full bg-red-500" />Compromised</span>
        <span className="flex items-center gap-1.5 text-slate-300"><span className="w-2 h-2 rounded-full bg-slate-400" />Quarantined</span>
        <span className="flex items-center gap-1.5 text-cyan-300"><span className="w-2 h-2 rounded-full bg-cyan-400" />Recovered</span>
      </div>
    </div>
  );
}
