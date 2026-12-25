"""Dynamic NetworkX directed communication graph for AGENTSHIELD."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

import networkx as nx

from backend.database.db import Database, utc_now_iso
from backend.schemas import AgentState, EdgeState


class CommunicationGraph:
    """Maintains the live directed multi-agent communication graph in NetworkX."""

    def __init__(self, db: Database) -> None:
        self.db = db
        self.graph: nx.DiGraph = nx.DiGraph()
        self.sync_from_db()

    def sync_from_db(self) -> None:
        self.graph.clear()
        for agent in self.db.list_agents():
            self.graph.add_node(
                agent["agent_id"],
                agent_id=agent["agent_id"],
                name=agent["name"],
                role=agent["role"],
                state=agent["state"],
                trust_score=agent["trust_score"],
                allowed_tools=agent["allowed_tools"],
                revoked_tools=agent["revoked_tools"],
                is_sensitive_endpoint=agent["is_sensitive_endpoint"],
                messages_sent=agent["messages_sent"],
                messages_blocked=agent["messages_blocked"],
            )
        for edge in self.db.list_edges():
            src = edge["source_agent"]
            dst = edge["target_agent"]
            if src in self.graph and dst in self.graph:
                self.graph.add_edge(
                    src,
                    dst,
                    edge_id=edge["edge_id"],
                    state=edge["state"],
                    message_count=edge["message_count"],
                    tainted_count=edge["tainted_count"],
                    max_risk=edge["max_risk"],
                    avg_risk=edge["avg_risk"],
                    last_risk=edge["last_risk"],
                    last_message_id=edge["last_message_id"],
                    last_origin=edge["last_origin"],
                    restriction_reason=edge["restriction_reason"],
                )

    def ensure_node(self, agent: Dict[str, Any]) -> None:
        self.graph.add_node(
            agent["agent_id"],
            agent_id=agent["agent_id"],
            name=agent["name"],
            role=agent["role"],
            state=agent.get("state", AgentState.NORMAL.value),
            trust_score=float(agent.get("trust_score", 1.0)),
            allowed_tools=agent.get("allowed_tools", []),
            revoked_tools=agent.get("revoked_tools", []),
            is_sensitive_endpoint=bool(agent.get("is_sensitive_endpoint", False)),
            messages_sent=int(agent.get("messages_sent", 0)),
            messages_blocked=int(agent.get("messages_blocked", 0)),
        )

    def update_node_state(
        self, agent_id: str, state: Optional[str] = None, trust_score: Optional[float] = None
    ) -> None:
        if agent_id in self.graph:
            if state is not None:
                self.graph.nodes[agent_id]["state"] = state
            if trust_score is not None:
                self.graph.nodes[agent_id]["trust_score"] = round(trust_score, 4)

    def get_edge_state(self, source: str, target: str) -> Optional[str]:
        if self.graph.has_edge(source, target):
            return self.graph[source][target].get("state", EdgeState.ACTIVE.value)
        return None

    def record_edge_communication(
        self,
        source: str,
        target: str,
        message_id: str,
        risk_score: float,
        origin: str,
        is_tainted: bool,
    ) -> Dict[str, Any]:
        edge_id = f"{source}->{target}"
        if self.graph.has_edge(source, target):
            data = dict(self.graph[source][target])
            count = int(data.get("message_count", 0)) + 1
            tainted = int(data.get("tainted_count", 0)) + (1 if is_tainted else 0)
            prev_avg = float(data.get("avg_risk", 0.0))
            new_avg = ((prev_avg * (count - 1)) + risk_score) / count
            max_risk = max(float(data.get("max_risk", 0.0)), risk_score)
            state = data.get("state", EdgeState.ACTIVE.value)
            restriction_reason = data.get("restriction_reason")
        else:
            count = 1
            tainted = 1 if is_tainted else 0
            new_avg = risk_score
            max_risk = risk_score
            state = EdgeState.ACTIVE.value
            restriction_reason = None

        if state == EdgeState.ACTIVE.value and (risk_score >= 0.35 or is_tainted):
            state = EdgeState.MONITORED.value

        edge_record = {
            "edge_id": edge_id,
            "source_agent": source,
            "target_agent": target,
            "state": state,
            "message_count": count,
            "tainted_count": tainted,
            "max_risk": round(max_risk, 4),
            "avg_risk": round(new_avg, 4),
            "last_risk": round(risk_score, 4),
            "last_message_id": message_id,
            "last_origin": origin,
            "restriction_reason": restriction_reason,
            "updated_at": utc_now_iso(),
        }
        self.graph.add_edge(source, target, **edge_record)
        self.db.upsert_edge(edge_record)
        return edge_record

    def set_edge_state(
        self, source: str, target: str, state: EdgeState, reason: Optional[str] = None
    ) -> Optional[Dict[str, Any]]:
        if not self.graph.has_edge(source, target):
            edge_record = {
                "edge_id": f"{source}->{target}",
                "source_agent": source,
                "target_agent": target,
                "state": state.value,
                "message_count": 0,
                "tainted_count": 0,
                "max_risk": 0.0,
                "avg_risk": 0.0,
                "last_risk": 0.0,
                "last_message_id": None,
                "last_origin": None,
                "restriction_reason": reason,
                "updated_at": utc_now_iso(),
            }
            self.graph.add_edge(source, target, **edge_record)
        else:
            data = self.graph[source][target]
            data["state"] = state.value
            data["restriction_reason"] = reason
            data["updated_at"] = utc_now_iso()
            edge_record = dict(data)
            edge_record.setdefault("edge_id", f"{source}->{target}")
            edge_record.setdefault("source_agent", source)
            edge_record.setdefault("target_agent", target)
        self.db.upsert_edge(edge_record)
        return edge_record

    def adjacency_list(self) -> Dict[str, List[str]]:
        return {node: sorted(list(self.graph.successors(node))) for node in self.graph.nodes()}

    def snapshot(self) -> Dict[str, Any]:
        self.sync_from_db()
        nodes = []
        for node_id, attrs in self.graph.nodes(data=True):
            nodes.append(
                {
                    "id": node_id,
                    "agent_id": node_id,
                    "name": attrs.get("name", node_id),
                    "role": attrs.get("role", ""),
                    "state": attrs.get("state", AgentState.NORMAL.value),
                    "trust_score": round(float(attrs.get("trust_score", 1.0)), 4),
                    "allowed_tools": attrs.get("allowed_tools", []),
                    "revoked_tools": attrs.get("revoked_tools", []),
                    "is_sensitive_endpoint": bool(attrs.get("is_sensitive_endpoint", False)),
                    "messages_sent": int(attrs.get("messages_sent", 0)),
                    "messages_blocked": int(attrs.get("messages_blocked", 0)),
                    "in_degree": int(self.graph.in_degree(node_id)),
                    "out_degree": int(self.graph.out_degree(node_id)),
                }
            )
        edges = []
        for src, dst, attrs in self.graph.edges(data=True):
            edges.append(
                {
                    "id": attrs.get("edge_id", f"{src}->{dst}"),
                    "source": src,
                    "target": dst,
                    "state": attrs.get("state", EdgeState.ACTIVE.value),
                    "message_count": int(attrs.get("message_count", 0)),
                    "tainted_count": int(attrs.get("tainted_count", 0)),
                    "max_risk": round(float(attrs.get("max_risk", 0.0)), 4),
                    "avg_risk": round(float(attrs.get("avg_risk", 0.0)), 4),
                    "last_risk": round(float(attrs.get("last_risk", 0.0)), 4),
                    "last_message_id": attrs.get("last_message_id"),
                    "last_origin": attrs.get("last_origin"),
                    "restriction_reason": attrs.get("restriction_reason"),
                }
            )
        return {
            "nodes": nodes,
            "edges": edges,
            "node_count": len(nodes),
            "edge_count": len(edges),
            "density": round(float(nx.density(self.graph)), 4) if len(nodes) > 1 else 0.0,
        }
