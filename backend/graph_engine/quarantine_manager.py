"""Risk-aware node and edge quarantine manager."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from backend.database.db import Database
from backend.graph_engine.communication_graph import CommunicationGraph
from backend.recovery.permission_revoker import PermissionRevoker
from backend.schemas import AgentState, EdgeState


class QuarantineManager:
    """Applies surgical node/edge containment without shutting down healthy agents."""

    def __init__(
        self,
        db: Database,
        comm_graph: CommunicationGraph,
        permission_revoker: PermissionRevoker,
    ) -> None:
        self.db = db
        self.comm_graph = comm_graph
        self.permission_revoker = permission_revoker

    def quarantine_agent(
        self,
        agent_id: str,
        reason: str,
        restrict_outgoing: bool = True,
        restrict_incoming: bool = False,
        trigger_message_id: Optional[str] = None,
        blast_radius_snapshot: Optional[Dict[str, Any]] = None,
        actor: str = "agentshield_engine",
    ) -> Dict[str, Any]:
        agent = self.db.get_agent(agent_id)
        if not agent:
            raise ValueError(f"Agent '{agent_id}' not found.")

        self.comm_graph.sync_from_db()
        restricted_edges: List[str] = []

        if restrict_outgoing and agent_id in self.comm_graph.graph:
            for target in list(self.comm_graph.graph.successors(agent_id)):
                self.comm_graph.set_edge_state(
                    agent_id, target, EdgeState.QUARANTINED, reason=reason
                )
                restricted_edges.append(f"{agent_id}->{target}")

        if restrict_incoming and agent_id in self.comm_graph.graph:
            for source in list(self.comm_graph.graph.predecessors(agent_id)):
                self.comm_graph.set_edge_state(
                    source, agent_id, EdgeState.RESTRICTED, reason=reason
                )
                restricted_edges.append(f"{source}->{agent_id}")

        revoked = self.permission_revoker.revoke_sensitive_tools(agent_id, actor=actor)
        self.db.update_agent_fields(agent_id, state=AgentState.QUARANTINED.value)
        self.comm_graph.update_node_state(agent_id, state=AgentState.QUARANTINED.value)

        q_record = self.db.save_quarantine_record(
            {
                "agent_id": agent_id,
                "action_type": "NODE_QUARANTINE",
                "reason": reason,
                "trigger_message_id": trigger_message_id,
                "restricted_edges": restricted_edges,
                "revoked_tools": revoked,
                "blast_radius_snapshot": blast_radius_snapshot or {},
            }
        )
        self.db.log_security_event(
            event_type="AGENT_QUARANTINED",
            severity="CRITICAL",
            agent_id=agent_id,
            message_id=trigger_message_id,
            summary=f"Quarantined '{agent_id}' and isolated {len(restricted_edges)} edge(s).",
            details={"reason": reason, "revoked_tools": revoked, "edges": restricted_edges},
        )
        self.db.log_audit(
            actor=actor,
            action="QUARANTINE_AGENT",
            target_type="agent",
            target_id=agent_id,
            outcome="CONTAINED",
            metadata={"reason": reason, "restricted_edges": restricted_edges, "revoked_tools": revoked},
        )
        return q_record

    def apply_propagation_containment(
        self,
        analysis: Dict[str, Any],
        actor: str = "dtgc_autonomy",
    ) -> Dict[str, Any]:
        quarantined_nodes: List[Dict[str, Any]] = []
        restricted_nodes: List[str] = []
        restricted_edges: List[str] = []
        preserved_nodes: List[str] = []

        for d in analysis.get("decisions", []):
            aid = d["agent_id"]
            act = d["recommended_action"]
            if act == "QUARANTINE_NODE":
                rec = self.quarantine_agent(
                    agent_id=aid,
                    reason=d["reason"],
                    restrict_outgoing=True,
                    restrict_incoming=False,
                    trigger_message_id=analysis.get("trigger_message_id"),
                    blast_radius_snapshot=analysis.get("summary", {}),
                    actor=actor,
                )
                quarantined_nodes.append(rec)
            elif act == "RESTRICT_AND_REVALIDATE":
                self.db.update_agent_fields(aid, state=AgentState.SUSPICIOUS.value)
                self.comm_graph.update_node_state(aid, state=AgentState.SUSPICIOUS.value)
                self.permission_revoker.revoke_sensitive_tools(aid, actor=actor)
                restricted_nodes.append(aid)
                self.db.log_security_event(
                    event_type="AGENT_RESTRICTED",
                    severity="HIGH",
                    agent_id=aid,
                    summary=f"Exposed agent '{aid}' placed under enhanced monitoring and tool restriction.",
                    details={"reason": d["reason"]},
                )
            else:
                preserved_nodes.append(aid)

        for ed in analysis.get("edge_decisions", []):
            state = (
                EdgeState.QUARANTINED
                if ed["action"] == "QUARANTINE_EDGE"
                else EdgeState.RESTRICTED
            )
            self.comm_graph.set_edge_state(
                ed["source"], ed["target"], state=state, reason=ed["reason"]
            )
            restricted_edges.append(f"{ed['source']}->{ed['target']}")

        return {
            "quarantined_agents": [r["agent_id"] for r in quarantined_nodes],
            "restricted_agents": restricted_nodes,
            "restricted_edges": sorted(set(restricted_edges)),
            "preserved_agents": preserved_nodes,
            "records": quarantined_nodes,
        }
