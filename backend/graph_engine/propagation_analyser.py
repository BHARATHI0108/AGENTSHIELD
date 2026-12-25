"""Evidence-based propagation analyser combining BFS blast radius with risk scores."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from backend.config import settings
from backend.database.db import Database
from backend.graph_engine.bfs_tracer import trace_bfs_with_steps
from backend.graph_engine.communication_graph import CommunicationGraph


class PropagationAnalyser:
    """Separates *potential* reachability (BFS) from *evidenced* compromise."""

    def __init__(self, db: Database, comm_graph: CommunicationGraph) -> None:
        self.db = db
        self.comm_graph = comm_graph

    def analyse(
        self,
        source_agent: str,
        trigger_message_id: Optional[str] = None,
        correlation_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        self.comm_graph.sync_from_db()
        bfs = trace_bfs_with_steps(self.comm_graph.graph, source_agent)
        if not bfs["exists"]:
            return {**bfs, "decisions": [], "summary": {}}

        all_agents = {a["agent_id"]: a for a in self.db.list_agents()}
        messages = self.db.list_messages(limit=250)
        if correlation_id:
            corr_messages = [m for m in messages if m["correlation_id"] == correlation_id]
            if corr_messages:
                messages = corr_messages

        # Aggregate per-node message evidence from tainted/high-risk messages.
        node_evidence: Dict[str, Dict[str, Any]] = {
            aid: {
                "max_sent_risk": 0.0,
                "max_received_risk": 0.0,
                "tainted_sent": 0,
                "tainted_received": 0,
                "critical_violations": 0,
            }
            for aid in all_agents
        }
        for m in messages:
            s_ev = node_evidence.get(m["sender"])
            r_ev = node_evidence.get(m["receiver"])
            risk = float(m["risk_score"])
            tainted = bool(m["is_tainted"]) or risk >= settings.bfs_edge_risk_threshold
            if s_ev:
                s_ev["max_sent_risk"] = max(s_ev["max_sent_risk"], risk)
                if tainted:
                    s_ev["tainted_sent"] += 1
                if m.get("critical_violation"):
                    s_ev["critical_violations"] += 1
            if r_ev:
                r_ev["max_received_risk"] = max(r_ev["max_received_risk"], risk)
                if tainted and m.get("delivery_status") not in ("BLOCKED",):
                    r_ev["tainted_received"] += 1

        path_lookup = {p["target"]: p for p in bfs["propagation_paths"]}
        decisions: List[Dict[str, Any]] = []
        confirmed_compromised: List[str] = []
        exposed_restrict: List[str] = []
        preserved_clean: List[str] = []

        for aid, agent in sorted(all_agents.items()):
            ev = node_evidence[aid]
            is_reachable = aid in bfs["traversal_order"]
            depth = bfs["depths"].get(aid, -1)
            trust = float(agent.get("trust_score", 1.0))
            path_info = path_lookup.get(aid)
            edge_risk = path_info["max_edge_risk"] if path_info else 0.0
            tainted_hops = path_info["tainted_hops"] if path_info else 0

            if aid == source_agent:
                classification = "CONFIRMED_SOURCE"
                recommended_action = "QUARANTINE_NODE"
                reason = (
                    f"Identified threat origin (sent max risk={ev['max_sent_risk']:.2f}, "
                    f"tainted_sent={ev['tainted_sent']}, trust={trust:.2f})."
                )
                confirmed_compromised.append(aid)
            elif not is_reachable:
                classification = "UNAFFECTED"
                recommended_action = "PRESERVE_WORKFLOW"
                reason = "Not reachable from threat source along directed communication edges."
                preserved_clean.append(aid)
            else:
                # Evidence-based classification (does NOT blindly quarantine every reachable node!).
                if (
                    ev["max_sent_risk"] >= settings.bfs_node_quarantine_threshold
                    or ev["critical_violations"] > 0
                    or (ev["tainted_sent"] > 0 and trust < 0.60)
                ):
                    classification = "COMPROMISED_PROPAGATOR"
                    recommended_action = "QUARANTINE_NODE"
                    reason = (
                        f"Received and actively propagated high-risk content (max_sent_risk={ev['max_sent_risk']:.2f}, "
                        f"tainted_sent={ev['tainted_sent']}, trust={trust:.2f})."
                    )
                    confirmed_compromised.append(aid)
                elif (
                    ev["tainted_received"] > 0
                    or tainted_hops > 0
                    or edge_risk >= settings.bfs_edge_risk_threshold
                    or ev["max_received_risk"] >= settings.bfs_node_restrict_threshold
                ):
                    classification = "EXPOSED_AT_RISK"
                    recommended_action = "RESTRICT_AND_REVALIDATE"
                    reason = (
                        f"Reachable at depth {depth} with exposure evidence "
                        f"(tainted_received={ev['tainted_received']}, edge_risk={edge_risk:.2f}), "
                        "but has not emitted critical malicious payloads. Restricting path without full shutdown."
                    )
                    exposed_restrict.append(aid)
                else:
                    classification = "REACHABLE_CLEAN"
                    recommended_action = "PRESERVE_MONITOR"
                    reason = (
                        f"Graph-reachable at depth {depth}, but zero tainted payloads received "
                        f"(edge_risk={edge_risk:.2f}, trust={trust:.2f}). Workflow preserved."
                    )
                    preserved_clean.append(aid)

            decisions.append(
                {
                    "agent_id": aid,
                    "name": agent["name"],
                    "role": agent["role"],
                    "reachable": is_reachable,
                    "depth": depth,
                    "trust_score": round(trust, 4),
                    "current_state": agent["state"],
                    "classification": classification,
                    "recommended_action": recommended_action,
                    "evidence": {
                        **ev,
                        "max_path_edge_risk": edge_risk,
                        "tainted_hops": tainted_hops,
                    },
                    "reason": reason,
                }
            )

        # Recommend specific edges for quarantine/restriction.
        edge_decisions: List[Dict[str, Any]] = []
        for edge in bfs["traversed_edges"]:
            src, dst = edge["source"], edge["target"]
            if (
                src in confirmed_compromised
                or edge["max_risk"] >= settings.bfs_edge_risk_threshold
                or edge["tainted_count"] > 0
            ):
                action = (
                    "QUARANTINE_EDGE"
                    if (src in confirmed_compromised and edge["max_risk"] >= 0.50)
                    or edge["max_risk"] >= 0.70
                    else "RESTRICT_EDGE"
                )
                edge_decisions.append(
                    {
                        "source": src,
                        "target": dst,
                        "action": action,
                        "max_risk": edge["max_risk"],
                        "tainted_count": edge["tainted_count"],
                        "reason": (
                            f"Tainted or high-risk communication path from '{src}' to '{dst}' "
                            f"(max_risk={edge['max_risk']:.2f}, tainted={edge['tainted_count']})."
                        ),
                    }
                )

        total_agents = len(all_agents)
        blast_radius_size = len(bfs["reachable_agents"])
        isolated_count = len(confirmed_compromised)
        preserved_count = len(preserved_clean)
        workflow_preservation_ratio = (
            round((preserved_count + len(exposed_restrict) * 0.5) / total_agents, 4)
            if total_agents > 0
            else 1.0
        )
        # Full-network shutdown isolates 100% (total_agents); selective isolates only confirmed_compromised.
        selective_savings_pct = (
            round(((total_agents - isolated_count) / total_agents) * 100.0, 2)
            if total_agents > 0
            else 0.0
        )

        # Attach step decision annotations to BFS steps for UI replay.
        decision_map = {d["agent_id"]: d for d in decisions}
        for step in bfs["steps"]:
            node_d = decision_map.get(step["current_node"])
            if node_d:
                step["node_classification"] = node_d["classification"]
                step["recommended_action"] = node_d["recommended_action"]

        return {
            **bfs,
            "trigger_message_id": trigger_message_id,
            "decisions": decisions,
            "edge_decisions": edge_decisions,
            "summary": {
                "total_agents": total_agents,
                "potential_blast_radius": blast_radius_size,
                "max_propagation_depth": max(bfs["depths"].values()) if bfs["depths"] else 0,
                "confirmed_compromised": confirmed_compromised,
                "exposed_restricted": exposed_restrict,
                "preserved_clean": preserved_clean,
                "workflow_preservation_ratio": workflow_preservation_ratio,
                "selective_availability_vs_shutdown_pct": selective_savings_pct,
            },
        }
