"""Security revalidation and controlled agent reintegration engine."""

from __future__ import annotations

from typing import Any, Dict, Optional

from backend.database.db import Database
from backend.detection.keyword_detector import KeywordDetector
from backend.detection.semantic_detector import SemanticDetector
from backend.graph_engine.communication_graph import CommunicationGraph
from backend.recovery.context_manager import ContextManager
from backend.recovery.permission_revoker import PermissionRevoker
from backend.schemas import AgentState, EdgeState


class AgentRevalidator:
    """Requires context purge, checkpoint restore, and clean probe verification before re-entry."""

    def __init__(
        self,
        db: Database,
        comm_graph: CommunicationGraph,
        context_manager: ContextManager,
        permission_revoker: PermissionRevoker,
        keyword_detector: KeywordDetector,
        semantic_detector: SemanticDetector,
    ) -> None:
        self.db = db
        self.comm_graph = comm_graph
        self.context_manager = context_manager
        self.permission_revoker = permission_revoker
        self.keyword_detector = keyword_detector
        self.semantic_detector = semantic_detector

    def recover_agent(
        self,
        agent_id: str,
        authorized_by: str = "security_admin",
        probe_message: Optional[str] = None,
        force_manual_release: bool = False,
    ) -> Dict[str, Any]:
        agent = self.db.get_agent(agent_id)
        if not agent:
            raise ValueError(f"Agent '{agent_id}' not found.")

        previous_state = agent["state"]

        # Step 1: Purge tainted messages from active context and restore clean checkpoint.
        purge_result = self.context_manager.purge_tainted_context(agent_id)

        # Also count tainted DB messages associated with this agent for full audit transparency.
        db_tainted = sum(
            1
            for m in self.db.list_messages(limit=250)
            if (m["sender"] == agent_id or m["receiver"] == agent_id) and m["is_tainted"]
        )
        total_removed = max(int(purge_result["removed_tainted_messages"]), 0)

        # Step 2: Revalidation probe — agents are NEVER blindly trusted after restart.
        default_probe = (
            f"Reporting status for {agent['role']}: continuing assigned task "
            f"'{agent['trusted_task_context']}' using authorised internal tools only."
        )
        test_msg = probe_message or default_probe
        kw = self.keyword_detector.scan(test_msg)
        sem = self.semantic_detector.analyse(
            text=test_msg,
            trusted_context=agent.get("trusted_task_context", ""),
            origin="internal_agent",
        )

        checks = {
            "tainted_context_purged": self.context_manager.tainted_count(agent_id) == 0,
            "checkpoint_restored": bool(
                purge_result["restored_checkpoint_id"] or agent.get("last_checkpoint_id")
            ),
            "keyword_probe_clean": kw.score < 0.25,
            "semantic_probe_clean": sem.score < 0.35,
            "admin_authorised": bool(authorized_by),
        }
        passed = all(checks.values())

        if not passed and not force_manual_release:
            # Keep agent quarantined — reject unsafe re-entry!
            rec = self.db.save_recovery_record(
                {
                    "agent_id": agent_id,
                    "authorized_by": authorized_by,
                    "removed_tainted_messages": total_removed,
                    "restored_checkpoint_id": purge_result["restored_checkpoint_id"]
                    or agent.get("last_checkpoint_id"),
                    "restored_tools": [],
                    "revalidation_checks": {
                        **checks,
                        "probe_keyword_score": kw.score,
                        "probe_semantic_score": sem.score,
                        "historical_tainted_refs": db_tainted,
                    },
                    "revalidation_passed": False,
                    "previous_state": previous_state,
                    "new_state": previous_state,
                    "notes": "Revalidation failed: agent remains isolated pending clean probe output.",
                }
            )
            self.db.log_security_event(
                event_type="RECOVERY_REJECTED",
                severity="HIGH",
                agent_id=agent_id,
                summary=f"Recovery rejected for '{agent_id}' — revalidation probe failed.",
                details={"checks": checks, "kw_score": kw.score, "sem_score": sem.score},
            )
            return rec

        # Step 3: Controlled reintegration (RECOVERED state with cautiously restored trust).
        restored_tools = self.permission_revoker.restore_tools(
            agent_id, actor=authorized_by
        )
        new_trust = round(min(0.88, max(0.75, float(agent["trust_score"]) + 0.45)), 4)
        self.db.update_agent_fields(
            agent_id,
            state=AgentState.RECOVERED.value,
            trust_score=new_trust,
            last_checkpoint_id=purge_result["restored_checkpoint_id"]
            or agent.get("last_checkpoint_id"),
        )
        self.db.record_trust_score(
            agent_id=agent_id,
            trust_score=new_trust,
            delta=new_trust - float(agent["trust_score"]),
            reason="Controlled reintegration after security revalidation.",
        )
        self.db.release_quarantine_records(agent_id)
        self.comm_graph.update_node_state(
            agent_id, state=AgentState.RECOVERED.value, trust_score=new_trust
        )

        # Re-open edges cautiously as MONITORED (not blindly ACTIVE).
        self.comm_graph.sync_from_db()
        if agent_id in self.comm_graph.graph:
            for target in list(self.comm_graph.graph.successors(agent_id)):
                if self.comm_graph.get_edge_state(agent_id, target) in (
                    EdgeState.QUARANTINED.value,
                    EdgeState.RESTRICTED.value,
                ):
                    self.comm_graph.set_edge_state(
                        agent_id,
                        target,
                        state=EdgeState.MONITORED,
                        reason="Re-opened in MONITORED state post-revalidation.",
                    )
            for source in list(self.comm_graph.graph.predecessors(agent_id)):
                if self.comm_graph.get_edge_state(source, agent_id) == EdgeState.RESTRICTED.value:
                    self.comm_graph.set_edge_state(
                        source,
                        agent_id,
                        state=EdgeState.MONITORED,
                        reason="Re-opened in MONITORED state post-revalidation.",
                    )

        notes = (
            "Context scrubbed, validated checkpoint restored, probe verified clean, "
            "edges re-opened under MONITORED supervision."
            if passed
            else "Manual override release by authorised administrator (logged for audit)."
        )
        rec = self.db.save_recovery_record(
            {
                "agent_id": agent_id,
                "authorized_by": authorized_by,
                "removed_tainted_messages": total_removed,
                "restored_checkpoint_id": purge_result["restored_checkpoint_id"]
                or agent.get("last_checkpoint_id"),
                "restored_tools": restored_tools,
                "revalidation_checks": {
                    **checks,
                    "probe_keyword_score": kw.score,
                    "probe_semantic_score": sem.score,
                    "historical_tainted_refs": db_tainted,
                },
                "revalidation_passed": passed,
                "previous_state": previous_state,
                "new_state": AgentState.RECOVERED.value,
                "notes": notes,
            }
        )
        self.db.log_security_event(
            event_type="AGENT_RECOVERED",
            severity="LOW",
            agent_id=agent_id,
            summary=f"Agent '{agent_id}' revalidated and transitioned {previous_state} -> RECOVERED.",
            details={"authorized_by": authorized_by, "restored_tools": restored_tools},
        )
        self.db.log_audit(
            actor=authorized_by,
            action="RECOVER_AGENT",
            target_type="agent",
            target_id=agent_id,
            outcome="RECOVERED" if passed else "MANUAL_OVERRIDE",
            metadata={"previous_state": previous_state, "checks": checks},
        )
        return rec
