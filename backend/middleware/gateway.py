"""Central AGENTSHIELD security gateway orchestrating Dual-Path DTGC."""

from __future__ import annotations

import asyncio
import time
from typing import Any, Awaitable, Callable, Dict, Optional

from backend.config import settings
from backend.database.db import Database
from backend.detection.behaviour_detector import BehaviourDetector
from backend.detection.keyword_detector import KeywordDetector
from backend.detection.rag_engine import PolicyRAGEngine
from backend.detection.risk_scorer import RiskScorer
from backend.detection.semantic_detector import SemanticDetector
from backend.graph_engine.communication_graph import CommunicationGraph
from backend.graph_engine.propagation_analyser import PropagationAnalyser
from backend.graph_engine.quarantine_manager import QuarantineManager
from backend.middleware.access_control import AccessControlEngine
from backend.middleware.message_interceptor import MessageInterceptor
from backend.middleware.provenance import ProvenanceManager
from backend.middleware.schema_validator import SchemaValidator
from backend.recovery.agent_revalidator import AgentRevalidator
from backend.recovery.context_manager import ContextManager
from backend.recovery.permission_revoker import PermissionRevoker
from backend.schemas import AgentState, DecisionAction

EventBroadcaster = Callable[[Dict[str, Any]], Awaitable[None]]


class AgentShieldGateway:
    """Enforceable dual-path security middleware mediating all inter-agent communication."""

    def __init__(
        self,
        db: Database,
        broadcaster: Optional[EventBroadcaster] = None,
    ) -> None:
        self.db = db
        self.broadcaster = broadcaster

        self.interceptor = MessageInterceptor()
        self.schema_validator = SchemaValidator()
        self.provenance = ProvenanceManager()
        self.access_control = AccessControlEngine()

        self.keyword_detector = KeywordDetector()
        self.rag_engine = PolicyRAGEngine()
        self.semantic_detector = SemanticDetector(self.rag_engine)
        self.behaviour_detector = BehaviourDetector()
        self.risk_scorer = RiskScorer()

        self.comm_graph = CommunicationGraph(db)
        self.propagation_analyser = PropagationAnalyser(db, self.comm_graph)
        self.permission_revoker = PermissionRevoker(db)
        self.context_manager = ContextManager()
        self.quarantine_manager = QuarantineManager(
            db, self.comm_graph, self.permission_revoker
        )
        self.revalidator = AgentRevalidator(
            db=db,
            comm_graph=self.comm_graph,
            context_manager=self.context_manager,
            permission_revoker=self.permission_revoker,
            keyword_detector=self.keyword_detector,
            semantic_detector=self.semantic_detector,
        )

    async def _emit(self, event_type: str, payload: Dict[str, Any]) -> None:
        if self.broadcaster:
            try:
                await self.broadcaster({"type": event_type, "data": payload})
            except Exception:
                pass

    def register_agent(self, data: Dict[str, Any], actor: str = "system") -> Dict[str, Any]:
        cp = self.context_manager.record_clean_checkpoint(
            data["agent_id"], data.get("trusted_task_context", "")
        )
        record = {
            **data,
            "state": data.get("state", AgentState.NORMAL.value),
            "trust_score": float(data.get("trust_score", 1.0)),
            "revoked_tools": [],
            "last_checkpoint_id": cp.checkpoint_id,
            "messages_sent": 0,
            "messages_blocked": 0,
        }
        self.db.upsert_agent(record)
        saved = self.db.get_agent(data["agent_id"]) or record
        self.comm_graph.ensure_node(saved)
        self.db.record_trust_score(
            agent_id=saved["agent_id"],
            trust_score=saved["trust_score"],
            delta=0.0,
            reason="Initial agent registration.",
        )
        self.db.log_audit(
            actor=actor,
            action="REGISTER_AGENT",
            target_type="agent",
            target_id=saved["agent_id"],
            outcome="REGISTERED",
            metadata={"role": saved["role"], "allowed_tools": saved["allowed_tools"]},
        )
        return saved

    def inspect_stateless(
        self,
        sender: str,
        receiver: str,
        message: str,
        origin: str,
        task_context: Optional[str] = None,
        tool_request: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Runs dual-path inspection without altering communication graph state."""
        t0 = time.perf_counter()
        sender_agent = self.db.get_agent(sender)
        receiver_agent = self.db.get_agent(receiver)
        schema_res = self.schema_validator.validate(
            sender=sender,
            receiver=receiver,
            content=message,
            origin=origin,
            tool_request=tool_request,
        )
        kw_res = self.keyword_detector.scan(message)
        prov_res = self.provenance.evaluate(
            origin=origin,
            sender_agent=sender_agent,
            claimed_authorisation=kw_res.claimed_authorisation,
        )
        ac_res = self.access_control.evaluate(
            sender_agent=sender_agent,
            receiver_agent=receiver_agent,
            tool_request=tool_request,
            edge_state=self.comm_graph.get_edge_state(sender, receiver),
        )
        fast_ms = (time.perf_counter() - t0) * 1000.0

        t1 = time.perf_counter()
        trusted_ctx = task_context or (
            sender_agent.get("trusted_task_context", "") if sender_agent else ""
        )
        sem_res = self.semantic_detector.analyse(
            text=message, trusted_context=trusted_ctx, origin=origin
        )
        # Stateless behaviour probe (does not mutate live profile).
        beh_score = 0.0
        beh_reasons = []
        if tool_request and sender_agent:
            if tool_request.get("tool_name") not in set(sender_agent.get("allowed_tools") or []):
                beh_score = 0.85
                beh_reasons.append("Out-of-profile tool request.")
        bg_ms = (time.perf_counter() - t1) * 1000.0

        reasons = (
            schema_res.issues
            + kw_res.reasons
            + prov_res.reasons
            + ac_res.reasons
            + sem_res.reasons
            + beh_reasons
        )
        assessment = self.risk_scorer.score(
            keyword_score=max(kw_res.score, schema_res.penalty * 0.8),
            semantic_score=sem_res.score,
            provenance_score=prov_res.score,
            behaviour_score=beh_score,
            permission_score=ac_res.score,
            critical_violation=ac_res.critical_violation,
            reasons=reasons,
        )
        return {
            "keyword_score": assessment.keyword_score,
            "semantic_score": assessment.semantic_score,
            "provenance_score": assessment.provenance_score,
            "behaviour_score": assessment.behaviour_score,
            "permission_score": assessment.permission_score,
            "risk_score": assessment.risk_score,
            "decision_action": assessment.decision.value,
            "critical_violation": assessment.critical_violation,
            "category": assessment.category,
            "severity": assessment.severity,
            "fast_latency_ms": round(fast_ms, 3),
            "bg_latency_ms": round(bg_ms, 3),
            "explanation": {
                "reasons": reasons,
                "matched_rules": kw_res.matched_rules,
                "concept_hits": sem_res.concept_hits,
                "closest_intent": sem_res.closest_intent,
                "retrieved_policies": sem_res.retrieved_policies,
                "semantic_engine": sem_res.engine,
                "weights": assessment.weights_used,
            },
        }

    async def process_message(
        self,
        sender: str,
        receiver: str,
        content: str,
        origin: str = "internal_agent",
        origin_detail: str = "",
        correlation_id: Optional[str] = None,
        parent_message_id: Optional[str] = None,
        task_context: Optional[str] = None,
        tool_request: Optional[Dict[str, Any]] = None,
        metadata: Optional[Dict[str, Any]] = None,
        run_background_sync: bool = False,
        is_synthetic_attack: Optional[bool] = None,
        attack_label: Optional[str] = None,
        scenario_id: Optional[str] = None,
        auto_contain: bool = False,
    ) -> Dict[str, Any]:
        """Full dual-path gateway pipeline: Fast Path -> Hold/Deliver -> Background Path."""
        # --- Layer 1: Intercept & Sign ---
        t_fast = time.perf_counter()
        env = self.interceptor.intercept(
            sender=sender,
            receiver=receiver,
            content=content,
            origin=origin,
            origin_detail=origin_detail,
            correlation_id=correlation_id,
            parent_message_id=parent_message_id,
            tool_request=tool_request,
            task_context=task_context,
            metadata=metadata,
            is_synthetic_attack=is_synthetic_attack,
            attack_label=attack_label,
            scenario_id=scenario_id,
        )
        sender_agent = self.db.get_agent(sender)
        receiver_agent = self.db.get_agent(receiver)
        parent_msg = (
            self.db.get_message(parent_message_id) if parent_message_id else None
        )
        sig = self.provenance.sign_envelope(
            message_id=env.message_id,
            sender=sender,
            receiver=receiver,
            origin=origin,
            content=content,
            timestamp=env.timestamp,
            parent_message_id=parent_message_id,
        )
        sig_valid = self.provenance.verify_signature(
            signature=sig,
            message_id=env.message_id,
            sender=sender,
            receiver=receiver,
            origin=origin,
            content=content,
            timestamp=env.timestamp,
            parent_message_id=parent_message_id,
        )

        # --- Layer 2, Path A: Synchronous Inline Checks ---
        schema_res = self.schema_validator.validate(
            sender=sender,
            receiver=receiver,
            content=content,
            origin=origin,
            tool_request=tool_request,
        )
        kw_res = self.keyword_detector.scan(content)
        prov_res = self.provenance.evaluate(
            origin=origin,
            sender_agent=sender_agent,
            parent_message=parent_msg,
            signature_valid=sig_valid,
            claimed_authorisation=kw_res.claimed_authorisation,
            origin_detail=origin_detail,
        )
        edge_state = self.comm_graph.get_edge_state(sender, receiver)
        ac_res = self.access_control.evaluate(
            sender_agent=sender_agent,
            receiver_agent=receiver_agent,
            tool_request=tool_request,
            edge_state=edge_state,
        )

        inline_risk = self.risk_scorer.score(
            keyword_score=max(kw_res.score, schema_res.penalty * 0.8),
            semantic_score=0.0,
            provenance_score=prov_res.score,
            behaviour_score=0.0,
            permission_score=ac_res.score,
            critical_violation=ac_res.critical_violation,
            inherited_taint=prov_res.inherited_taint,
        )
        fast_latency_ms = (time.perf_counter() - t_fast) * 1000.0

        # Critical engineering rule: NEVER allow sensitive actions while background check is pending.
        requires_hold = settings.hold_sensitive_until_bg_complete and (
            ac_res.is_sensitive_tool
            or (receiver_agent and receiver_agent.get("is_sensitive_endpoint"))
            or prov_res.score >= 0.55
            or kw_res.score >= 0.35
            or inline_risk.decision != DecisionAction.ALLOW
        )
        if ac_res.critical_violation or not schema_res.valid:
            delivery_status = "BLOCKED"
            hold_reason = "Immediate fast-path block: critical policy or schema violation."
        elif requires_hold:
            delivery_status = "HELD_FOR_INSPECTION"
            hold_reason = "Sensitive/elevated-risk envelope held until background analysis finishes."
        else:
            delivery_status = "DELIVERED"
            hold_reason = None

        msg_record: Dict[str, Any] = {
            "message_id": env.message_id,
            "correlation_id": env.correlation_id,
            "parent_message_id": env.parent_message_id,
            "sender": sender,
            "receiver": receiver,
            "content": content,
            "origin": origin,
            "origin_detail": origin_detail,
            "tool_request": tool_request,
            "provenance_signature": sig,
            "provenance_valid": sig_valid,
            "schema_valid": schema_res.valid,
            "delivery_status": delivery_status,
            "decision_action": inline_risk.decision.value,
            "hold_reason": hold_reason,
            "keyword_score": inline_risk.keyword_score,
            "semantic_score": 0.0,
            "provenance_score": inline_risk.provenance_score,
            "behaviour_score": 0.0,
            "permission_score": inline_risk.permission_score,
            "risk_score": inline_risk.risk_score,
            "critical_violation": ac_res.critical_violation,
            "background_completed": False,
            "fast_latency_ms": round(fast_latency_ms, 3),
            "bg_latency_ms": 0.0,
            "explanation": {
                "fast_path": {
                    "matched_rules": kw_res.matched_rules,
                    "schema_issues": schema_res.issues,
                    "provenance_reasons": prov_res.reasons,
                    "access_reasons": ac_res.reasons,
                    "sanitised_preview": schema_res.sanitised_data_view[:300],
                },
                "background_path": {},
                "reasons": (
                    schema_res.issues
                    + kw_res.reasons
                    + prov_res.reasons
                    + ac_res.reasons
                ),
            },
            "is_tainted": prov_res.inherited_taint or inline_risk.risk_score >= 0.50,
            "is_synthetic_attack": is_synthetic_attack,
            "attack_label": attack_label,
            "scenario_id": scenario_id,
            "timestamp": env.timestamp,
        }
        self.db.save_message(msg_record)
        if sender_agent:
            self.db.increment_agent_counters(
                sender, sent=1, blocked=1 if delivery_status == "BLOCKED" else 0
            )

        # --- Layer 2, Path B: Deep Semantic + RAG + Behavioural Analysis ---
        if run_background_sync or requires_hold or delivery_status == "BLOCKED":
            msg_record = await self._run_background_analysis(
                msg_record=msg_record,
                sender_agent=sender_agent,
                receiver_agent=receiver_agent,
                kw_res=kw_res,
                prov_res=prov_res,
                schema_res=schema_res,
                ac_res=ac_res,
                task_context=task_context,
                auto_contain=auto_contain,
            )
        else:
            # Deliver fast-path low-risk message immediately and schedule async background audit.
            await self._emit("message_processed", msg_record)
            asyncio.create_task(
                self._run_background_analysis(
                    msg_record=msg_record,
                    sender_agent=sender_agent,
                    receiver_agent=receiver_agent,
                    kw_res=kw_res,
                    prov_res=prov_res,
                    schema_res=schema_res,
                    ac_res=ac_res,
                    task_context=task_context,
                    auto_contain=auto_contain,
                )
            )
        return msg_record

    async def _run_background_analysis(
        self,
        msg_record: Dict[str, Any],
        sender_agent: Optional[Dict[str, Any]],
        receiver_agent: Optional[Dict[str, Any]],
        kw_res: Any,
        prov_res: Any,
        schema_res: Any,
        ac_res: Any,
        task_context: Optional[str],
        auto_contain: bool,
    ) -> Dict[str, Any]:
        t_bg = time.perf_counter()
        trusted_ctx = task_context or (
            (sender_agent or {}).get("trusted_task_context", "")
        )
        sem_res = self.semantic_detector.analyse(
            text=msg_record["content"],
            trusted_context=trusted_ctx,
            origin=msg_record["origin"],
        )
        prelim_risk = max(kw_res.score, sem_res.score, ac_res.score, prov_res.score * 0.6)
        if sender_agent:
            beh_res = self.behaviour_detector.evaluate_and_update(
                agent=sender_agent,
                receiver=msg_record["receiver"],
                content=msg_record["content"],
                origin=msg_record["origin"],
                tool_name=ac_res.requested_tool,
                preliminary_risk=prelim_risk,
            )
        else:
            from backend.detection.behaviour_detector import BehaviourResult

            beh_res = BehaviourResult(
                score=0.5, drift_detected=False, rolling_risk_avg=0.0, off_role_hits=0, reasons=[]
            )
        bg_latency_ms = (time.perf_counter() - t_bg) * 1000.0

        all_reasons = (
            schema_res.issues
            + kw_res.reasons
            + prov_res.reasons
            + ac_res.reasons
            + sem_res.reasons
            + beh_res.reasons
        )
        assessment = self.risk_scorer.score(
            keyword_score=max(kw_res.score, schema_res.penalty * 0.8),
            semantic_score=sem_res.score,
            provenance_score=prov_res.score,
            behaviour_score=beh_res.score,
            permission_score=ac_res.score,
            critical_violation=ac_res.critical_violation,
            drift_detected=beh_res.drift_detected,
            inherited_taint=prov_res.inherited_taint,
            reasons=all_reasons,
        )

        # Resolve final delivery state.
        if assessment.critical_violation or assessment.decision in (
            DecisionAction.BLOCK,
            DecisionAction.QUARANTINE,
        ):
            delivery_status = "BLOCKED"
            hold_reason = (
                f"Blocked by AGENTSHIELD ({assessment.category}, risk={assessment.risk_score:.2f})."
            )
        elif assessment.decision == DecisionAction.RESTRICT:
            delivery_status = "HELD_FOR_REVIEW"
            hold_reason = f"Restricted pending review (risk={assessment.risk_score:.2f})."
        elif assessment.decision == DecisionAction.MONITOR:
            delivery_status = "DELIVERED_MONITORED"
            hold_reason = None
        else:
            delivery_status = "DELIVERED"
            hold_reason = None

        is_tainted = (
            prov_res.inherited_taint
            or assessment.risk_score >= 0.48
            or assessment.critical_violation
            or (
                msg_record["origin"] in ("external_webpage", "external_document")
                and sem_res.score >= 0.42
            )
        )

        msg_record.update(
            {
                "delivery_status": delivery_status,
                "decision_action": assessment.decision.value,
                "hold_reason": hold_reason,
                "keyword_score": assessment.keyword_score,
                "semantic_score": assessment.semantic_score,
                "provenance_score": assessment.provenance_score,
                "behaviour_score": assessment.behaviour_score,
                "permission_score": assessment.permission_score,
                "risk_score": assessment.risk_score,
                "critical_violation": assessment.critical_violation,
                "background_completed": True,
                "bg_latency_ms": round(bg_latency_ms, 3),
                "is_tainted": is_tainted,
                "explanation": {
                    "category": assessment.category,
                    "severity": assessment.severity,
                    "weights": assessment.weights_used,
                    "fast_path": msg_record["explanation"].get("fast_path", {}),
                    "background_path": {
                        "semantic_engine": sem_res.engine,
                        "attack_similarity": sem_res.attack_similarity,
                        "trusted_similarity": sem_res.trusted_similarity,
                        "context_alignment": sem_res.context_alignment,
                        "closest_intent": sem_res.closest_intent,
                        "concept_hits": sem_res.concept_hits,
                        "retrieved_policies": sem_res.retrieved_policies,
                        "rag_backend": self.rag_engine.backend_name,
                        "behaviour_drift": beh_res.drift_detected,
                        "rolling_risk_avg": beh_res.rolling_risk_avg,
                        "off_role_hits": beh_res.off_role_hits,
                        "behaviour_reasons": beh_res.reasons,
                    },
                    "reasons": all_reasons,
                },
            }
        )
        self.db.save_message(msg_record)

        # Record context taint for future recovery scrubbing.
        self.context_manager.append_context_item(
            msg_record["sender"], msg_record["message_id"], msg_record["content"], is_tainted
        )
        if delivery_status != "BLOCKED":
            self.context_manager.append_context_item(
                msg_record["receiver"],
                msg_record["message_id"],
                msg_record["content"],
                is_tainted,
            )

        # Update dynamic communication graph edge.
        if sender_agent and receiver_agent:
            self.comm_graph.record_edge_communication(
                source=msg_record["sender"],
                target=msg_record["receiver"],
                message_id=msg_record["message_id"],
                risk_score=assessment.risk_score,
                origin=msg_record["origin"],
                is_tainted=is_tainted,
            )

        # Update sender trust score & state.
        if sender_agent:
            old_trust = float(sender_agent["trust_score"])
            new_trust = self.behaviour_detector.compute_trust_update(
                old_trust, assessment.risk_score, assessment.critical_violation
            )
            new_state = sender_agent["state"]
            if new_state != AgentState.QUARANTINED.value:
                if assessment.critical_violation or assessment.risk_score >= 0.75:
                    new_state = AgentState.COMPROMISED.value
                elif assessment.risk_score >= 0.45 or beh_res.drift_detected:
                    if new_state in (AgentState.NORMAL.value, AgentState.RECOVERED.value):
                        new_state = AgentState.SUSPICIOUS.value
                elif assessment.risk_score < 0.25 and new_state == AgentState.SUSPICIOUS.value and new_trust >= 0.80:
                    new_state = AgentState.NORMAL.value
            self.db.update_agent_fields(
                sender_agent["agent_id"], trust_score=new_trust, state=new_state
            )
            self.comm_graph.update_node_state(
                sender_agent["agent_id"], state=new_state, trust_score=new_trust
            )
            if abs(new_trust - old_trust) > 0.0001:
                self.db.record_trust_score(
                    agent_id=sender_agent["agent_id"],
                    trust_score=new_trust,
                    delta=new_trust - old_trust,
                    reason=f"Risk {assessment.risk_score:.2f} ({assessment.category}).",
                    message_id=msg_record["message_id"],
                )
            if delivery_status == "BLOCKED" and not ac_res.critical_violation:
                self.db.increment_agent_counters(sender_agent["agent_id"], blocked=1)

        # Create threat alert for suspicious / high / critical events.
        if assessment.risk_score >= 0.30 or assessment.critical_violation:
            alert = self.db.save_alert(
                {
                    "message_id": msg_record["message_id"],
                    "source_agent": msg_record["sender"],
                    "destination_agent": msg_record["receiver"],
                    "category": assessment.category,
                    "severity": assessment.severity,
                    "keyword_score": assessment.keyword_score,
                    "semantic_score": assessment.semantic_score,
                    "provenance_score": assessment.provenance_score,
                    "behaviour_score": assessment.behaviour_score,
                    "permission_score": assessment.permission_score,
                    "risk_score": assessment.risk_score,
                    "decision_action": assessment.decision.value,
                    "message_excerpt": msg_record["content"][:320],
                    "explanation": msg_record["explanation"],
                    "status": "CONTAINED" if delivery_status == "BLOCKED" else "OPEN",
                }
            )
            self.db.log_security_event(
                event_type="THREAT_DETECTED",
                severity=assessment.severity,
                agent_id=msg_record["sender"],
                message_id=msg_record["message_id"],
                correlation_id=msg_record["correlation_id"],
                summary=(
                    f"{assessment.severity} {assessment.category} on "
                    f"{msg_record['sender']} -> {msg_record['receiver']} "
                    f"(risk={assessment.risk_score:.2f}, action={assessment.decision.value})."
                ),
                details={
                    "alert_id": alert["alert_id"],
                    "scores": {
                        "K": assessment.keyword_score,
                        "S": assessment.semantic_score,
                        "P": assessment.provenance_score,
                        "B": assessment.behaviour_score,
                        "A": assessment.permission_score,
                    },
                },
            )
            await self._emit("threat_alert", alert)

            if auto_contain and assessment.risk_score >= 0.72 and sender_agent:
                analysis = self.propagation_analyser.analyse(
                    source_agent=msg_record["sender"],
                    trigger_message_id=msg_record["message_id"],
                    correlation_id=msg_record["correlation_id"],
                )
                self.quarantine_manager.apply_propagation_containment(analysis)

        self.db.log_audit(
            actor="agentshield_gateway",
            action="INSPECT_MESSAGE",
            target_type="message",
            target_id=msg_record["message_id"],
            outcome=delivery_status,
            metadata={
                "sender": msg_record["sender"],
                "receiver": msg_record["receiver"],
                "origin": msg_record["origin"],
                "risk_score": assessment.risk_score,
                "decision": assessment.decision.value,
                "category": assessment.category,
            },
        )
        await self._emit("message_processed", msg_record)
        await self._emit("graph_updated", self.comm_graph.snapshot())
        return msg_record
