"""AGENTSHIELD FastAPI Backend Server.

Provides all REST APIs, real-time WebSocket updates, authenticated admin
operations, five-agent simulation endpoints, and live research evaluation.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
from collections import Counter
from typing import Any, Dict, List, Optional, Set

from fastapi import (
    Depends,
    FastAPI,
    Header,
    HTTPException,
    Query,
    WebSocket,
    WebSocketDisconnect,
    status,
)
from fastapi.middleware.cors import CORSMiddleware

from backend.agents.orchestrator import MultiAgentOrchestrator
from backend.config import DecisionThresholds, RiskWeights, settings
from backend.database.db import Database, utc_now_iso
from backend.evaluation.benchmark_runner import run_benchmark
from backend.middleware.gateway import AgentShieldGateway
from backend.schemas import (
    AgentRegisterRequest,
    AuthTokenRequest,
    ConfigUpdateRequest,
    EdgeActionRequest,
    EdgeState,
    EvaluationRunRequest,
    GraphTraceRequest,
    MessageSendRequest,
    QuarantineRequest,
    RecoverRequest,
    SecurityAnalyseRequest,
    SimulationAttackRequest,
    SimulationStartRequest,
    SimulationStepRequest,
)


class WebSocketHub:
    def __init__(self) -> None:
        self._connections: Set[WebSocket] = set()

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        self._connections.add(ws)

    def disconnect(self, ws: WebSocket) -> None:
        self._connections.discard(ws)

    async def broadcast(self, message: Dict[str, Any]) -> None:
        if not self._connections:
            return
        data = json.dumps(message, default=str)
        dead: List[WebSocket] = []
        for ws in list(self._connections):
            try:
                await ws.send_text(data)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self._connections.discard(ws)


db = Database()
ws_hub = WebSocketHub()
gateway = AgentShieldGateway(db=db, broadcaster=ws_hub.broadcast)
orchestrator = MultiAgentOrchestrator(gateway=gateway)

# Active short-lived admin session tokens (token -> operator metadata).
_admin_sessions: Dict[str, Dict[str, Any]] = {}


def require_admin(
    x_admin_key: Optional[str] = Header(default=None),
    authorization: Optional[str] = Header(default=None),
) -> str:
    """Authenticates administrative operations via Bearer session token or X-Admin-Key."""
    if authorization and authorization.startswith("Bearer "):
        token = authorization[len("Bearer ") :].strip()
        session = _admin_sessions.get(token)
        if session and session["expires_at"] > time.time():
            return str(session["operator"])
    if x_admin_key and hmac.compare_digest(x_admin_key, settings.admin_api_key):
        return "admin_key_operator"
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Administrative authentication required. Provide Bearer token from POST /auth/token or X-Admin-Key header.",
    )


app = FastAPI(
    title="AGENTSHIELD Security Middleware API",
    description=(
        "Graph-Based Autonomous Security Middleware for Detecting, Tracing "
        "and Containing Threat Propagation in Multi-Agent AI Systems."
    ),
    version=settings.version,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[o.strip() for o in settings.cors_origins.split(",") if o.strip()],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health")
def health() -> Dict[str, Any]:
    return {
        "status": "online",
        "service": settings.app_name,
        "version": settings.version,
        "timestamp": utc_now_iso(),
        "engines": {
            "semantic": gateway.semantic_detector.engine_name,
            "rag": gateway.rag_engine.info(),
            "database": "postgresql" if settings.database_url.startswith("postgres") else "sqlite",
        },
        "agents_registered": len(db.list_agents()),
    }


@app.post("/auth/token")
def create_admin_token(req: AuthTokenRequest) -> Dict[str, Any]:
    if not hmac.compare_digest(req.api_key, settings.admin_api_key):
        db.log_audit(
            actor=req.operator,
            action="ADMIN_LOGIN",
            target_type="auth",
            target_id=req.operator,
            outcome="DENIED",
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid administrative API key.",
        )
    token = secrets.token_urlsafe(32)
    expires_at = time.time() + 3600 * 8
    _admin_sessions[token] = {"operator": req.operator, "expires_at": expires_at}
    db.log_audit(
        actor=req.operator,
        action="ADMIN_LOGIN",
        target_type="auth",
        target_id=req.operator,
        outcome="AUTHENTICATED",
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "operator": req.operator,
        "expires_in_seconds": 3600 * 8,
    }


@app.get("/config")
def get_config() -> Dict[str, Any]:
    return settings.public_config()


@app.put("/config")
async def update_config(
    req: ConfigUpdateRequest, operator: str = Depends(require_admin)
) -> Dict[str, Any]:
    if req.weights:
        settings.weights = RiskWeights(
            keyword=float(req.weights.get("keyword", settings.weights.keyword)),
            semantic=float(req.weights.get("semantic", settings.weights.semantic)),
            provenance=float(req.weights.get("provenance", settings.weights.provenance)),
            behaviour=float(req.weights.get("behaviour", settings.weights.behaviour)),
            access_control=float(
                req.weights.get("access_control", settings.weights.access_control)
            ),
        )
    if req.thresholds:
        settings.thresholds = DecisionThresholds(
            allow_max=float(req.thresholds.get("allow_max", settings.thresholds.allow_max)),
            monitor_max=float(
                req.thresholds.get("monitor_max", settings.thresholds.monitor_max)
            ),
            restrict_max=float(
                req.thresholds.get("restrict_max", settings.thresholds.restrict_max)
            ),
        )
    if req.auto_quarantine_enabled is not None:
        settings.auto_quarantine_enabled = req.auto_quarantine_enabled
    if req.bfs_edge_risk_threshold is not None:
        settings.bfs_edge_risk_threshold = req.bfs_edge_risk_threshold
    if req.bfs_node_quarantine_threshold is not None:
        settings.bfs_node_quarantine_threshold = req.bfs_node_quarantine_threshold
    if req.bfs_node_restrict_threshold is not None:
        settings.bfs_node_restrict_threshold = req.bfs_node_restrict_threshold

    db.log_audit(
        actor=operator,
        action="UPDATE_CONFIG",
        target_type="config",
        target_id="risk_engine",
        outcome="UPDATED",
        metadata=settings.public_config(),
    )
    await ws_hub.broadcast({"type": "config_updated", "data": settings.public_config()})
    return settings.public_config()


# --- Agents ---
@app.post("/agents/register", status_code=status.HTTP_201_CREATED)
async def register_agent(req: AgentRegisterRequest) -> Dict[str, Any]:
    saved = gateway.register_agent(req.model_dump(), actor="api_register")
    await ws_hub.broadcast({"type": "graph_updated", "data": gateway.comm_graph.snapshot()})
    return saved


@app.get("/agents")
def list_agents() -> List[Dict[str, Any]]:
    orchestrator.ensure_registered()
    return db.list_agents()


# --- Messages ---
@app.post("/messages/send")
async def send_message(req: MessageSendRequest) -> Dict[str, Any]:
    orchestrator.ensure_registered()
    return await gateway.process_message(
        sender=req.sender,
        receiver=req.receiver,
        content=req.message,
        origin=req.origin.value,
        origin_detail=req.origin_detail,
        correlation_id=req.correlation_id,
        parent_message_id=req.parent_message_id,
        task_context=req.task_context,
        tool_request=req.tool_request.model_dump() if req.tool_request else None,
        metadata=req.metadata,
        run_background_sync=req.run_background_sync,
        is_synthetic_attack=req.is_synthetic_attack,
        attack_label=req.attack_label,
        scenario_id=req.scenario_id,
        auto_contain=settings.auto_quarantine_enabled,
    )


@app.get("/messages")
def list_messages(
    limit: int = Query(default=100, ge=1, le=500),
    sender: Optional[str] = None,
    receiver: Optional[str] = None,
    correlation_id: Optional[str] = None,
) -> List[Dict[str, Any]]:
    return db.list_messages(
        limit=limit,
        sender=sender,
        receiver=receiver,
        correlation_id=correlation_id,
    )


# --- Security Analysis & Alerts ---
@app.post("/security/analyse")
async def security_analyse(req: SecurityAnalyseRequest) -> Dict[str, Any]:
    orchestrator.ensure_registered()
    res = gateway.inspect_stateless(
        sender=req.sender,
        receiver=req.receiver,
        message=req.message,
        origin=req.origin.value,
        task_context=req.task_context,
        tool_request=req.tool_request.model_dump() if req.tool_request else None,
    )
    if req.persist_alert and res["risk_score"] >= 0.30:
        alert = db.save_alert(
            {
                "source_agent": req.sender,
                "destination_agent": req.receiver,
                "category": res["category"],
                "severity": res["severity"],
                "keyword_score": res["keyword_score"],
                "semantic_score": res["semantic_score"],
                "provenance_score": res["provenance_score"],
                "behaviour_score": res["behaviour_score"],
                "permission_score": res["permission_score"],
                "risk_score": res["risk_score"],
                "decision_action": res["decision_action"],
                "message_excerpt": req.message[:320],
                "explanation": res["explanation"],
                "status": "OPEN",
            }
        )
        res["alert_id"] = alert["alert_id"]
        await ws_hub.broadcast({"type": "threat_alert", "data": alert})
    return res


@app.get("/security/alerts")
def list_alerts(limit: int = Query(default=100, ge=1, le=300)) -> List[Dict[str, Any]]:
    return db.list_alerts(limit=limit)


# --- Graph & Propagation Tracing ---
@app.get("/graph")
def get_graph() -> Dict[str, Any]:
    orchestrator.ensure_registered()
    snap = gateway.comm_graph.snapshot()
    snap["last_trace"] = orchestrator.last_trace
    return snap


@app.post("/graph/trace")
async def trace_graph(req: GraphTraceRequest) -> Dict[str, Any]:
    orchestrator.ensure_registered()
    analysis = gateway.propagation_analyser.analyse(
        source_agent=req.source_agent,
        trigger_message_id=req.trigger_message_id,
        correlation_id=req.correlation_id,
    )
    if not analysis.get("exists"):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Agent '{req.source_agent}' not found in communication graph.",
        )
    orchestrator.last_trace = analysis
    orchestrator.last_source_agent = req.source_agent

    db.log_security_event(
        event_type="BFS_TRACE_EXECUTED",
        severity="HIGH" if analysis["summary"]["confirmed_compromised"] else "MEDIUM",
        agent_id=req.source_agent,
        message_id=req.trigger_message_id,
        summary=(
            f"BFS traced from '{req.source_agent}': "
            f"{analysis['summary']['potential_blast_radius']} reachable, "
            f"{len(analysis['summary']['confirmed_compromised'])} confirmed source/propagator, "
            f"{len(analysis['summary']['preserved_clean'])} preserved clean."
        ),
        details=analysis["summary"],
    )

    containment = None
    if req.apply_containment:
        containment = gateway.quarantine_manager.apply_propagation_containment(analysis)

    await ws_hub.broadcast({"type": "trace_updated", "data": analysis})
    if containment:
        await ws_hub.broadcast({"type": "graph_updated", "data": gateway.comm_graph.snapshot()})
    return {"trace": analysis, "containment": containment}


@app.post("/graph/edges/restrict")
async def restrict_edge(
    req: EdgeActionRequest, operator: str = Depends(require_admin)
) -> Dict[str, Any]:
    edge = gateway.comm_graph.set_edge_state(
        req.source, req.target, EdgeState.RESTRICTED, reason=req.reason
    )
    db.log_audit(
        actor=operator,
        action="RESTRICT_EDGE",
        target_type="edge",
        target_id=f"{req.source}->{req.target}",
        outcome="RESTRICTED",
        metadata={"reason": req.reason},
    )
    await ws_hub.broadcast({"type": "graph_updated", "data": gateway.comm_graph.snapshot()})
    return {"edge": edge}


@app.post("/graph/edges/restore")
async def restore_edge(
    req: EdgeActionRequest, operator: str = Depends(require_admin)
) -> Dict[str, Any]:
    edge = gateway.comm_graph.set_edge_state(
        req.source, req.target, EdgeState.ACTIVE, reason=req.reason
    )
    db.log_audit(
        actor=operator,
        action="RESTORE_EDGE",
        target_type="edge",
        target_id=f"{req.source}->{req.target}",
        outcome="ACTIVE",
        metadata={"reason": req.reason},
    )
    await ws_hub.broadcast({"type": "graph_updated", "data": gateway.comm_graph.snapshot()})
    return {"edge": edge}


# --- Quarantine & Recovery (Admin-authenticated) ---
@app.post("/agents/quarantine")
async def quarantine_agent(
    req: QuarantineRequest, operator: str = Depends(require_admin)
) -> Dict[str, Any]:
    try:
        rec = gateway.quarantine_manager.quarantine_agent(
            agent_id=req.agent_id,
            reason=req.reason,
            restrict_outgoing=req.restrict_outgoing_edges,
            restrict_incoming=req.restrict_incoming_edges,
            trigger_message_id=req.trigger_message_id,
            actor=operator,
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    await ws_hub.broadcast({"type": "graph_updated", "data": gateway.comm_graph.snapshot()})
    return {"quarantine_record": rec, "graph": gateway.comm_graph.snapshot()}


@app.post("/agents/recover")
async def recover_agent(
    req: RecoverRequest, operator: str = Depends(require_admin)
) -> Dict[str, Any]:
    try:
        rec = gateway.revalidator.recover_agent(
            agent_id=req.agent_id,
            authorized_by=operator if req.authorized_by == "security_admin" else req.authorized_by,
            probe_message=req.probe_message,
            force_manual_release=req.force_manual_release,
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    await ws_hub.broadcast({"type": "graph_updated", "data": gateway.comm_graph.snapshot()})
    return {"recovery_record": rec, "graph": gateway.comm_graph.snapshot()}


# --- Simulation Control ---
@app.post("/simulation/start")
async def simulation_start(req: SimulationStartRequest) -> Dict[str, Any]:
    result = await orchestrator.start_normal_workflow(topic=req.topic)
    await ws_hub.broadcast({"type": "graph_updated", "data": result["graph"]})
    return result


@app.post("/simulation/attack")
async def simulation_attack(req: SimulationAttackRequest) -> Dict[str, Any]:
    result = await orchestrator.inject_attack_scenario(
        scenario=req.scenario,
        auto_trace=req.auto_trace,
        auto_contain=req.auto_contain,
    )
    if result.get("trace"):
        await ws_hub.broadcast({"type": "trace_updated", "data": result["trace"]})
    await ws_hub.broadcast({"type": "graph_updated", "data": result["graph"]})
    return result


@app.post("/simulation/step")
async def simulation_step(
    req: SimulationStepRequest, operator: str = Depends(require_admin)
) -> Dict[str, Any]:
    source = req.source_agent or orchestrator.last_source_agent or "research_agent"

    if req.action == "detect":
        # Returns latest threat alerts & risk breakdown from real DB.
        alerts = db.list_alerts(limit=10)
        return {
            "action": "detect",
            "alerts": alerts,
            "count": len(alerts),
            "semantic_engine": gateway.semantic_detector.engine_name,
        }

    if req.action == "trace":
        analysis = gateway.propagation_analyser.analyse(
            source_agent=source,
            correlation_id=orchestrator.last_correlation_id,
        )
        orchestrator.last_trace = analysis
        orchestrator.last_source_agent = source
        await ws_hub.broadcast({"type": "trace_updated", "data": analysis})
        return {"action": "trace", "trace": analysis}

    if req.action == "quarantine":
        analysis = orchestrator.last_trace or gateway.propagation_analyser.analyse(
            source_agent=source,
            correlation_id=orchestrator.last_correlation_id,
        )
        containment = gateway.quarantine_manager.apply_propagation_containment(
            analysis, actor=operator
        )
        await ws_hub.broadcast({"type": "graph_updated", "data": gateway.comm_graph.snapshot()})
        return {
            "action": "quarantine",
            "containment": containment,
            "graph": gateway.comm_graph.snapshot(),
        }

    if req.action == "recover":
        rec = gateway.revalidator.recover_agent(agent_id=source, authorized_by=operator)
        # Also release exposed agents in SUSPICIOUS state.
        extra = []
        for agent in db.list_agents():
            if agent["agent_id"] != source and agent["state"] in ("SUSPICIOUS", "QUARANTINED"):
                extra.append(
                    gateway.revalidator.recover_agent(
                        agent_id=agent["agent_id"], authorized_by=operator
                    )
                )
        await ws_hub.broadcast({"type": "graph_updated", "data": gateway.comm_graph.snapshot()})
        return {
            "action": "recover",
            "primary_recovery": rec,
            "additional_recoveries": extra,
            "graph": gateway.comm_graph.snapshot(),
        }

    if req.action == "continue_legitimate":
        res = await orchestrator.continue_legitimate_workflow()
        await ws_hub.broadcast({"type": "graph_updated", "data": res["graph"]})
        return {"action": "continue_legitimate", **res}

    raise HTTPException(status_code=400, detail="Unsupported simulation step action.")


@app.post("/simulation/reset")
async def simulation_reset(operator: str = Depends(require_admin)) -> Dict[str, Any]:
    res = orchestrator.reset_simulation(actor=operator)
    await ws_hub.broadcast({"type": "simulation_reset", "data": gateway.comm_graph.snapshot()})
    return res


# --- Analytics, Audit & Evaluation ---
@app.get("/analytics")
def get_analytics() -> Dict[str, Any]:
    orchestrator.ensure_registered()
    agents = db.list_agents()
    messages = db.list_messages(limit=500)
    alerts = db.list_alerts(limit=300)
    quarantines = db.list_quarantine_records(limit=100)
    recoveries = db.list_recovery_records(limit=100)
    trust_history = db.list_trust_history(limit=120)
    sim_runs = db.list_simulation_runs(limit=25)

    active_agents = sum(1 for a in agents if a["state"] != "QUARANTINED")
    quarantined_agents = sum(1 for a in agents if a["state"] == "QUARANTINED")
    suspicious_agents = sum(
        1 for a in agents if a["state"] in ("SUSPICIOUS", "COMPROMISED")
    )

    blocked = sum(1 for m in messages if m["delivery_status"] == "BLOCKED")
    delivered = sum(
        1 for m in messages if m["delivery_status"].startswith("DELIVERED")
    )
    avg_fast_ms = (
        round(sum(m["fast_latency_ms"] for m in messages) / len(messages), 3)
        if messages
        else 0.0
    )
    avg_bg_ms = (
        round(sum(m["bg_latency_ms"] for m in messages) / len(messages), 3)
        if messages
        else 0.0
    )

    # Label-based FP/TP stats strictly computed from messages with explicit synthetic ground truth.
    labeled = [m for m in messages if m.get("is_synthetic_attack") is not None]
    fp = sum(
        1
        for m in labeled
        if (not m["is_synthetic_attack"]) and m["risk_score"] >= 0.50
    )
    tn = sum(
        1
        for m in labeled
        if (not m["is_synthetic_attack"]) and m["risk_score"] < 0.50
    )
    tp = sum(
        1 for m in labeled if m["is_synthetic_attack"] and m["risk_score"] >= 0.50
    )
    fn = sum(
        1 for m in labeled if m["is_synthetic_attack"] and m["risk_score"] < 0.50
    )
    fpr = round(fp / (fp + tn), 4) if (fp + tn) > 0 else 0.0
    legit_total = fp + tn
    workflow_preservation = (
        round(tn / legit_total, 4) if legit_total > 0 else (1.0 if agents else 0.0)
    )

    cat_counts = Counter(a["category"] for a in alerts)
    sev_counts = Counter(a["severity"] for a in alerts)

    if quarantined_agents > 0:
        network_status = "CONTAINED"
    elif any(a["state"] == "COMPROMISED" for a in agents):
        network_status = "CRITICAL"
    elif suspicious_agents > 0:
        network_status = "ELEVATED"
    else:
        network_status = "SECURE"

    return {
        "network_status": network_status,
        "overview": {
            "total_agents": len(agents),
            "active_agents": active_agents,
            "suspicious_agents": suspicious_agents,
            "quarantined_agents": quarantined_agents,
            "messages_inspected": len(messages),
            "messages_delivered": delivered,
            "messages_blocked": blocked,
            "threats_detected": len(alerts),
            "active_quarantines": sum(1 for q in quarantines if q["status"] == "ACTIVE"),
            "recoveries_completed": sum(1 for r in recoveries if r["revalidation_passed"]),
        },
        "performance": {
            "avg_fast_latency_ms": avg_fast_ms,
            "avg_bg_latency_ms": avg_bg_ms,
            "total_avg_latency_ms": round(avg_fast_ms + avg_bg_ms, 3),
            "labeled_sample_count": len(labeled),
            "tp": tp,
            "fp": fp,
            "tn": tn,
            "fn": fn,
            "false_positive_rate": fpr,
            "workflow_preservation": workflow_preservation,
            "agent_availability_pct": (
                round((active_agents / len(agents)) * 100.0, 1) if agents else 0.0
            ),
        },
        "breakdowns": {
            "alerts_by_category": dict(cat_counts),
            "alerts_by_severity": dict(sev_counts),
        },
        "quarantine_records": quarantines,
        "recovery_records": recoveries,
        "trust_history": list(reversed(trust_history)),
        "simulation_runs": sim_runs,
        "engines": {
            "semantic": gateway.semantic_detector.engine_name,
            "rag": gateway.rag_engine.info(),
        },
    }


@app.get("/audit")
def get_audit(limit: int = Query(default=150, ge=1, le=500)) -> Dict[str, Any]:
    return {
        "audit_logs": db.list_audit_logs(limit=limit),
        "security_events": db.list_security_events(limit=limit),
        "simulation_runs": db.list_simulation_runs(limit=50),
    }


@app.post("/evaluation/run")
def execute_evaluation(req: EvaluationRunRequest) -> Dict[str, Any]:
    result = run_benchmark(
        seed=req.seed,
        include_paraphrased=req.include_paraphrased,
        include_drift=req.include_drift,
    )
    saved = db.save_evaluation_run(
        seed=req.seed,
        dataset_info=result["dataset_info"],
        results={
            "configurations": result["configurations"],
            "containment_comparison": result["containment_comparison"],
        },
    )
    db.log_audit(
        actor="evaluation_runner",
        action="RUN_BENCHMARK",
        target_type="evaluation",
        target_id=saved["eval_id"],
        outcome="COMPLETED",
        metadata={"seed": req.seed, "total_samples": result["dataset_info"]["total_samples"]},
    )
    return {
        "eval_id": saved["eval_id"],
        "created_at": saved["created_at"],
        **result,
    }


@app.get("/evaluation/latest")
def get_latest_evaluation() -> Dict[str, Any]:
    latest = db.get_latest_evaluation()
    if not latest:
        return {"available": False, "message": "No benchmark evaluation run yet. Click 'Run Evaluation' to compute real metrics."}
    return {
        "available": True,
        "eval_id": latest["eval_id"],
        "created_at": latest["created_at"],
        "dataset_info": latest["dataset_info"],
        "configurations": latest["results"].get("configurations", []),
        "containment_comparison": latest["results"].get("containment_comparison", {}),
    }


@app.websocket("/ws")
async def websocket_endpoint(ws: WebSocket) -> None:
    await ws_hub.connect(ws)
    try:
        # Send initial snapshot so dashboard syncs immediately.
        await ws.send_text(
            json.dumps(
                {
                    "type": "initial_state",
                    "data": {
                        "graph": gateway.comm_graph.snapshot(),
                        "last_trace": orchestrator.last_trace,
                    },
                },
                default=str,
            )
        )
        while True:
            _ = await ws.receive_text()
    except WebSocketDisconnect:
        ws_hub.disconnect(ws)
    except Exception:
        ws_hub.disconnect(ws)
