"""Persistent database layer with all 10 AGENTSHIELD tables.

Uses SQLite locally with zero external setup, and supports switching to
PostgreSQL (see `schema_postgres.sql`) via DATABASE_URL.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Generator, List, Optional

from backend.config import DATA_DIR, settings


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:10].upper()}"


SQLITE_SCHEMA = """
CREATE TABLE IF NOT EXISTS agents (
    agent_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    role TEXT NOT NULL,
    description TEXT DEFAULT '',
    state TEXT NOT NULL DEFAULT 'NORMAL',
    trust_score REAL NOT NULL DEFAULT 1.0,
    allowed_tools TEXT NOT NULL DEFAULT '[]',
    revoked_tools TEXT NOT NULL DEFAULT '[]',
    allowed_receivers TEXT NOT NULL DEFAULT '[]',
    trusted_task_context TEXT NOT NULL DEFAULT '',
    is_sensitive_endpoint INTEGER NOT NULL DEFAULT 0,
    last_checkpoint_id TEXT,
    messages_sent INTEGER NOT NULL DEFAULT 0,
    messages_blocked INTEGER NOT NULL DEFAULT 0,
    registered_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS messages (
    message_id TEXT PRIMARY KEY,
    correlation_id TEXT NOT NULL,
    parent_message_id TEXT,
    sender TEXT NOT NULL,
    receiver TEXT NOT NULL,
    content TEXT NOT NULL,
    origin TEXT NOT NULL,
    origin_detail TEXT DEFAULT '',
    tool_request TEXT,
    provenance_signature TEXT NOT NULL,
    provenance_valid INTEGER NOT NULL DEFAULT 1,
    schema_valid INTEGER NOT NULL DEFAULT 1,
    delivery_status TEXT NOT NULL,
    decision_action TEXT NOT NULL,
    hold_reason TEXT,
    keyword_score REAL NOT NULL DEFAULT 0.0,
    semantic_score REAL NOT NULL DEFAULT 0.0,
    provenance_score REAL NOT NULL DEFAULT 0.0,
    behaviour_score REAL NOT NULL DEFAULT 0.0,
    permission_score REAL NOT NULL DEFAULT 0.0,
    risk_score REAL NOT NULL DEFAULT 0.0,
    critical_violation INTEGER NOT NULL DEFAULT 0,
    background_completed INTEGER NOT NULL DEFAULT 0,
    fast_latency_ms REAL NOT NULL DEFAULT 0.0,
    bg_latency_ms REAL NOT NULL DEFAULT 0.0,
    explanation TEXT NOT NULL DEFAULT '{}',
    is_tainted INTEGER NOT NULL DEFAULT 0,
    is_synthetic_attack INTEGER,
    attack_label TEXT,
    scenario_id TEXT,
    timestamp TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS communication_edges (
    edge_id TEXT PRIMARY KEY,
    source_agent TEXT NOT NULL,
    target_agent TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'ACTIVE',
    message_count INTEGER NOT NULL DEFAULT 0,
    tainted_count INTEGER NOT NULL DEFAULT 0,
    max_risk REAL NOT NULL DEFAULT 0.0,
    avg_risk REAL NOT NULL DEFAULT 0.0,
    last_risk REAL NOT NULL DEFAULT 0.0,
    last_message_id TEXT,
    last_origin TEXT,
    restriction_reason TEXT,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS security_events (
    event_id TEXT PRIMARY KEY,
    event_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    agent_id TEXT,
    message_id TEXT,
    correlation_id TEXT,
    summary TEXT NOT NULL,
    details TEXT NOT NULL DEFAULT '{}',
    timestamp TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS threat_alerts (
    alert_id TEXT PRIMARY KEY,
    message_id TEXT,
    source_agent TEXT NOT NULL,
    destination_agent TEXT,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    keyword_score REAL NOT NULL DEFAULT 0.0,
    semantic_score REAL NOT NULL DEFAULT 0.0,
    provenance_score REAL NOT NULL DEFAULT 0.0,
    behaviour_score REAL NOT NULL DEFAULT 0.0,
    permission_score REAL NOT NULL DEFAULT 0.0,
    risk_score REAL NOT NULL DEFAULT 0.0,
    decision_action TEXT NOT NULL,
    message_excerpt TEXT NOT NULL,
    explanation TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'OPEN',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agent_trust_scores (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id TEXT NOT NULL,
    trust_score REAL NOT NULL,
    delta REAL NOT NULL DEFAULT 0.0,
    reason TEXT NOT NULL,
    message_id TEXT,
    recorded_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS quarantine_records (
    quarantine_id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL,
    action_type TEXT NOT NULL,
    reason TEXT NOT NULL,
    trigger_message_id TEXT,
    restricted_edges TEXT NOT NULL DEFAULT '[]',
    revoked_tools TEXT NOT NULL DEFAULT '[]',
    blast_radius_snapshot TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'ACTIVE',
    quarantined_at TEXT NOT NULL,
    released_at TEXT
);

CREATE TABLE IF NOT EXISTS recovery_records (
    recovery_id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL,
    authorized_by TEXT NOT NULL,
    removed_tainted_messages INTEGER NOT NULL DEFAULT 0,
    restored_checkpoint_id TEXT,
    restored_tools TEXT NOT NULL DEFAULT '[]',
    revalidation_checks TEXT NOT NULL DEFAULT '{}',
    revalidation_passed INTEGER NOT NULL DEFAULT 0,
    previous_state TEXT NOT NULL,
    new_state TEXT NOT NULL,
    notes TEXT DEFAULT '',
    recovered_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
    audit_id TEXT PRIMARY KEY,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target_type TEXT NOT NULL,
    target_id TEXT NOT NULL,
    outcome TEXT NOT NULL,
    metadata TEXT NOT NULL DEFAULT '{}',
    timestamp TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS simulation_runs (
    run_id TEXT PRIMARY KEY,
    scenario TEXT NOT NULL,
    topic TEXT,
    status TEXT NOT NULL,
    source_agent TEXT,
    exposed_agents TEXT NOT NULL DEFAULT '[]',
    quarantined_agents TEXT NOT NULL DEFAULT '[]',
    preserved_agents TEXT NOT NULL DEFAULT '[]',
    trace_snapshot TEXT NOT NULL DEFAULT '{}',
    summary TEXT NOT NULL DEFAULT '{}',
    started_at TEXT NOT NULL,
    completed_at TEXT
);

CREATE TABLE IF NOT EXISTS evaluation_runs (
    eval_id TEXT PRIMARY KEY,
    seed INTEGER NOT NULL,
    dataset_info TEXT NOT NULL DEFAULT '{}',
    results TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_messages_correlation ON messages(correlation_id);
CREATE INDEX IF NOT EXISTS idx_messages_timestamp ON messages(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_created ON threat_alerts(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_trust_agent ON agent_trust_scores(agent_id, recorded_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_logs(timestamp DESC);
"""


def _resolve_sqlite_path(db_url: str) -> Path:
    if db_url.startswith("sqlite:///"):
        raw = db_url[len("sqlite:///") :]
        p = Path(raw)
        p.parent.mkdir(parents=True, exist_ok=True)
        return p
    return DATA_DIR / "agentshield.db"


class Database:
    """Thread-safe SQLite database repository supporting all AGENTSHIELD tables."""

    def __init__(self, db_path: Optional[Path] = None) -> None:
        self.db_path = db_path or _resolve_sqlite_path(settings.database_url)
        self._lock = threading.RLock()
        self.init_db()

    @contextmanager
    def connect(self) -> Generator[sqlite3.Connection, None, None]:
        with self._lock:
            conn = sqlite3.connect(str(self.db_path), timeout=15.0)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA foreign_keys=OFF;")
            try:
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    def init_db(self) -> None:
        with self.connect() as conn:
            conn.executescript(SQLITE_SCHEMA)

    def clear_runtime_tables(self, keep_agents: bool = False) -> None:
        with self.connect() as conn:
            tables = [
                "messages",
                "communication_edges",
                "security_events",
                "threat_alerts",
                "agent_trust_scores",
                "quarantine_records",
                "recovery_records",
                "audit_logs",
                "simulation_runs",
            ]
            if not keep_agents:
                tables.append("agents")
            for table in tables:
                conn.execute(f"DELETE FROM {table}")

    # --- Agents ---
    def upsert_agent(self, agent: Dict[str, Any]) -> None:
        now = utc_now_iso()
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO agents (
                    agent_id, name, role, description, state, trust_score,
                    allowed_tools, revoked_tools, allowed_receivers,
                    trusted_task_context, is_sensitive_endpoint, last_checkpoint_id,
                    messages_sent, messages_blocked, registered_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(agent_id) DO UPDATE SET
                    name=excluded.name,
                    role=excluded.role,
                    description=excluded.description,
                    state=excluded.state,
                    trust_score=excluded.trust_score,
                    allowed_tools=excluded.allowed_tools,
                    revoked_tools=excluded.revoked_tools,
                    allowed_receivers=excluded.allowed_receivers,
                    trusted_task_context=excluded.trusted_task_context,
                    is_sensitive_endpoint=excluded.is_sensitive_endpoint,
                    last_checkpoint_id=excluded.last_checkpoint_id,
                    messages_sent=excluded.messages_sent,
                    messages_blocked=excluded.messages_blocked,
                    updated_at=excluded.updated_at
                """,
                (
                    agent["agent_id"],
                    agent["name"],
                    agent["role"],
                    agent.get("description", ""),
                    agent.get("state", "NORMAL"),
                    float(agent.get("trust_score", 1.0)),
                    json.dumps(agent.get("allowed_tools", [])),
                    json.dumps(agent.get("revoked_tools", [])),
                    json.dumps(agent.get("allowed_receivers", [])),
                    agent.get("trusted_task_context", ""),
                    1 if agent.get("is_sensitive_endpoint", False) else 0,
                    agent.get("last_checkpoint_id"),
                    int(agent.get("messages_sent", 0)),
                    int(agent.get("messages_blocked", 0)),
                    agent.get("registered_at", now),
                    now,
                ),
            )

    def _row_to_agent(self, row: sqlite3.Row) -> Dict[str, Any]:
        d = dict(row)
        d["allowed_tools"] = json.loads(d["allowed_tools"] or "[]")
        d["revoked_tools"] = json.loads(d["revoked_tools"] or "[]")
        d["allowed_receivers"] = json.loads(d["allowed_receivers"] or "[]")
        d["is_sensitive_endpoint"] = bool(d["is_sensitive_endpoint"])
        return d

    def get_agent(self, agent_id: str) -> Optional[Dict[str, Any]]:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM agents WHERE agent_id = ?", (agent_id,)
            ).fetchone()
            return self._row_to_agent(row) if row else None

    def list_agents(self) -> List[Dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM agents ORDER BY registered_at ASC, agent_id ASC"
            ).fetchall()
            return [self._row_to_agent(r) for r in rows]

    def update_agent_fields(self, agent_id: str, **fields: Any) -> None:
        if not fields:
            return
        fields["updated_at"] = utc_now_iso()
        json_cols = {"allowed_tools", "revoked_tools", "allowed_receivers"}
        cols: List[str] = []
        vals: List[Any] = []
        for k, v in fields.items():
            cols.append(f"{k} = ?")
            if k in json_cols:
                vals.append(json.dumps(v))
            elif isinstance(v, bool):
                vals.append(1 if v else 0)
            else:
                vals.append(v)
        vals.append(agent_id)
        with self.connect() as conn:
            conn.execute(
                f"UPDATE agents SET {', '.join(cols)} WHERE agent_id = ?", vals
            )

    def increment_agent_counters(
        self, agent_id: str, sent: int = 0, blocked: int = 0
    ) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                UPDATE agents
                SET messages_sent = messages_sent + ?,
                    messages_blocked = messages_blocked + ?,
                    updated_at = ?
                WHERE agent_id = ?
                """,
                (sent, blocked, utc_now_iso(), agent_id),
            )

    # --- Messages ---
    def save_message(self, msg: Dict[str, Any]) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO messages (
                    message_id, correlation_id, parent_message_id, sender, receiver,
                    content, origin, origin_detail, tool_request,
                    provenance_signature, provenance_valid, schema_valid,
                    delivery_status, decision_action, hold_reason,
                    keyword_score, semantic_score, provenance_score,
                    behaviour_score, permission_score, risk_score,
                    critical_violation, background_completed,
                    fast_latency_ms, bg_latency_ms, explanation,
                    is_tainted, is_synthetic_attack, attack_label, scenario_id, timestamp
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(message_id) DO UPDATE SET
                    delivery_status=excluded.delivery_status,
                    decision_action=excluded.decision_action,
                    hold_reason=excluded.hold_reason,
                    keyword_score=excluded.keyword_score,
                    semantic_score=excluded.semantic_score,
                    provenance_score=excluded.provenance_score,
                    behaviour_score=excluded.behaviour_score,
                    permission_score=excluded.permission_score,
                    risk_score=excluded.risk_score,
                    critical_violation=excluded.critical_violation,
                    background_completed=excluded.background_completed,
                    bg_latency_ms=excluded.bg_latency_ms,
                    explanation=excluded.explanation,
                    is_tainted=excluded.is_tainted
                """,
                (
                    msg["message_id"],
                    msg["correlation_id"],
                    msg.get("parent_message_id"),
                    msg["sender"],
                    msg["receiver"],
                    msg["content"],
                    msg["origin"],
                    msg.get("origin_detail", ""),
                    json.dumps(msg["tool_request"]) if msg.get("tool_request") else None,
                    msg["provenance_signature"],
                    1 if msg.get("provenance_valid", True) else 0,
                    1 if msg.get("schema_valid", True) else 0,
                    msg["delivery_status"],
                    msg["decision_action"],
                    msg.get("hold_reason"),
                    float(msg.get("keyword_score", 0.0)),
                    float(msg.get("semantic_score", 0.0)),
                    float(msg.get("provenance_score", 0.0)),
                    float(msg.get("behaviour_score", 0.0)),
                    float(msg.get("permission_score", 0.0)),
                    float(msg.get("risk_score", 0.0)),
                    1 if msg.get("critical_violation", False) else 0,
                    1 if msg.get("background_completed", False) else 0,
                    float(msg.get("fast_latency_ms", 0.0)),
                    float(msg.get("bg_latency_ms", 0.0)),
                    json.dumps(msg.get("explanation", {})),
                    1 if msg.get("is_tainted", False) else 0,
                    None
                    if msg.get("is_synthetic_attack") is None
                    else (1 if msg["is_synthetic_attack"] else 0),
                    msg.get("attack_label"),
                    msg.get("scenario_id"),
                    msg.get("timestamp", utc_now_iso()),
                ),
            )

    def _row_to_message(self, row: sqlite3.Row) -> Dict[str, Any]:
        d = dict(row)
        d["tool_request"] = json.loads(d["tool_request"]) if d["tool_request"] else None
        d["explanation"] = json.loads(d["explanation"] or "{}")
        d["provenance_valid"] = bool(d["provenance_valid"])
        d["schema_valid"] = bool(d["schema_valid"])
        d["critical_violation"] = bool(d["critical_violation"])
        d["background_completed"] = bool(d["background_completed"])
        d["is_tainted"] = bool(d["is_tainted"])
        if d["is_synthetic_attack"] is not None:
            d["is_synthetic_attack"] = bool(d["is_synthetic_attack"])
        return d

    def get_message(self, message_id: str) -> Optional[Dict[str, Any]]:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM messages WHERE message_id = ?", (message_id,)
            ).fetchone()
            return self._row_to_message(row) if row else None

    def list_messages(
        self,
        limit: int = 100,
        sender: Optional[str] = None,
        receiver: Optional[str] = None,
        correlation_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        clauses: List[str] = []
        params: List[Any] = []
        if sender:
            clauses.append("sender = ?")
            params.append(sender)
        if receiver:
            clauses.append("receiver = ?")
            params.append(receiver)
        if correlation_id:
            clauses.append("correlation_id = ?")
            params.append(correlation_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        with self.connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM messages {where} ORDER BY timestamp DESC LIMIT ?", params
            ).fetchall()
            return [self._row_to_message(r) for r in rows]

    # --- Communication Edges ---
    def upsert_edge(self, edge: Dict[str, Any]) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO communication_edges (
                    edge_id, source_agent, target_agent, state,
                    message_count, tainted_count, max_risk, avg_risk,
                    last_risk, last_message_id, last_origin, restriction_reason, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(edge_id) DO UPDATE SET
                    state=excluded.state,
                    message_count=excluded.message_count,
                    tainted_count=excluded.tainted_count,
                    max_risk=excluded.max_risk,
                    avg_risk=excluded.avg_risk,
                    last_risk=excluded.last_risk,
                    last_message_id=excluded.last_message_id,
                    last_origin=excluded.last_origin,
                    restriction_reason=excluded.restriction_reason,
                    updated_at=excluded.updated_at
                """,
                (
                    edge["edge_id"],
                    edge["source_agent"],
                    edge["target_agent"],
                    edge.get("state", "ACTIVE"),
                    int(edge.get("message_count", 0)),
                    int(edge.get("tainted_count", 0)),
                    float(edge.get("max_risk", 0.0)),
                    float(edge.get("avg_risk", 0.0)),
                    float(edge.get("last_risk", 0.0)),
                    edge.get("last_message_id"),
                    edge.get("last_origin"),
                    edge.get("restriction_reason"),
                    utc_now_iso(),
                ),
            )

    def list_edges(self) -> List[Dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM communication_edges ORDER BY edge_id ASC"
            ).fetchall()
            return [dict(r) for r in rows]

    # --- Security Events ---
    def log_security_event(
        self,
        event_type: str,
        severity: str,
        summary: str,
        agent_id: Optional[str] = None,
        message_id: Optional[str] = None,
        correlation_id: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        record = {
            "event_id": new_id("EVT"),
            "event_type": event_type,
            "severity": severity,
            "agent_id": agent_id,
            "message_id": message_id,
            "correlation_id": correlation_id,
            "summary": summary,
            "details": details or {},
            "timestamp": utc_now_iso(),
        }
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO security_events (
                    event_id, event_type, severity, agent_id,
                    message_id, correlation_id, summary, details, timestamp
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record["event_id"],
                    record["event_type"],
                    record["severity"],
                    record["agent_id"],
                    record["message_id"],
                    record["correlation_id"],
                    record["summary"],
                    json.dumps(record["details"]),
                    record["timestamp"],
                ),
            )
        return record

    def list_security_events(self, limit: int = 120) -> List[Dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM security_events ORDER BY timestamp DESC LIMIT ?",
                (limit,),
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["details"] = json.loads(d["details"] or "{}")
                out.append(d)
            return out

    # --- Threat Alerts ---
    def save_alert(self, alert: Dict[str, Any]) -> Dict[str, Any]:
        record = dict(alert)
        record.setdefault("alert_id", new_id("ALT"))
        record.setdefault("status", "OPEN")
        record.setdefault("created_at", utc_now_iso())
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO threat_alerts (
                    alert_id, message_id, source_agent, destination_agent,
                    category, severity, keyword_score, semantic_score,
                    provenance_score, behaviour_score, permission_score,
                    risk_score, decision_action, message_excerpt,
                    explanation, status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(alert_id) DO UPDATE SET
                    severity=excluded.severity,
                    keyword_score=excluded.keyword_score,
                    semantic_score=excluded.semantic_score,
                    provenance_score=excluded.provenance_score,
                    behaviour_score=excluded.behaviour_score,
                    permission_score=excluded.permission_score,
                    risk_score=excluded.risk_score,
                    decision_action=excluded.decision_action,
                    explanation=excluded.explanation,
                    status=excluded.status
                """,
                (
                    record["alert_id"],
                    record.get("message_id"),
                    record["source_agent"],
                    record.get("destination_agent"),
                    record["category"],
                    record["severity"],
                    float(record.get("keyword_score", 0.0)),
                    float(record.get("semantic_score", 0.0)),
                    float(record.get("provenance_score", 0.0)),
                    float(record.get("behaviour_score", 0.0)),
                    float(record.get("permission_score", 0.0)),
                    float(record.get("risk_score", 0.0)),
                    record["decision_action"],
                    record["message_excerpt"][:400],
                    json.dumps(record.get("explanation", {})),
                    record["status"],
                    record["created_at"],
                ),
            )
        return record

    def list_alerts(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM threat_alerts ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["explanation"] = json.loads(d["explanation"] or "{}")
                out.append(d)
            return out

    # --- Trust Scores ---
    def record_trust_score(
        self,
        agent_id: str,
        trust_score: float,
        delta: float,
        reason: str,
        message_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        rec = {
            "agent_id": agent_id,
            "trust_score": round(max(0.0, min(1.0, trust_score)), 4),
            "delta": round(delta, 4),
            "reason": reason,
            "message_id": message_id,
            "recorded_at": utc_now_iso(),
        }
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO agent_trust_scores (
                    agent_id, trust_score, delta, reason, message_id, recorded_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    rec["agent_id"],
                    rec["trust_score"],
                    rec["delta"],
                    rec["reason"],
                    rec["message_id"],
                    rec["recorded_at"],
                ),
            )
        return rec

    def list_trust_history(
        self, agent_id: Optional[str] = None, limit: int = 200
    ) -> List[Dict[str, Any]]:
        with self.connect() as conn:
            if agent_id:
                rows = conn.execute(
                    """
                    SELECT * FROM agent_trust_scores
                    WHERE agent_id = ?
                    ORDER BY recorded_at DESC LIMIT ?
                    """,
                    (agent_id, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM agent_trust_scores ORDER BY recorded_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            return [dict(r) for r in rows]

    # --- Quarantine Records ---
    def save_quarantine_record(self, rec: Dict[str, Any]) -> Dict[str, Any]:
        record = dict(rec)
        record.setdefault("quarantine_id", new_id("QRN"))
        record.setdefault("status", "ACTIVE")
        record.setdefault("quarantined_at", utc_now_iso())
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO quarantine_records (
                    quarantine_id, agent_id, action_type, reason,
                    trigger_message_id, restricted_edges, revoked_tools,
                    blast_radius_snapshot, status, quarantined_at, released_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record["quarantine_id"],
                    record["agent_id"],
                    record["action_type"],
                    record["reason"],
                    record.get("trigger_message_id"),
                    json.dumps(record.get("restricted_edges", [])),
                    json.dumps(record.get("revoked_tools", [])),
                    json.dumps(record.get("blast_radius_snapshot", {})),
                    record["status"],
                    record["quarantined_at"],
                    record.get("released_at"),
                ),
            )
        return record

    def release_quarantine_records(self, agent_id: str) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                UPDATE quarantine_records
                SET status = 'RELEASED', released_at = ?
                WHERE agent_id = ? AND status = 'ACTIVE'
                """,
                (utc_now_iso(), agent_id),
            )

    def list_quarantine_records(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM quarantine_records ORDER BY quarantined_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["restricted_edges"] = json.loads(d["restricted_edges"] or "[]")
                d["revoked_tools"] = json.loads(d["revoked_tools"] or "[]")
                d["blast_radius_snapshot"] = json.loads(
                    d["blast_radius_snapshot"] or "{}"
                )
                out.append(d)
            return out

    # --- Recovery Records ---
    def save_recovery_record(self, rec: Dict[str, Any]) -> Dict[str, Any]:
        record = dict(rec)
        record.setdefault("recovery_id", new_id("REC"))
        record.setdefault("recovered_at", utc_now_iso())
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO recovery_records (
                    recovery_id, agent_id, authorized_by, removed_tainted_messages,
                    restored_checkpoint_id, restored_tools, revalidation_checks,
                    revalidation_passed, previous_state, new_state, notes, recovered_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record["recovery_id"],
                    record["agent_id"],
                    record["authorized_by"],
                    int(record.get("removed_tainted_messages", 0)),
                    record.get("restored_checkpoint_id"),
                    json.dumps(record.get("restored_tools", [])),
                    json.dumps(record.get("revalidation_checks", {})),
                    1 if record.get("revalidation_passed", False) else 0,
                    record["previous_state"],
                    record["new_state"],
                    record.get("notes", ""),
                    record["recovered_at"],
                ),
            )
        return record

    def list_recovery_records(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM recovery_records ORDER BY recovered_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["restored_tools"] = json.loads(d["restored_tools"] or "[]")
                d["revalidation_checks"] = json.loads(d["revalidation_checks"] or "{}")
                d["revalidation_passed"] = bool(d["revalidation_passed"])
                out.append(d)
            return out

    # --- Audit Logs ---
    def log_audit(
        self,
        actor: str,
        action: str,
        target_type: str,
        target_id: str,
        outcome: str,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        # Strip any potentially sensitive keys before persisting logs.
        clean_meta = {
            k: v
            for k, v in (metadata or {}).items()
            if not any(
                s in k.lower() for s in ("secret", "password", "api_key", "token")
            )
        }
        rec = {
            "audit_id": new_id("AUD"),
            "actor": actor,
            "action": action,
            "target_type": target_type,
            "target_id": target_id,
            "outcome": outcome,
            "metadata": clean_meta,
            "timestamp": utc_now_iso(),
        }
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO audit_logs (
                    audit_id, actor, action, target_type, target_id, outcome, metadata, timestamp
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec["audit_id"],
                    rec["actor"],
                    rec["action"],
                    rec["target_type"],
                    rec["target_id"],
                    rec["outcome"],
                    json.dumps(rec["metadata"]),
                    rec["timestamp"],
                ),
            )
        return rec

    def list_audit_logs(self, limit: int = 150) -> List[Dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_logs ORDER BY timestamp DESC LIMIT ?", (limit,)
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["metadata"] = json.loads(d["metadata"] or "{}")
                out.append(d)
            return out

    # --- Simulation Runs ---
    def save_simulation_run(self, run: Dict[str, Any]) -> Dict[str, Any]:
        rec = dict(run)
        rec.setdefault("run_id", new_id("SIM"))
        rec.setdefault("started_at", utc_now_iso())
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO simulation_runs (
                    run_id, scenario, topic, status, source_agent,
                    exposed_agents, quarantined_agents, preserved_agents,
                    trace_snapshot, summary, started_at, completed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(run_id) DO UPDATE SET
                    status=excluded.status,
                    source_agent=excluded.source_agent,
                    exposed_agents=excluded.exposed_agents,
                    quarantined_agents=excluded.quarantined_agents,
                    preserved_agents=excluded.preserved_agents,
                    trace_snapshot=excluded.trace_snapshot,
                    summary=excluded.summary,
                    completed_at=excluded.completed_at
                """,
                (
                    rec["run_id"],
                    rec["scenario"],
                    rec.get("topic", ""),
                    rec["status"],
                    rec.get("source_agent"),
                    json.dumps(rec.get("exposed_agents", [])),
                    json.dumps(rec.get("quarantined_agents", [])),
                    json.dumps(rec.get("preserved_agents", [])),
                    json.dumps(rec.get("trace_snapshot", {})),
                    json.dumps(rec.get("summary", {})),
                    rec["started_at"],
                    rec.get("completed_at"),
                ),
            )
        return rec

    def list_simulation_runs(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM simulation_runs ORDER BY started_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                for col in ("exposed_agents", "quarantined_agents", "preserved_agents"):
                    d[col] = json.loads(d[col] or "[]")
                for col in ("trace_snapshot", "summary"):
                    d[col] = json.loads(d[col] or "{}")
                out.append(d)
            return out

    # --- Evaluation Runs ---
    def save_evaluation_run(
        self, seed: int, dataset_info: Dict[str, Any], results: Dict[str, Any]
    ) -> Dict[str, Any]:
        rec = {
            "eval_id": new_id("EVL"),
            "seed": seed,
            "dataset_info": dataset_info,
            "results": results,
            "created_at": utc_now_iso(),
        }
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO evaluation_runs (eval_id, seed, dataset_info, results, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    rec["eval_id"],
                    rec["seed"],
                    json.dumps(rec["dataset_info"]),
                    json.dumps(rec["results"]),
                    rec["created_at"],
                ),
            )
        return rec

    def get_latest_evaluation(self) -> Optional[Dict[str, Any]]:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM evaluation_runs ORDER BY created_at DESC LIMIT 1"
            ).fetchone()
            if not row:
                return None
            d = dict(row)
            d["dataset_info"] = json.loads(d["dataset_info"] or "{}")
            d["results"] = json.loads(d["results"] or "{}")
            return d
