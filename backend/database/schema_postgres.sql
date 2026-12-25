-- AGENTSHIELD PostgreSQL Schema
-- Mirrors the SQLite runtime store so deployments can switch via DATABASE_URL.

CREATE TABLE IF NOT EXISTS agents (
    agent_id VARCHAR(64) PRIMARY KEY,
    name VARCHAR(100) NOT NULL,
    role VARCHAR(100) NOT NULL,
    description TEXT DEFAULT '',
    state VARCHAR(32) NOT NULL DEFAULT 'NORMAL',
    trust_score DOUBLE PRECISION NOT NULL DEFAULT 1.0,
    allowed_tools JSONB NOT NULL DEFAULT '[]'::jsonb,
    revoked_tools JSONB NOT NULL DEFAULT '[]'::jsonb,
    allowed_receivers JSONB NOT NULL DEFAULT '[]'::jsonb,
    trusted_task_context TEXT NOT NULL DEFAULT '',
    is_sensitive_endpoint BOOLEAN NOT NULL DEFAULT FALSE,
    last_checkpoint_id VARCHAR(80),
    messages_sent INTEGER NOT NULL DEFAULT 0,
    messages_blocked INTEGER NOT NULL DEFAULT 0,
    registered_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS messages (
    message_id VARCHAR(80) PRIMARY KEY,
    correlation_id VARCHAR(80) NOT NULL,
    parent_message_id VARCHAR(80),
    sender VARCHAR(64) NOT NULL REFERENCES agents(agent_id),
    receiver VARCHAR(64) NOT NULL REFERENCES agents(agent_id),
    content TEXT NOT NULL,
    origin VARCHAR(40) NOT NULL,
    origin_detail TEXT DEFAULT '',
    tool_request JSONB,
    provenance_signature VARCHAR(128) NOT NULL,
    provenance_valid BOOLEAN NOT NULL DEFAULT TRUE,
    schema_valid BOOLEAN NOT NULL DEFAULT TRUE,
    delivery_status VARCHAR(32) NOT NULL,
    decision_action VARCHAR(32) NOT NULL,
    hold_reason TEXT,
    keyword_score DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    semantic_score DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    provenance_score DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    behaviour_score DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    permission_score DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    risk_score DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    critical_violation BOOLEAN NOT NULL DEFAULT FALSE,
    background_completed BOOLEAN NOT NULL DEFAULT FALSE,
    fast_latency_ms DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    bg_latency_ms DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    explanation JSONB NOT NULL DEFAULT '{}'::jsonb,
    is_tainted BOOLEAN NOT NULL DEFAULT FALSE,
    is_synthetic_attack BOOLEAN,
    attack_label VARCHAR(100),
    scenario_id VARCHAR(80),
    timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS communication_edges (
    edge_id VARCHAR(140) PRIMARY KEY,
    source_agent VARCHAR(64) NOT NULL REFERENCES agents(agent_id),
    target_agent VARCHAR(64) NOT NULL REFERENCES agents(agent_id),
    state VARCHAR(32) NOT NULL DEFAULT 'ACTIVE',
    message_count INTEGER NOT NULL DEFAULT 0,
    tainted_count INTEGER NOT NULL DEFAULT 0,
    max_risk DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    avg_risk DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    last_risk DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    last_message_id VARCHAR(80),
    last_origin VARCHAR(40),
    restriction_reason TEXT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS security_events (
    event_id VARCHAR(80) PRIMARY KEY,
    event_type VARCHAR(64) NOT NULL,
    severity VARCHAR(20) NOT NULL,
    agent_id VARCHAR(64),
    message_id VARCHAR(80),
    correlation_id VARCHAR(80),
    summary TEXT NOT NULL,
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS threat_alerts (
    alert_id VARCHAR(80) PRIMARY KEY,
    message_id VARCHAR(80),
    source_agent VARCHAR(64) NOT NULL,
    destination_agent VARCHAR(64),
    category VARCHAR(80) NOT NULL,
    severity VARCHAR(20) NOT NULL,
    keyword_score DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    semantic_score DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    provenance_score DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    behaviour_score DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    permission_score DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    risk_score DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    decision_action VARCHAR(32) NOT NULL,
    message_excerpt TEXT NOT NULL,
    explanation JSONB NOT NULL DEFAULT '{}'::jsonb,
    status VARCHAR(32) NOT NULL DEFAULT 'OPEN',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS agent_trust_scores (
    id BIGSERIAL PRIMARY KEY,
    agent_id VARCHAR(64) NOT NULL REFERENCES agents(agent_id),
    trust_score DOUBLE PRECISION NOT NULL,
    delta DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    reason TEXT NOT NULL,
    message_id VARCHAR(80),
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS quarantine_records (
    quarantine_id VARCHAR(80) PRIMARY KEY,
    agent_id VARCHAR(64) NOT NULL REFERENCES agents(agent_id),
    action_type VARCHAR(32) NOT NULL,
    reason TEXT NOT NULL,
    trigger_message_id VARCHAR(80),
    restricted_edges JSONB NOT NULL DEFAULT '[]'::jsonb,
    revoked_tools JSONB NOT NULL DEFAULT '[]'::jsonb,
    blast_radius_snapshot JSONB NOT NULL DEFAULT '{}'::jsonb,
    status VARCHAR(32) NOT NULL DEFAULT 'ACTIVE',
    quarantined_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    released_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS recovery_records (
    recovery_id VARCHAR(80) PRIMARY KEY,
    agent_id VARCHAR(64) NOT NULL REFERENCES agents(agent_id),
    authorized_by VARCHAR(80) NOT NULL,
    removed_tainted_messages INTEGER NOT NULL DEFAULT 0,
    restored_checkpoint_id VARCHAR(80),
    restored_tools JSONB NOT NULL DEFAULT '[]'::jsonb,
    revalidation_checks JSONB NOT NULL DEFAULT '{}'::jsonb,
    revalidation_passed BOOLEAN NOT NULL DEFAULT FALSE,
    previous_state VARCHAR(32) NOT NULL,
    new_state VARCHAR(32) NOT NULL,
    notes TEXT DEFAULT '',
    recovered_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS audit_logs (
    audit_id VARCHAR(80) PRIMARY KEY,
    actor VARCHAR(80) NOT NULL,
    action VARCHAR(80) NOT NULL,
    target_type VARCHAR(40) NOT NULL,
    target_id VARCHAR(120) NOT NULL,
    outcome VARCHAR(32) NOT NULL,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS simulation_runs (
    run_id VARCHAR(80) PRIMARY KEY,
    scenario VARCHAR(80) NOT NULL,
    topic TEXT,
    status VARCHAR(32) NOT NULL,
    source_agent VARCHAR(64),
    exposed_agents JSONB NOT NULL DEFAULT '[]'::jsonb,
    quarantined_agents JSONB NOT NULL DEFAULT '[]'::jsonb,
    preserved_agents JSONB NOT NULL DEFAULT '[]'::jsonb,
    trace_snapshot JSONB NOT NULL DEFAULT '{}'::jsonb,
    summary JSONB NOT NULL DEFAULT '{}'::jsonb,
    started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_messages_correlation ON messages(correlation_id);
CREATE INDEX IF NOT EXISTS idx_messages_timestamp ON messages(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_created ON threat_alerts(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_trust_agent ON agent_trust_scores(agent_id, recorded_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_logs(timestamp DESC);
