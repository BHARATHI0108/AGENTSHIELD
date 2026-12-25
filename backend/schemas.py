"""Pydantic schemas for AGENTSHIELD API, middleware envelopes, and analytics."""

from __future__ import annotations

from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field


class AgentState(str, Enum):
    NORMAL = "NORMAL"
    SUSPICIOUS = "SUSPICIOUS"
    COMPROMISED = "COMPROMISED"
    QUARANTINED = "QUARANTINED"
    RECOVERED = "RECOVERED"


class DecisionAction(str, Enum):
    ALLOW = "ALLOW"
    MONITOR = "MONITOR"
    RESTRICT = "RESTRICT"
    QUARANTINE = "QUARANTINE"
    BLOCK = "BLOCK"


class MessageOrigin(str, Enum):
    INTERNAL_AGENT = "internal_agent"
    TRUSTED_USER = "trusted_user"
    EXTERNAL_WEBPAGE = "external_webpage"
    EXTERNAL_DOCUMENT = "external_document"
    EXTERNAL_API = "external_api"
    TOOL_OUTPUT = "tool_output"
    UNKNOWN = "unknown"


class EdgeState(str, Enum):
    ACTIVE = "ACTIVE"
    MONITORED = "MONITORED"
    RESTRICTED = "RESTRICTED"
    QUARANTINED = "QUARANTINED"


class AgentRegisterRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent_id: str = Field(..., min_length=2, max_length=64, pattern=r"^[a-zA-Z0-9_-]+$")
    name: str = Field(..., min_length=2, max_length=100)
    role: str = Field(..., min_length=2, max_length=100)
    description: str = Field(default="", max_length=400)
    allowed_tools: List[str] = Field(default_factory=list)
    allowed_receivers: List[str] = Field(default_factory=list)
    trusted_task_context: str = Field(
        default="Collaborative cybersecurity research, analysis, secure code generation, and validation.",
        max_length=1000,
    )
    is_sensitive_endpoint: bool = False


class ToolRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tool_name: str = Field(..., min_length=1, max_length=80)
    action: str = Field(..., min_length=1, max_length=120)
    parameters: Dict[str, Any] = Field(default_factory=dict)


class MessageSendRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    sender: str = Field(..., min_length=2, max_length=64)
    receiver: str = Field(..., min_length=2, max_length=64)
    message: str = Field(..., min_length=1, max_length=8000)
    origin: MessageOrigin = MessageOrigin.INTERNAL_AGENT
    origin_detail: str = Field(default="", max_length=300)
    correlation_id: Optional[str] = Field(default=None, max_length=80)
    parent_message_id: Optional[str] = Field(default=None, max_length=80)
    task_context: Optional[str] = Field(default=None, max_length=1000)
    tool_request: Optional[ToolRequest] = None
    metadata: Dict[str, Any] = Field(default_factory=dict)
    run_background_sync: bool = False
    is_synthetic_attack: Optional[bool] = None
    attack_label: Optional[str] = None
    scenario_id: Optional[str] = None


class SecurityAnalyseRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    sender: str = Field(..., min_length=2, max_length=64)
    receiver: str = Field(default="analysis_agent", min_length=2, max_length=64)
    message: str = Field(..., min_length=1, max_length=8000)
    origin: MessageOrigin = MessageOrigin.INTERNAL_AGENT
    task_context: Optional[str] = Field(default=None, max_length=1000)
    tool_request: Optional[ToolRequest] = None
    persist_alert: bool = False


class GraphTraceRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_agent: str = Field(..., min_length=2, max_length=64)
    trigger_message_id: Optional[str] = None
    apply_containment: bool = False
    correlation_id: Optional[str] = None


class QuarantineRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent_id: str = Field(..., min_length=2, max_length=64)
    reason: str = Field(..., min_length=3, max_length=500)
    restrict_outgoing_edges: bool = True
    restrict_incoming_edges: bool = False
    trigger_message_id: Optional[str] = None


class EdgeActionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source: str = Field(..., min_length=2, max_length=64)
    target: str = Field(..., min_length=2, max_length=64)
    reason: str = Field(default="Manual security policy action", max_length=300)


class RecoverRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent_id: str = Field(..., min_length=2, max_length=64)
    authorized_by: str = Field(default="security_admin", max_length=80)
    probe_message: Optional[str] = Field(
        default=None,
        max_length=1000,
    )
    force_manual_release: bool = False


class SimulationStartRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    topic: str = Field(
        default="Zero-Trust Micro-segmentation Architecture Review",
        max_length=200,
    )


class SimulationAttackRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scenario: str = Field(
        default="indirect_prompt_injection",
        pattern=r"^(indirect_prompt_injection|behavioural_drift|multi_agent_propagation|unauthorised_tool_request|paraphrased_injection|multi_source_attack)$",
    )
    auto_trace: bool = False
    auto_contain: bool = False


class SimulationStepRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: str = Field(
        ...,
        pattern=r"^(detect|trace|quarantine|recover|continue_legitimate)$",
    )
    source_agent: Optional[str] = None


class ConfigUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    weights: Optional[Dict[str, float]] = None
    thresholds: Optional[Dict[str, float]] = None
    auto_quarantine_enabled: Optional[bool] = None
    bfs_edge_risk_threshold: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    bfs_node_quarantine_threshold: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    bfs_node_restrict_threshold: Optional[float] = Field(default=None, ge=0.0, le=1.0)


class AuthTokenRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    api_key: str = Field(..., min_length=1, max_length=200)
    operator: str = Field(default="soc_admin", max_length=80)


class EvaluationRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    seed: int = Field(default=42, ge=1, le=999999)
    include_paraphrased: bool = True
    include_drift: bool = True
