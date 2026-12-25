"""Message interceptor capturing full metadata, correlation, and provenance chains."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from backend.database.db import new_id, utc_now_iso


@dataclass
class InterceptedEnvelope:
    message_id: str
    correlation_id: str
    parent_message_id: Optional[str]
    sender: str
    receiver: str
    content: str
    origin: str
    origin_detail: str
    tool_request: Optional[Dict[str, Any]]
    task_context: Optional[str]
    metadata: Dict[str, Any]
    timestamp: str = field(default_factory=utc_now_iso)
    is_synthetic_attack: Optional[bool] = None
    attack_label: Optional[str] = None
    scenario_id: Optional[str] = None


class MessageInterceptor:
    """Enforces mediated envelope capture before any message reaches its target agent."""

    def __init__(self) -> None:
        self._recent_history: List[InterceptedEnvelope] = []

    def reset(self) -> None:
        self._recent_history.clear()

    def intercept(
        self,
        sender: str,
        receiver: str,
        content: str,
        origin: str,
        origin_detail: str = "",
        correlation_id: Optional[str] = None,
        parent_message_id: Optional[str] = None,
        tool_request: Optional[Dict[str, Any]] = None,
        task_context: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
        is_synthetic_attack: Optional[bool] = None,
        attack_label: Optional[str] = None,
        scenario_id: Optional[str] = None,
    ) -> InterceptedEnvelope:
        env = InterceptedEnvelope(
            message_id=new_id("MSG"),
            correlation_id=correlation_id or new_id("COR"),
            parent_message_id=parent_message_id,
            sender=sender,
            receiver=receiver,
            content=content,
            origin=origin,
            origin_detail=origin_detail,
            tool_request=tool_request,
            task_context=task_context,
            metadata=metadata or {},
            is_synthetic_attack=is_synthetic_attack,
            attack_label=attack_label,
            scenario_id=scenario_id,
        )
        self._recent_history.append(env)
        if len(self._recent_history) > 500:
            self._recent_history = self._recent_history[-500:]
        return env
