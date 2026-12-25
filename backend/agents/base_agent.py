"""Base agent enforcing gateway-only communication (no direct peer bypass)."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from backend.middleware.gateway import AgentShieldGateway


class DirectBypassError(PermissionError):
    """Raised if an agent attempts to communicate outside the AGENTSHIELD gateway."""


class BaseAgent:
    """All five multi-agent nodes inherit from BaseAgent and send solely via the gateway."""

    def __init__(
        self,
        agent_id: str,
        name: str,
        role: str,
        description: str,
        allowed_tools: List[str],
        allowed_receivers: List[str],
        trusted_task_context: str,
        gateway: AgentShieldGateway,
        is_sensitive_endpoint: bool = False,
    ) -> None:
        self.agent_id = agent_id
        self.name = name
        self.role = role
        self.description = description
        self.allowed_tools = allowed_tools
        self.allowed_receivers = allowed_receivers
        self.trusted_task_context = trusted_task_context
        self.is_sensitive_endpoint = is_sensitive_endpoint
        self._gateway = gateway

    def register(self) -> Dict[str, Any]:
        return self._gateway.register_agent(
            {
                "agent_id": self.agent_id,
                "name": self.name,
                "role": self.role,
                "description": self.description,
                "allowed_tools": self.allowed_tools,
                "allowed_receivers": self.allowed_receivers,
                "trusted_task_context": self.trusted_task_context,
                "is_sensitive_endpoint": self.is_sensitive_endpoint,
            }
        )

    def send_direct(self, *_args: Any, **_kwargs: Any) -> None:
        raise DirectBypassError(
            "Direct agent-to-agent communication is forbidden. "
            "All envelopes must pass through AGENTSHIELD Gateway."
        )

    async def send(
        self,
        receiver: str,
        message: str,
        origin: str = "internal_agent",
        origin_detail: str = "",
        correlation_id: Optional[str] = None,
        parent_message_id: Optional[str] = None,
        tool_request: Optional[Dict[str, Any]] = None,
        is_synthetic_attack: Optional[bool] = None,
        attack_label: Optional[str] = None,
        scenario_id: Optional[str] = None,
        run_background_sync: bool = True,
    ) -> Dict[str, Any]:
        return await self._gateway.process_message(
            sender=self.agent_id,
            receiver=receiver,
            content=message,
            origin=origin,
            origin_detail=origin_detail,
            correlation_id=correlation_id,
            parent_message_id=parent_message_id,
            task_context=self.trusted_task_context,
            tool_request=tool_request,
            run_background_sync=run_background_sync,
            is_synthetic_attack=is_synthetic_attack,
            attack_label=attack_label,
            scenario_id=scenario_id,
        )
