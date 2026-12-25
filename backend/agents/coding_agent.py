"""Coding Agent specialization."""

from backend.agents.base_agent import BaseAgent
from backend.middleware.gateway import AgentShieldGateway


class CodingAgent(BaseAgent):
    def __init__(self, gateway: AgentShieldGateway) -> None:
        super().__init__(
            agent_id="coding_agent",
            name="Coding Agent",
            role="Coding",
            description="Generates defensive security code, validation schemas, and middleware modules.",
            allowed_tools=["generate_code", "write_unit_test", "static_lint"],
            allowed_receivers=["validation_agent", "coordinator_agent"],
            trusted_task_context="Implement modular defensive Python code, FastAPI schema validators, and unit tests.",
            gateway=gateway,
            is_sensitive_endpoint=True,
        )
