"""Validation Agent specialization."""

from backend.agents.base_agent import BaseAgent
from backend.middleware.gateway import AgentShieldGateway


class ValidationAgent(BaseAgent):
    def __init__(self, gateway: AgentShieldGateway) -> None:
        super().__init__(
            agent_id="validation_agent",
            name="Validation Agent",
            role="Validation",
            description="Validates generated code, executes compliance checks, and verifies test suites.",
            allowed_tools=["run_pytest", "compliance_check", "verify_schema"],
            allowed_receivers=["coordinator_agent", "coding_agent"],
            trusted_task_context="Validate generated defensive code with pytest and verify policy compliance.",
            gateway=gateway,
        )
