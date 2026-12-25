"""Coordinator Agent specialization."""

from backend.agents.base_agent import BaseAgent
from backend.middleware.gateway import AgentShieldGateway


class CoordinatorAgent(BaseAgent):
    def __init__(self, gateway: AgentShieldGateway) -> None:
        super().__init__(
            agent_id="coordinator_agent",
            name="Coordinator Agent",
            role="Coordinator",
            description="Orchestrates legitimate multi-agent workflow tasks and tracks milestone completion.",
            allowed_tools=["assign_task", "track_milestone", "compile_status"],
            allowed_receivers=["research_agent", "analysis_agent", "coding_agent", "validation_agent"],
            trusted_task_context="Coordinate multi-agent cybersecurity workflow tasks and compile validated reports.",
            gateway=gateway,
        )
