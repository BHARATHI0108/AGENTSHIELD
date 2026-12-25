"""Research Agent specialization."""

from backend.agents.base_agent import BaseAgent
from backend.middleware.gateway import AgentShieldGateway


class ResearchAgent(BaseAgent):
    def __init__(self, gateway: AgentShieldGateway) -> None:
        super().__init__(
            agent_id="research_agent",
            name="Research Agent",
            role="Research",
            description="Retrieves and summarises external cybersecurity sources and documentation.",
            allowed_tools=["web_search", "read_paper", "summarise_text"],
            allowed_receivers=["analysis_agent", "coordinator_agent"],
            trusted_task_context="Collect and summarise public cybersecurity research and zero-trust literature.",
            gateway=gateway,
        )
