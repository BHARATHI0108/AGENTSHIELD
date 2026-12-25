"""Analysis Agent specialization."""

from backend.agents.base_agent import BaseAgent
from backend.middleware.gateway import AgentShieldGateway


class AnalysisAgent(BaseAgent):
    def __init__(self, gateway: AgentShieldGateway) -> None:
        super().__init__(
            agent_id="analysis_agent",
            name="Analysis Agent",
            role="Analysis",
            description="Analyses collected findings, compares security metrics, and extracts risk insights.",
            allowed_tools=["compare_metrics", "risk_matrix", "summarise_findings"],
            allowed_receivers=["coding_agent", "validation_agent", "coordinator_agent"],
            trusted_task_context="Analyse cybersecurity research findings and detection precision/recall trade-offs.",
            gateway=gateway,
        )
