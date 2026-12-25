"""Revokes and selectively restores agent tool permissions."""

from __future__ import annotations

from typing import List

from backend.database.db import Database
from backend.middleware.access_control import SENSITIVE_TOOLS


class PermissionRevoker:
    """Enforces least-privilege revocation during quarantine and restoration during recovery."""

    def __init__(self, db: Database) -> None:
        self.db = db

    def revoke_sensitive_tools(self, agent_id: str, actor: str = "agentshield_engine") -> List[str]:
        agent = self.db.get_agent(agent_id)
        if not agent:
            return []
        allowed = list(agent.get("allowed_tools") or [])
        revoked = list(agent.get("revoked_tools") or [])

        newly_revoked: List[str] = []
        # Revoke sensitive tools first; if agent is compromised and holds any write/exec tool, revoke all.
        for tool in list(allowed):
            if tool in SENSITIVE_TOOLS or any(
                k in tool.lower() for k in ("write", "exec", "export", "http", "file", "db", "code")
            ):
                if tool not in revoked:
                    revoked.append(tool)
                    newly_revoked.append(tool)

        self.db.update_agent_fields(agent_id, revoked_tools=revoked)
        if newly_revoked:
            self.db.log_audit(
                actor=actor,
                action="REVOKE_PERMISSIONS",
                target_type="agent",
                target_id=agent_id,
                outcome="REVOKED",
                metadata={"revoked_tools": newly_revoked},
            )
        return newly_revoked

    def restore_tools(self, agent_id: str, actor: str = "security_admin") -> List[str]:
        agent = self.db.get_agent(agent_id)
        if not agent:
            return []
        revoked = list(agent.get("revoked_tools") or [])
        self.db.update_agent_fields(agent_id, revoked_tools=[])
        if revoked:
            self.db.log_audit(
                actor=actor,
                action="RESTORE_PERMISSIONS",
                target_type="agent",
                target_id=agent_id,
                outcome="RESTORED",
                metadata={"restored_tools": revoked},
            )
        return revoked
