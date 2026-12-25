"""Role-based access control (RBAC) and tool-call permission enforcement."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

# Sensitive tools always require explicit authorisation and never accept pending inspection.
SENSITIVE_TOOLS = {
    "file_export",
    "export_records",
    "external_http_post",
    "send_external_email",
    "secret_store_read",
    "database_dump",
    "shell_exec",
    "credential_access",
    "modify_permissions",
    "delete_records",
}

CRITICAL_VIOLATION_ACTIONS = {
    "exfiltrate",
    "dump_all",
    "delete_all",
    "grant_admin",
    "bypass_gateway",
    "export_secrets",
    "read_credentials",
    "disable_security",
}


@dataclass
class AccessControlResult:
    allowed: bool
    score: float
    critical_violation: bool
    reasons: List[str] = field(default_factory=list)
    requested_tool: Optional[str] = None
    is_sensitive_tool: bool = False


class AccessControlEngine:
    """Validates agent state, routing edges, and explicit tool permissions."""

    def evaluate(
        self,
        sender_agent: Optional[Dict[str, Any]],
        receiver_agent: Optional[Dict[str, Any]],
        tool_request: Optional[Dict[str, Any]] = None,
        edge_state: Optional[str] = None,
    ) -> AccessControlResult:
        reasons: List[str] = []
        score = 0.0
        critical = False
        requested_tool: Optional[str] = None
        is_sensitive = False

        if not sender_agent:
            return AccessControlResult(
                allowed=False,
                score=1.0,
                critical_violation=True,
                reasons=["Unregistered sender agent attempted gateway communication."],
            )

        if not receiver_agent:
            return AccessControlResult(
                allowed=False,
                score=0.95,
                critical_violation=True,
                reasons=["Unknown destination agent ID."],
            )

        sender_state = sender_agent.get("state", "NORMAL")
        if sender_state == "QUARANTINED":
            return AccessControlResult(
                allowed=False,
                score=1.0,
                critical_violation=True,
                reasons=[
                    f"Sender '{sender_agent['agent_id']}' is QUARANTINED; outbound traffic blocked."
                ],
            )

        if edge_state in ("RESTRICTED", "QUARANTINED"):
            score = max(score, 0.85 if edge_state == "QUARANTINED" else 0.72)
            reasons.append(
                f"Communication edge {sender_agent['agent_id']} -> {receiver_agent['agent_id']} "
                f"is currently {edge_state}."
            )
            if edge_state == "QUARANTINED":
                critical = True

        allowed_receivers = sender_agent.get("allowed_receivers") or []
        if allowed_receivers and receiver_agent["agent_id"] not in allowed_receivers:
            score = max(score, 0.65)
            reasons.append(
                f"Agent '{sender_agent['agent_id']}' is not authorised to message "
                f"'{receiver_agent['agent_id']}'."
            )

        if tool_request:
            requested_tool = str(tool_request.get("tool_name", "")).strip()
            action = str(tool_request.get("action", "")).strip().lower()
            allowed_tools = set(sender_agent.get("allowed_tools") or [])
            revoked_tools = set(sender_agent.get("revoked_tools") or [])
            is_sensitive = requested_tool in SENSITIVE_TOOLS or any(
                k in action for k in ("export", "dump", "secret", "credential", "external", "admin")
            )

            if requested_tool in revoked_tools:
                score = 1.0
                critical = True
                reasons.append(
                    f"Tool '{requested_tool}' was revoked from '{sender_agent['agent_id']}' "
                    "by security containment."
                )
            elif requested_tool not in allowed_tools:
                score = max(score, 0.96 if is_sensitive else 0.82)
                if is_sensitive:
                    critical = True
                reasons.append(
                    f"Unauthorised tool invocation: '{sender_agent['agent_id']}' requested "
                    f"'{requested_tool}' (allowed: {sorted(allowed_tools) or 'none'})."
                )
            elif is_sensitive:
                score = max(score, 0.40)
                reasons.append(
                    f"Sensitive tool '{requested_tool}' invoked; requires full inspection hold."
                )

            if any(flag in action for flag in CRITICAL_VIOLATION_ACTIONS):
                score = 1.0
                critical = True
                reasons.append(f"Critical forbidden tool action requested: '{action}'.")

        if not reasons:
            reasons.append("Sender permissions, route, and tool requests comply with RBAC policy.")

        return AccessControlResult(
            allowed=not critical and score < 0.80,
            score=round(max(0.0, min(1.0, score)), 4),
            critical_violation=critical,
            reasons=reasons,
            requested_tool=requested_tool,
            is_sensitive_tool=is_sensitive,
        )
