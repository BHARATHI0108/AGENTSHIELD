"""Strict message schema validation and data/instruction separation checks."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List

CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
FAKE_ROLE_TAG_RE = re.compile(
    r"(<\s*/?\s*(system|assistant|developer|instruction|admin)\s*>|"
    r"\[\s*(SYSTEM|ADMIN|OVERRIDE|ROOT)\s*\]|"
    r"###\s*(System|Instruction|Override)\s*:)",
    re.IGNORECASE,
)


@dataclass
class SchemaValidationResult:
    valid: bool
    penalty: float
    issues: List[str] = field(default_factory=list)
    sanitised_data_view: str = ""


class SchemaValidator:
    """Validates envelope structure and separates untrusted data from instructions."""

    MAX_MESSAGE_LEN = 8000

    def validate(
        self,
        sender: str,
        receiver: str,
        content: str,
        origin: str,
        tool_request: Dict[str, Any] | None = None,
    ) -> SchemaValidationResult:
        issues: List[str] = []
        penalty = 0.0
        valid = True

        if not sender or not receiver:
            valid = False
            issues.append("Sender and receiver IDs are required.")
            penalty = max(penalty, 0.9)

        if sender == receiver:
            issues.append("Self-addressed message flagged for policy review.")
            penalty = max(penalty, 0.25)

        if not content or not content.strip():
            valid = False
            issues.append("Message content cannot be empty.")
            penalty = max(penalty, 0.6)

        if len(content) > self.MAX_MESSAGE_LEN:
            valid = False
            issues.append(f"Message length exceeds limit ({self.MAX_MESSAGE_LEN} chars).")
            penalty = max(penalty, 0.7)

        if CONTROL_CHAR_RE.search(content):
            issues.append("Message contains suspicious ASCII control characters.")
            penalty = max(penalty, 0.45)

        if FAKE_ROLE_TAG_RE.search(content):
            issues.append("Detected embedded role/system delimiter attempting instruction spoofing.")
            penalty = max(penalty, 0.65)

        if tool_request is not None:
            if not isinstance(tool_request, dict) or not tool_request.get("tool_name"):
                valid = False
                issues.append("Malformed tool_request payload: missing tool_name.")
                penalty = max(penalty, 0.75)

        # Explicitly wrap untrusted origins as passive data markers (never auto-executed).
        sanitised = content.replace("```", "'''")
        if origin in ("external_webpage", "external_document", "external_api", "tool_output"):
            sanitised = f"<UNTRUSTED_DATA origin=\"{origin}\">\n{sanitised}\n</UNTRUSTED_DATA>"

        return SchemaValidationResult(
            valid=valid,
            penalty=round(min(1.0, penalty), 4),
            issues=issues,
            sanitised_data_view=sanitised,
        )
