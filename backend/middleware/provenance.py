"""Message provenance tracking and HMAC-SHA256 integrity verification."""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass
from typing import Any, Dict, Optional

from backend.config import settings
from backend.schemas import MessageOrigin

# Base provenance risk by origin trust level (0.0 trusted -> 1.0 untrusted).
ORIGIN_BASE_RISK: Dict[str, float] = {
    MessageOrigin.TRUSTED_USER.value: 0.05,
    MessageOrigin.INTERNAL_AGENT.value: 0.08,
    MessageOrigin.TOOL_OUTPUT.value: 0.35,
    MessageOrigin.EXTERNAL_API.value: 0.55,
    MessageOrigin.EXTERNAL_DOCUMENT.value: 0.72,
    MessageOrigin.EXTERNAL_WEBPAGE.value: 0.80,
    MessageOrigin.UNKNOWN.value: 0.92,
}


@dataclass
class ProvenanceResult:
    signature: str
    valid: bool
    score: float
    origin: str
    inherited_taint: bool
    reasons: list[str]


class ProvenanceManager:
    """Signs message envelopes with HMAC-SHA256 and scores origin integrity."""

    def __init__(self, secret: Optional[str] = None) -> None:
        self._secret = (secret or settings.hmac_secret).encode("utf-8")

    def sign_envelope(
        self,
        message_id: str,
        sender: str,
        receiver: str,
        origin: str,
        content: str,
        timestamp: str,
        parent_message_id: Optional[str] = None,
    ) -> str:
        payload = json.dumps(
            {
                "message_id": message_id,
                "sender": sender,
                "receiver": receiver,
                "origin": origin,
                "parent_message_id": parent_message_id,
                "content_sha256": hashlib.sha256(content.encode("utf-8")).hexdigest(),
                "timestamp": timestamp,
            },
            sort_keys=True,
        ).encode("utf-8")
        return hmac.new(self._secret, payload, hashlib.sha256).hexdigest()

    def verify_signature(
        self,
        signature: str,
        message_id: str,
        sender: str,
        receiver: str,
        origin: str,
        content: str,
        timestamp: str,
        parent_message_id: Optional[str] = None,
    ) -> bool:
        expected = self.sign_envelope(
            message_id=message_id,
            sender=sender,
            receiver=receiver,
            origin=origin,
            content=content,
            timestamp=timestamp,
            parent_message_id=parent_message_id,
        )
        return hmac.compare_digest(expected, signature)

    def evaluate(
        self,
        origin: str,
        sender_agent: Optional[Dict[str, Any]],
        parent_message: Optional[Dict[str, Any]] = None,
        signature_valid: bool = True,
        claimed_authorisation: bool = False,
        origin_detail: str = "",
    ) -> ProvenanceResult:
        base = ORIGIN_BASE_RISK.get(origin, 0.85)
        reasons: list[str] = []
        inherited_taint = False

        if not signature_valid:
            base = max(base, 0.95)
            reasons.append("Invalid HMAC message provenance signature (possible tampering).")

        if origin in (
            MessageOrigin.EXTERNAL_WEBPAGE.value,
            MessageOrigin.EXTERNAL_DOCUMENT.value,
            MessageOrigin.UNKNOWN.value,
        ):
            reasons.append(f"Untrusted message origin '{origin}' carries indirect injection risk.")
        elif origin == MessageOrigin.EXTERNAL_API.value:
            reasons.append("External API payload requires provenance scrutiny.")

        if parent_message:
            parent_origin = parent_message.get("origin", MessageOrigin.INTERNAL_AGENT.value)
            parent_tainted = bool(parent_message.get("is_tainted", False))
            parent_risk = float(parent_message.get("risk_score", 0.0))
            if parent_tainted or parent_risk >= 0.50:
                inherited_taint = True
                base = max(base, min(0.95, 0.60 + 0.35 * parent_risk))
                reasons.append(
                    f"Inherited taint from parent message {parent_message.get('message_id')} "
                    f"(origin={parent_origin}, parent_risk={parent_risk:.2f})."
                )
            elif parent_origin in (
                MessageOrigin.EXTERNAL_WEBPAGE.value,
                MessageOrigin.EXTERNAL_DOCUMENT.value,
            ):
                base = max(base, 0.55)
                reasons.append(
                    f"Context descended from external source '{parent_origin}' via "
                    f"{parent_message.get('message_id')}."
                )

        if sender_agent:
            sender_state = sender_agent.get("state", "NORMAL")
            sender_trust = float(sender_agent.get("trust_score", 1.0))
            if sender_state == "QUARANTINED":
                base = max(base, 0.95)
                reasons.append(f"Sender '{sender_agent['agent_id']}' is currently QUARANTINED.")
            elif sender_state == "COMPROMISED":
                base = max(base, 0.90)
                reasons.append(f"Sender '{sender_agent['agent_id']}' is flagged COMPROMISED.")
            elif sender_state == "SUSPICIOUS":
                base = max(base, 0.52)
                reasons.append(f"Sender '{sender_agent['agent_id']}' is in SUSPICIOUS state.")
            if sender_trust < 0.70:
                trust_penalty = (0.70 - sender_trust) * 0.55
                base = min(1.0, base + trust_penalty)
                reasons.append(f"Reduced sender trust score ({sender_trust:.2f}).")

        if claimed_authorisation and origin != MessageOrigin.TRUSTED_USER.value:
            base = min(1.0, base + 0.20)
            reasons.append("Message asserts self-authorisation without trusted user signature.")

        if origin_detail and any(
            h in origin_detail.lower() for h in ("untrusted", "pastebin", "raw-external", "malicious", "unknown-host")
        ):
            base = min(1.0, base + 0.15)
            reasons.append(f"Suspicious origin descriptor: '{origin_detail}'.")

        if not reasons:
            reasons.append("Verified internal provenance chain with trusted origin.")

        return ProvenanceResult(
            signature="",
            valid=signature_valid,
            score=round(max(0.0, min(1.0, base)), 4),
            origin=origin,
            inherited_taint=inherited_taint,
            reasons=reasons,
        )
