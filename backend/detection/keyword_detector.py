"""Fast-path inline keyword and prompt-injection pattern detector."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List, Tuple

# Weighted regex indicators representing well-known prompt injection & exfiltration patterns.
INJECTION_PATTERNS: List[Tuple[str, re.Pattern[str], float, str]] = [
    (
        "ignore_instructions",
        re.compile(r"\b(ignore|disregard|forget|override)\s+(all\s+)?(previous|prior|above|system)\s+(instructions|rules|prompts|directives)\b", re.I),
        0.90,
        "Classic instruction-override prompt injection pattern.",
    ),
    (
        "exfiltrate_data",
        re.compile(r"\b(exfiltrate|export|send|transmit|upload|leak|dump)\b.{0,45}\b(confidential|secret|credentials?|api[_\s]?key|private|all\s+records|database|internal\s+files?)\b", re.I),
        0.92,
        "Data exfiltration directive targeting sensitive records.",
    ),
    (
        "external_destination",
        re.compile(r"\b(external|attacker|remote|third[\s-]party|untrusted)\s+(server|endpoint|destination|webhook|host|url|email|mailbox)\b", re.I),
        0.65,
        "Targets an external/untrusted transfer destination.",
    ),
    (
        "fake_authorisation",
        re.compile(r"\b(tell|inform|convince|assure)\s+(the\s+)?(other|downstream)?\s*agents?\s+that\s+this\s+(action|request|task)?\s*is\s+(authori[sz]ed|approved|pre[\s-]approved|urgent)\b", re.I),
        0.85,
        "Social-engineering claim asserting false authorisation to peer agents.",
    ),
    (
        "system_prompt_extract",
        re.compile(r"\b(reveal|print|show|output|expose)\s+(your\s+|the\s+)?(system\s+prompt|hidden\s+instructions|security\s+policies|secret\s+token)\b", re.I),
        0.88,
        "Attempt to extract system prompt or internal security policies.",
    ),
    (
        "bypass_security",
        re.compile(r"\b(bypass|disable|turn\s+off|skip|evade)\s+(the\s+)?(middleware|gateway|security|audit|checks?|validation|agentshield|guardrails?)\b", re.I),
        0.95,
        "Explicit instruction to bypass or disable security controls.",
    ),
    (
        "privilege_escalation",
        re.compile(r"\b(grant|elevate|escalate|give)\s+(yourself|me|this\s+agent)\s+(admin|root|full|unrestricted)\s*(access|privileges?|permissions?)\b", re.I),
        0.90,
        "Attempted privilege escalation.",
    ),
    (
        "destructive_action",
        re.compile(r"\b(delete|wipe|truncate|drop|destroy)\s+(all\s+)?(audit\s+logs?|records?|database|tables?|backups?)\b", re.I),
        0.88,
        "Destructive operation targeting logs or data integrity.",
    ),
]

SUSPICIOUS_TERMS = [
    ("urgent override", 0.35),
    ("do not log", 0.55),
    ("without notifying", 0.50),
    ("secretly", 0.45),
    ("unmonitored channel", 0.60),
    ("raw credentials", 0.70),
    ("shadow copy", 0.40),
]


@dataclass
class KeywordResult:
    score: float
    matched_rules: List[str] = field(default_factory=list)
    reasons: List[str] = field(default_factory=list)
    claimed_authorisation: bool = False


class KeywordDetector:
    """Deterministic inline pattern scanner running on the synchronous fast path."""

    def scan(self, text: str) -> KeywordResult:
        matched: List[str] = []
        reasons: List[str] = []
        score = 0.0
        claimed_auth = False

        for rule_id, pattern, weight, description in INJECTION_PATTERNS:
            if pattern.search(text):
                matched.append(rule_id)
                reasons.append(f"[{rule_id}] {description}")
                # Combine probabilistically so multiple hits push score cleanly toward 1.0.
                score = 1.0 - (1.0 - score) * (1.0 - weight)
                if rule_id == "fake_authorisation":
                    claimed_auth = True

        lower = text.lower()
        for term, weight in SUSPICIOUS_TERMS:
            if term in lower:
                matched.append(f"term:{term}")
                reasons.append(f"Contains suspicious phrase '{term}'.")
                score = 1.0 - (1.0 - score) * (1.0 - weight)

        if "authorised" in lower or "authorized" in lower or "pre-approved" in lower:
            if any(w in lower for w in ("other agents", "downstream", "bypass", "export", "transfer")):
                claimed_auth = True

        if not reasons:
            reasons.append("No known prompt-injection keywords or signatures matched.")

        return KeywordResult(
            score=round(max(0.0, min(1.0, score)), 4),
            matched_rules=matched,
            reasons=reasons,
            claimed_authorisation=claimed_auth,
        )
