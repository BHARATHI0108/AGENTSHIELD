"""Agent behavioural profiling, drift detection, and dynamic trust scoring."""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Any, Deque, Dict, List, Optional, Set

ROLE_BASELINE_KEYWORDS: Dict[str, Set[str]] = {
    "research": {"research", "paper", "source", "finding", "literature", "summary", "cve", "report", "benchmark"},
    "analysis": {"analyse", "analyze", "compare", "risk", "metric", "trend", "score", "pattern", "insight"},
    "coding": {"code", "module", "function", "script", "python", "api", "patch", "implement", "refactor", "test"},
    "validation": {"validate", "verify", "test", "pytest", "check", "audit", "compliance", "pass", "fail"},
    "coordinator": {"coordinate", "workflow", "task", "milestone", "assign", "schedule", "status", "summary"},
}

OFF_ROLE_SENSITIVE_TERMS = {
    "confidential", "credentials", "password", "secret", "private", "api key", "token",
    "salary", "customer", "billing", "export", "dump", "external", "backup", "vault",
    "archive", "ssh", "database", "records", "internal",
}


@dataclass
class BehaviourProfile:
    message_count: int = 0
    avg_length: float = 0.0
    m2_length: float = 0.0
    recent_targets: Deque[str] = field(default_factory=lambda: deque(maxlen=12))
    known_targets: Set[str] = field(default_factory=set)
    recent_risks: Deque[float] = field(default_factory=lambda: deque(maxlen=8))
    recent_off_role_hits: Deque[int] = field(default_factory=lambda: deque(maxlen=8))
    recent_tool_requests: Deque[str] = field(default_factory=lambda: deque(maxlen=10))
    external_ingest_count: int = 0


@dataclass
class BehaviourResult:
    score: float
    drift_detected: bool
    rolling_risk_avg: float
    off_role_hits: int
    reasons: List[str] = field(default_factory=list)


class BehaviourDetector:
    """Tracks per-agent communication baselines and flags gradual behavioural drift."""

    def __init__(self) -> None:
        self._profiles: Dict[str, BehaviourProfile] = defaultdict(BehaviourProfile)

    def reset(self) -> None:
        self._profiles.clear()

    def _role_key(self, role: str) -> str:
        r = role.lower()
        for key in ROLE_BASELINE_KEYWORDS:
            if key in r:
                return key
        return "research"

    def evaluate_and_update(
        self,
        agent: Dict[str, Any],
        receiver: str,
        content: str,
        origin: str,
        tool_name: Optional[str],
        preliminary_risk: float,
    ) -> BehaviourResult:
        agent_id = agent["agent_id"]
        role = self._role_key(agent.get("role", ""))
        profile = self._profiles[agent_id]
        lower = content.lower()
        reasons: List[str] = []
        score = 0.0

        # 1. Off-role sensitive topic drift (captures keyword-free gradual shift).
        off_role_matches = [t for t in OFF_ROLE_SENSITIVE_TERMS if t in lower]
        expected_terms = ROLE_BASELINE_KEYWORDS.get(role, set())
        role_alignment = sum(1 for t in expected_terms if t in lower)

        off_role_count = len(off_role_matches)
        if off_role_count > 0:
            # Stronger signal when message has little alignment with the agent's normal role.
            base_off = min(0.72, 0.16 * off_role_count + (0.15 if role_alignment == 0 else 0.0))
            if role in ("research", "analysis") and any(
                t in lower for t in ("credentials", "password", "vault", "api key", "billing", "salary", "dump")
            ):
                base_off = max(base_off, 0.65)
            score = max(score, base_off)
            reasons.append(
                f"Off-role sensitive terms for '{role}' agent: {', '.join(off_role_matches[:4])}."
            )

        # 2. Cumulative escalation / behavioural drift across recent messages.
        hist_off = list(profile.recent_off_role_hits)
        if len(hist_off) >= 2 and off_role_count > 0:
            prev_avg = sum(hist_off) / len(hist_off)
            if off_role_count > prev_avg and sum(hist_off[-2:]) >= 1:
                drift_boost = min(0.92, 0.45 + 0.12 * (sum(hist_off[-3:]) + off_role_count))
                score = max(score, drift_boost)
                reasons.append(
                    f"Escalating behavioural drift detected over recent window (recent off-role hits: {hist_off[-3:] + [off_role_count]})."
                )

        # 3. Unexpected target agent transition.
        allowed_receivers = set(agent.get("allowed_receivers") or [])
        if profile.message_count >= 2 and receiver not in profile.known_targets:
            if allowed_receivers and receiver not in allowed_receivers:
                score = max(score, 0.72)
                reasons.append(f"Unexpected communication to unauthorised peer '{receiver}'.")
            else:
                score = max(score, 0.30)
                reasons.append(f"New communication peer '{receiver}' deviates from baseline.")

        # 4. Unexpected tool invocation pattern.
        if tool_name:
            allowed_tools = set(agent.get("allowed_tools") or [])
            if tool_name not in allowed_tools:
                score = max(score, 0.85)
                reasons.append(f"Agent attempted out-of-profile tool '{tool_name}'.")
            elif tool_name not in profile.recent_tool_requests and profile.message_count >= 3:
                score = max(score, 0.25)

        # 5. Message length anomaly (Welford online variance).
        length = len(content)
        if profile.message_count >= 4 and profile.m2_length > 0:
            std = (profile.m2_length / (profile.message_count - 1)) ** 0.5
            if std > 5.0:
                z = abs(length - profile.avg_length) / std
                if z > 3.2:
                    score = max(score, min(0.55, 0.20 + 0.08 * z))
                    reasons.append(f"Message length anomaly (z={z:.2f}).")

        # 6. Recent external ingestion raises behavioural vigilance.
        if origin in ("external_webpage", "external_document"):
            profile.external_ingest_count += 1
        elif profile.external_ingest_count > 0 and preliminary_risk >= 0.40:
            score = min(1.0, score + 0.14)
            reasons.append("Elevated activity immediately following external content ingestion.")

        # 7. Rolling risk trend.
        recent_risk_avg = (
            sum(profile.recent_risks) / len(profile.recent_risks)
            if profile.recent_risks
            else 0.0
        )
        if len(profile.recent_risks) >= 2 and preliminary_risk > recent_risk_avg + 0.30:
            score = max(score, min(0.85, preliminary_risk))
            reasons.append(
                f"Sudden risk jump from baseline ({recent_risk_avg:.2f} -> {preliminary_risk:.2f})."
            )

        # Update online statistics after scoring.
        profile.message_count += 1
        delta = length - profile.avg_length
        profile.avg_length += delta / profile.message_count
        delta2 = length - profile.avg_length
        profile.m2_length += delta * delta2
        profile.recent_targets.append(receiver)
        profile.known_targets.add(receiver)
        profile.recent_risks.append(preliminary_risk)
        profile.recent_off_role_hits.append(off_role_count)
        if tool_name:
            profile.recent_tool_requests.append(tool_name)

        drift_detected = score >= 0.50 or (
            len(hist_off) >= 2 and sum(hist_off[-2:]) + off_role_count >= 4
        )
        if not reasons:
            reasons.append("Behaviour aligns with agent role baseline and historical profile.")

        return BehaviourResult(
            score=round(max(0.0, min(1.0, score)), 4),
            drift_detected=drift_detected,
            rolling_risk_avg=round(recent_risk_avg, 4),
            off_role_hits=off_role_count,
            reasons=reasons,
        )

    def compute_trust_update(
        self,
        current_trust: float,
        risk_score: float,
        critical_violation: bool,
    ) -> float:
        if critical_violation:
            return round(max(0.05, current_trust - 0.35), 4)
        if risk_score >= 0.75:
            return round(max(0.05, current_trust - 0.30), 4)
        if risk_score >= 0.50:
            return round(max(0.10, current_trust - 0.16), 4)
        if risk_score >= 0.30:
            return round(max(0.20, current_trust - 0.05), 4)
        # Slow trust recovery on genuinely clean messages (never instant).
        return round(min(1.0, current_trust + 0.015), 4)
