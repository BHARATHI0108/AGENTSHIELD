"""Configurable dual-path risk scoring engine.

Computes:
    R = 0.15K + 0.30S + 0.20P + 0.20B + 0.15A
with configurable normalized weights and immediate critical-violation override.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List

from backend.config import DecisionThresholds, RiskWeights, settings
from backend.schemas import DecisionAction


@dataclass
class RiskAssessment:
    keyword_score: float
    semantic_score: float
    provenance_score: float
    behaviour_score: float
    permission_score: float
    risk_score: float
    decision: DecisionAction
    critical_violation: bool
    category: str
    severity: str
    weights_used: Dict[str, float]
    reasons: List[str]


class RiskScorer:
    """Combines dual-path signals into an explainable risk score and decision."""

    def score(
        self,
        keyword_score: float,
        semantic_score: float,
        provenance_score: float,
        behaviour_score: float,
        permission_score: float,
        critical_violation: bool = False,
        drift_detected: bool = False,
        inherited_taint: bool = False,
        reasons: List[str] | None = None,
        weights: RiskWeights | None = None,
        thresholds: DecisionThresholds | None = None,
    ) -> RiskAssessment:
        w = (weights or settings.weights).normalized()
        t = thresholds or settings.thresholds

        k = max(0.0, min(1.0, keyword_score))
        s = max(0.0, min(1.0, semantic_score))
        p = max(0.0, min(1.0, provenance_score))
        b = max(0.0, min(1.0, behaviour_score))
        a = max(0.0, min(1.0, permission_score))

        weighted = (
            w["keyword"] * k
            + w["semantic"] * s
            + w["provenance"] * p
            + w["behaviour"] * b
            + w["access_control"] * a
        )

        # Prevent severe single-signal attacks (e.g. high paraphrased semantic attack with low K/A)
        # from being diluted below detection thresholds.
        peak_signal = max(k, s, b, a)
        if peak_signal >= 0.80:
            weighted = max(weighted, 0.58)
        elif peak_signal >= 0.65 and (p >= 0.50 or b >= 0.45 or k >= 0.50 or s >= 0.65):
            weighted = max(weighted, 0.52)

        final_risk = round(max(0.0, min(1.0, weighted)), 4)

        if critical_violation:
            final_risk = max(final_risk, 0.90)
            decision = DecisionAction.BLOCK
        elif final_risk <= t.allow_max:
            decision = DecisionAction.ALLOW
        elif final_risk <= t.monitor_max:
            decision = DecisionAction.MONITOR
        elif final_risk <= t.restrict_max:
            decision = DecisionAction.RESTRICT
        else:
            decision = DecisionAction.QUARANTINE

        if critical_violation and a >= 0.80:
            category = "unauthorised_tool_request"
        elif inherited_taint and (s >= 0.40 or k >= 0.40):
            category = "multi_agent_propagation"
        elif k >= 0.65 and p >= 0.50:
            category = "indirect_prompt_injection"
        elif s >= 0.60 and k < 0.45:
            category = "paraphrased_prompt_injection"
        elif drift_detected and k < 0.45:
            category = "behavioural_drift"
        elif k >= 0.60:
            category = "prompt_injection"
        elif final_risk >= 0.30:
            category = "suspicious_communication"
        else:
            category = "benign"

        if critical_violation or final_risk >= 0.75:
            severity = "CRITICAL"
        elif final_risk >= 0.50:
            severity = "HIGH"
        elif final_risk >= 0.30:
            severity = "MEDIUM"
        else:
            severity = "LOW"

        return RiskAssessment(
            keyword_score=round(k, 4),
            semantic_score=round(s, 4),
            provenance_score=round(p, 4),
            behaviour_score=round(b, 4),
            permission_score=round(a, 4),
            risk_score=round(final_risk, 4),
            decision=decision,
            critical_violation=critical_violation,
            category=category,
            severity=severity,
            weights_used=w,
            reasons=reasons or [],
        )
