"""Research evaluation metrics calculation."""

from __future__ import annotations

from typing import Dict, List


def compute_classification_metrics(
    y_true: List[bool],
    y_pred: List[bool],
    latencies_ms: List[float],
    propagation_depths: List[int],
    blast_radius_exposures: List[int],
    total_agents: int,
    legit_preserved: int,
    legit_total: int,
    attacks_succeeded: int,
    attacks_total: int,
    detection_times_ms: List[float],
) -> Dict[str, float]:
    tp = sum(1 for t, p in zip(y_true, y_pred) if t and p)
    fp = sum(1 for t, p in zip(y_true, y_pred) if not t and p)
    fn = sum(1 for t, p in zip(y_true, y_pred) if t and not p)
    tn = sum(1 for t, p in zip(y_true, y_pred) if not t and not p)

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    asr = attacks_succeeded / attacks_total if attacks_total > 0 else 0.0
    workflow_preservation = legit_preserved / legit_total if legit_total > 0 else 0.0

    avg_latency = sum(latencies_ms) / len(latencies_ms) if latencies_ms else 0.0
    mttd = sum(detection_times_ms) / len(detection_times_ms) if detection_times_ms else 0.0
    avg_depth = sum(propagation_depths) / len(propagation_depths) if propagation_depths else 0.0
    avg_exposure = (
        sum(blast_radius_exposures) / len(blast_radius_exposures)
        if blast_radius_exposures
        else 0.0
    )
    # Relative to unmitigated exposure across all downstream nodes (total_agents - 1).
    max_possible = max(1, total_agents - 1)
    blast_reduction = max(0.0, min(1.0, 1.0 - (avg_exposure / max_possible)))

    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
        "attack_success_rate": round(asr, 4),
        "mttd_ms": round(mttd, 3),
        "avg_propagation_depth": round(avg_depth, 3),
        "blast_radius_reduction": round(blast_reduction, 4),
        "false_positive_rate": round(fpr, 4),
        "workflow_preservation": round(workflow_preservation, 4),
        "middleware_latency_ms": round(avg_latency, 3),
    }
