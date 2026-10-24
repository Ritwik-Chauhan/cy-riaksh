"""Combine an APK's Random Forest prediction with evidence coverage metadata."""
from __future__ import annotations


def apply_ml_verdict(report: dict, prediction: dict) -> dict:
    """Write a frontend-friendly verdict without hiding uncertainty or coverage."""
    label = prediction.get("predicted_label")
    coverage = prediction.get("feature_coverage") or {}
    fraction = float(coverage.get("fraction") or 0.0)
    if label not in {"MALICIOUS", "BENIGN"}:
        status = "NOT_DETERMINED"
        confidence = "UNAVAILABLE"
        reasons = [prediction.get("reason") or "The model could not classify this APK."]
    else:
        status = label
        evaluation = prediction.get("evaluation_summary") or {}
        evaluation_recall = (evaluation.get("metrics") or {}).get(
            "precision_recall_f1_support", {}
        ).get("YES", {}).get("recall")
        reliability = prediction.get("reliability") or {}
        confidence = "LOW" if fraction < 0.8 or (evaluation_recall is not None and evaluation_recall < 0.7) else "MODERATE"
        reasons = [
            f"Random Forest classified the APK as {label.lower()}: malicious score "
            f"{float((prediction.get('model_scores') or {}).get('MALICIOUS', 0.0)):.3f}, "
            f"benign score {float((prediction.get('model_scores') or {}).get('BENIGN', 0.0)):.3f}, "
            f"decision threshold {prediction.get('decision_threshold', 0.5):.3f}.",
            f"{coverage.get('known', 0)} of {coverage.get('total', 0)} model features "
            f"were extracted ({fraction:.1%}); {coverage.get('imputed', 0)} were median-imputed.",
        ]
        reasons.extend(
            f"{item.get('feature')}={item.get('observed_value')} "
            f"{item.get('interpretation')} the malicious score by "
            f"{abs(float(item.get('malicious_score_change_vs_training_median', 0))):.3f} "
            "versus its training median."
            for item in prediction.get("reasons", [])[:5]
        )
        if reliability.get("confidence_caveat"):
            reasons.append(reliability["confidence_caveat"])
        if evaluation_recall is not None and evaluation_recall < 0.7:
            reasons.append(
                f"The model's holdout malware recall is {evaluation_recall:.1%}; missed malware is a known evaluation risk."
            )

    verdict = report.setdefault("verdict", {})
    verdict.update({
        "status": status,
        "final_verdict_status": status,
        # Backward-compatible API/report field; this is an automated model verdict,
        # not a human analyst's confirmation.
        "final_analyst_verdict": status,
        "ml_classification_status": prediction.get("status", "NOT_RUN"),
        "ml_prediction": label,
        "reason": reasons[0],
        "verdict_basis": "RANDOM_FOREST" if label in {"MALICIOUS", "BENIGN"} else "INSUFFICIENT_MODEL_EVIDENCE",
        "confidence": confidence,
        "model_reliability": prediction.get("reliability", {}),
        "feature_coverage": coverage,
        "reasons": reasons,
        "caveat": "Automated static-analysis classification; not proof of malicious intent. Forest scores are not calibrated probabilities.",
    })
    return verdict
