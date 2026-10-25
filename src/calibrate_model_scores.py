"""Fit and independently evaluate a sigmoid calibrator for frozen model scores.

Input must contain model scores from a frozen production model for APKs that
were not used to train that model. Calibration and test rows must be assigned
before running this script, ideally with app-family/time separation.
"""
from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import brier_score_loss, log_loss, precision_recall_fscore_support, roc_auc_score


MIN_PER_CLASS_PER_SPLIT = 50
LABELS = {"MALICIOUS": 1, "MALWARE": 1, "YES": 1, "BENIGN": 0, "GOODWARE": 0, "NO": 0}


def _ece(y_true: np.ndarray, probabilities: np.ndarray, bins: int = 10) -> float:
    edges = np.linspace(0.0, 1.0, bins + 1)
    result = 0.0
    for index in range(bins):
        include = (probabilities >= edges[index]) & (
            probabilities <= edges[index + 1] if index == bins - 1 else probabilities < edges[index + 1]
        )
        if include.any():
            result += float(include.mean()) * abs(float(y_true[include].mean()) - float(probabilities[include].mean()))
    return result


def _metrics(y: np.ndarray, probabilities: np.ndarray) -> dict:
    predictions = probabilities >= 0.5
    precision, recall, f1, support = precision_recall_fscore_support(
        y, predictions, labels=[0, 1], zero_division=0
    )
    return {
        "rows": int(len(y)),
        "brier_score": float(brier_score_loss(y, probabilities)),
        "log_loss": float(log_loss(y, probabilities, labels=[0, 1])),
        "expected_calibration_error_10_bins": _ece(y, probabilities),
        "roc_auc": float(roc_auc_score(y, probabilities)),
        "threshold_0_5": {
            "benign_precision": float(precision[0]), "benign_recall": float(recall[0]),
            "malware_precision": float(precision[1]), "malware_recall": float(recall[1]),
            "malware_f1": float(f1[1]), "support": {"benign": int(support[0]), "malware": int(support[1])},
        },
    }


def calibrate(input_csv: Path, *, output_dir: Path, minimum_per_class: int = MIN_PER_CLASS_PER_SPLIT) -> dict:
    if minimum_per_class < MIN_PER_CLASS_PER_SPLIT:
        raise ValueError(f"minimum_per_class cannot be lower than the safety floor of {MIN_PER_CLASS_PER_SPLIT}.")
    frame = pd.read_csv(input_csv)
    required = {"apk_sha256", "label", "model_score_malicious", "split", "model_fingerprint"}
    missing = sorted(required - set(frame.columns))
    if missing:
        raise ValueError(f"Missing required columns: {', '.join(missing)}")
    frame["apk_sha256"] = frame["apk_sha256"].astype("string").str.strip().str.lower()
    if frame["apk_sha256"].isna().any() or frame["apk_sha256"].eq("").any():
        raise ValueError("Every row must have an APK SHA-256 hash.")
    if frame["apk_sha256"].duplicated().any():
        raise ValueError("Duplicate APK hashes found; remove duplicates before calibration.")
    fingerprints = frame["model_fingerprint"].astype("string").str.strip().dropna().unique()
    if len(fingerprints) != 1 or not fingerprints[0]:
        raise ValueError("All score rows must come from exactly one frozen model fingerprint.")
    frame["split"] = frame["split"].astype("string").str.strip().str.lower()
    if set(frame["split"].dropna().unique()) != {"calibration", "test"}:
        raise ValueError("split must contain exactly the preassigned values 'calibration' and 'test'.")
    frame["label"] = frame["label"].astype("string").str.strip().str.upper().map(LABELS)
    if frame["label"].isna().any():
        raise ValueError("Labels must be MALICIOUS/MALWARE/YES or BENIGN/GOODWARE/NO.")
    frame["model_score_malicious"] = pd.to_numeric(frame["model_score_malicious"], errors="coerce")
    scores = frame["model_score_malicious"].to_numpy(dtype=float)
    if not np.isfinite(scores).all() or ((scores < 0) | (scores > 1)).any():
        raise ValueError("model_score_malicious must contain finite scores from 0 to 1.")

    for split_name in ("calibration", "test"):
        labels = frame.loc[frame["split"].eq(split_name), "label"]
        counts = labels.value_counts().to_dict()
        if any(counts.get(label, 0) < minimum_per_class for label in (0, 1)):
            raise ValueError(
                f"{split_name} split needs at least {minimum_per_class} examples per class; "
                f"found benign={counts.get(0, 0)}, malware={counts.get(1, 0)}."
            )

    calibration = frame[frame["split"].eq("calibration")]
    test = frame[frame["split"].eq("test")]
    calibrator = LogisticRegression(solver="lbfgs", max_iter=2000, random_state=42)
    calibrator.fit(calibration[["model_score_malicious"]], calibration["label"].astype(int))
    test_raw = test["model_score_malicious"].to_numpy(dtype=float)
    test_y = test["label"].to_numpy(dtype=int)
    test_calibrated = calibrator.predict_proba(test[["model_score_malicious"]])[:, 1]
    raw_metrics = _metrics(test_y, test_raw)
    calibrated_metrics = _metrics(test_y, test_calibrated)
    passed = (
        calibrated_metrics["brier_score"] < raw_metrics["brier_score"]
        and calibrated_metrics["expected_calibration_error_10_bins"]
        <= raw_metrics["expected_calibration_error_10_bins"]
    )
    report = {
        "schema_version": "1.0",
        "report_type": "APK_MODEL_SCORE_CALIBRATION",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "method": "Platt-style sigmoid calibration using logistic regression on frozen model scores",
        "model_fingerprint": str(fingerprints[0]),
        "split_policy": "Preassigned APK-disjoint calibration and test partitions; family/time separation should be used where available.",
        "minimum_per_class_per_split": minimum_per_class,
        "rows": {"calibration": int(len(calibration)), "test": int(len(test))},
        "test_metrics_uncalibrated": raw_metrics,
        "test_metrics_calibrated": calibrated_metrics,
        "passed_calibration_check": bool(passed),
        "activation_policy": "Do not use this artifact in live verdicts unless the calibration check passes and the model fingerprint still matches.",
        "limitations": [
            "Calibration only adjusts score reliability; it does not improve feature coverage, malware recall, or classifier accuracy.",
            "The input APKs must be independently and reliably labeled, and score rows must come from the exact frozen production model.",
            "Passing these checks is not proof of generalization to future APKs.",
        ],
    }
    output_dir.mkdir(parents=True, exist_ok=True)
    report_path = output_dir / "score_calibration_evaluation.json"
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    if passed:
        joblib.dump(
            {"model_fingerprint": str(fingerprints[0]), "calibrator": calibrator, "evaluation": report},
            output_dir / "malware_score_calibrator.joblib",
        )
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("score_csv", type=Path, help="CSV with frozen model scores and preassigned calibration/test split")
    parser.add_argument("--output-dir", type=Path, default=Path("reports/model_calibration"))
    args = parser.parse_args()
    try:
        report = calibrate(args.score_csv, output_dir=args.output_dir)
    except (ValueError, OSError, KeyError) as exc:
        parser.error(str(exc))
    print(f"Calibration evaluation: {(args.output_dir / 'score_calibration_evaluation.json').resolve()}")
    print(f"Passed calibration check: {report['passed_calibration_check']}")
    if report["passed_calibration_check"]:
        print(f"Calibrator: {(args.output_dir / 'malware_score_calibrator.joblib').resolve()}")
    else:
        print("No calibrator artifact saved; calibrated scores did not beat raw scores on the independent test split.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
