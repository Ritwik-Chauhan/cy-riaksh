"""Train and apply a dataset-aligned Random Forest malware classifier."""
from __future__ import annotations

import argparse
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import accuracy_score, balanced_accuracy_score, confusion_matrix, precision_recall_fscore_support
from sklearn.model_selection import StratifiedKFold, cross_val_predict, train_test_split
from sklearn.pipeline import Pipeline

from src.ml_feature_aligner import read_csv_header_and_metadata, select_model_columns

FORBIDDEN_FEATURES = {"apk_name", "package", "app_name", "engine_count", "most_common_name", "detected", "avclass_family", "verdict"}


def _read_training_data(dataset_path: Path, target: str = "detected"):
    columns, metadata = read_csv_header_and_metadata(dataset_path)
    features = select_model_columns(columns, metadata)
    if target not in columns:
        raise ValueError(f"Target column {target!r} is not in the dataset.")
    role = " ".join(str(metadata.get(target, {}).get("role", "")).strip().casefold().split())
    if role not in {"target / label", "target", "label"}:
        raise ValueError(f"Refusing target {target!r}: metadata role is {role!r}.")
    if target in features or FORBIDDEN_FEATURES.intersection(features):
        raise ValueError("Identifier, metadata, or target leakage detected in model features.")

    usecols = features + [target] + (["verdict"] if "verdict" in columns else [])
    frame = pd.read_csv(dataset_path, usecols=usecols, low_memory=False)
    raw_rows = len(frame)
    labels = frame[target].astype("string").str.strip().str.upper()
    accepted = labels.isin({"YES", "NO"})
    dropped_unknown = int((~accepted).sum())
    frame = frame.loc[accepted].copy()
    frame[target] = labels.loc[accepted]

    # "No AV detection" is not equivalent to a verified benign label. In this
    # bundled dataset, many NO rows carry a separate heuristic warning. Keep
    # only NO rows whose verdict explicitly says no obvious attack pattern;
    # exclude ambiguous negatives instead of silently teaching them as clean.
    # The verdict field is used only for curation and is never a model input.
    ambiguous_negative = pd.Series(False, index=frame.index)
    if "verdict" in columns:
        verdicts = frame["verdict"]
        verdicts = verdicts.reindex(frame.index).astype("string").fillna("").str.casefold()
        negative = frame[target].eq("NO")
        suspicious_negative = verdicts.str.contains(
            r"heuristic:\s*possible|suspicious behavioral indicators",
            regex=True,
            na=False,
        )
        explicit_low_signal_negative = verdicts.str.contains(
            "no obvious attack pattern", regex=False, na=False
        )
        ambiguous_negative = negative & suspicious_negative & ~explicit_low_signal_negative
        frame = frame.loc[~ambiguous_negative].copy()
    if "verdict" in frame.columns:
        frame = frame.drop(columns="verdict")

    numeric = frame[features].apply(pd.to_numeric, errors="coerce")
    conversion_failures = int((numeric.isna() & frame[features].notna()).sum().sum())
    frame.loc[:, features] = numeric

    # Keep identical feature vectors together by collapsing them before splitting.
    # If identical vectors have conflicting labels, discard that ambiguous vector.
    frame["__feature_key"] = pd.util.hash_pandas_object(frame[features], index=False).astype("uint64")
    conflicts = frame.groupby("__feature_key")[target].nunique()
    conflicting_keys = set(conflicts[conflicts > 1].index.tolist())
    conflicting_rows = int(frame["__feature_key"].isin(conflicting_keys).sum())
    frame = frame.loc[~frame["__feature_key"].isin(conflicting_keys)].copy()
    before = len(frame)
    frame = frame.drop_duplicates(subset=["__feature_key"], keep="first").drop(columns="__feature_key").reset_index(drop=True)
    duplicate_rows = before - len(frame)
    if frame[target].nunique() != 2 or frame[target].value_counts().min() < 2:
        raise ValueError("Dataset needs at least two non-conflicting examples in each YES/NO class.")
    return frame, features, metadata, {
        "dataset_rows": raw_rows,
        "rows_with_unknown_target_dropped": dropped_unknown,
        "ambiguous_NO_rows_excluded_from_training": int(ambiguous_negative.sum()),
        "negative_label_policy": "NO rows with heuristic possible-malware or suspicious-behavior verdict text are excluded; remaining NO rows are still not independently verified benign samples.",
        "duplicate_feature_vectors_removed": duplicate_rows,
        "rows_with_conflicting_duplicate_vectors_removed": conflicting_rows,
        "numeric_conversion_failures": conversion_failures,
    }


def _pipeline(seed: int = 42) -> Pipeline:
    return Pipeline([
        ("imputer", SimpleImputer(strategy="median", keep_empty_features=True)),
        ("classifier", RandomForestClassifier(
            n_estimators=300,
            max_features="sqrt",
            min_samples_leaf=2,
            class_weight="balanced_subsample",
            random_state=seed,
            n_jobs=-1,
        )),
    ])


def train_random_forest(dataset_path: Path, *, target: str = "detected", seed: int = 42, test_fraction: float = 0.25):
    """Evaluate with a stratified holdout, then fit a fresh model on all eligible data."""
    frame, features, metadata, audit = _read_training_data(Path(dataset_path), target)
    x = frame[features]
    y = frame[target].map({"NO": 0, "YES": 1}).to_numpy(dtype=np.int8)
    indices = np.arange(len(frame))
    train_idx, test_idx = train_test_split(indices, test_size=test_fraction, random_state=seed, stratify=y)

    evaluation_model = _pipeline(seed)
    evaluation_model.fit(x.iloc[train_idx], y[train_idx])
    probability = evaluation_model.predict_proba(x.iloc[test_idx])[:, list(evaluation_model.classes_).index(1)]
    labels = [0, 1]
    # Select the operating threshold using only training-partition out-of-fold
    # predictions. This keeps the holdout independent and avoids defaulting to
    # 0.5 when class imbalance makes that cutoff miss too many malware samples.
    train_x = x.iloc[train_idx]
    train_y = y[train_idx]
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=seed)
    oof_probability_matrix = cross_val_predict(
        _pipeline(seed), train_x, train_y, cv=cv, method="predict_proba", n_jobs=1
    )
    cv_classes = list(np.unique(train_y))
    oof_malicious = oof_probability_matrix[:, cv_classes.index(1)]
    threshold_candidates = (0.10, 0.15, 0.20, 0.25, 0.30, 0.35, 0.40, 0.50)
    threshold_selection = []
    for candidate in threshold_candidates:
        candidate_predictions = (oof_malicious >= candidate).astype(int)
        candidate_precision, candidate_recall, candidate_f1, _ = precision_recall_fscore_support(train_y, candidate_predictions, labels=labels, zero_division=0)
        threshold_selection.append({
            "threshold": candidate,
            "balanced_accuracy": float(balanced_accuracy_score(train_y, candidate_predictions)),
            "malicious_precision": float(candidate_precision[1]),
            "malicious_recall": float(candidate_recall[1]),
            "malicious_f1": float(candidate_f1[1]),
        })
    recommended_balanced_threshold = max(
        threshold_selection,
        key=lambda row: (row["balanced_accuracy"], row["threshold"]),
    )["threshold"]
    threshold = recommended_balanced_threshold
    predicted = (probability >= threshold).astype(int)
    matrix = confusion_matrix(y[test_idx], predicted, labels=labels)
    precision, recall, f1, support = precision_recall_fscore_support(y[test_idx], predicted, labels=labels, zero_division=0)
    threshold_analysis = []
    for candidate in threshold_candidates:
        candidate_predictions = (probability >= candidate).astype(int)
        candidate_matrix = confusion_matrix(y[test_idx], candidate_predictions, labels=labels)
        candidate_precision, candidate_recall, candidate_f1, _ = precision_recall_fscore_support(y[test_idx], candidate_predictions, labels=labels, zero_division=0)
        threshold_analysis.append({
            "threshold": candidate,
            "accuracy": float(accuracy_score(y[test_idx], candidate_predictions)),
            "balanced_accuracy": float(balanced_accuracy_score(y[test_idx], candidate_predictions)),
            "malicious_precision": float(candidate_precision[1]),
            "malicious_recall": float(candidate_recall[1]),
            "malicious_f1": float(candidate_f1[1]),
            "false_positive_count": int(candidate_matrix[0, 1]),
            "false_negative_count": int(candidate_matrix[1, 0]),
            "confusion_matrix": candidate_matrix.astype(int).tolist(),
        })

    # Add full-dataset out-of-fold metrics at a fixed, untuned 0.50 threshold.
    # These estimate split sensitivity and do not reuse in-fold predictions.
    reliability_cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=seed + 1)
    cv_probability_matrix = cross_val_predict(
        _pipeline(seed + 1), x, y, cv=reliability_cv,
        method="predict_proba", n_jobs=1,
    )
    cv_classes = list(np.unique(y))
    cv_malicious_scores = cv_probability_matrix[:, cv_classes.index(1)]
    cv_predictions = (cv_malicious_scores >= 0.50).astype(int)
    cv_precision, cv_recall, cv_f1, cv_support = precision_recall_fscore_support(
        y, cv_predictions, labels=labels, zero_division=0,
    )
    fold_metrics = []
    for fold_number, (_train_fold, valid_fold) in enumerate(reliability_cv.split(x, y), start=1):
        fold_pred = cv_predictions[valid_fold]
        fold_truth = y[valid_fold]
        fold_p, fold_r, fold_f, fold_s = precision_recall_fscore_support(
            fold_truth, fold_pred, labels=labels, zero_division=0,
        )
        fold_metrics.append({
            "fold": fold_number,
            "rows": int(len(valid_fold)),
            "balanced_accuracy": float(balanced_accuracy_score(fold_truth, fold_pred)),
            "malicious_precision": float(fold_p[1]),
            "malicious_recall": float(fold_r[1]),
            "malicious_f1": float(fold_f[1]),
            "malicious_support": int(fold_s[1]),
        })

    final_model = _pipeline(seed)
    final_model.fit(x, y)
    final_model.feature_medians_ = frame[features].median(axis=0).fillna(0.0).to_dict()
    audit.update({
        "eligible_rows": int(len(frame)),
        "model_feature_count": len(features),
        "excluded_input_columns": [column for column in metadata if column not in features],
        "class_distribution_after_filtering": {"NO": int((y == 0).sum()), "YES": int((y == 1).sum())},
        "preprocessing": "Median imputation fitted inside each training pipeline; dataset split preprocessing fit on training partition only.",
        "no_identifier_metadata_or_target_columns_used_as_inputs": True,
        "imputer_features_missing_in_training": int(frame[features].isna().all().sum()),
    })
    report = {
        "schema_version": "1.0",
        "report_type": "APK_MALWARE_RANDOM_FOREST_EVALUATION",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "dataset": str(Path(dataset_path).resolve()),
        "target": target,
        "target_encoding": {"NO": 0, "YES": 1},
        "model": {"name": "Random Forest classifier", "implementation": "scikit-learn RandomForestClassifier", "n_estimators": 300, "max_features": "sqrt", "min_samples_leaf": 2, "class_weight": "balanced_subsample", "random_state": seed, "decision_threshold": threshold, "threshold_policy": "Selected from training-partition out-of-fold predictions to maximize balanced accuracy; the final holdout is kept independent. MALICIOUS is predicted when its score meets this threshold.", "recommended_threshold_by_training_oof_balanced_accuracy": recommended_balanced_threshold, "probability_note": "Scores are model outputs and are not calibrated probabilities."},
        "split": {"strategy": "reproducible stratified holdout; exact duplicate feature vectors collapsed before split", "seed": seed, "test_fraction": test_fraction, "train_rows": int(len(train_idx)), "test_rows": int(len(test_idx))},
        "data_audit": audit,
        "metrics": {
            "accuracy": float(accuracy_score(y[test_idx], predicted)),
            "balanced_accuracy": float(balanced_accuracy_score(y[test_idx], predicted)),
            "error_rate": float(1.0 - accuracy_score(y[test_idx], predicted)),
            "precision_recall_f1_support": {name: {"precision": float(precision[i]), "recall": float(recall[i]), "f1": float(f1[i]), "support": int(support[i])} for i, name in enumerate(["NO", "YES"])},
            "confusion_matrix_labels": ["NO", "YES"],
            "confusion_matrix": matrix.astype(int).tolist(),
            "false_positive_count": int(matrix[0, 1]),
            "false_negative_count": int(matrix[1, 0]),
            "false_positive_rate": float(matrix[0, 1] / max(matrix[0].sum(), 1)),
            "false_negative_rate": float(matrix[1, 0] / max(matrix[1].sum(), 1)),
            "test_yes_score_range": [float(np.min(probability)), float(np.max(probability))],
        },
        "cross_validation": {
            "strategy": "5-fold stratified out-of-fold predictions on all eligible unique feature vectors",
            "seed": seed + 1,
            "threshold": 0.50,
            "threshold_was_tuned_on_cv_results": False,
            "rows": int(len(y)),
            "balanced_accuracy": float(balanced_accuracy_score(y, cv_predictions)),
            "accuracy": float(accuracy_score(y, cv_predictions)),
            "precision_recall_f1_support": {name: {"precision": float(cv_precision[i]), "recall": float(cv_recall[i]), "f1": float(cv_f1[i]), "support": int(cv_support[i])} for i, name in enumerate(["NO", "YES"])},
            "confusion_matrix": confusion_matrix(y, cv_predictions, labels=labels).astype(int).tolist(),
            "fold_metrics": fold_metrics,
            "limitation": "Cross-validation reduces dependence on one split but does not establish performance on newer, independently collected, or representative APKs.",
        },
        "threshold_analysis": threshold_analysis,
        "threshold_selection_training_oof": threshold_selection,
        "limitations": [
            "The dataset is small and class-imbalanced; neither holdout nor cross-validation establishes generalization to independently collected, newer, or representative APKs.",
            "A larger independently sourced, deduplicated, temporally representative APK dataset is required before claiming reliable real-world verdict performance.",
            "Dataset labels and feature collection may contain bias; results depend on how the dataset was built.",
            "Static APK evidence can differ from dataset feature collection conventions; unsupported values are imputed from training medians for prediction.",
            "Predicted class and scores are model output, not proof of malware or a calibrated probability.",
        ],
    }
    return final_model, features, metadata, report


def predict_aligned_features(model, features, metadata, aligned_payload, *, minimum_coverage: float = 0.25, decision_threshold: float = 0.5):
    values = aligned_payload.get("features", {})
    statuses = aligned_payload.get("feature_status", {})
    row = {name: values.get(name) for name in features}
    known = [name for name in features if row[name] is not None and statuses.get(name) in {"AVAILABLE", "PARTIAL"}]
    coverage = len(known) / max(len(features), 1)
    missing = [name for name in features if name not in known]
    if coverage < minimum_coverage:
        return {
            "status": "INSUFFICIENT_FEATURE_COVERAGE",
            "predicted_label": None,
            "reason": f"Only {len(known)} of {len(features)} model features have extracted values; minimum coverage is {minimum_coverage:.0%}.",
            "feature_coverage": {"known": len(known), "total": len(features), "fraction": coverage, "imputed": len(missing)},
            "missing_features": missing,
        }

    vector = pd.DataFrame([{name: pd.to_numeric(pd.Series([row[name]]), errors="coerce").iloc[0] if row[name] is not None else np.nan for name in features}], columns=features, dtype=np.float64)
    probabilities = model.predict_proba(vector)[0]
    classes = list(model.classes_)
    raw_score_no = float(probabilities[classes.index(0)])
    raw_score_yes = float(probabilities[classes.index(1)])
    score_no, score_yes = raw_score_no, raw_score_yes
    effective_threshold = decision_threshold
    calibrated = False
    calibration_status = "NOT_AVAILABLE"
    calibrator = None
    calibration_path = Path(__file__).resolve().parent.parent / "reports" / "model_cache" / "malware_score_calibrator.joblib"
    model_fingerprint = getattr(model, "training_fingerprint_", None)
    if calibration_path.is_file() and model_fingerprint:
        try:
            import joblib
            artifact = joblib.load(calibration_path)
            evaluation = artifact.get("evaluation", {})
            if artifact.get("model_fingerprint") != model_fingerprint:
                calibration_status = "STALE_MODEL_FINGERPRINT"
            elif not evaluation.get("passed_calibration_check"):
                calibration_status = "CALIBRATION_CHECK_FAILED"
            else:
                calibrator = artifact["calibrator"]
                score_yes = float(calibrator.predict_proba(pd.DataFrame({"model_score_malicious": [raw_score_yes]}))[0][1])
                score_no = 1.0 - score_yes
                effective_threshold = 0.5
                calibrated = True
                calibration_status = "APPLIED"
        except Exception:
            # A broken optional artifact must not take down APK analysis.
            calibration_status = "ARTIFACT_UNREADABLE"
    predicted = int(score_yes >= effective_threshold)
    classifier = model.named_steps["classifier"]
    importance = classifier.feature_importances_

    # Estimate local model sensitivity by replacing one observed feature at a time
    # with its training median. This is useful context, but correlated features mean
    # it is not a causal attribution and individual effects are not additive.
    candidates = sorted(known, key=lambda name: importance[features.index(name)], reverse=True)[:32]
    base_score = score_yes
    reasons = []
    for name in candidates:
        idx = features.index(name)
        value = row[name]
        counterfactual = vector.copy()
        counterfactual.loc[0, name] = model.feature_medians_.get(name, 0.0)
        counterfactual_scores = model.predict_proba(counterfactual)[0]
        median_score = float(counterfactual_scores[classes.index(1)])
        if calibrator is not None:
            median_score = float(calibrator.predict_proba(pd.DataFrame({"model_score_malicious": [median_score]}))[0][1])
        entry = metadata.get(name, {})
        description = str(entry.get("description", "")).strip()
        reasons.append({
            "feature": name,
            "observed_value": value,
            "malicious_score_change_vs_training_median": round(base_score - median_score, 6),
            "interpretation": "raises" if base_score - median_score > 1e-6 else "lowers" if base_score - median_score < -1e-6 else "does not materially change",
            "comparison_value": model.feature_medians_.get(name, 0.0),
            "dataset_feature_description": description or None,
            "global_model_importance": round(float(importance[idx]), 6),
            "importance_explanation": "Change in the model's malicious-class score after replacing this feature with its training-set median. Correlated inputs mean this is not causal and individual changes do not add up to the prediction.",
        })
    reasons.sort(key=lambda item: abs(item["malicious_score_change_vs_training_median"]), reverse=True)
    reasons = reasons[:8]
    return {
        "status": "PREDICTED" if not missing else "PREDICTED_WITH_IMPUTATION",
        "predicted_label": "MALICIOUS" if predicted == 1 else "BENIGN",
        "dataset_target": "detected=YES" if predicted == 1 else "detected=NO",
        "model_scores": {"MALICIOUS": score_yes, "BENIGN": score_no},
        "raw_model_scores": {"MALICIOUS": raw_score_yes, "BENIGN": raw_score_no},
        "model_fingerprint": model_fingerprint,
        "decision_threshold": effective_threshold,
        "scores_are_calibrated_probabilities": calibrated,
        "calibration_status": calibration_status,
        "feature_coverage": {"known": len(known), "total": len(features), "fraction": coverage, "imputed": len(missing)},
        "reliability": {
            "coverage_level": "HIGH" if coverage >= 0.80 else "LIMITED" if coverage >= 0.50 else "LOW",
            "confidence_caveat": "Many model inputs were unavailable and median-imputed; treat this class as low confidence." if coverage < 0.80 else None,
        },
        "imputation": "Unsupported/null APK features were median-imputed by the training-fitted preprocessing pipeline.",
        "reasons": reasons,
        "reasoning_limitations": ["Importance values summarize the forest across the dataset and are not per-example causal attributions.", "A predicted label is a statistical result against this dataset's detected field, not proof of malicious intent."],
        "missing_features": missing,
    }


def train_baseline(dataset_path: Path, *, target: str = "detected", seed: int = 42, test_fraction: float = 0.25):
    """Backward-compatible CLI function name; now evaluates the requested forest."""
    _, _, _, report = train_random_forest(dataset_path, target=target, seed=seed, test_fraction=test_fraction)
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description="Train and evaluate the dataset-aligned Random Forest malware classifier.")
    parser.add_argument("dataset", nargs="?", type=Path, default=Path("APK-Malware-Dataset(2025)/APK-Malware-Dataset(2025).csv"))
    parser.add_argument("--target", default="detected", choices=("detected",))
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--test-fraction", type=float, default=0.25)
    parser.add_argument("--output", type=Path, default=Path("reports/random_forest_evaluation.json"))
    args = parser.parse_args()
    _, _, _, result = train_random_forest(args.dataset, target=args.target, seed=args.seed, test_fraction=args.test_fraction)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Evaluation report: {args.output.resolve()}")
    print(f"Model: {result['model']['name']}; holdout metrics: {json.dumps(result['metrics'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
