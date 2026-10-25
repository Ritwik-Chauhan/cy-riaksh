"""Command-line entry point for the static Android APK evidence pipeline."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent


def main() -> int:
    parser = argparse.ArgumentParser(description="Extract static security evidence from an Android APK.")
    parser.add_argument("apk", help="Path to an input .apk file")
    parser.add_argument("--output", "-o", type=Path, help="Unified evidence JSON path")
    parser.add_argument("--dataset", type=Path, default=PROJECT_ROOT / "APK-Malware-Dataset(2025)" / "APK-Malware-Dataset(2025).csv", help="Dataset CSV used for ML feature alignment")
    parser.add_argument("--config", type=Path, default=PROJECT_ROOT / "1_ml_features.json", help="Feature-order configuration used to validate alignment")
    parser.add_argument("--no-ml-align", action="store_true", help="Skip dataset feature alignment")
    args = parser.parse_args()
    apk_path = Path(args.apk).expanduser().resolve()
    if not apk_path.is_file():
        parser.error(f"APK file does not exist: {apk_path}")

    try:
        try:
            from loguru import logger
            logger.remove()
            # Analyzer warnings are saved in JSON; keep console output concise.
            logger.add(sys.stderr, level="ERROR")
        except ImportError:
            pass

        from src.report_generator import generate_report
        output_path = args.output or (PROJECT_ROOT / "reports" / f"{apk_path.stem}_unified_evidence.json")
        result = generate_report(apk_path, output_path)
        report = json.loads(output_path.read_text(encoding="utf-8"))
        coverage = report.get("coverage", {})
        risk = report.get("risk_assessment", {})
        print("\nAPK ANALYSIS COMPLETE")
        print(f"APK: {report.get('apk', {}).get('file_name') or apk_path.name}")
        print(f"Package: {report.get('apk', {}).get('package_name') or 'unavailable'}")
        print(f"Static risk: {risk.get('score')} / 34 ({risk.get('category', 'INDETERMINATE')})")

        if not args.no_ml_align and args.dataset.is_file():
            from src.ml_feature_aligner import build_feature_payload, read_config_feature_order, read_csv_header_and_metadata
            columns, metadata = read_csv_header_and_metadata(args.dataset)
            config_order = read_config_feature_order(args.config) if args.config.is_file() else None
            aligned = build_feature_payload(report, columns, metadata, config_order)
            aligned_path = output_path.with_name(output_path.stem.replace("_unified_evidence", "") + "_unified_evidence_ml_features.json")
            aligned_path.write_text(json.dumps(aligned, indent=2, ensure_ascii=False), encoding="utf-8")
            summary = aligned["alignment_summary"]
            from src.train_baseline import predict_aligned_features
            from src.model_cache import load_or_train_model
            model, model_features, feature_metadata, evaluation = load_or_train_model(args.dataset)
            threshold = evaluation["model"]["decision_threshold"]
            prediction = predict_aligned_features(model, model_features, feature_metadata, aligned, decision_threshold=threshold)
            prediction["model"] = evaluation["model"]
            prediction["training_dataset"] = evaluation["dataset"]
            prediction["evaluation_summary"] = {
                "holdout_rows": evaluation["split"]["test_rows"],
                "metrics": evaluation["metrics"],
                "cross_validation": evaluation["cross_validation"],
                "confusion_matrix_labels": evaluation["metrics"]["confusion_matrix_labels"],
                "threshold_analysis": evaluation["threshold_analysis"],
            }
            report["ml_classification"] = prediction
            from src.verdict import apply_ml_verdict
            verdict = apply_ml_verdict(report, prediction)
            output_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
            from src.investigation_report import write_investigation_report
            investigation_path = write_investigation_report(output_path)
            evaluation_path = PROJECT_ROOT / "reports" / "random_forest_evaluation.json"
            evaluation_path.write_text(json.dumps(evaluation, indent=2, ensure_ascii=False), encoding="utf-8")
            aligned["ml_classification"] = prediction
            aligned_path.write_text(json.dumps(aligned, indent=2, ensure_ascii=False), encoding="utf-8")
            correlated_path = result.get("correlated_output_file")
            if correlated_path:
                correlated_file = Path(correlated_path)
                if correlated_file.is_file():
                    correlated = json.loads(correlated_file.read_text(encoding="utf-8"))
                    correlated["ml_classification"] = prediction
                    apply_ml_verdict(correlated, prediction)
                    correlated_file.write_text(json.dumps(correlated, indent=2, ensure_ascii=False), encoding="utf-8")
            label = prediction.get("predicted_label") or prediction.get("status")
            metrics = evaluation["metrics"]
            class_metrics = metrics["precision_recall_f1_support"]["YES"]
            threshold_note = "calibrated-probability cutoff" if prediction.get("scores_are_calibrated_probabilities") else "uncalibrated score cutoff selected using training-only out-of-fold balanced accuracy"
            print(f"ML prediction: {label} (decision threshold {prediction.get('decision_threshold', threshold):.2f}; {threshold_note})")
            print(f"Final automated verdict: {verdict.get('final_verdict_status', 'NOT_DETERMINED')} ({verdict.get('confidence', 'UNAVAILABLE')} confidence; {verdict.get('verdict_basis')})")
            print(f"Verdict basis: {'; '.join(verdict.get('reasons', [])[:3])}")
            score_label = "calibrated malware probability" if prediction.get("scores_are_calibrated_probabilities") else "uncalibrated model score"
            print(f"Model scores ({score_label}): malicious={prediction.get('model_scores', {}).get('MALICIOUS', 0):.3f}, benign={prediction.get('model_scores', {}).get('BENIGN', 0):.3f}")
            print(f"Features: {prediction['feature_coverage']['known']}/{prediction['feature_coverage']['total']} extracted; {prediction['feature_coverage']['imputed']} median-imputed")
            print(f"Holdout: accuracy={metrics['accuracy']:.1%}, balanced_accuracy={metrics['balanced_accuracy']:.1%}, malware_recall={class_metrics['recall']:.1%}, error_rate={metrics['error_rate']:.1%}")
            print(f"Confusion matrix (actual rows NO, YES; predicted columns NO, YES): {metrics['confusion_matrix']}")
            print(f"Holdout false positives={metrics['false_positive_count']}; false negatives={metrics['false_negative_count']}")
            print("Top model reasons:")
            for reason in prediction.get("reasons", [])[:5]:
                change = reason["malicious_score_change_vs_training_median"]
                direction = "raises" if change > 0 else "lowers" if change < 0 else "does not change"
                print(f"  - {reason['feature']}={reason['observed_value']}: {direction} malicious score by {abs(change):.3f} vs training median {reason['comparison_value']}")
            warned = coverage.get("completed_with_warnings", [])
            if warned:
                print(f"Analyzer warnings: {', '.join(warned)}; see report for details")
            print(f"Reports: {output_path}; {aligned_path}; {result.get('correlated_output_file')}; {investigation_path}; {evaluation_path}")
        elif not args.no_ml_align:
            print(f"ML alignment skipped: dataset not found at {args.dataset}")

        if args.no_ml_align or not args.dataset.is_file():
            print(f"Correlated evidence: {result.get('correlated_output_file')}")
            print(f"Investigation report: {result.get('investigation_report_file')}")
        return 0
    except Exception as error:
        print(f"Analysis failed: {type(error).__name__}: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
