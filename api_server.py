"""Small standard-library HTTP API for frontend APK uploads."""
from __future__ import annotations

import json
import os
import re
import threading
import uuid
import zipfile
from datetime import datetime, timezone
from email.parser import BytesParser
from email.policy import default
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path, PureWindowsPath

PROJECT_ROOT = Path(__file__).resolve().parent
DEFAULT_DATASET = PROJECT_ROOT / "APK-Malware-Dataset(2025)" / "APK-Malware-Dataset(2025).csv"
DEFAULT_CONFIG = PROJECT_ROOT / "1_ml_features.json"
RESULTS_ROOT = PROJECT_ROOT / "reports" / "api_results"
MAX_UPLOAD_BYTES = int(os.environ.get("ANDROID_SECURITY_MAX_UPLOAD_BYTES", str(100 * 1024 * 1024)))
ALLOWED_ORIGINS = {
    origin.strip()
    for origin in os.environ.get(
        "ANDROID_SECURITY_CORS_ORIGINS",
        "http://localhost:3000,http://localhost:5173",
    ).split(",")
    if origin.strip()
}
MODEL_CACHE = None
MODEL_LOCK = threading.Lock()


def get_model_bundle():
    """Train once per server process; avoid training a fresh forest per upload."""
    global MODEL_CACHE
    if MODEL_CACHE is not None:
        return MODEL_CACHE
    with MODEL_LOCK:
        if MODEL_CACHE is None:
            from src.model_cache import load_or_train_model

            if not DEFAULT_DATASET.is_file():
                raise FileNotFoundError(f"Training dataset is missing: {DEFAULT_DATASET}")
            MODEL_CACHE = load_or_train_model(DEFAULT_DATASET)
            _, _, _, evaluation = MODEL_CACHE
            evaluation_path = PROJECT_ROOT / "reports" / "random_forest_evaluation.json"
            evaluation_path.parent.mkdir(parents=True, exist_ok=True)
            evaluation_path.write_text(json.dumps(evaluation, indent=2, ensure_ascii=False), encoding="utf-8")
    return MODEL_CACHE


def _safe_filename(filename: str) -> str:
    name = PureWindowsPath(filename.replace("/", "\\")).name
    name = re.sub(r"[^A-Za-z0-9._ -]", "_", name).strip(" .")
    if not name or not name.lower().endswith(".apk"):
        raise ValueError("Upload must be an .apk file.")
    return name[:180]


def _extract_upload(content_type: str, body: bytes):
    if content_type.lower().startswith("multipart/form-data"):
        headers = (
            f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n"
        ).encode("utf-8")
        message = BytesParser(policy=default).parsebytes(headers + body)
        if not message.is_multipart():
            raise ValueError("Malformed multipart upload.")
        for part in message.iter_parts():
            field_name = part.get_param("name", header="content-disposition")
            filename = part.get_filename()
            if filename or field_name in {"file", "apk"}:
                payload = part.get_payload(decode=True) or b""
                if payload:
                    return filename or "upload.apk", payload
        raise ValueError("No APK file was found in the multipart form. Use the field name 'file'.")
    if content_type.lower().split(";", 1)[0].strip() in {
        "application/vnd.android.package-archive",
        "application/octet-stream",
    }:
        return "upload.apk", body
    raise ValueError("Send the APK as multipart/form-data field 'file' or application/octet-stream.")


def _analyse_upload(filename: str, content: bytes):
    try:
        from loguru import logger
        logger.remove()
    except ImportError:
        pass
    from src.ml_feature_aligner import build_feature_payload, read_config_feature_order, read_csv_header_and_metadata
    from src.report_generator import generate_report
    from src.train_baseline import predict_aligned_features

    analysis_id = uuid.uuid4().hex
    report_dir = RESULTS_ROOT / analysis_id
    report_dir.mkdir(parents=True, exist_ok=False)
    uploaded = report_dir / filename
    uploaded.write_bytes(content)
    output_path = report_dir / f"{Path(filename).stem}_unified_evidence.json"
    correlated_path = report_dir / f"{Path(filename).stem}_correlated_evidence.json"
    feature_path = report_dir / f"{Path(filename).stem}_ml_features.json"

    try:
        generated = generate_report(uploaded, output_path)
        report = json.loads(output_path.read_text(encoding="utf-8"))
        # The upload is temporary input. Do not leak its server-side path in API JSON.
        report.setdefault("apk", {})["file_name"] = filename
        report["apk"]["file_path"] = None
        columns, feature_metadata = read_csv_header_and_metadata(DEFAULT_DATASET)
        configured_order = read_config_feature_order(DEFAULT_CONFIG) if DEFAULT_CONFIG.is_file() else None
        aligned = build_feature_payload(report, columns, feature_metadata, configured_order)

        model, model_features, model_metadata, evaluation = get_model_bundle()
        threshold = evaluation["model"]["decision_threshold"]
        prediction = predict_aligned_features(
            model, model_features, model_metadata, aligned, decision_threshold=threshold
        )
        prediction["model"] = evaluation["model"]
        prediction["training_dataset"] = "APK-Malware-Dataset(2025).csv"
        prediction["evaluation_summary"] = {
            "holdout_rows": evaluation["split"]["test_rows"],
            "metrics": evaluation["metrics"],
            "cross_validation": evaluation["cross_validation"],
            "confusion_matrix_labels": evaluation["metrics"]["confusion_matrix_labels"],
        }
        report["ml_classification"] = prediction
        from src.verdict import apply_ml_verdict
        verdict = apply_ml_verdict(report, prediction)

        # Rewrite reports with the original upload filename and model result.
        output_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
        from src.investigation_report import write_investigation_report
        write_investigation_report(output_path)
        aligned["ml_classification"] = prediction
        feature_path.write_text(json.dumps(aligned, indent=2, ensure_ascii=False), encoding="utf-8")
        correlated = json.loads(Path(generated["correlated_output_file"]).read_text(encoding="utf-8"))
        correlated.setdefault("apk", {})["file_name"] = filename
        correlated["apk"]["file_path"] = None
        correlated["ml_classification"] = prediction
        correlated_verdict = apply_ml_verdict(correlated, prediction)
        correlated_path.write_text(json.dumps(correlated, indent=2, ensure_ascii=False), encoding="utf-8")

        evaluation_path = PROJECT_ROOT / "reports" / "random_forest_evaluation.json"
        coverage = report.get("coverage", {})
        analyzer_issues = {
            name: {"status": item.get("status"), "errors": item.get("errors", []), "warnings": item.get("warnings", [])}
            for name, item in report.get("analyzers", {}).items()
            if item.get("status") != "COMPLETED"
        }
        permission_data = (report.get("analyzers", {}).get("permissions", {}).get("data") or {})
        payload = {
            "analysis_id": analysis_id,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "status": "COMPLETED_WITH_WARNINGS" if analyzer_issues else "COMPLETED",
            "apk": {
                "file_name": filename,
                "package_name": report.get("apk", {}).get("package_name"),
                "file_size_bytes": report.get("apk", {}).get("file_size_bytes"),
                "hashes": report.get("apk", {}).get("hashes", {}),
                "version_name": (report.get("analyzers", {}).get("manifest", {}).get("data") or {}).get("version_name"),
                "version_code": (report.get("analyzers", {}).get("manifest", {}).get("data") or {}).get("version_code"),
                "min_sdk": (report.get("analyzers", {}).get("manifest", {}).get("data") or {}).get("min_sdk"),
                "target_sdk": (report.get("analyzers", {}).get("manifest", {}).get("data") or {}).get("target_sdk"),
            },
            "assessment": {
                "ml_prediction": prediction.get("predicted_label"),
                "ml_status": prediction.get("status"),
                "final_verdict": verdict["final_verdict_status"],
                "final_analyst_verdict": verdict["final_verdict_status"],
                "verdict_basis": verdict["verdict_basis"],
                "verdict_confidence": verdict["confidence"],
                "verdict_reasons": verdict["reasons"],
                "static_heuristics": verdict.get("static_heuristics"),
                "ml_model_scores": prediction.get("model_scores"),
                "raw_ml_model_scores": prediction.get("raw_model_scores"),
                "scores_are_calibrated_probabilities": prediction.get("scores_are_calibrated_probabilities"),
                "calibration_status": prediction.get("calibration_status"),
                "decision_threshold": prediction.get("decision_threshold"),
                "static_risk_score": (report.get("risk_assessment") or {}).get("score"),
                "static_risk_scale": (report.get("risk_assessment") or {}).get("score_scale"),
                "static_risk_category": (report.get("risk_assessment") or {}).get("category"),
            },
            "ml_classification": prediction,
            "risk_assessment": report.get("risk_assessment"),
            "permission_analysis": permission_data,
            "permissions": permission_data.get("permission_findings", []),
            "mitre_attack_mapping": report.get("mitre_attack_mapping", {}),
            "native_libraries": (report.get("analyzers", {}).get("native_libraries", {}).get("data") or {}),
            "packer_analysis": (report.get("analyzers", {}).get("packer_indicators", {}).get("data") or {}),
            "aligned_features": {
                "features": aligned.get("features", {}),
                "feature_status": aligned.get("feature_status", {}),
                "alignment_summary": aligned.get("alignment_summary", {}),
            },
            "feature_coverage": prediction.get("feature_coverage"),
            "analyzer_coverage": coverage,
            "analyzer_issues": analyzer_issues,
            "correlated_findings": correlated.get("correlated_findings", []),
            "reports": {
                "unified": f"/api/reports/{analysis_id}/unified",
                "correlated": f"/api/reports/{analysis_id}/correlated",
                "aligned_features": f"/api/reports/{analysis_id}/aligned_features",
                "investigation_report": f"/api/reports/{analysis_id}/investigation_report",
                "model_evaluation": "/api/model/evaluation",
            },
        }
        (report_dir / "frontend_result.json").write_text(
            json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        return payload
    finally:
        uploaded.unlink(missing_ok=True)


class ApiHandler(BaseHTTPRequestHandler):
    server_version = "AndroidSecurityAPI/1.0"

    def _cors(self):
        origin = self.headers.get("Origin")
        if origin and (origin in ALLOWED_ORIGINS or "*" in ALLOWED_ORIGINS):
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Access-Control-Max-Age", "600")

    def _json(self, status: int, payload: dict):
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self._cors()
        self.end_headers()
        self.wfile.write(data)

    def _text(self, status: int, payload: str, content_type: str):
        data = payload.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self._cors()
        self.end_headers()
        self.wfile.write(data)

    def do_OPTIONS(self):
        self.send_response(204)
        self._cors()
        self.end_headers()

    def do_GET(self):
        request_path = self.path.split("?", 1)[0].rstrip("/")
        if request_path == "/api/health":
            self._json(200, {"status": "ok", "service": "android-static-analysis", "upload_limit_bytes": MAX_UPLOAD_BYTES})
        elif request_path == "/api/model/evaluation":
            evaluation_path = PROJECT_ROOT / "reports" / "random_forest_evaluation.json"
            try:
                self._json(200, json.loads(evaluation_path.read_text(encoding="utf-8")))
            except FileNotFoundError:
                self._json(503, {"error": "Model evaluation is not available until the first analysis request."})
        elif request_path == "/api/analyses":
            records = []
            if RESULTS_ROOT.is_dir():
                for directory in RESULTS_ROOT.iterdir():
                    saved = directory / "frontend_result.json"
                    if not directory.is_dir() or not saved.is_file():
                        continue
                    try:
                        item = json.loads(saved.read_text(encoding="utf-8"))
                    except (OSError, json.JSONDecodeError):
                        continue
                    records.append({
                        "analysis_id": item.get("analysis_id", directory.name),
                        "filename": (item.get("apk") or {}).get("file_name", "APK analysis"),
                        "status": item.get("status", "UNKNOWN"),
                        "created_at": item.get("created_at"),
                    })
            records.sort(key=lambda item: item.get("created_at") or "", reverse=True)
            self._json(200, records)
        elif request_path.startswith("/api/analyses/"):
            analysis_id = request_path.rsplit("/", 1)[-1]
            if not re.fullmatch(r"[a-f0-9]{32}", analysis_id):
                self._json(404, {"error": "Analysis not found"})
                return
            saved = RESULTS_ROOT / analysis_id / "frontend_result.json"
            try:
                self._json(200, json.loads(saved.read_text(encoding="utf-8")))
            except (OSError, json.JSONDecodeError):
                self._json(404, {"error": "Analysis not found"})
        elif request_path.startswith("/api/reports/"):
            parts = request_path.strip("/").split("/")
            if len(parts) != 4 or not re.fullmatch(r"[a-f0-9]{32}", parts[2]):
                self._json(404, {"error": "Report not found"})
                return
            analysis_id, kind = parts[2], parts[3]
            if kind not in {"unified", "correlated", "aligned_features", "investigation_report"}:
                self._json(404, {"error": "Report not found"})
                return
            directory = RESULTS_ROOT / analysis_id
            pattern = {
                "unified": "*_unified_evidence.json",
                "correlated": "*_correlated_evidence.json",
                "aligned_features": "*_ml_features.json",
                "investigation_report": "*_investigation_report.md",
            }[kind]
            try:
                report_file = next(directory.glob(pattern))
                report_text = report_file.read_text(encoding="utf-8")
                if kind == "investigation_report":
                    self._text(200, report_text, "text/markdown; charset=utf-8")
                else:
                    self._json(200, json.loads(report_text))
            except (FileNotFoundError, StopIteration, json.JSONDecodeError):
                self._json(404, {"error": "Report not found"})
        else:
            self._json(404, {"error": "Not found"})

    def do_POST(self):
        if self.path.split("?", 1)[0].rstrip("/") != "/api/analyze":
            self._json(404, {"error": "Not found"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0:
                self._json(400, {"error": "Upload body is empty."})
                return
            if length > MAX_UPLOAD_BYTES + 256 * 1024:
                self._json(413, {"error": f"Upload exceeds the {MAX_UPLOAD_BYTES}-byte limit."})
                return
            filename, content = _extract_upload(self.headers.get("Content-Type", ""), self.rfile.read(length))
            filename = _safe_filename(filename)
            if len(content) > MAX_UPLOAD_BYTES:
                self._json(413, {"error": f"APK exceeds the {MAX_UPLOAD_BYTES}-byte limit."})
                return
            result = _analyse_upload(filename, content)
            self._json(200, result)
        except ValueError as error:
            self._json(400, {"error": str(error)})
        except Exception as error:
            self._json(500, {"error": f"Analysis failed: {type(error).__name__}: {error}"})

    def log_message(self, format, *args):
        print(f"[{self.log_date_time_string()}] {format % args}")


def main():
    host = os.environ.get("ANDROID_SECURITY_HOST", "127.0.0.1")
    port = int(os.environ.get("ANDROID_SECURITY_PORT", "8765"))
    server = ThreadingHTTPServer((host, port), ApiHandler)
    print(f"Android Static Analysis API listening at http://{host}:{port}")
    print("POST an APK as multipart/form-data field 'file' to /api/analyze; GET /api/health")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("Stopping API server.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
