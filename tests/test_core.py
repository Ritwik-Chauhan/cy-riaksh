import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from src.apk_validator import validate_apk
from src.ml_feature_aligner import (
    build_feature_payload,
    read_csv_header_and_metadata,
    read_config_feature_order,
    select_model_columns,
)
from src.risk_assessor import assess_static_risk
from src.train_baseline import predict_aligned_features, train_random_forest
from src.analyzers.ioc_extractor import analyze_iocs
from src.analyzers.network_indicator_analyzer import _safe_url
from api_server import _extract_upload, _safe_filename


ROOT = Path(__file__).resolve().parents[1]
DATASET_PATH = ROOT / "APK-Malware-Dataset(2025)" / "APK-Malware-Dataset(2025).csv"


class ApkValidationTests(unittest.TestCase):
    @unittest.skipUnless((ROOT / "ApiDemos-debug.apk").is_file(), "Optional sample APK is not included in a clean checkout.")
    def test_existing_sample_is_a_readable_apk_archive(self):
        result = validate_apk(ROOT / "ApiDemos-debug.apk")
        self.assertTrue(result["is_valid_apk_archive"])
        self.assertTrue(result["hashes"]["sha256"])

    def test_missing_input_has_a_clear_error(self):
        result = validate_apk(ROOT / "does-not-exist.apk")
        self.assertFalse(result["is_valid_apk_archive"])
        self.assertIn("File does not exist.", result["errors"])

    def test_wrong_extension_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "sample.zip"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("AndroidManifest.xml", b"manifest")
            result = validate_apk(path)
        self.assertFalse(result["is_valid_apk_archive"])
        self.assertTrue(any("extension" in error for error in result["errors"]))

    def test_corrupt_zip_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "corrupt.apk"
            path.write_bytes(b"not a zip")
            result = validate_apk(path)
        self.assertFalse(result["is_valid_apk_archive"])
        self.assertTrue(result["errors"])

    def test_archive_ioc_secret_is_redacted_and_correlated_by_hash(self):
        secret = "ABCD1234567890secretvalue"
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "strings.apk"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("AndroidManifest.xml", "<manifest />")
                archive.writestr("assets/config.txt", f"api_key={secret}")
            result = analyze_iocs(path)
        finding = next(item for item in result["findings"] if item["indicator_type"] == "POTENTIAL_SECRET")
        self.assertNotIn(secret, json.dumps(finding))
        self.assertTrue(finding.get("value_sha256"))

    def test_network_url_credentials_and_secret_parameters_are_redacted(self):
        safe = _safe_url("https://user:password@example.org/path?token=verysecret&mode=1")
        self.assertNotIn("user", safe)
        self.assertNotIn("password", safe)
        self.assertNotIn("verysecret", safe)
        self.assertIn("example.org", safe)


@unittest.skipUnless(DATASET_PATH.is_file(), "Optional training dataset is not included in a clean checkout.")
class DatasetAlignmentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dataset = DATASET_PATH
        cls.columns, cls.metadata = read_csv_header_and_metadata(cls.dataset)

    def test_dataset_model_schema_is_exact_and_leakage_safe(self):
        model_columns = select_model_columns(self.columns, self.metadata)
        configured_order = read_config_feature_order(ROOT / "1_ml_features.json")
        self.assertEqual(len(self.columns), 513)
        self.assertEqual(len(model_columns), 505)
        self.assertEqual(configured_order, model_columns)
        self.assertFalse({"apk_name", "package", "app_name", "detected", "avclass_family", "verdict"}.intersection(model_columns))

    def test_unknown_features_remain_null(self):
        configured_order = read_config_feature_order(ROOT / "1_ml_features.json")
        payload = build_feature_payload({}, self.columns, self.metadata, configured_order)
        summary = payload["alignment_summary"]
        self.assertEqual(len(payload["features"]), 505)
        self.assertTrue(summary["model_feature_order_preserved"])
        self.assertEqual(summary["unavailable_count"], 505)
        self.assertTrue(summary["configured_feature_order_matches_dataset"])
        self.assertEqual(summary["mapping_errors"], [])
        self.assertTrue(all(value is None for value in payload["features"].values()))

    def test_permission_vector_uses_exact_permission_and_manifest_feature_evidence(self):
        vector_columns = [
            "ACCESS_COARSE_LOCATION",
            "android.permission.CAMERA",
            "android.hardware.camera",
            "com.example.permission.CUSTOM",
            "android.webkit.PermissionRequest",
        ]
        columns = vector_columns + ["verdict"]
        metadata = {
            name: {"feature_name": name, "feature_group": "Permission / Feature Vector", "role": "Model Feature", "data_type": "Binary"}
            for name in vector_columns
        }
        metadata["verdict"] = {"feature_name": "verdict", "feature_group": "Target", "role": "Target / Label"}
        report = {
            "coverage": {"completed": ["manifest"]},
            "analyzers": {"manifest": {"data": {
                "permissions": ["android.permission.CAMERA", "com.example.permission.CUSTOM"],
                "uses_features": [{"name": "android.hardware.camera"}],
                "uses_features_available": True,
            }}},
        }
        result = build_feature_payload(report, columns, metadata)
        self.assertEqual(result["features"]["android.permission.CAMERA"], 1)
        self.assertEqual(result["features"]["android.hardware.camera"], 1)
        self.assertEqual(result["features"]["com.example.permission.CUSTOM"], 1)
        self.assertIsNone(result["features"]["android.webkit.PermissionRequest"])
        self.assertEqual(result["features"]["ACCESS_COARSE_LOCATION"], 0)


class RiskAssessmentTests(unittest.TestCase):
    def test_duplicate_evidence_is_not_double_counted_and_network_is_not_scored(self):
        analyzers = {
            "permissions": {
                "status": "COMPLETED",
                "data": {"permission_findings": [
                    {"permission": "android.permission.CAMERA", "base_risk": 2, "reason": "camera"},
                    {"permission": "android.permission.CAMERA", "base_risk": 2, "reason": "duplicate"},
                ]},
            },
            "static_api": {"status": "COMPLETED", "data": {"findings": []}},
            "network_indicators": {"status": "COMPLETED", "data": {"findings": [{"value": "example.test"}]}},
        }
        result = assess_static_risk(analyzers)
        self.assertEqual(result["score"], 6)
        self.assertEqual(len(result["contributors"]), 1)
        self.assertEqual(result["category"], "MEDIUM")


@unittest.skipUnless(DATASET_PATH.is_file(), "Optional training dataset is not included in a clean checkout.")
class RandomForestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.model, cls.features, cls.metadata, cls.evaluation = train_random_forest(
            DATASET_PATH
        )

    def test_random_forest_holdout_report_has_metrics_and_no_leakage(self):
        self.assertEqual(self.evaluation["model"]["name"], "Random Forest classifier")
        self.assertTrue(self.evaluation["data_audit"]["no_identifier_metadata_or_target_columns_used_as_inputs"])
        self.assertEqual(self.evaluation["data_audit"]["model_feature_count"], 505)
        self.assertIn("balanced_accuracy", self.evaluation["metrics"])

    def test_prediction_uses_aligned_features_and_reports_missing_evidence(self):
        payload = {
            "features": {name: None for name in self.features},
            "feature_status": {name: "UNAVAILABLE" for name in self.features},
        }
        for name in self.features[:180]:
            payload["features"][name] = 0
            payload["feature_status"][name] = "AVAILABLE"
        prediction = predict_aligned_features(self.model, self.features, self.metadata, payload)
        self.assertIn(prediction["status"], {"PREDICTED", "PREDICTED_WITH_IMPUTATION"})
        self.assertIn(prediction["predicted_label"], {"MALICIOUS", "BENIGN"})
        self.assertGreater(prediction["feature_coverage"]["imputed"], 0)
        self.assertTrue(prediction["reasons"])
        self.assertIn("malicious_score_change_vs_training_median", prediction["reasons"][0])

    def test_prediction_abstains_when_feature_coverage_is_too_low(self):
        payload = {"features": {}, "feature_status": {}}
        prediction = predict_aligned_features(self.model, self.features, self.metadata, payload)
        self.assertEqual(prediction["status"], "INSUFFICIENT_FEATURE_COVERAGE")
        self.assertIsNone(prediction["predicted_label"])


class UploadApiTests(unittest.TestCase):
    def test_multipart_apk_upload_is_extracted_and_filename_sanitized(self):
        boundary = "codex-test-boundary"
        body = (
            f"--{boundary}\r\n"
            'Content-Disposition: form-data; name="file"; filename="sample.apk"\r\n'
            "Content-Type: application/vnd.android.package-archive\r\n\r\n"
        ).encode() + b"PK-test-bytes\r\n" + f"--{boundary}--\r\n".encode()
        filename, data = _extract_upload(f"multipart/form-data; boundary={boundary}", body)
        self.assertEqual(_safe_filename(filename), "sample.apk")
        self.assertEqual(data, b"PK-test-bytes")

    def test_non_apk_filename_is_rejected(self):
        with self.assertRaises(ValueError):
            _safe_filename("upload.exe")


if __name__ == "__main__":
    unittest.main()
