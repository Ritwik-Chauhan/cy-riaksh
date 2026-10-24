from src.evidence_correlator import correlate_evidence
from src.risk_assessor import assess_static_risk
import json
import sys
import hashlib
from datetime import datetime, timezone
from pathlib import Path


# Allow imports when this file is executed directly.
PROJECT_ROOT = Path(__file__).resolve().parent.parent

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


from src.apk_validator import validate_apk

from src.permission_analyzer import analyze_permissions
from src.mitre_attack_mapper import map_static_evidence
from src.investigation_report import write_investigation_report

from src.analyzers.manifest_analyzer import analyze_manifest
from src.analyzers.certificate_analyzer import analyze_certificate
from src.analyzers.hardcoded_data_analyzer import analyze_hardcoded_data
from src.analyzers.network_indicator_analyzer import (
    analyze_network_indicators,
)
from src.analyzers.ioc_extractor import analyze_iocs
from src.analyzers.native_library_analyzer import analyze_native_libraries
from src.analyzers.packer_analyzer import analyze_packer_indicators

from src.static_indicator_analyzer import analyze_static_indicators


def json_safe(value):
    """Convert nested analyzer output into JSON-compatible data."""

    if isinstance(value, dict):
        return {
            str(key): json_safe(item)
            for key, item in value.items()
        }

    if isinstance(value, (list, tuple, set)):
        return [json_safe(item) for item in value]

    if isinstance(value, Path):
        return str(value)

    if isinstance(value, (str, int, float, bool)) or value is None:
        return value

    return str(value)


def run_analyzer(name, function, apk_path):
    """Run one analyzer and preserve its status and any errors."""

    started_at = datetime.now(timezone.utc).isoformat()

    try:
        result = function(str(apk_path))

        if not isinstance(result, dict):
            return {
                "status": "ERROR",
                "started_at": started_at,
                "error": (
                    "Analyzer returned an unexpected result type: "
                    + type(result).__name__
                ),
                "data": None,
            }

        # Preserve the analyzer's own output without modifying it.
        data = json_safe(result)

        existing_errors = data.get("errors", [])
        if not isinstance(existing_errors, list):
            existing_errors = [str(existing_errors)]

        analyzer_warnings = data.get("warnings", [])
        if not isinstance(analyzer_warnings, list):
            analyzer_warnings = [str(analyzer_warnings)]

        # Some analyzers expose errors under another key.
        archive_errors = data.get("archive_entry_errors", [])
        if isinstance(archive_errors, list):
            existing_errors.extend(archive_errors)

        if data.get("status") == "ERROR":
            status = "ERROR"
        elif existing_errors or data.get("status") in {
            "COMPLETED_WITH_ERRORS",
            "COMPLETED_WITH_WARNINGS",
        } or analyzer_warnings:
            status = "COMPLETED_WITH_WARNINGS"
        else:
            status = "COMPLETED"

        return {
            "status": status,
            "started_at": started_at,
            "error_count": len(existing_errors),
            "errors": existing_errors,
            "warnings": analyzer_warnings,
            "data": data,
        }

    except Exception as error:
        return {
            "status": "ERROR",
            "started_at": started_at,
            "error_count": 1,
            "errors": [
                f"{type(error).__name__}: {error}"
            ],
            "data": None,
        }


def _normalize_severity(value):
    """Normalize severity labels without inventing severity."""

    if not isinstance(value, str):
        return "UNKNOWN"

    value = value.upper()

    allowed = {
        "CRITICAL",
        "HIGH",
        "MEDIUM",
        "LOW",
        "INFORMATIONAL",
        "INFO",
        "UNKNOWN",
    }

    return value if value in allowed else "UNKNOWN"


def _add_finding(
    findings,
    finding_id,
    source_analyzer,
    finding_type,
    title,
    severity="UNKNOWN",
    confidence="UNKNOWN",
    evidence=None,
    interpretation=None,
    references=None,
):
    """Add a normalized finding while keeping its source traceable."""

    findings.append({
        "finding_id": finding_id,
        "source_analyzer": source_analyzer,
        "finding_type": finding_type,
        "title": str(title),
        "severity": _normalize_severity(severity),
        "confidence": confidence,
        "observed_evidence": json_safe(evidence),
        "interpretation": interpretation,
        "source_references": references or [],
        "malware_verdict": "NOT_DETERMINED",
    })


def normalize_findings(analyzers):
    """Create a common, AI-friendly representation of analyzer findings."""

    findings = []

    # Permission findings
    permission_result = analyzers.get("permissions", {}).get("data")

    if isinstance(permission_result, dict):
        for index, item in enumerate(
            permission_result.get("permission_findings", [])
        ):
            if not isinstance(item, dict):
                continue

            permission = item.get("permission", "unknown")

            _add_finding(
                findings=findings,
                finding_id=f"PERM-{index + 1:04d}",
                source_analyzer="permissions",
                finding_type="ANDROID_PERMISSION",
                title=permission,
                severity=(
                    "MEDIUM"
                    if item.get("base_risk", 0) >= 2
                    else "INFORMATIONAL"
                ),
                confidence="HIGH",
                evidence=item,
                interpretation=item.get("reason"),
            )
        for index, item in enumerate(permission_result.get("contextual_indicators", [])):
            if not isinstance(item, dict):
                continue
            _add_finding(
                findings=findings,
                finding_id=f"PERM-CONTEXT-{index + 1:04d}",
                source_analyzer="permissions",
                finding_type="PERMISSION_COMBINATION",
                title=item.get("indicator", "Permission combination"),
                severity="MEDIUM",
                confidence="MEDIUM",
                evidence=item,
                interpretation=item.get("reason"),
            )

    manifest_result = analyzers.get("manifest", {}).get("data")
    if isinstance(manifest_result, dict):
        for index, item in enumerate(manifest_result.get("security_observations", [])):
            if not isinstance(item, dict):
                continue
            _add_finding(
                findings=findings,
                finding_id=f"MANIFEST-SEC-{index + 1:04d}",
                source_analyzer="manifest",
                finding_type=item.get("indicator", "MANIFEST_SECURITY_OBSERVATION"),
                title=item.get("indicator", "Manifest security observation"),
                severity=item.get("severity", "UNKNOWN"),
                confidence="MEDIUM",
                evidence=item.get("evidence"),
                interpretation=item.get("interpretation"),
            )

    # Static API findings
    api_result = analyzers.get("static_api", {}).get("data")

    if isinstance(api_result, dict):
        for index, item in enumerate(api_result.get("findings", [])):
            if not isinstance(item, dict):
                continue

            title = (
                f"{item.get('category', 'API')} — "
                f"{item.get('api_reference', 'unknown API')}"
                f"->{item.get('api_method', 'unknown method')}"
            )

            _add_finding(
                findings=findings,
                finding_id=f"API-{index + 1:04d}",
                source_analyzer="static_api",
                finding_type="STATIC_API_REFERENCE",
                title=title,
                severity=item.get("severity", "UNKNOWN"),
                confidence="HIGH",
                evidence=item,
                interpretation=item.get("description"),
            )

    # Hardcoded data findings
    hardcoded_result = analyzers.get("hardcoded_data", {}).get("data")

    if isinstance(hardcoded_result, dict):
        for index, item in enumerate(
            hardcoded_result.get("findings", [])
        ):
            if not isinstance(item, dict):
                continue

            _add_finding(
                findings=findings,
                finding_id=f"DATA-{index + 1:04d}",
                source_analyzer="hardcoded_data",
                finding_type=item.get("category", "HARDCODED_DATA"),
                title=item.get("type", item.get("category", "Data indicator")),
                severity="UNKNOWN",
                confidence=item.get("confidence", "UNKNOWN"),
                evidence=item,
                interpretation=(
                    "Static string match; validate the value and its context."
                ),
            )

    # Network indicator findings
    network_result = analyzers.get("network_indicators", {}).get("data")

    if isinstance(network_result, dict):
        for index, item in enumerate(
            network_result.get("findings", [])
        ):
            if not isinstance(item, dict):
                continue

            _add_finding(
                findings=findings,
                finding_id=f"NET-{index + 1:04d}",
                source_analyzer="network_indicators",
                finding_type=item.get("type", "NETWORK_INDICATOR"),
                title=str(item.get("value", "Unknown indicator")),
                severity="UNKNOWN",
                confidence="UNKNOWN",
                evidence=item,
                interpretation=(
                    "Extracted indicator; presence alone does not establish "
                    "malicious network activity."
                ),
            )

    # Unified IoC extraction
    ioc_result = analyzers.get("ioc_extraction", {}).get("data")

    if isinstance(ioc_result, dict):
        for index, item in enumerate(ioc_result.get("findings", [])):
            if not isinstance(item, dict):
                continue

            _add_finding(
                findings=findings,
                finding_id=f"IOC-{index + 1:05d}",
                source_analyzer="ioc_extraction",
                finding_type=item.get(
                    "indicator_type", "EXTRACTED_INDICATOR"
                ),
                title=str(item.get("value", "Unknown indicator")),
                severity="UNKNOWN",
                confidence=item.get("confidence", "UNKNOWN"),
                evidence=item,
                interpretation=(
                    "Extracted from an APK archive entry. Review its source, "
                    "context, and any corroborating evidence."
                ),
            )

    native_result = analyzers.get("native_libraries", {}).get("data")
    if isinstance(native_result, dict):
        for index, item in enumerate(native_result.get("string_indicators", [])):
            if not isinstance(item, dict):
                continue
            _add_finding(
                findings=findings,
                finding_id=f"NATIVE-{index + 1:04d}",
                source_analyzer="native_libraries",
                finding_type="NATIVE_" + str(item.get("category", "STRING_INDICATOR")),
                title=f"{item.get('category', 'Native string')} in {item.get('source_file', 'native library')}",
                severity="MEDIUM",
                confidence="LOW",
                evidence=item,
                interpretation=item.get("interpretation"),
            )

    packer_result = analyzers.get("packer_indicators", {}).get("data")
    if isinstance(packer_result, dict):
        for index, item in enumerate(packer_result.get("packer_marker_hits", [])):
            _add_finding(
                findings=findings,
                finding_id=f"PACKER-{index + 1:04d}",
                source_analyzer="packer_indicators",
                finding_type="POTENTIAL_PACKER_MARKER",
                title=f"Potential {item.get('packer_family')} marker",
                severity="MEDIUM",
                confidence="LOW",
                evidence=item,
                interpretation="A known packer marker string or path was found; use and behavior were not verified.",
            )
        for index, item in enumerate(packer_result.get("dynamic_code_loading_markers", [])):
            _add_finding(
                findings=findings,
                finding_id=f"DYNAMIC-LOAD-{index + 1:04d}",
                source_analyzer="packer_indicators",
                finding_type="DYNAMIC_CODE_LOADING_MARKER",
                title="Dynamic code-loading API marker",
                severity="MEDIUM",
                confidence="LOW",
                evidence=item,
                interpretation="A dynamic code-loading class name was found in DEX strings; no code loading was observed.",
            )

    # Certificate findings are metadata, not automatic threat indicators.
    certificate_result = analyzers.get("certificate", {}).get("data")

    if isinstance(certificate_result, dict):
        verification = certificate_result.get(
            "signature_verification", {}
        )

        _add_finding(
            findings=findings,
            finding_id="CERT-0001",
            source_analyzer="certificate",
            finding_type="SIGNING_METADATA",
            title="APK signing metadata",
            severity="INFORMATIONAL",
            confidence="HIGH",
            evidence={
                "is_signed": certificate_result.get("is_signed"),
                "signature_schemes": certificate_result.get(
                    "signature_schemes", []
                ),
                "certificates": certificate_result.get(
                    "certificates", []
                ),
                "signature_verification": verification,
            },
            interpretation=(
                "Certificate metadata was extracted. This result does not "
                "independently establish complete APK signature validity "
                "or whether the signer is trustworthy."
            ),
        )

    return findings


def build_unified_evidence(apk_path):
    """Run available analyzers and assemble a unified evidence package."""

    path = Path(apk_path).expanduser().resolve()

    # Validation is collected first. Other analyzers may still provide
    # partial evidence even when ZIP validation fails.
    validation = run_analyzer(
        "apk_validation",
        validate_apk,
        path,
    )

    analyzer_functions = {
        "manifest": analyze_manifest,
        "certificate": analyze_certificate,
        "hardcoded_data": analyze_hardcoded_data,
        "network_indicators": analyze_network_indicators,
        "ioc_extraction": analyze_iocs,
        "native_libraries": analyze_native_libraries,
        "packer_indicators": analyze_packer_indicators,
        "static_api": analyze_static_indicators,
    }

    analyzers = {}

    for name, function in analyzer_functions.items():
        analyzers[name] = run_analyzer(
            name,
            function,
            path,
        )

    analyzers["dynamic_analysis"] = {
        "status": "NOT_PERFORMED",
        "started_at": datetime.now(timezone.utc).isoformat(),
        "error_count": 0,
        "errors": [],
        "warnings": ["Dynamic execution, emulator screenshots, and packet capture require a separately configured isolated Android sandbox."],
        "data": {
            "runtime_execution_performed": False,
            "emulator_available": False,
            "network_capture_performed": False,
            "screenshots_collected": False,
        },
    }

    # Keep input validation visible beside analyzer coverage. A failed
    # validation does not discard partial evidence from other analyzers.
    analyzers["apk_validation"] = validation

    manifest_data = analyzers.get("manifest", {}).get("data")

    if isinstance(manifest_data, dict):
        analyzers["permissions"] = run_analyzer(
            "permissions",
            lambda unused_path: analyze_permissions(manifest_data),
            path,
        )
    else:
        analyzers["permissions"] = {
            "status": "SKIPPED",
            "error_count": 1,
            "errors": [
                "Permission analysis requires successful manifest extraction."
            ],
            "data": None,
        }

    findings = normalize_findings(analyzers)
    risk_assessment = assess_static_risk(analyzers)
    mitre_mapping = map_static_evidence(analyzers)

    successful = [
        name for name, result in analyzers.items()
        if result.get("status") == "COMPLETED"
    ]

    failed = [
        name for name, result in analyzers.items()
        if result.get("status") in {"ERROR", "SKIPPED"}
    ]

    warnings = [
        name for name, result in analyzers.items()
        if result.get("status") == "COMPLETED_WITH_WARNINGS"
    ]
    not_performed = [
        name for name, result in analyzers.items()
        if result.get("status") == "NOT_PERFORMED"
    ]

    package_name = (
        manifest_data.get("package_name")
        if isinstance(manifest_data, dict)
        else None
    )

    hashes = {}
    file_size = None

    if isinstance(validation.get("data"), dict):
        validation_data = validation["data"]
        hashes = validation_data.get("hashes", {})
        file_size = validation_data.get("file_size_bytes")

    return {
        "schema_version": "1.0",
        "report_type": "ANDROID_STATIC_SECURITY_EVIDENCE",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "apk": {
            "file_name": path.name,
            "file_path": str(path),
            "file_size_bytes": file_size,
            "hashes": hashes,
            "package_name": package_name,
        },
        "verdict": {
            "status": "NOT_DETERMINED",
            "analysis_status": (
                "COMPLETED_WITH_ERRORS"
                if failed
                else "COMPLETED_WITH_WARNINGS"
                if warnings or not_performed
                else "COMPLETED"
            ),
            "static_risk_status": risk_assessment["status"],
            "ml_classification_status": "NOT_RUN",
            "final_verdict_status": "NOT_DETERMINED",
            "reason": (
                "The evidence collection stage does not automatically "
                "classify the APK as malicious or benign."
            ),
        },
        "coverage": {
            "analyzers_total": len(analyzers),
            "completed": successful,
            "completed_with_warnings": warnings,
            "failed_or_skipped": failed,
            "not_performed": not_performed,
            "analyzer_count": len(analyzers),
        },
        "analyzers": analyzers,
        "normalized_findings": findings,
        "risk_assessment": risk_assessment,
        "mitre_attack_mapping": mitre_mapping,
        "limitations": [
            "Static analysis only; the APK is not executed.",
            "Analyzer coverage and output quality vary by file format.",
            "Manifest or archive parsing failures can limit coverage.",
            "An extracted string does not establish runtime behavior.",
            "API references and permissions do not independently prove intent.",
            "Certificate metadata extraction is not complete signature verification.",
            "Native library review inventories ELF files and printable strings; it does not disassemble or execute native code.",
            "MITRE ATT&CK mappings are static capability correlations, not observed technique execution.",
            "Duplicate indicators may appear in different analyzers; their source "
            "records are preserved for correlation.",
            "Severity and confidence are separate fields and are not a "
            "calibrated probability of malware.",
        ],
    }


def generate_report(apk_path, output_path=None):
    """Generate original and correlated evidence reports."""

    report = build_unified_evidence(apk_path)

    apk_path = Path(apk_path).expanduser().resolve()

    if output_path is None:
        output_path = (
            apk_path.parent
            / f"{apk_path.stem}_unified_evidence.json"
        )
    else:
        output_path = Path(output_path).expanduser().resolve()

    output_path.parent.mkdir(parents=True, exist_ok=True)

    # 1. Preserve the original, complete evidence report.
    with open(output_path, "w", encoding="utf-8") as output_file:
        json.dump(
            report,
            output_file,
            indent=2,
            ensure_ascii=False,
        )

    # 2. Correlate findings without deleting original evidence.
    correlation = correlate_evidence(
        report.get("normalized_findings", [])
    )

    # 3. Create a separate report for investigation and AI analysis.
    correlated_report = {
        "schema_version": "1.0",
        "report_type": "CORRELATED_ANDROID_APK_EVIDENCE",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "apk": report.get("apk", {}),
        "coverage": report.get("coverage", {}),
        "risk_assessment": report.get("risk_assessment", {}),
        "mitre_attack_mapping": report.get("mitre_attack_mapping", {}),
        "verdict": {
            "status": "NOT_DETERMINED",
            "analysis_status": report.get("verdict", {}).get("analysis_status", "UNKNOWN"),
            "static_risk_status": report.get("verdict", {}).get("static_risk_status", "UNKNOWN"),
            "ml_classification_status": "NOT_RUN",
            "final_verdict_status": "NOT_DETERMINED",
            "reason": (
                "Evidence correlation groups related observations. "
                "It does not independently determine whether the APK "
                "is malicious or benign."
            ),
        },
        "correlation_statistics": correlation["statistics"],
        "correlated_findings": correlation["correlated_findings"],
        "limitations": (
            report.get("limitations", [])
            + correlation["limitations"]
        ),
    }

    correlated_path = output_path.with_name(
        f"{apk_path.stem}_correlated_evidence.json"
    )

    with open(correlated_path, "w", encoding="utf-8") as output_file:
        json.dump(
            correlated_report,
            output_file,
            indent=2,
            ensure_ascii=False,
        )

    investigation_path = write_investigation_report(output_path)

    return {
        "original_output_file": str(output_path),
        "correlated_output_file": str(correlated_path),
        "investigation_report_file": str(investigation_path),
        "package_name": report["apk"]["package_name"],
        "original_finding_count": len(
            report.get("normalized_findings", [])
        ),
        "correlation_statistics": correlation["statistics"],
        "coverage": report["coverage"],
        "verdict": report["verdict"]["status"],
    }

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(
            "Usage: python -m src.report_generator <path-to-apk> "
            "[output-json-path]"
        )
        sys.exit(1)

    apk_file = sys.argv[1]
    output_file = sys.argv[2] if len(sys.argv) > 2 else None

    try:
        summary = generate_report(apk_file, output_file)
        print(json.dumps(summary, indent=2, ensure_ascii=False))
    except Exception as error:
        print(f"Report generation failed: {type(error).__name__}: {error}")
        sys.exit(1)
