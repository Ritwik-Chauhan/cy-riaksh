"""Render an evidence-linked Markdown investigation report from pipeline JSON."""
from __future__ import annotations

import json
from pathlib import Path


def _cell(value) -> str:
    if isinstance(value, (dict, list)):
        value = json.dumps(value, ensure_ascii=False, sort_keys=True)
    return str(value if value is not None else "Unknown").replace("|", "\\|").replace("\n", " ")


def render_investigation_report(report: dict) -> str:
    apk = report.get("apk") or {}
    verdict = report.get("verdict") or {}
    risk = report.get("risk_assessment") or {}
    ml = report.get("ml_classification") or {}
    analyzers = report.get("analyzers") or {}
    coverage = report.get("coverage") or {}
    cv = (ml.get("evaluation_summary") or {}).get("cross_validation") or {}
    certificate_data = (analyzers.get("certificate", {}).get("data") or {})
    signature_verification = certificate_data.get("signature_verification") or {}
    lines = [
        f"# Android APK Investigation Report: {apk.get('file_name') or 'Unknown APK'}",
        "",
        "> Automated static-analysis report. Findings describe extracted evidence and do not establish runtime behavior or malicious intent.",
        "",
        "## Executive summary",
        "",
        f"- **Package:** {_cell(apk.get('package_name'))}",
        f"- **Version:** {_cell((analyzers.get('manifest', {}).get('data') or {}).get('version_name'))}",
        f"- **SHA-256:** `{_cell((apk.get('hashes') or {}).get('sha256'))}`",
        f"- **Final automated verdict:** **{_cell(verdict.get('final_verdict_status', verdict.get('status', 'NOT_DETERMINED')))}**",
        f"- **Verdict basis:** {_cell(verdict.get('verdict_basis'))}",
        f"- **Static risk review priority:** {_cell(risk.get('category'))} ({_cell(risk.get('score'))} / 34 heuristic points)",
        f"- **ML scores:** {_cell(ml.get('model_scores'))}",
        f"- **ML feature coverage:** {_cell(ml.get('feature_coverage'))}",
        f"- **Model reliability:** {_cell(ml.get('reliability'))}",
        f"- **5-fold cross-validation:** {_cell(cv.get('balanced_accuracy'))} balanced accuracy at fixed 0.50 threshold; malware recall {_cell((cv.get('precision_recall_f1_support') or {}).get('YES', {}).get('recall'))}",
        f"- **Analyzer coverage:** {len(coverage.get('completed', []))} completed; {len(coverage.get('completed_with_warnings', []))} with warnings; {len(coverage.get('failed_or_skipped', []))} failed or skipped",
        "",
        "## APK details and signing",
        "",
        f"- **File size:** {_cell(apk.get('file_size_bytes'))} bytes",
        f"- **Package:** {_cell(apk.get('package_name'))}",
        f"- **MD5 / SHA-1 / SHA-256:** `{_cell((apk.get('hashes') or {}).get('md5'))}` / `{_cell((apk.get('hashes') or {}).get('sha1'))}` / `{_cell((apk.get('hashes') or {}).get('sha256'))}`",
        f"- **Signing metadata:** {_cell((analyzers.get('certificate', {}).get('data') or {}).get('signature_schemes'))}",
        f"- **Signature verification:** {_cell(signature_verification.get('status', 'NOT_PERFORMED'))} via {_cell(signature_verification.get('verification_tool'))}",
        "",
        "### Signer certificates",
        "",
        "| Subject | Issuer | Validity | SHA-256 fingerprint | Key |",
        "|---|---|---|---|---|",
        "## Findings",
        "",
        "| ID | Severity | Finding | Source | Interpretation |",
        "|---|---|---|---|---|",
    ]
    certificates = certificate_data.get("certificates", [])
    for cert in certificates:
        validity = f"{cert.get('valid_from')} to {cert.get('valid_to')}"
        lines.append("| " + " | ".join(_cell(value) for value in (
            cert.get("subject"), cert.get("issuer"), validity,
            cert.get("sha256_fingerprint"), cert.get("public_key"),
        )) + " |")
    if not certificates:
        lines.append("| - | - | - | No signer certificate metadata available | - |")
    lines.extend(["", "Signature validity establishes APK integrity under the signer key; it does not establish signer trust or application safety."])
    findings = report.get("normalized_findings") or []
    if findings:
        for item in findings[:250]:
            lines.append("| " + " | ".join(_cell(item.get(key)) for key in ("finding_id", "severity", "title", "source_analyzer", "interpretation")) + " |")
    else:
        lines.append("| - | - | No normalized static findings | - | No matches were returned by enabled analyzers. |")
    if len(findings) > 250:
        lines.extend(["", f"_Showing the first 250 of {len(findings)} findings. See the unified JSON report for all records._"])

    permission_data = (analyzers.get("permissions") or {}).get("data") or {}
    lines.extend(["", "## Permissions", "", "| Permission | Protection level | Classification | SDK source | Review indicator | Explanation |", "|---|---|---|---|---|---|"])
    permissions = permission_data.get("permission_findings", [])
    for item in permissions[:250]:
        lines.append("| " + " | ".join(_cell(value) for value in (
            item.get("permission"), item.get("protection_level"),
            item.get("protection_classification"), item.get("protection_level_api"),
            item.get("suspicious_indicator"), item.get("reason"),
        )) + " |")
    if not permissions:
        lines.append("| - | - | - | - | - | No permission records were available. |")

    mitre = report.get("mitre_attack_mapping") or {}
    lines.extend(["", "## MITRE ATT&CK Mobile references", "", "| Technique | Assessment | Evidence | Reference |", "|---|---|---|---|"])
    mappings = mitre.get("mappings", [])
    for item in mappings:
        label = f"{item.get('technique_id')} {item.get('technique_name')}"
        link = f"[{item.get('technique_id')}](<{item.get('url')}>)" if item.get("url") else "-"
        lines.append("| " + " | ".join((_cell(label), _cell(item.get("assessment")), _cell(item.get("evidence")), link)) + " |")
    if not mappings:
        lines.append("| - | No static capability mapping | - | - |")
    lines.extend(["", "ATT&CK rows are static capability correlations only. They do not claim technique execution."])

    native = (analyzers.get("native_libraries") or {}).get("data") or {}
    lines.extend(["", "## Native libraries", "", "| Library | ABI | Size | SHA-256 | ELF machine |", "|---|---|---:|---|---|"])
    for item in native.get("libraries", []):
        lines.append("| " + " | ".join(_cell(item.get(key)) for key in ("path", "abi", "size_bytes", "sha256", "machine")) + " |")
    if not native.get("libraries"):
        lines.append("| - | - | - | - | No native .so libraries found or inventory unavailable. |")

    packer = (analyzers.get("packer_indicators") or {}).get("data") or {}
    lines.extend(["", "## Packer and dynamic-loading indicators", "", f"- **Assessment:** {_cell(packer.get('assessment', 'UNAVAILABLE'))}", f"- **Known marker hits:** {_cell(packer.get('packer_marker_hits', []))}", f"- **Dynamic-loading API markers:** {_cell(packer.get('dynamic_code_loading_markers', []))}", "", "These are low-confidence static string matches. Their presence does not prove packing or runtime code loading; absence does not prove that the APK is unpacked."])

    iocs = (analyzers.get("ioc_extraction") or {}).get("data") or {}
    lines.extend(["", "## Extracted indicators", "", "| Type | Value | Source file | Confidence |", "|---|---|---|---|"])
    for item in iocs.get("findings", [])[:250]:
        lines.append("| " + " | ".join(_cell(item.get(key)) for key in ("indicator_type", "value", "source_file", "confidence")) + " |")
    if not iocs.get("findings"):
        lines.append("| - | No printable-string indicators extracted | - | - |")
    if len(iocs.get("findings", [])) > 250:
        lines.append(f"| … | First 250 of {len(iocs['findings'])} shown | - | - |")

    lines.extend(["", "## Analyzer coverage and warnings", "", "| Analyzer | Status | Warnings / errors |", "|---|---|---|"])
    for name, result in analyzers.items():
        issues = result.get("warnings", []) + result.get("errors", [])
        lines.append(f"| {_cell(name)} | {_cell(result.get('status'))} | {_cell(issues)} |")
    lines.extend([
        "",
        "## Methodology and limitations",
        "",
        "The pipeline parses the APK archive and Android manifest, reads DEX method references and printable strings, inventories ELF `.so` files and selected printable strings, extracts static indicators, correlates related findings, and applies a dataset-trained Random Forest when sufficient model-feature coverage is available.",
        "",
        "Dynamic execution, emulator screenshots, packet capture, endpoint reachability, and data-exfiltration confirmation were not performed. Native code was not disassembled or executed. APK signature validity is only established when the report says VERIFIED; an unavailable verifier is reported explicitly. A valid signature does not establish signer trust. Potential secrets are redacted where supported. Model scores are not calibrated probabilities.",
        "",
        "## Conclusion",
        "",
        f"Automated conclusion: **{_cell(verdict.get('final_verdict_status', verdict.get('status', 'NOT_DETERMINED')))}**. Review the evidence, analyzer coverage, and limitations above before making a human analyst decision.",
        "",
    ])
    return "\n".join(lines)


def write_investigation_report(unified_json_path: str | Path) -> Path:
    unified_json_path = Path(unified_json_path)
    report = json.loads(unified_json_path.read_text(encoding="utf-8"))
    markdown_path = unified_json_path.with_name(unified_json_path.stem.replace("_unified_evidence", "") + "_investigation_report.md")
    markdown_path.write_text(render_investigation_report(report), encoding="utf-8")
    return markdown_path
