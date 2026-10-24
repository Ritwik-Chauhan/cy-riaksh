"""
Evidence Correlation Layer
Groups duplicate indicators while preserving their original evidence.

This module does not determine whether an APK is malicious.
"""

import hashlib
import json
import re
from urllib.parse import urlsplit, urlunsplit


INDICATOR_TYPES = {
    "DOMAIN",
    "URL",
    "IPV4",
    "IPV4_ADDRESS",
    "EMAIL_ADDRESS",
    "EMBEDDED_INDICATOR",
}

SEVERITY_ORDER = {
    "UNKNOWN": 0,
    "INFORMATIONAL": 1,
    "LOW": 2,
    "MEDIUM": 3,
    "HIGH": 4,
    "CRITICAL": 5,
}


def stable_id(value):
    """Create a deterministic ID for a correlated evidence group."""
    digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]
    return f"CORR-{digest.upper()}"


def _evidence_dict(finding):
    """Return evidence as a mapping, preserving unexpected values safely."""
    evidence = finding.get("observed_evidence")
    if isinstance(evidence, dict):
        return evidence
    if evidence is None:
        return {}
    return {"evidence": evidence}


def get_indicator_value(finding):
    """Extract an indicator value from the normalized finding."""

    evidence = _evidence_dict(finding)

    value = (
        evidence.get("value")
        or evidence.get("evidence")
        or evidence.get("permission")
        or finding.get("title")
        or ""
    )

    return str(value).strip()


def normalize_indicator(finding):
    """
    Normalize indicators conservatively.

    Domains are case-insensitive.
    URLs retain their paths and queries.
    Email addresses are normalized to lowercase for grouping.
    Other indicators retain their original value.
    """

    kind = str(finding.get("finding_type", "UNKNOWN")).upper()
    value = get_indicator_value(finding)

    if kind == "DOMAIN":
        return value.rstrip(".").lower()

    if kind == "URL":
        try:
            parts = urlsplit(value)

            if parts.scheme and parts.netloc:
                return urlunsplit((
                    parts.scheme.lower(),
                    parts.netloc.lower(),
                    parts.path,
                    parts.query,
                    parts.fragment,
                ))
        except ValueError:
            pass

        return value

    if kind == "EMAIL_ADDRESS":
        return value.lower()

    if kind == "IPV4_ADDRESS":
        return value

    return value


def get_provenance(finding):
    """Preserve available analyzer and source-location information."""

    evidence = _evidence_dict(finding)

    provenance = {
        "finding_id": finding.get("finding_id"),
        "source_analyzer": finding.get("source_analyzer"),
        "source_references": finding.get("source_references") or [],
        "source_file": (
            evidence.get("source_file")
            or evidence.get("file_name")
        ),
        "offset": evidence.get("offset"),
        "encoding": evidence.get("encoding"),
        "evidence_type": evidence.get("evidence_type"),
        "caller_class": evidence.get("caller_class"),
        "caller_method": evidence.get("caller_method"),
        "evidence": evidence.get("evidence"),
        "sources": evidence.get("sources", []),
        "occurrences": evidence.get("occurrences"),
    }

    # Keep only populated fields; do not fabricate missing locations.
    return {
        key: value
        for key, value in provenance.items()
        if value not in (None, "", [])
    }


def correlate_evidence(findings):
    """
    Group duplicate network/embedded indicators.

    Non-indicator findings remain separate because two API references
    or permissions with similar titles may represent different evidence.
    """

    groups = {}
    independent_findings = []

    for finding in findings:
        original_kind = str(finding.get("finding_type", "UNKNOWN")).upper()
        kind = "IPV4_ADDRESS" if original_kind == "IPV4" else original_kind

        if kind not in INDICATOR_TYPES:
            independent_findings.append({
                "correlation_id": finding.get("finding_id"),
                "finding_type": kind,
                "title": finding.get("title"),
                "severity": finding.get("severity", "UNKNOWN"),
                "confidence": finding.get("confidence", "UNKNOWN"),
                "source_analyzers": [
                    finding.get("source_analyzer", "unknown")
                ],
                "occurrence_count": 1,
                "provenance": [get_provenance(finding)],
                "original_findings": [finding],
                "interpretation": finding.get("interpretation"),
                "malware_verdict": "NOT_DETERMINED",
            })
            continue

        value = normalize_indicator(finding)

        if not value:
            independent_findings.append({
                "correlation_id": finding.get("finding_id"),
                "finding_type": kind,
                "title": finding.get("title"),
                "severity": finding.get("severity", "UNKNOWN"),
                "confidence": finding.get("confidence", "UNKNOWN"),
                "source_analyzers": [
                    finding.get("source_analyzer", "unknown")
                ],
                "occurrence_count": 1,
                "provenance": [get_provenance(finding)],
                "original_findings": [finding],
                "interpretation": finding.get("interpretation"),
                "malware_verdict": "NOT_DETERMINED",
            })
            continue

        # DOMAIN and URL remain separate types.
        # An exact URL may be duplicated across analyzers, but a domain
        # and a URL are not interchangeable evidence.
        key = f"{kind}|{value}"

        if key not in groups:
            groups[key] = {
                "correlation_id": stable_id(key),
                "finding_type": kind,
                "normalized_value": value,
                "title": value,
                "severity": "UNKNOWN",
                "confidence": "UNKNOWN",
                "source_analyzers": [],
                "occurrence_count": 0,
                "provenance": [],
                "original_findings": [],
                "interpretation": (
                    "Indicator extracted from static evidence. "
                    "Its presence alone does not establish malicious activity."
                ),
                "malware_verdict": "NOT_DETERMINED",
            }

        group = groups[key]

        group["original_findings"].append(finding)
        group["provenance"].append(get_provenance(finding))

        analyzer = finding.get("source_analyzer", "unknown")
        if analyzer not in group["source_analyzers"]:
            group["source_analyzers"].append(analyzer)

        evidence = _evidence_dict(finding)
        count = evidence.get("occurrences", evidence.get("occurrence_count", 1))

        if not isinstance(count, int) or count < 1:
            count = 1

        group["occurrence_count"] += count

        severity = str(finding.get("severity", "UNKNOWN")).upper()
        current = group["severity"]

        if SEVERITY_ORDER.get(severity, 0) > SEVERITY_ORDER.get(current, 0):
            group["severity"] = severity

        confidence = str(finding.get("confidence", "UNKNOWN")).upper()

        if group["confidence"] == "UNKNOWN" and confidence != "UNKNOWN":
            group["confidence"] = confidence

    correlated = list(groups.values()) + independent_findings

    # Stable ordering makes reports easier to compare between runs.
    correlated.sort(
        key=lambda item: (
            item.get("finding_type", ""),
            item.get("title") or "",
            item.get("correlation_id") or "",
        )
    )

    stats = {
        "original_finding_count": len(findings),
        "correlated_record_count": len(correlated),
        "indicator_group_count": len(groups),
        "independent_finding_count": len(independent_findings),
        "records_grouped": len(findings) - len(correlated),
        "groups_with_multiple_records": sum(
            1 for group in groups.values()
            if len(group["original_findings"]) > 1
        ),
    }

    return {
        "statistics": stats,
        "correlated_findings": correlated,
        "limitations": [
            "Correlation groups matching normalized indicator values; "
            "it does not establish maliciousness.",
            "DOMAIN and URL findings are kept as separate evidence types.",
            "Occurrence counts combine analyzer-provided occurrence counts "
            "and may count one underlying source occurrence in more than one analyzer.",
            "Source locations are preserved only when the original "
            "finding supplies them.",
            "Independent API, permission, and certificate findings "
            "are retained separately.",
            "Severity and confidence are inherited from the available "
            "findings and are not independently validated.",
        ],
    }
