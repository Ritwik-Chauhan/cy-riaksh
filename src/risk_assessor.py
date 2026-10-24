"""Conservative, evidence-linked static risk prioritization rules.

The score is a review-priority heuristic. It is not a malware probability or
verdict. Network indicators do not add risk by themselves because a URL,
domain, or IP address alone does not establish command-and-control behavior.
"""

from __future__ import annotations

from collections.abc import Mapping


def _analyzer_data(analyzers: Mapping, name: str) -> tuple[bool, dict]:
    result = analyzers.get(name, {})
    if not isinstance(result, dict):
        return False, {}
    data = result.get("data")
    completed = result.get("status") in {"COMPLETED", "COMPLETED_WITH_WARNINGS"}
    return completed and isinstance(data, dict), data if isinstance(data, dict) else {}


def assess_static_risk(analyzers: Mapping) -> dict:
    """Score distinct permission/API/secret evidence with explainable weights."""
    contributors = []
    seen = set()
    permission_ready, permission_data = _analyzer_data(analyzers, "permissions")
    api_ready, api_data = _analyzer_data(analyzers, "static_api")
    hardcoded_ready, hardcoded_data = _analyzer_data(analyzers, "hardcoded_data")

    if permission_ready:
        # One contribution per exact declared permission. The analyzer's
        # heuristic base_risk is mapped to a bounded review weight (0..9).
        for item in permission_data.get("permission_findings", []):
            if not isinstance(item, dict):
                continue
            name = item.get("permission")
            if not isinstance(name, str) or not name:
                continue
            identity = ("permission", name)
            if identity in seen:
                continue
            seen.add(identity)
            base_risk = item.get("base_risk")
            if not isinstance(base_risk, (int, float)):
                continue
            weight = min(max(int(base_risk), 0), 3) * 3
            if weight:
                contributors.append({
                    "evidence_id": f"permission:{name}",
                    "source_analyzer": "permissions",
                    "observed_evidence": name,
                    "reason": item.get("reason") or "Permission heuristic marks this capability for review.",
                    "weight": weight,
                    "confidence": "MEDIUM",
                    "limitations": "A declared permission does not prove runtime use or malicious intent.",
                })

    if api_ready:
        severity_weights = {"CRITICAL": 8, "HIGH": 5, "MEDIUM": 3, "LOW": 1}
        for item in api_data.get("findings", []):
            if not isinstance(item, dict):
                continue
            reference = item.get("api_reference")
            method = item.get("api_method")
            if not reference:
                continue
            # Group by configured category so many API methods implementing
            # one capability cannot multiply the same behavioral signal.
            category = str(item.get("category") or "UNCATEGORIZED")
            identity = ("api_category", category)
            if identity in seen:
                continue
            seen.add(identity)
            severity = str(item.get("severity", "")).upper()
            weight = severity_weights.get(severity, 0)
            if weight:
                contributors.append({
                    "evidence_id": f"api-category:{category}",
                    "source_analyzer": "static_api",
                    "observed_evidence": {
                        "api_reference": reference,
                        "api_method": method,
                        "category": category,
                        "severity": severity,
                    },
                    "reason": item.get("description") or "Configured static API rule matched this reference.",
                    "weight": weight,
                    "confidence": "MEDIUM",
                    "limitations": "A DEX method reference does not prove that the code executes or is malicious.",
                })

    if hardcoded_ready:
        secret_types = {"POTENTIAL_API_KEY", "POTENTIAL_ACCESS_TOKEN", "POTENTIAL_PASSWORD", "PRIVATE_KEY_MARKER"}
        distinct_secret_types = set()
        for item in hardcoded_data.get("findings", []):
            if not isinstance(item, dict):
                continue
            kind = str(item.get("type") or item.get("indicator_type") or "").upper()
            if kind not in secret_types:
                continue
            distinct_secret_types.add(kind)
        # Bound the contribution so repeated strings cannot inflate the score.
        for kind in sorted(distinct_secret_types):
            identity = ("secret_type", kind)
            if identity in seen:
                continue
            seen.add(identity)
            contributors.append({
                "evidence_id": f"hardcoded:{kind}",
                "source_analyzer": "hardcoded_data",
                "observed_evidence": {"indicator_type": kind, "value": "REDACTED"},
                "reason": "A secret-like string pattern was detected and should be validated in context.",
                "weight": 5,
                "confidence": "LOW",
                "limitations": "The matched value may be a placeholder, test value, or false positive; the value is withheld.",
            })

    # Cap each evidence family so broad but ordinary app functionality and
    # multiple correlated rule matches do not dominate the report.
    caps = {"permissions": 12, "static_api": 12, "hardcoded_data": 10}
    raw_by_source = {
        source: sum(item["weight"] for item in contributors if item["source_analyzer"] == source)
        for source in caps
    }
    applied_by_source = {
        source: min(raw_by_source[source], cap)
        for source, cap in caps.items()
    }
    for item in contributors:
        source = item["source_analyzer"]
        raw = raw_by_source[source]
        factor = applied_by_source[source] / raw if raw else 0.0
        item["applied_weight"] = round(item["weight"] * factor, 2)
    raw_score = sum(applied_by_source.values())
    score = round(raw_score)
    assessed = permission_ready or api_ready or hardcoded_ready
    if not assessed:
        category = "INDETERMINATE"
        score_value = None
        status = "INSUFFICIENT_EVIDENCE"
    else:
        category = "LOW" if score < 5 else "MEDIUM" if score < 13 else "HIGH" if score < 25 else "CRITICAL"
        score_value = score
        status = "PRELIMINARY_STATIC_ASSESSMENT"

    return {
        "status": status,
        "score": score_value,
        "score_scale": "0-34 heuristic review-priority points; capped sum of distinct evidence weights",
        "category": category,
        "contributors": contributors,
        "score_calculation": {
            "raw_points_by_evidence_family": raw_by_source,
            "caps_by_evidence_family": caps,
            "applied_points_by_evidence_family": applied_by_source,
            "applied_score_sum": score,
        },
        "rules": {
            "permission_weight": "min(permission base_risk, 3) * 3 per unique exact permission",
            "api_weight": {"CRITICAL": 8, "HIGH": 5, "MEDIUM": 3, "LOW": 1},
            "potential_secret_weight": "5 per distinct secret-like pattern type; raw values are never included",
            "evidence_family_caps": caps,
            "category_thresholds": {"LOW": "0-4", "MEDIUM": "5-12", "HIGH": "13-24", "CRITICAL": "25-34"},
            "network_indicators": "No score by themselves; C2 is not inferred from generic endpoints",
            "deduplication": "Exact permission name, API reference and method, or secret pattern type is counted once",
        },
        "interpretation": "This prioritizes static evidence for analyst review. It is not an ML probability, benign/malicious classification, or final verdict.",
        "limitations": [
            "Scores depend on analyzer coverage and configured rules.",
            "Static references do not establish runtime behavior.",
            "Related API and permission evidence may describe overlapping capabilities; source caps reduce, but do not eliminate, overlap.",
        ],
    }
