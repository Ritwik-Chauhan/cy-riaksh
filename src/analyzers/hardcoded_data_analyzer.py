"""DEX-only hardcoded indicator scan with redacted secret candidates."""
import hashlib
import ipaddress
import re
from collections import defaultdict
from pathlib import Path
from urllib.parse import urlsplit

from androguard.misc import AnalyzeAPK
from androguard.core.dex import DEX

PATTERNS = {
    "POTENTIAL_API_KEY": re.compile(r"""(?i)\b(?:api[_-]?key|apikey|client[_-]?secret)\s*[:=]\s*["']?([A-Za-z0-9*./+=_-]{8,})"""),
    "POTENTIAL_ACCESS_TOKEN": re.compile(r"""(?i)\b(?:access[_-]?token|auth[_-]?token|bearer[_-]?token)\s*[:=]\s*["']?([A-Za-z0-9_./+=-]{8,})"""),
    "POTENTIAL_PASSWORD": re.compile(r"""(?i)\b(?:password|passwd|pwd)\s*[:=]\s*["']([^"']{4,})["']"""),
    "PRIVATE_KEY_MARKER": re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----", re.I),
    "EMAIL_ADDRESS": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    "URL": re.compile(r"""(?i)\b(?:https?|wss?|ftp)://[^\s"'<>]+"""),
    "IPV4": re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])"),
}
SECRET_TYPES = {"POTENTIAL_API_KEY", "POTENTIAL_ACCESS_TOKEN", "POTENTIAL_PASSWORD", "PRIVATE_KEY_MARKER"}
PLACEHOLDERS = {"your_api_key", "your_token_here", "example_password", "changeme", "placeholder", "undefined", "null", "xxxxxxxx"}


def _valid_ip(value):
    try:
        ipaddress.IPv4Address(value)
        return True
    except ipaddress.AddressValueError:
        return False


def _redacted(value):
    digest = hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()
    if len(value) <= 8:
        visible = value[:2] + "..."
    else:
        visible = value[:4] + "..." + value[-3:]
    return visible, digest


def _safe_context(value):
    safe = value
    for kind in SECRET_TYPES:
        pattern = PATTERNS[kind]
        if kind == "PRIVATE_KEY_MARKER":
            safe = pattern.sub("[PRIVATE KEY MARKER REDACTED]", safe)
        else:
            safe = pattern.sub(lambda m: m.group(0).replace(m.group(1), "[REDACTED]"), safe)
    return safe[:240]


def analyze_hardcoded_data(file_path):
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"APK not found: {path}")
    if path.suffix.lower() != ".apk":
        raise ValueError("Input file must have a .apk extension.")
    apk, dex_blobs, analysis = AnalyzeAPK(str(path))
    # Link DEX string references back to the methods that load them. Keep this
    # bounded because popular strings can have hundreds of callers.
    string_callers = {}
    for string_analysis in analysis.get_strings():
        value = string_analysis.get_value()
        callers = []
        for _class_analysis, method_analysis in string_analysis.get_xref_from():
            method = method_analysis.get_method()
            if method is None:
                continue
            callers.append({
                "caller_class": method.get_class_name(),
                "caller_method": method.get_name(),
                "caller_signature": method.get_descriptor(),
            })
            if len(callers) == 8:
                break
        if callers:
            string_callers.setdefault(value, callers)
    grouped = defaultdict(list)
    scanned = 0
    errors = []
    for index, blob in enumerate(dex_blobs):
        source = "classes.dex" if index == 0 else f"classes{index + 1}.dex"
        try:
            dex_object = blob if hasattr(blob, "get_strings") else DEX(blob)
            strings = dex_object.get_strings()
        except Exception as exc:
            errors.append(f"{source}: {type(exc).__name__}")
            continue
        for text in strings:
            if not isinstance(text, str) or not text:
                continue
            scanned += 1
            for kind, pattern in PATTERNS.items():
                for match in pattern.finditer(text):
                    value = match.group(1) if kind in SECRET_TYPES and match.lastindex else match.group(0)
                    if kind == "IPV4" and not _valid_ip(value):
                        continue
                    if kind in SECRET_TYPES and value.lower() in PLACEHOLDERS:
                        continue
                    secret = kind in SECRET_TYPES
                    output_value, digest = _redacted(value) if secret else (value, None)
                    key = (kind, digest if secret else value.lower())
                    grouped[key].append({
                        "source_file": source,
                        "evidence": _safe_context(text),
                        "offset": match.start(),
                        "code_callers": string_callers.get(text, []),
                    })
                    grouped[key + ("metadata",)] = [{"type": kind, "value": output_value, "sha256": digest, "redacted": secret}]

    findings = []
    for key, occurrences in sorted(grouped.items(), key=lambda item: str(item[0])):
        if key[-1:] == ("metadata",):
            continue
        metadata = grouped[key + ("metadata",)][0]
        findings.append({
            "type": metadata["type"],
            "category": "POTENTIAL_SECRET" if metadata["redacted"] else metadata["type"],
            "value": metadata["value"],
            "value_sha256": metadata["sha256"],
            "redacted": metadata["redacted"],
            "occurrences": len(occurrences),
            "evidence": occurrences[:25],
            "confidence": "LOW" if metadata["redacted"] else "CANDIDATE",
        })
    return {
        "file_name": path.name,
        "status": "COMPLETED_WITH_WARNINGS" if errors else "COMPLETED",
        "analysis_scope": {"source": "DEX strings with method xrefs", "dex_files_found": len(dex_blobs), "strings_scanned": scanned, "runtime_analysis_performed": False},
        "strings_scanned": scanned,
        "findings_count": len(findings),
        "findings": findings,
        "summary": {"unique_indicators": len(findings), "potential_secrets": sum(item["redacted"] for item in findings)},
        "errors": errors,
        "limitations": [
            "Only DEX strings are inspected; resources, native libraries, and generated runtime data are outside this analyzer scope.",
            "When Androguard exposes a string xref, up to eight referencing DEX methods are included as code context; this does not prove the string is reachable at runtime.",
            "Secret patterns may match placeholders or test values; secret candidates are redacted and unverified.",
            "Static strings do not establish runtime use or malicious intent.",
        ],
        "interpretation": "STATIC_STRING_MATCHES_REQUIRE_CONTEXT" if findings else "NO_MATCHES_WITHIN_DEX_STRING_SCOPE",
    }
