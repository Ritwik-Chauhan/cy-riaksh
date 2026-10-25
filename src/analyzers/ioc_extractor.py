import hashlib
import ipaddress
import re
import zipfile
from collections import Counter
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit


# This module extracts indicators from files inside an APK.
# Extracted indicators are evidence for investigation, not proof of malware.

MIN_STRING_LENGTH = 4
MAX_ARCHIVE_ENTRY_BYTES = 64 * 1024 * 1024

STRING_PATTERN = re.compile(rb"[\x20-\x7e]{4,}")

UTF16LE_PATTERN = re.compile(
    rb"(?:[\x20-\x7e]\x00){4,}"
)

URL_PATTERN = re.compile(
    r"""(?i)\b(?:https?|wss?|ftp)://[^\s"'<>]+"""
)

DOMAIN_PATTERN = re.compile(
    r"(?i)(?<![\w.-])"
    r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z]{2,63}"
    r"(?![\w.-])"
)

IPV4_PATTERN = re.compile(
    r"(?<![\w.])"
    r"(?:\d{1,3}\.){3}\d{1,3}"
    r"(?![\w.])"
)

EMAIL_PATTERN = re.compile(
    r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,63}\b"
)

GOOGLE_API_KEY_PATTERN = re.compile(
    r"\bAIza[0-9A-Za-z_-]{35}\b"
)

AWS_ACCESS_KEY_PATTERN = re.compile(
    r"\bAKIA[0-9A-Z]{16}\b"
)

GITHUB_TOKEN_PATTERN = re.compile(
    r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b"
)

JWT_PATTERN = re.compile(
    r"\beyJ[A-Za-z0-9_-]{5,}\."
    r"[A-Za-z0-9_-]{5,}\."
    r"[A-Za-z0-9_-]{5,}\b"
)

PRIVATE_KEY_PATTERN = re.compile(
    r"-----BEGIN "
    r"(?:RSA |EC |DSA |OPENSSH )?"
    r"PRIVATE KEY-----",
    re.IGNORECASE,
)

SECRET_ASSIGNMENT_PATTERN = re.compile(
    r"""(?i)\b(api[_-]?key|access[_-]?token|"""
    r"""client[_-]?secret|password|passwd|"""
    r"""secret[_-]?key|auth[_-]?token)\b"""
    r"""\s*[:=]\s*["']?"""
    r"""([A-Za-z0-9_./+=-]{8,})"""
)

CLOUD_DOMAIN_MARKERS = (
    "firebaseio.com",
    "firebasedatabase.app",
    "firebasestorage.googleapis.com",
    "cloudfunctions.net",
    "appspot.com",
    "amazonaws.com",
    "azurewebsites.net",
    "supabase.co",
)

SENSITIVE_QUERY_KEY = re.compile(
    r"(?i)(token|key|secret|password|passwd|auth|signature|credential)"
)


def redact_url_credentials(value):
    """Remove URL user-info and redact query parameters that look secret."""
    try:
        parts = urlsplit(value)
        host = parts.hostname or ""
        if ":" in host and not host.startswith("["):
            host = "[" + host + "]"
        netloc = host + (f":{parts.port}" if parts.port else "")
        query = urlencode([
            (key, "[REDACTED]" if SENSITIVE_QUERY_KEY.search(key) else val)
            for key, val in parse_qsl(parts.query, keep_blank_values=True)
        ])
        return urlunsplit((parts.scheme, netloc, parts.path, query, parts.fragment))
    except (ValueError, TypeError):
        return "[URL REDACTED]"

COMMON_TLDS = {
    "com",
    "org",
    "net",
    "edu",
    "gov",
    "mil",
    "int",
    "io",
    "dev",
    "app",
    "co",
    "uk",
    "in",
    "us",
    "ca",
    "au",
    "de",
    "fr",
    "jp",
    "cn",
    "info",
    "biz",
    "me",
    "ai",
    "tech",
    "cloud",
    "site",
    "online",
    "xyz",
    "name",
    "pro",
    "museum",
    "travel",
    "mobi",
    "tv",
    "ly",
    "gg",
    "be",
    "ch",
    "nl",
    "se",
    "no",
    "es",
    "it",
    "ru",
    "br",
    "nz",
    "za",
    "dev",
    "test",
}


def extract_printable_strings(data):
    """Extract ASCII and UTF-16LE printable strings from bytes."""

    results = []

    for match in STRING_PATTERN.finditer(data):
        text = match.group().decode("ascii", errors="ignore")

        results.append(
            {
                "text": text,
                "offset": match.start(),
                "encoding": "ASCII",
            }
        )

    for match in UTF16LE_PATTERN.finditer(data):
        try:
            text = match.group().decode("utf-16le")
        except UnicodeDecodeError:
            continue

        results.append(
            {
                "text": text,
                "offset": match.start(),
                "encoding": "UTF-16LE",
            }
        )

    # The same text may occur in multiple encodings.
    # Keep each distinct offset and encoding for traceability.
    results.sort(
        key=lambda item: (
            item["offset"],
            item["encoding"],
            item["text"],
        )
    )

    return results


def clean_url(value):
    """Remove common punctuation accidentally captured after a URL."""

    return value.rstrip(".,;:!?)]}")


def is_valid_ipv4(value):
    """Validate an IPv4 address rather than trusting the regex alone."""

    try:
        ipaddress.IPv4Address(value)
        return True
    except ipaddress.AddressValueError:
        return False


def is_plausible_domain(value):
    """Apply basic syntax and TLD checks to reduce false positives."""

    domain = value.rstrip(".").lower()

    if len(domain) > 253:
        return False

    if "." not in domain:
        return False

    labels = domain.split(".")

    if any(not label or len(label) > 63 for label in labels):
        return False

    if labels[-1] not in COMMON_TLDS:
        return False

    return True


def classify_cloud_endpoint(value):
    """Identify domains matching common cloud-service suffixes."""

    value = value.lower()

    for marker in CLOUD_DOMAIN_MARKERS:
        if value == marker or value.endswith("." + marker):
            return True

    return False


def analyze_iocs(apk_path):
    """
    Extract potential IoCs from files contained in an APK.

    Scans printable strings from each decompressed archive entry.
    It does not execute the APK.

    Returns a structured report containing indicators, evidence,
    source files, summary counts, and limitations.
    """

    path = Path(apk_path)

    if not path.is_file():
        raise FileNotFoundError(
            "APK file not found: {}".format(path)
        )

    if path.suffix.lower() != ".apk":
        raise ValueError(
            "The supplied file must have an .apk extension."
        )

    if not zipfile.is_zipfile(str(path)):
        raise ValueError(
            "The supplied file is not a valid ZIP-based APK."
        )

    apk_hasher = hashlib.sha256()
    with path.open("rb") as apk_file:
        for chunk in iter(lambda: apk_file.read(1024 * 1024), b""):
            apk_hasher.update(chunk)
    apk_sha256 = apk_hasher.hexdigest()

    findings = []
    seen = set()
    strings_scanned = 0
    archive_entries_scanned = 0
    archive_entry_errors = []
    archive_entries_skipped_large = 0

    def add_finding(
        indicator_type,
        value,
        source_file,
        offset,
        encoding,
        evidence,
        confidence,
        notes=None,
    ):
        """Add a finding once, retaining its source evidence."""

        normalized_value = value.strip()
        if indicator_type == "URL":
            normalized_value = redact_url_credentials(normalized_value)

        if not normalized_value:
            return

        key = (
            indicator_type,
            normalized_value.lower(),
            source_file,
            offset,
        )

        if key in seen:
            return

        seen.add(key)

        is_secret = indicator_type in {"POTENTIAL_SECRET", "PRIVATE_KEY_MARKER"}
        value_sha256 = (
            hashlib.sha256(normalized_value.encode("utf-8", errors="replace")).hexdigest()
            if is_secret
            else None
        )
        report_value = (
            normalized_value[:4] + "..." + normalized_value[-3:]
            if is_secret and len(normalized_value) > 8
            else "[REDACTED]" if is_secret
            else normalized_value
        )
        safe_evidence = evidence
        if is_secret:
            safe_evidence = safe_evidence.replace(normalized_value, "[REDACTED]")
        elif indicator_type == "URL":
            safe_evidence = safe_evidence.replace(value.strip(), normalized_value)

        finding = {
            "indicator_type": indicator_type,
            "value": report_value,
            "value_sha256": value_sha256,
            "redacted": is_secret,
            "source_file": source_file,
            "offset": offset,
            "encoding": encoding,
            "evidence": safe_evidence[:300],
            "confidence": confidence,
        }

        if notes:
            finding["notes"] = notes

        findings.append(finding)

    try:
        with zipfile.ZipFile(str(path), "r") as archive:
            for entry in archive.infolist():
                if entry.is_dir():
                    continue

                source_file = entry.filename

                if entry.file_size > MAX_ARCHIVE_ENTRY_BYTES:
                    archive_entries_skipped_large += 1
                    archive_entry_errors.append({
                        "source_file": source_file,
                        "error": "ENTRY_EXCEEDS_ANALYSIS_LIMIT",
                        "uncompressed_size_bytes": entry.file_size,
                        "limit_bytes": MAX_ARCHIVE_ENTRY_BYTES,
                    })
                    continue

                try:
                    data = archive.read(entry)
                except (
                    OSError,
                    RuntimeError,
                    zipfile.BadZipFile,
                ) as exc:
                    archive_entry_errors.append(
                        {
                            "source_file": source_file,
                            "error": type(exc).__name__,
                        }
                    )
                    continue

                archive_entries_scanned += 1

                for item in extract_printable_strings(data):
                    text = item["text"]
                    offset = item["offset"]
                    encoding = item["encoding"]

                    strings_scanned += 1

                    # URLs
                    for match in URL_PATTERN.finditer(text):
                        url = clean_url(match.group())

                        add_finding(
                            "URL",
                            url,
                            source_file,
                            offset + match.start(),
                            encoding,
                            text,
                            "INDICATOR",
                        )

                        host_match = re.search(
                            r"(?i)^[a-z][a-z0-9+.-]*://"
                            r"(?:[^/@\s]+@)?"
                            r"(\[[^\]]+\]|[^:/?#\s]+)",
                            url,
                        )

                        if host_match:
                            host = host_match.group(1).strip("[]")

                            if is_valid_ipv4(host):
                                add_finding(
                                    "IPV4_ADDRESS",
                                    host,
                                    source_file,
                                    offset + match.start(),
                                    encoding,
                                    text,
                                    "INDICATOR",
                                )
                            elif is_plausible_domain(host):
                                add_finding(
                                    "DOMAIN",
                                    host.lower(),
                                    source_file,
                                    offset + match.start(),
                                    encoding,
                                    text,
                                    "INDICATOR",
                                )

                                if classify_cloud_endpoint(host):
                                    add_finding(
                                        "CLOUD_ENDPOINT",
                                        host.lower(),
                                        source_file,
                                        offset + match.start(),
                                        encoding,
                                        text,
                                        "REQUIRES_CONTEXT",
                                    )

                    # Standalone IPv4 addresses
                    for match in IPV4_PATTERN.finditer(text):
                        value = match.group()

                        if is_valid_ipv4(value):
                            add_finding(
                                "IPV4_ADDRESS",
                                value,
                                source_file,
                                offset + match.start(),
                                encoding,
                                text,
                                "INDICATOR",
                            )

                    # Standalone domains
                    for match in DOMAIN_PATTERN.finditer(text):
                        domain = match.group().lower()

                        if not is_plausible_domain(domain):
                            continue

                        add_finding(
                            "DOMAIN",
                            domain,
                            source_file,
                            offset + match.start(),
                            encoding,
                            text,
                            "INDICATOR",
                        )

                        if classify_cloud_endpoint(domain):
                            add_finding(
                                "CLOUD_ENDPOINT",
                                domain,
                                source_file,
                                offset + match.start(),
                                encoding,
                                text,
                                "REQUIRES_CONTEXT",
                            )

                    # Email addresses
                    for match in EMAIL_PATTERN.finditer(text):
                        add_finding(
                            "EMAIL_ADDRESS",
                            match.group(),
                            source_file,
                            offset + match.start(),
                            encoding,
                            text,
                            "INDICATOR",
                        )

                    # Recognizable credential formats
                    secret_patterns = (
                        (
                            "GOOGLE_API_KEY_PATTERN",
                            GOOGLE_API_KEY_PATTERN,
                        ),
                        (
                            "AWS_ACCESS_KEY_PATTERN",
                            AWS_ACCESS_KEY_PATTERN,
                        ),
                        (
                            "GITHUB_TOKEN_PATTERN",
                            GITHUB_TOKEN_PATTERN,
                        ),
                        (
                            "JWT_PATTERN",
                            JWT_PATTERN,
                        ),
                    )

                    for secret_type, pattern in secret_patterns:
                        for match in pattern.finditer(text):
                            add_finding(
                                "POTENTIAL_SECRET",
                                match.group(),
                                source_file,
                                offset + match.start(),
                                encoding,
                                text,
                                "REQUIRES_VALIDATION",
                                notes=secret_type,
                            )

                    # Private-key markers
                    for match in PRIVATE_KEY_PATTERN.finditer(text):
                        add_finding(
                            "PRIVATE_KEY_MARKER",
                            match.group(),
                            source_file,
                            offset + match.start(),
                            encoding,
                            text,
                            "REQUIRES_VALIDATION",
                            notes=(
                                "A key marker was found; the corresponding "
                                "key material has not been validated."
                            ),
                        )

                    # Values assigned to suspiciously named fields
                    for match in SECRET_ASSIGNMENT_PATTERN.finditer(text):
                        field_name = match.group(1)
                        secret_value = match.group(2)

                        # Avoid reporting obvious placeholders.
                        if secret_value.lower() in {
                            "your_api_key",
                            "your_token_here",
                            "example_password",
                            "changeme",
                            "placeholder",
                            "undefined",
                            "null",
                        }:
                            continue

                        add_finding(
                            "POTENTIAL_SECRET",
                            secret_value,
                            source_file,
                            offset + match.start(2),
                            encoding,
                            text,
                            "LOW_REQUIRES_VALIDATION",
                            notes=(
                                "Matched field name: {}".format(field_name)
                            ),
                        )

    except zipfile.BadZipFile as exc:
        raise ValueError(
            "The APK archive could not be read."
        ) from exc

    findings.sort(
        key=lambda item: (
            item["indicator_type"],
            item["value"].lower(),
            item["source_file"],
            item["offset"],
        )
    )

    type_counts = dict(
        sorted(
            Counter(
                item["indicator_type"] for item in findings
            ).items()
        )
    )

    source_counts = dict(
        sorted(
            Counter(
                item["source_file"] for item in findings
            ).items()
        )
    )

    return {
        "analysis_type": "UNIFIED_IOC_EXTRACTION",
        "file_name": path.name,
        "apk_sha256": apk_sha256,
        "status": (
            "COMPLETED_WITH_WARNINGS"
            if archive_entry_errors
            else "COMPLETED"
        ),
        "analysis_scope": {
            "method": "PRINTABLE_STRING_EXTRACTION_FROM_APK_ARCHIVE_ENTRIES",
            "archive_entries_scanned": archive_entries_scanned,
            "archive_entries_skipped_large": archive_entries_skipped_large,
            "max_archive_entry_bytes": MAX_ARCHIVE_ENTRY_BYTES,
            "strings_scanned": strings_scanned,
            "runtime_analysis_performed": False,
        },
        "summary": {
            "total_findings": len(findings),
            "counts_by_type": type_counts,
            "counts_by_source_file": source_counts,
        },
        "findings": findings,
        "archive_entry_errors": archive_entry_errors,
        "limitations": [
            "String extraction does not fully parse every binary resource format.",
            "Archive entries over the configured per-entry size limit are skipped and listed in archive_entry_errors.",
            "Encrypted, compressed-within-files, or dynamically generated "
            "indicators may not be recovered.",
            "Obfuscation and native code may limit extraction.",
            "Potential secrets require validation and are not automatically "
            "confirmed credentials.",
            "Domains and URLs may belong to legitimate application features.",
            "Cloud endpoints do not prove that a cloud service is misconfigured.",
            "No network connections are made and the APK is not executed.",
            "This analyzer does not determine whether an indicator is malicious.",
        ],
        "malware_verdict": "NOT_DETERMINED",
    }
