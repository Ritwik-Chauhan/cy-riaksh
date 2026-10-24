from collections import Counter
from pathlib import Path

from androguard.misc import AnalyzeAPK


# These rules identify API references that deserve investigation.
# An API reference alone does not establish malicious behavior.

API_RULES = [
    {
        "api": "android.telephony.SmsManager",
        "category": "SMS_FUNCTIONALITY",
        "severity": "HIGH",
        "description": "Reference to Android SMS functionality.",
    },
    {
        "api": "android.telephony.TelephonyManager",
        "category": "TELEPHONY_ACCESS",
        "severity": "MEDIUM",
        "description": "Reference to telephony or device network information.",
    },
    {
        "api": "android.provider.ContactsContract",
        "category": "CONTACT_ACCESS",
        "severity": "MEDIUM",
        "description": "Reference to the Android contacts provider.",
    },
    {
        "api": "android.provider.CallLog",
        "category": "CALL_LOG_ACCESS",
        "severity": "HIGH",
        "description": "Reference to call log functionality.",
    },
    {
        "api": "android.hardware.Camera",
        "category": "CAMERA_ACCESS",
        "severity": "MEDIUM",
        "description": "Reference to the legacy Android camera API.",
    },
    {
        "api": "android.hardware.camera2",
        "category": "CAMERA_ACCESS",
        "severity": "MEDIUM",
        "description": "Reference to the Android camera2 API.",
    },
    {
        "api": "android.media.MediaRecorder",
        "category": "AUDIO_VIDEO_RECORDING",
        "severity": "MEDIUM",
        "description": "Reference to media recording functionality.",
    },
    {
        "api": "android.media.AudioRecord",
        "category": "AUDIO_VIDEO_RECORDING",
        "severity": "MEDIUM",
        "description": "Reference to audio recording functionality.",
    },
    {
        "api": "android.location.LocationManager",
        "category": "LOCATION_ACCESS",
        "severity": "MEDIUM",
        "description": "Reference to Android location services.",
    },
    {
        "api": "com.google.android.gms.location",
        "category": "LOCATION_ACCESS",
        "severity": "MEDIUM",
        "description": "Reference to Google Play Services location functionality.",
    },
    {
        "api": "android.accessibilityservice.AccessibilityService",
        "category": "ACCESSIBILITY_SERVICE",
        "severity": "HIGH",
        "description": "Reference to an Android accessibility service.",
    },
    {
        "api": "android.app.admin.DevicePolicyManager",
        "category": "DEVICE_ADMINISTRATION",
        "severity": "HIGH",
        "description": "Reference to device administration functionality.",
    },
    {
        "api": "android.view.WindowManager",
        "category": "WINDOW_MANAGEMENT",
        "severity": "MEDIUM",
        "description": "Reference to Android window management.",
    },
    {
        "api": "android.content.ClipboardManager",
        "category": "CLIPBOARD_ACCESS",
        "severity": "MEDIUM",
        "description": "Reference to clipboard functionality.",
    },
    {
        "api": "android.content.ClipData",
        "category": "CLIPBOARD_ACCESS",
        "severity": "MEDIUM",
        "description": "Reference to clipboard data handling.",
    },
    {
        "api": "java.io.File",
        "category": "FILE_ACCESS",
        "severity": "INFORMATIONAL",
        "description": "Reference to file handling functionality.",
    },
    {
        "api": "java.nio.file.Files",
        "category": "FILE_ACCESS",
        "severity": "INFORMATIONAL",
        "description": "Reference to Java file system operations.",
    },
    {
        "api": "dalvik.system.DexClassLoader",
        "category": "DYNAMIC_CODE_LOADING",
        "severity": "HIGH",
        "description": "Reference to dynamic DEX class loading.",
    },
    {
        "api": "dalvik.system.PathClassLoader",
        "category": "DYNAMIC_CODE_LOADING",
        "severity": "MEDIUM",
        "description": "Reference to class loading from a path.",
    },
    {
        "api": "java.lang.ClassLoader",
        "category": "DYNAMIC_CODE_LOADING",
        "severity": "MEDIUM",
        "description": "Reference to Java class loading functionality.",
    },
    {
        "api": "java.lang.reflect.Method",
        "category": "REFLECTION",
        "severity": "INFORMATIONAL",
        "description": "Reference to reflective method operations.",
    },
    {
        "api": "java.lang.reflect.Constructor",
        "category": "REFLECTION",
        "severity": "INFORMATIONAL",
        "description": "Reference to reflective constructor operations.",
    },
    {
        "api": "java.lang.Runtime",
        "category": "COMMAND_EXECUTION",
        "severity": "HIGH",
        "description": "Reference to Java runtime operations; inspect the called method.",
    },
    {
        "api": "java.lang.ProcessBuilder",
        "category": "PROCESS_CREATION",
        "severity": "HIGH",
        "description": "Reference to operating-system process creation.",
    },
    {
        "api": "java.net.Socket",
        "category": "NETWORK_COMMUNICATION",
        "severity": "INFORMATIONAL",
        "description": "Reference to socket-based communication.",
    },
    {
        "api": "java.net.URL",
        "category": "NETWORK_COMMUNICATION",
        "severity": "INFORMATIONAL",
        "description": "Reference to URL handling.",
    },
    {
        "api": "java.net.HttpURLConnection",
        "category": "NETWORK_COMMUNICATION",
        "severity": "INFORMATIONAL",
        "description": "Reference to HTTP communication.",
    },
    {
        "api": "javax.net.ssl",
        "category": "TLS_COMMUNICATION",
        "severity": "INFORMATIONAL",
        "description": "Reference to Java TLS or SSL functionality.",
    },
    {
        "api": "okhttp3.OkHttpClient",
        "category": "NETWORK_COMMUNICATION",
        "severity": "INFORMATIONAL",
        "description": "Reference to the OkHttp HTTP client.",
    },
    {
        "api": "javax.crypto.Cipher",
        "category": "CRYPTOGRAPHY",
        "severity": "INFORMATIONAL",
        "description": "Reference to cryptographic cipher operations.",
    },
    {
        "api": "javax.crypto.Mac",
        "category": "CRYPTOGRAPHY",
        "severity": "INFORMATIONAL",
        "description": "Reference to message authentication code operations.",
    },
    {
        "api": "java.security.MessageDigest",
        "category": "CRYPTOGRAPHY",
        "severity": "INFORMATIONAL",
        "description": "Reference to cryptographic digest operations.",
    },
]


def normalize_reference(reference):
    """Normalize a DEX method reference for consistent matching."""

    if reference is None:
        return ""

    return str(reference).strip().replace("/", ".")


def get_api_owner(reference):
    """
    Extract the class owner from a DEX method reference.

    Example:
    Landroid.telephony.SmsManager;->sendTextMessage(...)
    becomes:
    android.telephony.SmsManager
    """

    normalized = normalize_reference(reference)

    if not normalized:
        return None

    # Standard DEX method-reference format.
    if normalized.startswith("L") and ";->" in normalized:
        owner = normalized[1:].split(";->", 1)[0]

        if owner:
            return owner

    # Alternative format without the leading L and semicolon.
    if "->" in normalized:
        owner = normalized.split("->", 1)[0].strip()

        if owner:
            return owner

    return None


def analyze_static_indicators(apk_path):
    """
    Analyze compiled DEX instructions for selected API references.

    The APK is inspected statically and is not executed.

    Returns a dictionary containing findings, category summaries,
    severity counts, and analysis limitations.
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

    apk, dex_files, analysis = AnalyzeAPK(str(path))

    if not apk.is_valid_APK():
        raise ValueError(
            "Androguard could not validate this APK."
        )

    findings = []
    seen = set()

    for method_analysis in analysis.get_methods():
        method = method_analysis.get_method()

        if method is None:
            continue

        if not hasattr(method, "get_code"):
            continue

        if method.get_code() is None:
            continue

        caller_class = method.get_class_name()
        caller_method = method.get_name()
        instructions = list(method.get_instructions())
        instruction_offsets = []
        offset_cursor = 0
        for current_instruction in instructions:
            instruction_offsets.append(offset_cursor)
            try:
                offset_cursor += current_instruction.get_length()
            except Exception:
                pass

        for instruction_index, instruction in enumerate(instructions):
            instruction_name = instruction.get_name()

            # Only inspect method invocation instructions.
            if not instruction_name.startswith("invoke-"):
                continue

            raw_reference = instruction.get_output()
            api_owner = get_api_owner(raw_reference)

            # Ignore references that cannot be parsed as method owners.
            if api_owner is None:
                continue

            for rule in API_RULES:
                if api_owner != rule["api"]:
                    continue

                # Avoid duplicate reports for the same API, caller,
                # and category.
                key = (
                    caller_class,
                    caller_method,
                    rule["api"],
                    rule["category"],
                )

                if key in seen:
                    continue

                seen.add(key)

                findings.append(
                    {
                        "category": rule["category"],
                        "api_reference": rule["api"],
                        "severity": rule["severity"],
                        "description": rule["description"],
                        "caller_class": caller_class,
                        "caller_method": caller_method,
                        "caller_signature": method.get_descriptor(),
                        "evidence": str(raw_reference),
                        "evidence_type": "DEX_METHOD_INVOCATION",
                        "instruction_offset_bytes": instruction_offsets[instruction_index],
                        "code_context": [
                            {
                                "offset_bytes": instruction_offsets[context_index],
                                "opcode": context_instruction.get_name(),
                                "operands": context_instruction.get_output(),
                            }
                            for context_index, context_instruction in enumerate(instructions)
                            if max(0, instruction_index - 3) <= context_index < instruction_index + 4
                        ],
                        "context_scope": "DEX instruction window; not reconstructed Java source or proof of runtime execution",
                        "malicious": "NOT_DETERMINED",
                    }
                )

    findings.sort(
        key=lambda item: (
            item["category"],
            item["api_reference"],
            item["caller_class"],
            item["caller_method"],
        )
    )

    category_counts = dict(
        sorted(
            Counter(
                item["category"] for item in findings
            ).items()
        )
    )

    severity_counts = dict(
        sorted(
            Counter(
                item["severity"] for item in findings
            ).items()
        )
    )

    return {
        "analysis_type": "STATIC_API_ANALYSIS",
        "file_name": path.name,
        "package_name": apk.get_package(),
        "dex_files_analyzed": len(dex_files),
        "api_references_found": len(findings),
        "category_counts": category_counts,
        "severity_counts": severity_counts,
        "findings": findings,
        "malware_verdict": "NOT_DETERMINED",
        "limitations": [
            "API references do not prove malicious behavior.",
            "Severity describes review priority, not malware probability.",
            "Only recognized API owners and method invocations are reported.",
            "Each match includes a short DEX instruction window and caller signature for analyst review; this is not full source decompilation or control-flow proof.",
            "Reflection, obfuscation, native code, and dynamic loading "
            "can limit static detection.",
            "This analyzer does not execute the APK.",
            "The presence of an API does not establish that the "
            "corresponding functionality is actually used at runtime.",
        ],
    }
