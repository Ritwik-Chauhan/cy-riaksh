"""Conservative heuristic analysis of declared Android permissions."""
from collections import Counter

from androguard.core.api_specific_resources import load_permissions


PERMISSION_RULES = {
    "android.permission.INTERNET": (1, "NETWORK", "Allows network access."),
    "android.permission.ACCESS_NETWORK_STATE": (0, "NETWORK", "Reports network state."),
    "android.permission.CAMERA": (2, "SENSITIVE_INPUT", "Allows access to the camera."),
    "android.permission.RECORD_AUDIO": (2, "SENSITIVE_INPUT", "Allows microphone recording."),
    "android.permission.ACCESS_FINE_LOCATION": (3, "LOCATION", "Allows precise location access."),
    "android.permission.ACCESS_COARSE_LOCATION": (2, "LOCATION", "Allows approximate location access."),
    "android.permission.READ_CONTACTS": (2, "PERSONAL_DATA", "Allows reading contacts."),
    "android.permission.WRITE_CONTACTS": (2, "PERSONAL_DATA", "Allows modifying contacts."),
    "android.permission.READ_SMS": (3, "SMS", "Allows reading SMS messages."),
    "android.permission.RECEIVE_SMS": (3, "SMS", "Allows receiving SMS messages."),
    "android.permission.SEND_SMS": (3, "SMS", "Allows sending SMS messages."),
    "android.permission.READ_CALL_LOG": (3, "CALL_LOG", "Allows reading call history."),
    "android.permission.WRITE_CALL_LOG": (3, "CALL_LOG", "Allows modifying call history."),
    "android.permission.READ_PHONE_STATE": (2, "TELEPHONY", "Allows reading phone state."),
    "android.permission.CALL_PHONE": (2, "TELEPHONY", "Allows initiating calls."),
    "android.permission.READ_EXTERNAL_STORAGE": (1, "STORAGE", "Allows reading shared storage on applicable Android versions."),
    "android.permission.WRITE_EXTERNAL_STORAGE": (1, "STORAGE", "Allows writing shared storage on applicable Android versions."),
    "android.permission.REQUEST_INSTALL_PACKAGES": (2, "PACKAGE_INSTALLATION", "Allows requesting package installation."),
    "android.permission.SYSTEM_ALERT_WINDOW": (3, "OVERLAY", "Allows drawing over other applications."),
    "android.permission.RECEIVE_BOOT_COMPLETED": (1, "PERSISTENCE_CAPABILITY", "Allows receiving the boot-completed broadcast."),
}

# Common platform permissions whose protection level is stable across the
# Android releases commonly found in this dataset. Unlisted permissions stay
# UNKNOWN because third-party/custom permissions and SDK changes need platform
# context for authoritative classification.
DANGEROUS_PERMISSIONS = {
    "android.permission.READ_CALENDAR", "android.permission.WRITE_CALENDAR",
    "android.permission.CAMERA", "android.permission.READ_CONTACTS",
    "android.permission.WRITE_CONTACTS", "android.permission.GET_ACCOUNTS",
    "android.permission.ACCESS_FINE_LOCATION", "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.ACCESS_BACKGROUND_LOCATION", "android.permission.RECORD_AUDIO",
    "android.permission.READ_PHONE_STATE", "android.permission.READ_PHONE_NUMBERS",
    "android.permission.CALL_PHONE", "android.permission.ANSWER_PHONE_CALLS",
    "android.permission.READ_CALL_LOG", "android.permission.WRITE_CALL_LOG",
    "android.permission.ADD_VOICEMAIL", "android.permission.USE_SIP",
    "android.permission.PROCESS_OUTGOING_CALLS", "android.permission.BODY_SENSORS",
    "android.permission.SEND_SMS", "android.permission.RECEIVE_SMS",
    "android.permission.READ_SMS", "android.permission.RECEIVE_WAP_PUSH",
    "android.permission.RECEIVE_MMS", "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE", "android.permission.POST_NOTIFICATIONS",
    "android.permission.READ_MEDIA_IMAGES", "android.permission.READ_MEDIA_VIDEO",
    "android.permission.READ_MEDIA_AUDIO", "android.permission.READ_MEDIA_VISUAL_USER_SELECTED",
    "android.permission.NEARBY_WIFI_DEVICES", "android.permission.BLUETOOTH_SCAN",
    "android.permission.BLUETOOTH_CONNECT", "android.permission.BLUETOOTH_ADVERTISE",
}
NORMAL_PERMISSIONS = {
    "android.permission.INTERNET", "android.permission.ACCESS_NETWORK_STATE",
    "android.permission.ACCESS_WIFI_STATE", "android.permission.CHANGE_WIFI_STATE",
    "android.permission.CHANGE_NETWORK_STATE", "android.permission.VIBRATE",
    "android.permission.WAKE_LOCK", "android.permission.RECEIVE_BOOT_COMPLETED",
    "android.permission.FOREGROUND_SERVICE", "android.permission.SET_WALLPAPER",
    "android.permission.BLUETOOTH", "android.permission.BLUETOOTH_ADMIN",
    "android.permission.NFC", "android.permission.REQUEST_DELETE_PACKAGES",
}


def _platform_permission_metadata(permission, target_sdk):
    """Resolve protection level from Androguard's AOSP-extracted SDK data."""
    try:
        api = int(target_sdk)
        permissions = load_permissions(api)
    except Exception:
        return None, None
    record = permissions.get(permission)
    if not isinstance(record, dict):
        return None, None
    raw = str(record.get("protectionLevel") or "").strip()
    if not raw:
        return None, record
    tokens = {part.strip().casefold() for part in raw.split("|") if part.strip()}
    base = tokens & {"normal", "dangerous", "signature", "signatureorsystem", "knownsigner", "internal"}
    if "dangerous" in base:
        classification = "DANGEROUS"
    elif "normal" in base:
        classification = "NORMAL"
    elif base:
        classification = "SIGNATURE_OR_PRIVILEGED"
    else:
        classification = "UNKNOWN"
    return {"classification": classification, "protection_level": raw, "api_level": api}, record


def analyze_permissions(manifest_data):
    if not isinstance(manifest_data, dict):
        raise TypeError("manifest_data must be the manifest analyzer result.")
    raw = manifest_data.get("permissions")
    if not isinstance(raw, list):
        return {
            "analysis_type": "PERMISSION_REVIEW",
            "status": "UNAVAILABLE",
            "permission_findings": [],
            "contextual_indicators": [],
            "preliminary_permission_score": None,
            "malware_verdict": "NOT_DETERMINED",
            "limitations": ["Manifest permission extraction was unavailable."],
        }
    permissions = sorted({item.strip() for item in raw if isinstance(item, str) and item.strip()})
    target_sdk = manifest_data.get("target_sdk")
    findings = []
    for permission in permissions:
        rule = PERMISSION_RULES.get(permission)
        risk, category, reason = rule if rule else (0, "UNCLASSIFIED", "No local review rule is configured for this declared permission.")
        platform_info, platform_record = _platform_permission_metadata(permission, target_sdk)
        protection_classification = platform_info["classification"] if platform_info else "UNKNOWN"
        findings.append({
            "permission": permission,
            "category": category,
            "base_risk": risk,
            "finding": "REVIEW" if risk >= 2 else "OBSERVED",
            "protection_classification": protection_classification,
            "protection_classification_authoritative": platform_info is not None,
            "protection_level_source": "AOSP permission definitions bundled with Androguard" if platform_info else None,
            "protection_level_api": platform_info["api_level"] if platform_info else None,
            "suspicious_indicator": risk >= 2,
            "suspicious_indicator_reason": reason if risk >= 2 else None,
            "reason": reason,
            "risk_rule_matched": rule is not None,
            "protection_level": platform_info["protection_level"] if platform_info else "UNKNOWN",
            "platform_label": platform_record.get("label") if platform_record else None,
            "malicious": "NOT_DETERMINED",
        })

    permission_set = set(permissions)
    combinations = []
    if "android.permission.INTERNET" in permission_set and permission_set.intersection({
        "android.permission.ACCESS_FINE_LOCATION", "android.permission.ACCESS_COARSE_LOCATION",
        "android.permission.READ_CONTACTS", "android.permission.READ_SMS",
    }):
        combinations.append({
            "indicator": "SENSITIVE_DATA_WITH_NETWORK_CAPABILITY",
            "permissions": sorted(permission_set.intersection({
                "android.permission.INTERNET", "android.permission.ACCESS_FINE_LOCATION",
                "android.permission.ACCESS_COARSE_LOCATION", "android.permission.READ_CONTACTS",
                "android.permission.READ_SMS",
            })),
            "severity": "REVIEW",
            "reason": "The manifest combines a sensitive-data permission with network access; this is a capability combination, not proof of data transfer.",
        })
    score = min(sum(item["base_risk"] for item in findings), 100)
    categories = Counter(item["category"] for item in findings)
    return {
        "analysis_type": "PERMISSION_REVIEW",
        "application": {"package_name": manifest_data.get("package_name"), "app_name": manifest_data.get("app_name")},
        "permissions_analyzed": len(permissions),
        "permission_findings": findings,
        "contextual_indicators": combinations,
        "preliminary_permission_score": score,
        "score_explanation": "Sum of configured local review weights across unique declared permissions; not a malware probability.",
        "permission_statistics": {
            "total_permissions": len(permissions),
            "unique_permissions": len(permissions),
            "heuristically_sensitive": sum(item["base_risk"] >= 2 for item in findings),
            "unclassified": sum(not item["risk_rule_matched"] for item in findings),
            "counts_by_review_category": dict(categories),
        },
        "dataset_alignment_notes": {
            "permission_names_available": True,
            "classification_source": "AOSP permission definitions bundled with Androguard, selected using target SDK",
            "classification_is_authoritative_for_resolved_platform_permissions": True,
            "unresolved_custom_permissions_remain_unknown": True,
            "unknowns_should_remain_unknown": True,
        },
        "malware_verdict": "NOT_DETERMINED",
        "limitations": [
            "Declared permissions do not prove that the application uses a capability at runtime.",
            "Protection levels are resolved against the AOSP permission data bundled with Androguard at the APK target SDK; custom permissions and permissions absent from that SDK data remain UNKNOWN.",
            "Suspicious permission indicators are review heuristics, not Android protection levels or malware verdicts.",
            "Android permission behavior varies by OS version and target SDK.",
        ],
    }
