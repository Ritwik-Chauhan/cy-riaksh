"""Android manifest and component metadata extraction with Androguard."""
from pathlib import Path
import xml.etree.ElementTree as ET

from androguard.core.apk import APK

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
COMPONENT_TAGS = ("activity", "activity-alias", "service", "receiver", "provider")


def _attr(element, name):
    return element.get(ANDROID_NS + name) if element is not None else None


def _bool(value):
    if value is None:
        return None
    return str(value).strip().lower() == "true"


def analyze_manifest(apk_path):
    path = Path(apk_path)
    if not path.is_file():
        raise FileNotFoundError(f"APK not found: {path}")
    if path.suffix.lower() != ".apk":
        raise ValueError("Input file must have a .apk extension.")
    apk = APK(str(path))
    warnings = []
    root = apk.get_android_manifest_xml()
    if isinstance(root, bytes):
        root = ET.fromstring(root)
    elif isinstance(root, str):
        root = ET.fromstring(root)
    elif root is not None and not hasattr(root, "find"):
        warnings.append("Manifest XML could not be parsed into an element tree.")
        root = None

    app = root.find("application") if root is not None else None
    components = {}
    details = {}
    for tag in COMPONENT_TAGS:
        records = []
        if app is not None:
            for element in app.findall(tag):
                name = _attr(element, "name")
                if not name:
                    continue
                filters = element.findall("intent-filter")
                records.append(name)
                details.setdefault({"activity-alias": "activities"}.get(tag, tag + "s"), []).append({
                    "name": name,
                    "tag": tag,
                    "exported": _bool(_attr(element, "exported")),
                    "exported_explicit": _attr(element, "exported") is not None,
                    "enabled": _bool(_attr(element, "enabled")),
                    "permission": _attr(element, "permission"),
                    "intent_filter_count": len(filters),
                    "intent_filters": [{
                        "actions": sorted(filter(None, (_attr(x, "name") for x in intent.findall("action")))),
                        "categories": sorted(filter(None, (_attr(x, "name") for x in intent.findall("category")))),
                        "data": [{
                            name: _attr(data_item, name)
                            for name in ("scheme", "host", "port", "path", "pathPrefix", "pathPattern", "mimeType")
                            if _attr(data_item, name) is not None
                        } for data_item in intent.findall("data")],
                    } for intent in filters],
                })
        components[tag] = records

    uses_sdk = root.find("uses-sdk") if root is not None else None
    uses_features = []
    if root is not None:
        for feature in root.findall("uses-feature"):
            feature_name = _attr(feature, "name")
            if feature_name:
                uses_features.append({
                    "name": feature_name,
                    "required": _bool(_attr(feature, "required")),
                    "gl_es_version": _attr(feature, "glEsVersion"),
                })
    try:
        min_sdk = apk.get_min_sdk_version()
    except Exception:
        min_sdk = _attr(uses_sdk, "minSdkVersion")
        warnings.append("Minimum SDK could not be resolved by Androguard.")
    try:
        target_sdk = apk.get_target_sdk_version()
    except Exception:
        target_sdk = _attr(uses_sdk, "targetSdkVersion")
        warnings.append("Target SDK could not be resolved by Androguard.")
    try:
        max_sdk = apk.get_max_sdk_version()
    except Exception:
        max_sdk = _attr(uses_sdk, "maxSdkVersion")

    try:
        permissions = sorted(set(apk.get_permissions() or []))
    except Exception as exc:
        permissions = []
        warnings.append(f"Permission extraction failed: {type(exc).__name__}.")

    def version_number(value):
        try:
            return int(value)
        except (TypeError, ValueError):
            return value

    details_by_type = {
        "activities": details.get("activities", []),
        "services": details.get("services", []),
        "receivers": details.get("receivers", []),
        "providers": details.get("providers", []),
    }
    component_counts = {key: len(value) for key, value in details_by_type.items()}
    exported_counts = {
        key: sum(item["exported"] is True for item in value)
        for key, value in details_by_type.items()
    }
    exported_counts_available = all(
        item["exported"] is not None
        for group in details_by_type.values()
        for item in group
    )
    declared_permission_set = set(permissions)
    admin_receivers = []
    for component in details_by_type["receivers"]:
        actions = {
            action
            for intent_filter in component.get("intent_filters", [])
            for action in intent_filter.get("actions", [])
        }
        if "android.app.action.DEVICE_ADMIN_ENABLED" in actions:
            admin_receivers.append(component["name"])

    accessibility_services = [
        component["name"]
        for component in details_by_type["services"]
        if "android.permission.BIND_ACCESSIBILITY_SERVICE" == component.get("permission")
        or any(
            "android.accessibilityservice.AccessibilityService" in intent_filter.get("actions", [])
            for intent_filter in component.get("intent_filters", [])
        )
    ]
    application_permission = _attr(app, "permission") if app is not None else None
    exported_without_permission = [
        {"component": component["name"], "type": component["tag"]}
        for group in details_by_type.values()
        for component in group
        if component.get("exported") is True
        and not component.get("permission")
        and not application_permission
    ]
    app_details = {
        "enabled": _bool(_attr(app, "enabled")),
        "debuggable": _bool(_attr(app, "debuggable")),
        "allow_backup": _bool(_attr(app, "allowBackup")),
        "uses_cleartext_traffic": _bool(_attr(app, "usesCleartextTraffic")),
        "permission": application_permission,
    }
    security_observations = []
    if "android.permission.SYSTEM_ALERT_WINDOW" in declared_permission_set:
        security_observations.append({
            "indicator": "OVERLAY_PERMISSION_DECLARED",
            "severity": "MEDIUM",
            "evidence": "android.permission.SYSTEM_ALERT_WINDOW",
            "interpretation": "The manifest requests special access to draw over other apps; this does not prove that an overlay is displayed.",
        })
    if accessibility_services or "android.permission.BIND_ACCESSIBILITY_SERVICE" in declared_permission_set:
        security_observations.append({
            "indicator": "ACCESSIBILITY_SERVICE_DECLARED",
            "severity": "HIGH",
            "evidence": {"services": accessibility_services, "permission_declared": "android.permission.BIND_ACCESSIBILITY_SERVICE" in declared_permission_set},
            "interpretation": "An accessibility service is declared; runtime enablement and actual use were not observed.",
        })
    if admin_receivers:
        security_observations.append({
            "indicator": "DEVICE_ADMIN_RECEIVER_DECLARED",
            "severity": "HIGH",
            "evidence": admin_receivers,
            "interpretation": "A receiver declares the device-admin activation action; user approval and actual activation were not observed.",
        })
    if exported_without_permission:
        security_observations.append({
            "indicator": "EXPORTED_COMPONENT_WITHOUT_DECLARED_PERMISSION",
            "severity": "MEDIUM",
            "evidence": exported_without_permission,
            "interpretation": "These components declare exported=true without a component or application permission; reachable behavior requires platform-aware review.",
        })
    if app_details["uses_cleartext_traffic"] is True:
        security_observations.append({
            "indicator": "CLEARTEXT_TRAFFIC_ALLOWED",
            "severity": "MEDIUM",
            "evidence": "android:usesCleartextTraffic=true",
            "interpretation": "The application manifest allows cleartext traffic; actual network use was not observed.",
        })
    if app_details["debuggable"] is True:
        security_observations.append({
            "indicator": "DEBUGGABLE_APPLICATION",
            "severity": "MEDIUM",
            "evidence": "android:debuggable=true",
            "interpretation": "The application is marked debuggable in its manifest.",
        })
    return {
        "file_name": path.name,
        "package_name": apk.get_package(),
        "app_name": apk.get_app_name(),
        "version_name": apk.get_androidversion_name(),
        "version_code": apk.get_androidversion_code(),
        "min_sdk": version_number(min_sdk),
        "target_sdk": version_number(target_sdk),
        "max_sdk": version_number(max_sdk),
        "permissions": permissions,
        "uses_features": uses_features,
        "uses_features_available": root is not None,
        "activities": components["activity"] + components["activity-alias"],
        "services": components["service"],
        "receivers": components["receiver"],
        "providers": components["provider"],
        "sdk_details": {"min_sdk": version_number(min_sdk), "target_sdk": version_number(target_sdk), "max_sdk": version_number(max_sdk)},
        "component_details": details_by_type,
        "component_counts": component_counts,
        "exported_component_counts": exported_counts if exported_counts_available else None,
        "application_details": app_details,
        "accessibility_services": accessibility_services,
        "device_admin_receivers": admin_receivers,
        "exported_components_without_permission": exported_without_permission,
        "security_observations": security_observations,
        "extraction_status": {
            "manifest_xml": "AVAILABLE" if root is not None else "UNAVAILABLE",
            "permission_declarations": "AVAILABLE",
            "exported_component_counts": "AVAILABLE" if exported_counts_available else "PARTIAL",
        },
        "warnings": warnings,
    }
