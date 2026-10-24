"""Map static Android capabilities to potentially relevant ATT&CK Mobile techniques."""
from __future__ import annotations


TECHNIQUES = {
    "T1453": ("Abuse Accessibility Features", "https://attack.mitre.org/techniques/T1453/"),
    "T1417.002": ("Input Capture: GUI Input Capture", "https://attack.mitre.org/techniques/T1417/002/"),
    "T1626.001": ("Abuse Elevation Control Mechanism: Device Administrator Permissions", "https://attack.mitre.org/techniques/T1626/001/"),
    "T1582": ("SMS Control", "https://attack.mitre.org/techniques/T1582/"),
    "T1624": ("Event Triggered Execution", "https://attack.mitre.org/techniques/T1624/"),
    "T1636.004": ("Protected User Data: SMS Messages", "https://attack.mitre.org/techniques/T1636/004/"),
    "T1643": ("Generate Traffic from Victim", "https://attack.mitre.org/techniques/T1643/"),
}


def map_static_evidence(analyzers: dict) -> dict:
    """Return cautious capability mappings; static evidence never confirms behavior."""
    manifest = (analyzers.get("manifest") or {}).get("data") or {}
    permission_data = (analyzers.get("permissions") or {}).get("data") or {}
    api_data = (analyzers.get("static_api") or {}).get("data") or {}
    permission_names = {
        item.get("permission")
        for item in permission_data.get("permission_findings", [])
        if isinstance(item, dict)
    }
    api_findings = [item for item in api_data.get("findings", []) if isinstance(item, dict)]
    api_categories = {item.get("category") for item in api_findings}
    components = manifest.get("component_details") or {}
    observations = []

    def add(technique_id: str, evidence: list[dict], interpretation: str):
        name, url = TECHNIQUES[technique_id]
        observations.append({
            "technique_id": technique_id,
            "technique_name": name,
            "url": url,
            "assessment": "POTENTIALLY_RELEVANT_STATIC_EVIDENCE",
            "confidence": "LOW",
            "evidence": evidence,
            "interpretation": interpretation,
            "limitation": "This mapping is a static capability correlation, not confirmation that the technique was executed.",
        })

    accessibility = manifest.get("accessibility_services", [])
    accessibility_apis = [item for item in api_findings if item.get("category") == "ACCESSIBILITY_SERVICE"]
    if accessibility or "android.permission.BIND_ACCESSIBILITY_SERVICE" in permission_names or accessibility_apis:
        add("T1453", [
            *([{"source": "manifest", "value": accessibility}] if accessibility else []),
            *([{"source": "permission", "value": "android.permission.BIND_ACCESSIBILITY_SERVICE"}] if "android.permission.BIND_ACCESSIBILITY_SERVICE" in permission_names else []),
            *([{"source": "static_api", "value": [{"caller_class": item.get("caller_class"), "caller_method": item.get("caller_method"), "api_reference": item.get("api_reference")} for item in accessibility_apis]}] if accessibility_apis else []),
        ], "Accessibility service capability was declared or referenced; activation and use were not observed.")

    overlays = [item for item in manifest.get("security_observations", []) if item.get("indicator") == "OVERLAY_PERMISSION_DECLARED"]
    window_apis = [item for item in api_findings if item.get("category") == "WINDOW_MANAGEMENT"]
    if overlays or window_apis:
        add("T1417.002", [
            *([{"source": "manifest", "value": overlays}] if overlays else []),
            *([{"source": "static_api", "value": [{"caller_class": item.get("caller_class"), "caller_method": item.get("caller_method"), "api_reference": item.get("api_reference")} for item in window_apis]}] if window_apis else []),
        ], "Overlay-related capability was declared or referenced; no fake screen or credential capture was observed.")

    admin_receivers = manifest.get("device_admin_receivers", [])
    admin_apis = [item for item in api_findings if item.get("category") == "DEVICE_ADMINISTRATION"]
    if admin_receivers or admin_apis:
        add("T1626.001", [
            *([{"source": "manifest", "value": admin_receivers}] if admin_receivers else []),
            *([{"source": "static_api", "value": [{"caller_class": item.get("caller_class"), "caller_method": item.get("caller_method"), "api_reference": item.get("api_reference")} for item in admin_apis]}] if admin_apis else []),
        ], "Device administrator capability was declared or referenced; user approval and activation were not observed.")

    sms_permissions = sorted(name for name in permission_names if isinstance(name, str) and name in {
        "android.permission.READ_SMS", "android.permission.RECEIVE_SMS", "android.permission.SEND_SMS",
        "android.permission.RECEIVE_WAP_PUSH", "android.permission.RECEIVE_MMS",
    })
    sms_apis = [item for item in api_findings if item.get("category") == "SMS_FUNCTIONALITY"]
    if sms_permissions or sms_apis:
        add("T1582", [
            *([{"source": "permission", "value": sms_permissions}] if sms_permissions else []),
            *([{"source": "static_api", "value": [{"caller_class": item.get("caller_class"), "caller_method": item.get("caller_method"), "api_reference": item.get("api_reference")} for item in sms_apis]}] if sms_apis else []),
        ], "SMS-related permission or API capability was found; sending, receiving, interception, and intent were not observed.")
    if "android.permission.READ_SMS" in permission_names:
        add("T1636.004", [{"source": "permission", "value": "android.permission.READ_SMS"}], "The manifest requests access to protected SMS data; actual message access was not observed.")
    if "android.permission.SEND_SMS" in permission_names:
        add("T1643", [{"source": "permission", "value": "android.permission.SEND_SMS"}], "The manifest requests SMS sending capability; no message transmission was observed.")

    event_receivers = []
    event_actions = {"android.intent.action.BOOT_COMPLETED", "android.intent.action.LOCKED_BOOT_COMPLETED", "android.provider.Telephony.SMS_RECEIVED", "android.intent.action.USER_PRESENT"}
    for component_type, records in components.items():
        for component in records:
            actions = sorted({
                action
                for intent_filter in component.get("intent_filters", [])
                for action in intent_filter.get("actions", [])
                if action in event_actions
            })
            if actions:
                event_receivers.append({"component": component.get("name"), "component_type": component_type, "actions": actions})
    if event_receivers:
        add("T1624", [{"source": "manifest", "value": event_receivers}], "A receiver subscribes to boot, SMS, or user-presence events; subsequent behavior was not observed.")

    observations.sort(key=lambda item: item["technique_id"])
    return {
        "framework": "MITRE ATT&CK Mobile",
        "mapping_method": "Rule-based correlation of manifest permissions/components and recognized DEX API references.",
        "observed_runtime_behavior": False,
        "mapping_count": len(observations),
        "mappings": observations,
        "limitations": [
            "A mapped technique indicates potentially relevant static capability evidence only.",
            "Runtime activation, user approval, code path reachability, and adversary intent were not established.",
            "No technique is mapped for data exfiltration or command and control from a generic endpoint alone.",
        ],
    }
