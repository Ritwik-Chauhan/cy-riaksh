"""Look for recognizable APK packer markers without claiming complete detection."""
from __future__ import annotations

import zipfile
from pathlib import Path

from androguard.core.apk import APK
from androguard.core.dex import DEX

PACKER_MARKERS = {
    "BANGCLE": ("com.stub.stubapp", "com.secneo.apkwrapper", "libsecexe.so"),
    "BAIDU_PROTECT": ("com.baidu.protect", "baiduprotect"),
    "JIAGU": ("libjiagu.so", "com.qihoo.util", "ijiami"),
    "TENCENT_SHELL": ("com.tencent.stubshell", "libtup.so"),
    "360_MOBILE_SAFE": ("libprotectclass.so", "com.qihoo.util"),
}
DYNAMIC_LOADING_MARKERS = (
    "dalvik.system.dexclassloader",
    "dalvik.system.pathclassloader",
    "dalvik.system.inmemorydexclassloader",
)


def analyze_packer_indicators(apk_path: str | Path) -> dict:
    path = Path(apk_path)
    if not path.is_file() or path.suffix.lower() != ".apk":
        raise ValueError("Input must be an existing .apk file.")
    apk = APK(str(path))
    marker_hits = []
    dynamic_loading_hits = []
    dex_errors = []
    archive_names = []
    try:
        with zipfile.ZipFile(path) as archive:
            archive_names = [name for name in archive.namelist() if not name.endswith("/")]
    except (OSError, zipfile.BadZipFile) as exc:
        dex_errors.append(f"Archive listing failed: {type(exc).__name__}.")

    dex_blobs = list(apk.get_all_dex())
    for dex_index, blob in enumerate(dex_blobs):
        dex_name = "classes.dex" if dex_index == 0 else f"classes{dex_index + 1}.dex"
        try:
            strings = [value for value in DEX(blob).get_strings() if isinstance(value, str)]
        except Exception as exc:
            dex_errors.append(f"{dex_name}: {type(exc).__name__}.")
            continue
        for value in strings:
            normalized = value.casefold()
            for packer, markers in PACKER_MARKERS.items():
                matched = [marker for marker in markers if marker.casefold() in normalized]
                if matched:
                    marker_hits.append({"packer_family": packer, "source": dex_name, "matched_markers": matched[:5]})
            matched_dynamic = [marker for marker in DYNAMIC_LOADING_MARKERS if marker in normalized]
            if matched_dynamic:
                dynamic_loading_hits.append({"source": dex_name, "matched_markers": matched_dynamic})

    for name in archive_names:
        normalized = name.casefold()
        for packer, markers in PACKER_MARKERS.items():
            matched = [marker for marker in markers if marker.casefold() in normalized]
            if matched:
                marker_hits.append({"packer_family": packer, "source": name, "matched_markers": matched[:5]})

    # Collapse duplicate family/source evidence while preserving the marker set.
    unique = {}
    for item in marker_hits:
        key = (item["packer_family"], item["source"])
        unique.setdefault(key, set()).update(item["matched_markers"])
    marker_hits = [
        {"packer_family": family, "source": source, "matched_markers": sorted(markers)}
        for (family, source), markers in sorted(unique.items())
    ]
    dynamic_unique = {}
    for item in dynamic_loading_hits:
        dynamic_unique.setdefault(item["source"], set()).update(item["matched_markers"])
    dynamic_loading_hits = [
        {"source": source, "matched_markers": sorted(markers)}
        for source, markers in sorted(dynamic_unique.items())
    ]

    return {
        "analysis_type": "STATIC_PACKER_AND_DYNAMIC_LOADING_INDICATORS",
        "known_packer_markers_found": bool(marker_hits),
        "packer_marker_hits": marker_hits,
        "dynamic_code_loading_markers": dynamic_loading_hits,
        "assessment": "POTENTIAL_PACKER_MARKERS_FOUND" if marker_hits else "NO_KNOWN_PACKER_MARKERS_FOUND",
        "confidence": "LOW",
        "dex_files_scanned": len(dex_blobs),
        "archive_entries_listed": len(archive_names),
        "errors": dex_errors,
        "limitations": [
            "Only a short list of recognizable packer strings and paths is checked; absence of a match does not mean the APK is unpacked.",
            "A marker can be unused or benign and does not prove packing or evasion.",
            "Encrypted, virtualized, dynamically generated, and obfuscated content may conceal indicators.",
            "Dynamic code-loading references are static declarations, not proof that code was loaded.",
        ],
    }
