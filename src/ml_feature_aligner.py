import argparse
import csv
import json
import zipfile
from collections import Counter
from functools import lru_cache
from pathlib import Path


EXCLUDED_NAMES = {
    "apk_name",
    "package",
    "app_name",
    "engine_count",
    "most_common_name",
    "detected",
    "avclass_family",
    "verdict",
}

TARGET_ROLES = {"target / label", "target", "label", "identifier", "metadata"}

STATUS_AVAILABLE = "AVAILABLE"
STATUS_PARTIAL = "PARTIAL"
STATUS_UNAVAILABLE = "UNAVAILABLE"


def read_csv_header_and_metadata(dataset_path):
    """
    Read the dataset's exact column order and feature metadata.
    Supports a CSV file or a ZIP containing the dataset CSV and
    optionally apk_feature_metadata.csv.
    """
    dataset_path = Path(dataset_path)
    metadata_rows = []

    if not dataset_path.exists():
        raise FileNotFoundError(
            f"Dataset not found: {dataset_path}"
        )

    if dataset_path.suffix.lower() == ".zip":
        with zipfile.ZipFile(dataset_path, "r") as archive:
            names = archive.namelist()

            dataset_members = [
                name for name in names
                if name.lower().endswith(".csv")
                and "apk_feature_metadata" not in name.lower()
            ]

            if not dataset_members:
                raise ValueError(
                    "No dataset CSV found inside the ZIP."
                )

            preferred = [
                name for name in dataset_members
                if "apk-malware-dataset" in Path(name).name.lower()
            ]
            dataset_member = preferred[0] if preferred else dataset_members[0]

            with archive.open(dataset_member) as file:
                text_file = __import__("io").TextIOWrapper(
                    file, encoding="utf-8-sig", newline=""
                )
                reader = csv.reader(text_file)
                columns = next(reader)

            metadata_members = [
                name for name in names
                if Path(name).name.lower() == "apk_feature_metadata.csv"
            ]

            if metadata_members:
                with archive.open(metadata_members[0]) as file:
                    text_file = __import__("io").TextIOWrapper(
                        file, encoding="utf-8-sig", newline=""
                    )
                    metadata_rows = list(csv.DictReader(text_file))

    else:
        with dataset_path.open(
            "r", encoding="utf-8-sig", newline=""
        ) as file:
            columns = next(csv.reader(file))

        metadata_path = dataset_path.parent / "apk_feature_metadata.csv"

        if metadata_path.exists():
            with metadata_path.open(
                "r", encoding="utf-8-sig", newline=""
            ) as file:
                metadata_rows = list(csv.DictReader(file))

    metadata_by_name = {
        row.get("feature_name", "").strip(): row
        for row in metadata_rows
        if row.get("feature_name", "").strip()
    }

    return columns, metadata_by_name


def read_config_feature_order(config_path):
    """Read the configured feature order without using stored feature values."""
    config_path = Path(config_path)
    if not config_path.is_file():
        raise FileNotFoundError(f"Feature configuration not found: {config_path}")
    with config_path.open("r", encoding="utf-8") as file:
        config = json.load(file)
    schema = config.get("feature_schema")
    if not isinstance(schema, list):
        raise ValueError("Feature configuration has no feature_schema list.")
    names = [
        item if isinstance(item, str) else item.get("feature_name")
        for item in schema
    ]
    if any(not isinstance(name, str) or not name for name in names):
        raise ValueError("Feature configuration contains an invalid feature name.")
    if len(names) != len(set(names)):
        raise ValueError("Feature configuration contains duplicate feature names.")
    return names


def normalize_role(value):
    return " ".join((value or "").strip().lower().split())


def select_model_columns(columns, metadata_by_name):
    """
    Use metadata roles when available.
    Always exclude known identifiers, metadata and label columns.
    Preserve the original dataset column order.
    """
    model_columns = []

    for column in columns:
        if column in EXCLUDED_NAMES:
            continue

        metadata = metadata_by_name.get(column)

        if metadata:
            role = normalize_role(metadata.get("role", ""))

            if role in TARGET_ROLES:
                continue

            if role and role not in {
                "model feature",
                "feature",
                "input feature",
            }:
                continue

        model_columns.append(column)

    return model_columns


def get_analyzer(report, analyzer_name):
    analyzers = report.get("analyzers", {})
    analyzer = analyzers.get(analyzer_name, {})

    if not isinstance(analyzer, dict):
        return {}

    data = analyzer.get("data", {})
    return data if isinstance(data, dict) else {}


def analyzer_completed(report, analyzer_name):
    coverage = report.get("coverage", {})
    completed = coverage.get("completed", [])

    return (
        isinstance(completed, list)
        and analyzer_name in completed
    )


def to_nonnegative_int(value):
    if isinstance(value, bool):
        return None

    if isinstance(value, int):
        return value if value >= 0 else None

    if isinstance(value, float):
        if value >= 0 and value.is_integer():
            return int(value)
        return None

    if isinstance(value, str):
        value = value.strip()

        if value.isdigit():
            return int(value)

    return None


def list_count(value):
    if isinstance(value, list):
        return len(value)
    return None


def add_value(features, statuses, sources, name, value, status, source):
    """
    Write a feature only if it belongs to the model schema.
    """
    if name not in features:
        return

    features[name] = value
    statuses[name] = status
    sources[name] = source


def unique_network_values(network_data, expected_type):
    """
    Count unique indicators of a particular type from the dedicated
    network_indicators analyzer only. Do not merge IoC extractor counts:
    URL hosts can also appear as domain indicators.
    """
    findings = network_data.get("findings", [])

    if not isinstance(findings, list):
        return None

    values = set()

    for finding in findings:
        if not isinstance(finding, dict):
            continue

        indicator_type = str(finding.get("type", "")).upper()
        value = finding.get("value")

        if indicator_type == expected_type and isinstance(value, str):
            value = value.strip()

            if value:
                values.add(value.casefold())

    return len(values)


def permission_vector_columns(model_columns, metadata_by_name):
    """Select the dataset's exact permission/feature-vector metadata group."""
    return [
        column for column in model_columns
        if str(metadata_by_name.get(column, {}).get("feature_group", "")).strip().casefold()
        == "permission / feature vector"
    ]


@lru_cache(maxsize=1)
def _platform_permission_names():
    """Read the installed Android permission catalog; this performs no network access."""
    try:
        from androguard.core.api_specific_resources import load_permissions
        return set(load_permissions(35))
    except Exception:
        return set()


def _resolve_vector_feature(name, declared_permissions, uses_features, manifest_features_complete):
    """Resolve an exact permission or uses-feature name without substring matches."""
    if name in declared_permissions:
        return 1, STATUS_AVAILABLE, "Exact full-name match in manifest permission declarations"
    canonical = None
    if name.startswith("android.permission."):
        canonical = name
    elif name.startswith("Manifest.permission."):
        canonical = "android.permission." + name[len("Manifest.permission."):]
    elif name.startswith("android:permission."):
        canonical = "android.permission." + name[len("android:permission."):]
    elif ".permission." in name:
        return int(name in declared_permissions), STATUS_AVAILABLE, "Exact package-defined permission token matched against manifest declarations"
    elif name.startswith(("android.hardware.", "android.software.")):
        if not manifest_features_complete:
            return None, STATUS_UNAVAILABLE, "Manifest uses-feature extraction unavailable"
        return int(name in uses_features), STATUS_AVAILABLE, "Exact feature-name match against manifest uses-feature declarations"
    elif name.isupper() and all(ch.isalnum() or ch == "_" for ch in name):
        candidate = "android.permission." + name
        if candidate in _platform_permission_names():
            canonical = candidate

    if canonical is not None:
        # A complete manifest is the authority for presence/absence of the
        # exact token. Catalog membership is not needed to represent an
        # absent dataset feature as zero.
        return int(canonical in declared_permissions), STATUS_AVAILABLE, f"Exact canonical permission token ({canonical}) checked against complete manifest declarations"
    if name.startswith("android.permission."):
        return int(name in declared_permissions), STATUS_AVAILABLE, "Exact permission token checked against complete manifest declarations"
    return None, STATUS_UNAVAILABLE, "Feature name cannot be reliably mapped to a manifest permission or uses-feature declaration"


def build_feature_payload(report, dataset_columns, metadata_by_name, configured_feature_order=None):
    model_columns = select_model_columns(
        dataset_columns, metadata_by_name
    )

    features = {column: None for column in model_columns}
    statuses = {
        column: STATUS_UNAVAILABLE for column in model_columns
    }
    sources = {
        column: "No compatible evidence source" for column in model_columns
    }

    apk = report.get("apk", {})
    if not isinstance(apk, dict):
        apk = {}

    manifest = get_analyzer(report, "manifest")
    static_api = get_analyzer(report, "static_api")
    permissions_data = get_analyzer(report, "permissions")
    network_data = get_analyzer(report, "network_indicators")
    native_data = get_analyzer(report, "native_libraries")

    manifest_complete = analyzer_completed(report, "manifest")
    api_complete = analyzer_completed(report, "static_api")
    permissions_complete = analyzer_completed(report, "permissions")
    network_complete = analyzer_completed(report, "network_indicators")
    native_complete = analyzer_completed(report, "native_libraries")

    # ---------------------------------------------------------
    # File metadata
    # ---------------------------------------------------------
    file_size = to_nonnegative_int(apk.get("file_size_bytes"))

    if file_size is not None:
        add_value(
            features, statuses, sources,
            "file_size_bytes", file_size,
            STATUS_AVAILABLE, "apk.file_size_bytes"
        )

        # Dataset convention: MiB, not decimal MB.
        add_value(
            features, statuses, sources,
            "apk_size_mb", round(file_size / (1024 ** 2), 3),
            STATUS_AVAILABLE, "Derived from apk.file_size_bytes (bytes / 1024^2)"
        )

    # ---------------------------------------------------------
    # Manifest values: read these fields from the manifest analyzer
    # only. Never recursively search unrelated analyzer dictionaries.
    # ---------------------------------------------------------
    sdk_mapping = {
        "min_sdk": "min_sdk",
        "target_sdk": "target_sdk",
        "max_sdk": "max_sdk",
    }

    for feature_name, manifest_key in sdk_mapping.items():
        raw_value = manifest.get(manifest_key)

        if raw_value is None or raw_value == "":
            continue

        sdk_value = to_nonnegative_int(raw_value)

        if sdk_value is not None:
            add_value(
                features, statuses, sources,
                feature_name, sdk_value,
                STATUS_AVAILABLE,
                f"analyzers.manifest.data.{manifest_key}"
            )

    component_mapping = {
        "activities": "activities",
        "services": "services",
        "receivers": "receivers",
        "providers": "providers",
    }

    for feature_name, manifest_key in component_mapping.items():
        raw_value = manifest.get(manifest_key)

        if isinstance(raw_value, list):
            add_value(
                features, statuses, sources,
                feature_name, len(raw_value),
                STATUS_AVAILABLE,
                f"analyzers.manifest.data.{manifest_key}"
            )

    for feature_name, manifest_key in (
        ("has_activities", "activities"), ("has_services", "services"),
        ("has_receivers", "receivers"), ("has_providers", "providers"),
    ):
        raw_value = manifest.get(manifest_key)
        if isinstance(raw_value, list):
            add_value(features, statuses, sources, feature_name, int(bool(raw_value)),
                      STATUS_AVAILABLE, f"Derived from analyzers.manifest.data.{manifest_key}")

    exported_counts = manifest.get("exported_component_counts")
    if isinstance(exported_counts, dict):
        for component in ("activities", "services", "receivers", "providers"):
            count = to_nonnegative_int(exported_counts.get(component))
            if count is not None:
                add_value(features, statuses, sources, f"exported_{component}", count,
                          STATUS_AVAILABLE, f"analyzers.manifest.data.exported_component_counts.{component}")

    libraries = native_data.get("libraries")
    if native_complete and isinstance(libraries, list):
        add_value(features, statuses, sources, "native_lib_count", len(libraries),
                  STATUS_AVAILABLE, "analyzers.native_libraries.data.libraries")
        add_value(features, statuses, sources, "has_native_libraries", int(bool(libraries)),
                  STATUS_AVAILABLE, "Derived from native_libraries.data.libraries")

    # Permission list from the manifest is the source of truth for
    # declared/requested permission names in this evidence schema.
    manifest_permissions = manifest.get("permissions")
    declared_permissions = None

    if (
        isinstance(manifest_permissions, list)
        and all(isinstance(item, str) for item in manifest_permissions)
    ):
        declared_permissions = {
            item.strip()
            for item in manifest_permissions
            if item.strip()
        }

        add_value(
            features, statuses, sources,
            "total_permissions", len(declared_permissions),
            STATUS_AVAILABLE,
            "analyzers.manifest.data.permissions"
        )

        add_value(
            features, statuses, sources,
            "has_permissions", int(bool(declared_permissions)),
            STATUS_AVAILABLE,
            "Derived from analyzers.manifest.data.permissions"
        )

    # ---------------------------------------------------------
    # DEX and API evidence
    # ---------------------------------------------------------
    dex_files_analyzed = to_nonnegative_int(
        static_api.get("dex_files_analyzed")
    )

    if dex_files_analyzed is not None and api_complete:
        # This is the number of DEX files analyzed, not guaranteed to
        # equal every DEX file present in the APK.
        add_value(
            features, statuses, sources,
            "dex_count", dex_files_analyzed,
            STATUS_PARTIAL,
            "analyzers.static_api.data.dex_files_analyzed; analyzed count, not verified archive count"
        )

        add_value(
            features, statuses, sources,
            "has_dex", int(dex_files_analyzed > 0),
            STATUS_PARTIAL,
            "Derived from static_api.dex_files_analyzed"
        )

    api_findings = static_api.get("findings")
    if isinstance(api_findings, list) and api_complete:
        # This flag indicates whether the analyzer reported API references.
        # It does not claim that api_references_found equals the dataset's
        # total API-call-occurrence definition.
        has_api = int(len(api_findings) > 0)

        add_value(
            features, statuses, sources,
            "has_api_calls", has_api,
            STATUS_AVAILABLE,
            "Presence of findings in analyzers.static_api.data.findings"
        )

    # api_call_count and unique_api_calls intentionally remain null until
    # the dataset's counting convention is verified against the analyzer.

    # ---------------------------------------------------------
    # Network indicators
    # ---------------------------------------------------------
    if isinstance(network_data.get("findings"), list) and network_complete:
        network_mapping = {
            "url_count": "URL",
            "ip_count": "IPV4",
            "domain_count": "DOMAIN",
        }

        # The analyzer may use IPv4 or IP as its type label. Support both
        # explicit labels without searching unrelated evidence.
        for feature_name, indicator_type in network_mapping.items():
            count = unique_network_values(network_data, indicator_type)

            if feature_name == "ip_count":
                ipv4_count = unique_network_values(network_data, "IPV4")
                ip_count = unique_network_values(network_data, "IP")

                count = max(
                    value for value in (ipv4_count, ip_count)
                    if value is not None
                ) if any(
                    value is not None for value in (ipv4_count, ip_count)
                ) else None

            if count is not None:
                add_value(
                    features, statuses, sources,
                    feature_name, count,
                    STATUS_PARTIAL,
                    f"Unique {indicator_type} values in network_indicators findings; analyzer scope is limited"
                )

                presence_feature = {
                    "url_count": "has_urls",
                    "ip_count": "has_ips",
                    "domain_count": "has_domains",
                }.get(feature_name)

                if presence_feature:
                    add_value(
                        features, statuses, sources,
                        presence_feature, int(count > 0),
                        STATUS_PARTIAL,
                        f"Derived from network_indicators {feature_name}; limited analyzer scope"
                    )

    # C2 indicators are not inferred from unclassified URLs/domains/IPs.
    # behavior_count and has_behaviors also remain unavailable without a
    # dedicated, compatible behavior-extraction source.
    # C2 and behavior features remain unavailable because static strings and
    # endpoint candidates cannot establish command-and-control or behavior.

    # ---------------------------------------------------------
    # Permission vectors
    # ---------------------------------------------------------
    if declared_permissions is not None and manifest_complete:
        uses_feature_data = manifest.get("uses_features")
        manifest_features_complete = (
            manifest.get("uses_features_available") is True
            and isinstance(uses_feature_data, list)
        )
        uses_features = {
            item.get("name") for item in uses_feature_data
            if isinstance(item, dict) and isinstance(item.get("name"), str)
        } if manifest_features_complete else set()
        for column in permission_vector_columns(model_columns, metadata_by_name):
            value, state, source = _resolve_vector_feature(
                column, declared_permissions, uses_features,
                manifest_features_complete,
            )
            if state == STATUS_UNAVAILABLE:
                continue
            add_value(features, statuses, sources, column, value, state, source)

    permission_findings = permissions_data.get("permission_findings")
    if permissions_complete and isinstance(permission_findings, list):
        classes = [
            str(item.get("protection_classification", "")).upper()
            for item in permission_findings if isinstance(item, dict)
        ]
        if "UNKNOWN" not in classes:
            for column, classification in (
                ("normal_count", "NORMAL"),
                ("dangerous_count", "DANGEROUS"),
                ("signature_count", "SIGNATURE_OR_PRIVILEGED"),
            ):
                add_value(features, statuses, sources, column,
                          sum(value == classification for value in classes),
                          STATUS_AVAILABLE,
                          f"Target-SDK AOSP permission classification count: {classification}")

    # Do not treat permission analyzer heuristic scores as malware labels,
    # permission counts, or probability estimates.
    # Non-permission vector columns remain null until a compatible source
    # (such as manifest uses-feature extraction) is implemented.

    status_counts = Counter(statuses.values())
    total_features = len(model_columns)
    available_count = sum(
        count for status, count in status_counts.items()
        if status == STATUS_AVAILABLE
    )
    partial_count = status_counts.get(STATUS_PARTIAL, 0)
    unavailable_count = status_counts.get(STATUS_UNAVAILABLE, 0)
    available_features = [
        name for name in model_columns
        if statuses[name] == STATUS_AVAILABLE
    ]
    partially_supported_features = [
        name for name in model_columns
        if statuses[name] == STATUS_PARTIAL
    ]
    unavailable_features = [
        name for name in model_columns
        if statuses[name] == STATUS_UNAVAILABLE
    ]
    mapping_errors = [
        f"Dataset feature {name!r} has no metadata definition."
        for name in model_columns
        if name not in metadata_by_name
    ]
    config_order_matches = None
    if configured_feature_order is not None:
        config_order_matches = list(configured_feature_order) == model_columns
        if not config_order_matches:
            mapping_errors.append(
                "Configured feature order does not exactly match the metadata-selected dataset model-feature order."
            )

    schema = []

    for column in model_columns:
        metadata = metadata_by_name.get(column, {})

        schema.append({
            "feature_name": column,
            "feature_group": metadata.get("feature_group"),
            "data_type": metadata.get("data_type"),
            "description": metadata.get("description"),
        })

    return {
        "schema_version": "1.0",
        "report_type": "ANDROID_SECURITY_ENGINE_ML_FEATURES",
        "source_report_type": report.get("report_type"),
        "source_file": apk.get("file_name"),
        "source_sha256": (apk.get("hashes") or {}).get("sha256"),
        "feature_schema": schema,
        "features": features,
        "feature_status": statuses,
        "feature_sources": sources,
        "alignment_summary": {
            "dataset_column_count": len(dataset_columns),
            "model_feature_count": total_features,
            "available_count": available_count,
            "partial_count": partial_count,
            "unavailable_count": unavailable_count,
            "model_feature_order_preserved": (
                list(features.keys()) == model_columns
            ),
            "excluded_columns": [
                column for column in dataset_columns
                if column not in model_columns
            ],
            "status_counts": dict(status_counts),
            "available_features": available_features,
            "partially_supported_features": partially_supported_features,
            "unavailable_features": unavailable_features,
            "mapping_errors": mapping_errors,
            "configured_feature_count": len(configured_feature_order) if configured_feature_order is not None else None,
            "configured_feature_order_matches_dataset": config_order_matches,
            "evidence_provenance": sources,
            "missing_values": [
                name for name in model_columns if features[name] is None
            ],
            "notes": [
                "This file contains aligned features, not a malware verdict.",
                "Unsupported features remain null; null does not mean zero.",
                "PARTIAL features use a narrower evidence scope than the dataset may use.",
                "Permission vectors are populated only by exact manifest permission-name matching.",
            ],
        },
    }


def main():
    parser = argparse.ArgumentParser(
        description=(
            "Align unified Android security evidence to the exact "
            "APK malware dataset model-feature schema."
        )
    )

    parser.add_argument(
        "evidence_json",
        help="Path to 1_unified_evidence.json"
    )
    parser.add_argument(
        "dataset",
        help="Path to the dataset CSV or ZIP"
    )
    parser.add_argument(
        "--output",
        help="Optional output JSON path"
    )
    parser.add_argument(
        "--config", type=Path, default=Path("1_ml_features.json"),
        help="Feature configuration used to verify the configured model-feature order",
    )

    args = parser.parse_args()

    evidence_path = Path(args.evidence_json)
    if not evidence_path.exists():
        raise FileNotFoundError(
            f"Evidence JSON not found: {evidence_path}"
        )

    with evidence_path.open("r", encoding="utf-8") as file:
        report = json.load(file)

    dataset_columns, metadata_by_name = read_csv_header_and_metadata(
        args.dataset
    )

    payload = build_feature_payload(
        report,
        dataset_columns,
        metadata_by_name,
        read_config_feature_order(args.config) if args.config.is_file() else None,
    )

    output_path = (
        Path(args.output)
        if args.output
        else evidence_path.with_name(
            evidence_path.stem + "_ml_features.json"
        )
    )

    output_path.parent.mkdir(parents=True, exist_ok=True)

    with output_path.open("w", encoding="utf-8") as file:
        json.dump(
            payload,
            file,
            indent=2,
            ensure_ascii=False,
        )

    summary = payload["alignment_summary"]

    print("=" * 60)
    print("ML FEATURE ALIGNMENT COMPLETE")
    print("=" * 60)
    print(f"Evidence:             {evidence_path}")
    print(f"Output:               {output_path}")
    print(f"Dataset columns:      {summary['dataset_column_count']}")
    print(f"Model features:       {summary['model_feature_count']}")
    print(f"Available:            {summary['available_count']}")
    print(f"Partial:              {summary['partial_count']}")
    print(f"Unavailable:          {summary['unavailable_count']}")
    print(f"Feature order exact:  {summary['model_feature_order_preserved']}")
    print("Malware verdict:      NOT GENERATED")
    print("=" * 60)


if __name__ == "__main__":
    main()
