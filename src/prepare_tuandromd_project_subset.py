"""Create a separate TUANDROMD subset using features supported by this project.

This intentionally does not modify the production training CSV or model.
"""

import argparse
import json
import zipfile
from pathlib import Path

import pandas as pd


ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = ROOT / "APK-Malware-Dataset(2025)"
SOURCE_ZIP = DATA_DIR / "tuandromd_uci.zip"
PROJECT_CSV = DATA_DIR / "APK-Malware-Dataset(2025).csv"
METADATA_CSV = DATA_DIR / "apk_feature_metadata.csv"
OUTPUT_CSV = DATA_DIR / "TUANDROMD-project-permission-subset.csv"
OUTPUT_META = DATA_DIR / "TUANDROMD-project-permission-subset.metadata.json"


def prepare(source_zip=SOURCE_ZIP, output_csv=OUTPUT_CSV):
    source_zip = Path(source_zip)
    output_csv = Path(output_csv)
    project_columns = pd.read_csv(PROJECT_CSV, nrows=0).columns.tolist()
    metadata = pd.read_csv(METADATA_CSV)
    permission_features = set(
        metadata.loc[
            metadata["feature_group"].eq("Permission / Feature Vector"),
            "feature_name",
        ].dropna().astype(str)
    )
    # Map only unambiguous canonical Android permission names. A suffix-only
    # fuzzy match can incorrectly map e.g. ACCESS_COARSE_LOCATION to an
    # unrelated app-specific permission with the same suffix.
    project_feature_set = set(project_columns) & permission_features

    with zipfile.ZipFile(source_zip) as archive:
        csv_member = next(
            name for name in archive.namelist()
            if Path(name).name.lower() == "tuandromd.csv"
        )
        source = pd.read_csv(archive.open(csv_member))

    if "Label" not in source:
        raise ValueError("TUANDROMD.csv has no Label column")

    mapping = []
    already_used = set()
    for source_feature in source.columns:
        if source_feature == "Label":
            continue
        candidates = (
            f"android.permission.{source_feature}",
            source_feature,
        )
        target = next((item for item in candidates if item in project_feature_set), None)
        if target and target not in already_used:
            mapping.append((source_feature, target))
            already_used.add(target)
    if not mapping:
        raise ValueError("No UCI permission features map to project metadata")

    source_features = [source_name for source_name, _ in mapping]
    frame = source.loc[:, source_features + ["Label"]].copy()
    frame.insert(0, "source_row", range(2, len(frame) + 2))
    frame["Label"] = frame["Label"].astype("string").str.strip().str.lower()
    frame = frame[frame["Label"].isin({"malware", "goodware"})].copy()

    for column in source_features:
        values = pd.to_numeric(frame[column], errors="coerce")
        if values.isna().any() or not set(values.unique()).issubset({0, 1}):
            raise ValueError(f"Expected binary 0/1 values in source feature {column!r}")
        frame[column] = values.astype("int8")

    # Remove all samples in projected-feature groups whose labels conflict.
    # This matters because only a subset of the original 241 features is kept.
    grouped = frame.groupby(source_features, dropna=False)["Label"]
    conflict_mask = grouped.transform("nunique").gt(1)
    conflicting_rows = int(conflict_mask.sum())
    frame = frame.loc[~conflict_mask].copy()

    rename = dict(mapping)
    frame = frame.rename(columns=rename)
    ordered_features = [project_name for _, project_name in mapping]
    frame = frame[["source_row", *ordered_features, "Label"]]
    output_csv.parent.mkdir(parents=True, exist_ok=True)
    frame.to_csv(output_csv, index=False)

    metadata_path = output_csv.with_suffix(".metadata.json")
    metadata_doc = {
        "source": "UCI TUANDROMD",
        "source_url": "https://archive.ics.uci.edu/dataset/855/tuandromd",
        "license": "CC BY 4.0",
        "source_archive": source_zip.name,
        "source_member": csv_member,
        "project_feature_group": "Permission / Feature Vector",
        "feature_count": len(ordered_features),
        "features": ordered_features,
        "rows_written": len(frame),
        "label_counts": {str(k): int(v) for k, v in frame["Label"].value_counts().items()},
        "rows_removed_missing_or_unknown_label": int(len(source) - source["Label"].isin(["malware", "goodware"]).sum()),
        "rows_removed_for_conflicting_projected_vectors": conflicting_rows,
        "production_training_data_modified": False,
        "production_model_modified": False,
        "limitations": [
            "UCI provides preprocessed feature rows, not APK files or APK hashes.",
            "Only permission features that map to existing project feature metadata are retained.",
            "This subset is separate benchmark material and is not used by live verdicts.",
        ],
    }
    metadata_path.write_text(json.dumps(metadata_doc, indent=2), encoding="utf-8")
    return metadata_doc, output_csv, metadata_path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-zip", type=Path, default=SOURCE_ZIP)
    parser.add_argument("--output", type=Path, default=OUTPUT_CSV)
    args = parser.parse_args()
    report, csv_path, metadata_path = prepare(args.source_zip, args.output)
    print(f"Wrote {report['rows_written']} rows with {report['feature_count']} mapped features")
    print(f"Labels: {report['label_counts']}")
    print(f"CSV: {csv_path}")
    print(f"Metadata: {metadata_path}")


if __name__ == "__main__":
    main()
