"""Reuse a locally trained model until its dataset or training inputs change."""
from __future__ import annotations

import hashlib
import os
import threading
from pathlib import Path

import joblib

_LOCK = threading.Lock()


def _fingerprint(dataset_path: Path) -> str:
    project_root = Path(__file__).resolve().parent.parent
    inputs = (
        dataset_path.resolve(),
        dataset_path.resolve().parent / "apk_feature_metadata.csv",
        project_root / "src" / "train_baseline.py",
        project_root / "src" / "ml_feature_aligner.py",
    )
    digest = hashlib.sha256()
    for path in inputs:
        digest.update(str(path.resolve()).encode("utf-8"))
        if path.is_file():
            with path.open("rb") as source:
                for chunk in iter(lambda: source.read(1024 * 1024), b""):
                    digest.update(chunk)
        else:
            digest.update(b"<missing>")
    return digest.hexdigest()


def load_or_train_model(dataset_path: str | Path):
    """Return the current model bundle, training and caching it on a cache miss."""
    dataset = Path(dataset_path).resolve()
    project_root = Path(__file__).resolve().parent.parent
    cache_path = project_root / "reports" / "model_cache" / "random_forest.joblib"
    fingerprint = _fingerprint(dataset)

    with _LOCK:
        if cache_path.is_file():
            try:
                cached = joblib.load(cache_path)
                if cached.get("fingerprint") == fingerprint:
                    # Used to ensure an optional calibration artifact was
                    # trained for this exact dataset/model implementation.
                    cached["bundle"][0].training_fingerprint_ = fingerprint
                    return cached["bundle"]
            except Exception:
                # Ignore an incomplete or outdated local cache and rebuild it.
                pass

        from src.train_baseline import train_random_forest

        bundle = train_random_forest(dataset)
        bundle[0].training_fingerprint_ = fingerprint
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        temporary_path = cache_path.with_suffix(f".{os.getpid()}.tmp")
        joblib.dump({"fingerprint": fingerprint, "bundle": bundle}, temporary_path, compress=3)
        os.replace(temporary_path, cache_path)
        return bundle
