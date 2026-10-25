import hashlib
import zipfile
from pathlib import Path


def calculate_hashes(file_path):
    """Calculate MD5, SHA-1, and SHA-256 hashes of a file."""
    hashers = {
        "md5": hashlib.md5(),
        "sha1": hashlib.sha1(),
        "sha256": hashlib.sha256(),
    }

    with open(file_path, "rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            for hasher in hashers.values():
                hasher.update(chunk)

    return {name: hasher.hexdigest() for name, hasher in hashers.items()}


def calculate_sha256(file_path):
    """Calculate the SHA-256 hash of a file."""
    return calculate_hashes(file_path)["sha256"]


def validate_apk(file_path):
    """Validate an APK archive and collect basic file information.

    Returns a dictionary containing validation results.
    """
    path = Path(file_path)

    result = {
        "file_name": path.name,
        "file_size_bytes": None,
        "hashes": {"md5": None, "sha1": None, "sha256": None},
        "is_valid_apk_archive": False,
        "errors": [],
    }

    if not path.exists():
        result["errors"].append("File does not exist.")
        return result

    if not path.is_file():
        result["errors"].append("Provided path is not a file.")
        return result

    result["file_size_bytes"] = path.stat().st_size

    try:
        result["hashes"] = calculate_hashes(path)
    except OSError as error:
        result["errors"].append(f"Unable to calculate file hashes: {error}")
        return result

    if path.suffix.lower() != ".apk":
        result["errors"].append("File extension is not .apk.")
        return result

    try:
        with zipfile.ZipFile(path, "r") as apk:
            contents = set(apk.namelist())

            if "AndroidManifest.xml" not in contents:
                result["errors"].append("AndroidManifest.xml is missing.")
                return result

            if apk.testzip() is not None:
                result["errors"].append(
                    "APK archive contains a corrupted ZIP entry."
                )
                return result

            result["is_valid_apk_archive"] = True

    except (zipfile.BadZipFile, OSError, RuntimeError) as error:
        result["errors"].append(f"Unable to read APK archive: {error}")

    return result

