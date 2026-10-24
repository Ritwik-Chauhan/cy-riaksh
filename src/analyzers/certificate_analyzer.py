"""Extract signer certificate details and verify APK signatures when tooling permits."""
import hashlib
import os
import re
import shutil
import subprocess
import warnings
from pathlib import Path

from androguard.core.apk import APK
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, ed448, rsa


def _cert_bytes(apk, method_name):
    method = getattr(apk, method_name, None)
    if not callable(method):
        return []
    try:
        value = method()
    except Exception:
        return []
    if value is None:
        return []
    if isinstance(value, (bytes, bytearray)):
        return [bytes(value)]
    result = []
    try:
        for item in value:
            if isinstance(item, (bytes, bytearray)):
                result.append(bytes(item))
            elif hasattr(item, "public_bytes"):
                try:
                    result.append(item.public_bytes())
                except TypeError:
                    from cryptography.hazmat.primitives.serialization import Encoding
                    result.append(item.public_bytes(Encoding.DER))
    except TypeError:
        pass
    return result


def _name(value):
    try:
        return value.rfc4514_string()
    except Exception:
        return str(value)


def _public_key_info(key):
    if isinstance(key, rsa.RSAPublicKey):
        return {"algorithm": "RSA", "key_size_bits": key.key_size}
    if isinstance(key, ec.EllipticCurvePublicKey):
        return {"algorithm": "EC", "curve": key.curve.name, "key_size_bits": key.key_size}
    if isinstance(key, dsa.DSAPublicKey):
        return {"algorithm": "DSA", "key_size_bits": key.key_size}
    if isinstance(key, ed25519.Ed25519PublicKey):
        return {"algorithm": "Ed25519"}
    if isinstance(key, ed448.Ed448PublicKey):
        return {"algorithm": "Ed448"}
    return {"algorithm": type(key).__name__}


def _find_apksigner():
    """Find Android's official verifier from PATH or a configured SDK."""
    found = shutil.which("apksigner") or shutil.which("apksigner.bat")
    if found:
        return found
    sdk = os.environ.get("ANDROID_SDK_ROOT") or os.environ.get("ANDROID_HOME")
    if sdk:
        build_tools = Path(sdk) / "build-tools"
        if build_tools.is_dir():
            candidates = sorted(build_tools.glob("*/apksigner*"), reverse=True)
            for candidate in candidates:
                if candidate.is_file():
                    return str(candidate)
    return None


def _verify_apk_signature(path, apk, schemes):
    """Verify content signatures when a scheme-capable local verifier exists."""
    if not schemes:
        try:
            signed_hint = bool(apk.is_signed())
        except Exception:
            signed_hint = None
        if signed_hint is False:
            return {"status": "UNSIGNED", "performed": True, "verified": False,
                    "reason": "Androguard found no APK signature scheme."}
        return {"status": "SIGNATURE_METADATA_UNAVAILABLE", "performed": False,
                "verified": False,
                "reason": "The APK may contain a signature, but no supported signer certificate metadata was extracted."}

    apksigner = _find_apksigner()
    if apksigner:
        try:
            command = [apksigner, "verify", "--verbose", "--print-certs", str(path)]
            if apksigner.casefold().endswith(".bat"):
                command = ["cmd.exe", "/c", *command]
            result = subprocess.run(
                command,
                capture_output=True, text=True, timeout=60, check=False,
            )
            output = (result.stdout + "\n" + result.stderr).strip()
            verified_schemes = re.findall(r"Verified using v([0-9.]+) scheme[^:]*:\s*true", output, re.I)
            signer_details = re.findall(r"Signer #\d+ certificate (?:DN|SHA-256 digest|SHA-1 digest|MD5 digest):.*", output, re.I)
            return {
                "status": "VERIFIED" if result.returncode == 0 else "INVALID",
                "performed": True,
                "verified": result.returncode == 0,
                "verification_tool": "Android apksigner",
                "verified_schemes": sorted(set(verified_schemes)),
                "tool_exit_code": result.returncode,
                "tool_output": output[-4000:],
                "signer_details": signer_details,
            }
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {"status": "ERROR", "performed": True, "verified": False,
                    "verification_tool": "Android apksigner", "reason": f"Verifier failed: {type(exc).__name__}."}

    # jarsigner validates only JAR/v1 entries; never treat it as a v2/v3 verifier.
    if "v1" in schemes:
        jarsigner = shutil.which("jarsigner") or shutil.which("jarsigner.exe")
        if jarsigner:
            try:
                result = subprocess.run(
                    [jarsigner, "-verify", "-verbose", "-certs", str(path)],
                    capture_output=True, text=True, timeout=60, check=False,
                )
                output = (result.stdout + "\n" + result.stderr).strip()
                verified = result.returncode == 0 and "jar verified" in output.casefold()
                return {"status": "VERIFIED" if verified else "INVALID", "performed": True,
                        "verified": verified, "verification_tool": "jarsigner (APK v1 only)",
                        "verified_schemes": ["v1"] if verified else [],
                        "tool_exit_code": result.returncode, "tool_output": output[-4000:]}
            except (OSError, subprocess.TimeoutExpired) as exc:
                return {"status": "ERROR", "performed": True, "verified": False,
                        "verification_tool": "jarsigner", "reason": f"Verifier failed: {type(exc).__name__}."}

    return {
        "status": "UNAVAILABLE_TOOL", "performed": False, "verified": False,
        "reason": "Install Android SDK Build Tools and expose apksigner on PATH or ANDROID_SDK_ROOT to verify APK v2/v3/v3.1 signatures. Certificate metadata alone is not verification.",
        "required_tool": "apksigner",
    }


def analyze_certificate(file_path):
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"APK not found: {path}")
    if path.suffix.lower() != ".apk":
        raise ValueError("Input file must have a .apk extension.")
    apk = APK(str(path))
    sources = {
        "v1": "get_certificates_der_v1",
        "v2": "get_certificates_der_v2",
        "v3": "get_certificates_der_v3",
        "v3.1": "get_certificates_der_v31",
    }
    certs = {}
    schemes = []
    for scheme, method in sources.items():
        values = _cert_bytes(apk, method)
        if values:
            schemes.append(scheme)
        for der in values:
            certs[hashlib.sha256(der).hexdigest()] = der

    records = []
    errors = []
    warning_messages = []
    for der_hash, der in sorted(certs.items()):
        try:
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                cert = x509.load_der_x509_certificate(der)
                key = cert.public_key()
                not_before = getattr(cert, "not_valid_before_utc", None)
                not_after = getattr(cert, "not_valid_after_utc", None)
                if not_before is None:
                    not_before = cert.not_valid_before
                if not_after is None:
                    not_after = cert.not_valid_after
                records.append({
                    "subject": _name(cert.subject),
                    "issuer": _name(cert.issuer),
                    "serial_number": format(cert.serial_number, "x"),
                    "valid_from": not_before.isoformat(),
                    "valid_to": not_after.isoformat(),
                    "sha1_fingerprint": cert.fingerprint(hashes.SHA1()).hex(),
                    "sha256_fingerprint": cert.fingerprint(hashes.SHA256()).hex(),
                    "public_key": _public_key_info(key),
                    "signature_algorithm": cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else None,
                })
                warning_messages.extend(
                    f"{item.category.__name__}: {item.message}" for item in caught
                )
        except Exception as exc:
            errors.append(f"Certificate parse failed ({der_hash[:12]}): {type(exc).__name__}.")

    return {
        "file_name": path.name,
        "is_signed": bool(certs),
        "signature_schemes": schemes,
        "certificates": records,
        "signature_verification": _verify_apk_signature(path, apk, schemes),
        "signer_trust_assessment": {
            "status": "NOT_ASSESSED",
            "reason": "APK signature verification checks integrity under an embedded key; it does not establish the signer identity or trustworthiness.",
        },
        "errors": errors,
        "warnings": warning_messages,
        "limitations": [
            "Only certificate metadata available through Androguard was extracted.",
            "A valid signature proves APK integrity under the embedded signer key, not that the signer is trusted or the app is safe.",
        ],
    }
