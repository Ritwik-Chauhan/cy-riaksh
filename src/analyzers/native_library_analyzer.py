"""Inventory APK ELF libraries and surface limited, static string indicators."""
from __future__ import annotations

import hashlib
import re
import struct
import zipfile
from pathlib import Path

MAX_NATIVE_ENTRY_BYTES = 64 * 1024 * 1024
STRING_RE = re.compile(rb"[\x20-\x7e]{5,}")
INDICATORS = {
    "PROCESS_EXECUTION": re.compile(r"\b(execve|execv|system|popen|fork)\b", re.I),
    "DYNAMIC_LOADING": re.compile(r"\b(dlopen|dlsym|android_dlopen_ext)\b", re.I),
    "NETWORKING": re.compile(r"\b(socket|connect|getaddrinfo|SSL_connect|BIO_do_connect)\b", re.I),
    "ANTI_ANALYSIS": re.compile(r"\b(frida|xposed|substrate|magisk|zygisk|ptrace)\b", re.I),
    "MEMORY_PROTECTION": re.compile(r"\b(mprotect|mmap|PROT_EXEC)\b", re.I),
}
ELF_MACHINES = {3: "x86", 40: "ARM", 62: "x86_64", 183: "AArch64", 243: "RISC-V"}


def _elf_metadata(data: bytes) -> dict:
    if len(data) < 20 or data[:4] != b"\x7fELF":
        return {"is_elf": False, "class": None, "endianness": None, "machine": None}
    elf_class = {1: "ELF32", 2: "ELF64"}.get(data[4], "UNKNOWN")
    byte_order = {1: "little", 2: "big"}.get(data[5])
    machine = None
    if byte_order:
        machine_id = struct.unpack("<H" if byte_order == "little" else ">H", data[18:20])[0]
        machine = ELF_MACHINES.get(machine_id, f"EM_{machine_id}")
    return {"is_elf": True, "class": elf_class, "endianness": byte_order, "machine": machine}


def analyze_native_libraries(apk_path: str | Path) -> dict:
    path = Path(apk_path)
    if not path.is_file() or path.suffix.lower() != ".apk":
        raise ValueError("Input must be an existing .apk file.")
    libraries = []
    indicators = []
    errors = []
    skipped_large = []
    try:
        with zipfile.ZipFile(path) as archive:
            for info in archive.infolist():
                if info.is_dir() or not info.filename.lower().endswith(".so"):
                    continue
                if info.file_size > MAX_NATIVE_ENTRY_BYTES:
                    skipped_large.append({"path": info.filename, "size_bytes": info.file_size})
                    continue
                try:
                    data = archive.read(info)
                except (OSError, RuntimeError, zipfile.BadZipFile) as exc:
                    errors.append({"path": info.filename, "error": type(exc).__name__})
                    continue
                metadata = _elf_metadata(data)
                parts = info.filename.split("/")
                abi = parts[1] if len(parts) >= 3 and parts[0] == "lib" else None
                libraries.append({
                    "path": info.filename,
                    "abi": abi,
                    "size_bytes": len(data),
                    "sha256": hashlib.sha256(data).hexdigest(),
                    **metadata,
                })
                matched = set()
                for raw in STRING_RE.findall(data):
                    text = raw.decode("ascii", errors="ignore")
                    for category, pattern in INDICATORS.items():
                        for match in pattern.finditer(text):
                            value = match.group(0)
                            key = (info.filename, category, value.casefold())
                            if key not in matched:
                                matched.add(key)
                                indicators.append({
                                    "source_file": info.filename,
                                    "category": category,
                                    "matched_string": value,
                                    "evidence_type": "PRINTABLE_NATIVE_STRING",
                                    "interpretation": "A native binary contains this string; the corresponding code path and behavior were not verified.",
                                })
    except (OSError, zipfile.BadZipFile) as exc:
        errors.append({"path": str(path.name), "error": type(exc).__name__})

    return {
        "analysis_type": "NATIVE_LIBRARY_STATIC_INVENTORY",
        "libraries_found": len(libraries),
        "libraries": libraries,
        "string_indicators_count": len(indicators),
        "string_indicators": indicators,
        "skipped_large_entries": skipped_large,
        "errors": errors,
        "runtime_analysis_performed": False,
        "limitations": [
            "Native code is not disassembled or executed; findings are based on archive metadata and printable strings.",
            "String matches can be unused, benign, or false positives and do not establish native behavior.",
            "Encrypted, compressed, stripped, or obfuscated native functionality may not be visible.",
            f"Native entries larger than {MAX_NATIVE_ENTRY_BYTES} bytes are listed but not scanned.",
        ],
    }
