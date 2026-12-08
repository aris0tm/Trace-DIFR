"""Static file & executable analyzer (zero execution): hashes, Shannon entropy, PE/ELF/Mach-O headers."""

from __future__ import annotations

import hashlib
import math
import struct
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from trace.models import ExecutableAnalysis

_EXECUTABLE_EXTS = {
    ".exe", ".dll", ".sys", ".elf", ".so", ".dylib", ".bin", ".out", ".sh", ".ps1", ".py", ".bat"
}


def compute_hashes(file_path: Path) -> Tuple[str, str, str, int]:
    """Stream file to compute (sha256, sha1, md5, size_bytes) without loading large files into RAM."""
    h256 = hashlib.sha256()
    h1 = hashlib.sha1()
    hmd5 = hashlib.md5()
    size = 0
    with file_path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            size += len(chunk)
            h256.update(chunk)
            h1.update(chunk)
            hmd5.update(chunk)
    return h256.hexdigest(), h1.hexdigest(), hmd5.hexdigest(), size


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    entropy = 0.0
    for count in counts.values():
        p = count / total
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def string_entropy(text: str) -> float:
    if not text:
        return 0.0
    return shannon_entropy(text.encode("utf-8", errors="ignore"))


def is_candidate_executable(file_path: Path, header: bytes) -> bool:
    if header.startswith((b"MZ", b"\x7fELF", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"#!")):
        return True
    return file_path.suffix.lower() in _EXECUTABLE_EXTS


def analyze_executable(file_path: Path, evidence_id: str = "EV-LOCAL") -> ExecutableAnalysis:
    """Perform safe, read-only static inspection of a binary or script."""
    sha256, sha1, md5, size = compute_hashes(file_path)
    data = file_path.read_bytes()[:2 * 1024 * 1024]  # cap entropy/header read at 2 MB
    ent = shannon_entropy(data)
    high_ent = ent >= 7.2

    fmt = "Unknown/Data"
    arch: Optional[str] = None
    signed: Optional[bool] = None
    sig_detail = "Not signed / No embedded signature detected"
    sections: List[Dict[str, Any]] = []
    indicators: List[str] = []

    if data.startswith(b"MZ"):
        fmt = "PE (Windows Executable)"
        arch, sections, signed, sig_detail = _parse_pe(data)
    elif data.startswith(b"\x7fELF"):
        fmt = "ELF (Linux/UNIX Executable)"
        arch, sections = _parse_elf(data)
        sig_detail = "ELF binaries do not embed Authenticode; check package/IMA signatures"
    elif data[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
        fmt = "Mach-O (macOS Executable)"
        arch = "arm64/x86_64" if data[:4] in (b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe") else "32-bit"
        if b"CodeSignature" in data or b"__LINKEDIT" in data:
            sig_detail = "Mach-O __LINKEDIT/CodeSignature segment marker present (verify with codesign)"
    elif data.startswith(b"#!") or file_path.suffix.lower() in (".sh", ".ps1", ".py", ".bat"):
        fmt = f"Script ({file_path.suffix.lower() or 'shell'})"
        sig_detail = "Plaintext script"

    if high_ent:
        indicators.append(f"High Shannon entropy ({ent} >= 7.2) suggesting packing, encryption, or obfuscation")
    if signed is False:
        indicators.append("Unsigned PE executable")
    low_name = str(file_path).lower()
    if any(p in low_name for p in ("/tmp/", "/dev/shm/", "\\temp\\", "appdata\\local\\temp", "programdata")):
        indicators.append("Located in temporary or staging directory")

    return ExecutableAnalysis(
        evidence_id=evidence_id,
        file_path=str(file_path),
        file_name=file_path.name,
        file_size=size,
        sha256=sha256,
        sha1=sha1,
        md5=md5,
        binary_format=fmt,
        architecture=arch,
        shannon_entropy=ent,
        high_entropy_flag=high_ent,
        signed=signed,
        signature_detail=sig_detail,
        sections=sections,
        suspicious_indicators=indicators,
    )


def _parse_pe(data: bytes) -> Tuple[Optional[str], List[Dict[str, Any]], Optional[bool], str]:
    if len(data) < 0x40:
        return None, [], False, "Truncated PE header"
    try:
        pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
        if pe_offset + 24 > len(data) or data[pe_offset : pe_offset + 4] != b"PE\x00\x00":
            return None, [], False, "Invalid PE signature"
        machine, num_sections = struct.unpack_from("<HH", data, pe_offset + 4)
        opt_size = struct.unpack_from("<H", data, pe_offset + 20)[0]
        arch_map = {0x014C: "x86 (32-bit)", 0x8664: "x64 (AMD64)", 0xAA64: "ARM64"}
        arch = arch_map.get(machine, f"0x{machine:04x}")

        opt_offset = pe_offset + 24
        signed = False
        sig_detail = "No Authenticode security directory"
        if opt_offset + 2 <= len(data):
            magic = struct.unpack_from("<H", data, opt_offset)[0]
            # DataDirectory[4] = Certificate Table (offset 128 in PE32, 144 in PE32+)
            cert_dir_off = opt_offset + (128 if magic == 0x10B else 144)
            if cert_dir_off + 8 <= len(data):
                cert_rva, cert_size = struct.unpack_from("<II", data, cert_dir_off)
                if cert_rva > 0 and cert_size > 0:
                    signed = True
                    sig_detail = f"Authenticode certificate table present ({cert_size} bytes)"

        sections: List[Dict[str, Any]] = []
        sec_offset = opt_offset + opt_size
        for i in range(min(num_sections, 16)):
            off = sec_offset + i * 40
            if off + 40 > len(data):
                break
            raw_name = data[off : off + 8].split(b"\x00", 1)[0].decode("ascii", errors="replace")
            vsize, _, raw_size, raw_ptr = struct.unpack_from("<IIII", data, off + 8)
            sec_ent = 0.0
            if raw_ptr > 0 and raw_size > 0 and raw_ptr + raw_size <= len(data):
                sec_ent = shannon_entropy(data[raw_ptr : raw_ptr + raw_size])
            sections.append({"name": raw_name, "virtual_size": vsize, "raw_size": raw_size, "entropy": sec_ent})

        return arch, sections, signed, sig_detail
    except struct.error:
        return None, [], False, "Malformed PE header"


def _parse_elf(data: bytes) -> Tuple[Optional[str], List[Dict[str, Any]]]:
    if len(data) < 20:
        return None, []
    ei_class = data[4]
    ei_data = data[5]
    endian = "<" if ei_data == 1 else ">"
    e_machine = struct.unpack_from(f"{endian}H", data, 18)[0]
    mach_map = {3: "x86", 62: "x86_64", 183: "aarch64", 40: "ARM"}
    bits = "64-bit" if ei_class == 2 else "32-bit"
    arch = f"{mach_map.get(e_machine, f'machine-{e_machine}')} ({bits})"
    return arch, []
