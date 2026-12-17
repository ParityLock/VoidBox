"""Deep pure-Python PE static inspector (sections, entropy, suspicious imports, packers).

Zero external dependencies (stdlib `math` + `struct` only).
"""

from __future__ import annotations

import math
from pathlib import Path
import struct
from typing import Any, Optional

_IMPORT_CATEGORIES: dict[str, set[str]] = {
    "Process Injection": {
        "virtualallocex",
        "writeprocessmemory",
        "createremotethread",
        "ntunmapviewofsection",
        "queueuserapc",
        "setthreadcontext",
        "resumethread",
        "ntcreatethreadex",
        "rtlcreateuserthread",
    },
    "Credential & Crypto": {
        "cryptunprotectdata",
        "lsaenumeratelogonsessions",
        "credreadw",
        "credreada",
        "credenumeratew",
        "bcryptdecrypt",
        "cryptencrypt",
    },
    "Persistence & Privilege": {
        "createservicew",
        "createservicea",
        "startservicew",
        "adjusttokenprivileges",
        "regsetvalueexw",
        "regsetvalueexa",
        "shellexecutew",
    },
    "Anti-Debug & Evasion": {
        "isdebuggerpresent",
        "checkremotedebuggerpresent",
        "ntqueryinformationprocess",
        "outputdebugstringw",
        "gettickcount64",
        "setwindowshookexw",
    },
    "Network & Download": {
        "urldownloadtofilew",
        "urldownloadtofilea",
        "internetopenurlw",
        "winhttpsendrequest",
        "wsastartup",
    },
}

_PACKER_SECTION_SIGNATURES: dict[str, str] = {
    "upx0": "UPX",
    "upx1": "UPX",
    "upx2": "UPX",
    ".mpress1": "MPRESS",
    ".mpress2": "MPRESS",
    ".aspack": "ASPack",
    ".themida": "Themida",
    ".vmp0": "VMProtect",
    ".vmp1": "VMProtect",
    ".enigma1": "Enigma Protector",
}


def compute_shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy (0.0 = uniform, 8.0 = random/encrypted)."""
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    length = float(len(data))
    ent = 0.0
    for c in counts:
        if c:
            p = c / length
            ent -= p * math.log2(p)
    return round(ent, 2)


def _rva_to_offset(rva: int, sections: list[dict[str, Any]]) -> Optional[int]:
    for sec in sections:
        va = sec["virtual_address"]
        sz = max(sec["virtual_size"], sec["raw_size"])
        if va <= rva < va + sz:
            off = sec["raw_offset"] + (rva - va)
            return off
    return None


def _read_cstring(buf: bytes, offset: int, limit: int = 128) -> str:
    if offset < 0 or offset >= len(buf):
        return ""
    end = buf.find(b"\x00", offset, min(len(buf), offset + limit))
    if end == -1:
        end = min(len(buf), offset + limit)
    return buf[offset:end].decode("ascii", errors="ignore").strip()


def inspect_pe_deep(
    file_path: str | Path,
    max_bytes: int = 16 * 1024 * 1024,
    raw_data: Optional[bytes] = None,
) -> Optional[dict[str, Any]]:
    """Parse PE headers, section entropies, suspicious imports, and packer hints."""
    if raw_data is not None:
        data = raw_data[:max_bytes]
    else:
        p = Path(file_path)
        if not p.is_file():
            return None
        try:
            with p.open("rb") as fh:
                data = fh.read(max_bytes)
        except Exception:
            return None

    if len(data) < 0x100 or data[:2] != b"MZ":
        return None

    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 24 > len(data) or data[pe_off : pe_off + 4] != b"PE\x00\x00":
        return None

    machine, num_sections, timestamp, _sym_ptr, _sym_cnt, opt_size, chars = struct.unpack_from(
        "<HHIIIHH", data, pe_off + 4
    )
    opt_off = pe_off + 24
    if opt_off + opt_size > len(data) or opt_size < 96:
        return None

    magic = struct.unpack_from("<H", data, opt_off)[0]
    is_pe64 = magic == 0x20B
    arch = "x64 (PE32+)" if is_pe64 else ("x86 (PE32)" if magic == 0x10B else f"0x{magic:x}")

    min_opt = 112 if is_pe64 else 96
    dd_base = opt_off + min_opt
    num_rva = (
        struct.unpack_from("<I", data, dd_base - 4)[0]
        if (opt_size >= min_opt and dd_base <= len(data) and dd_base >= 4)
        else 0
    )

    def _get_dd(index: int) -> tuple[int, int]:
        if index >= num_rva or dd_base + (index + 1) * 8 > len(data):
            return 0, 0
        return struct.unpack_from("<II", data, dd_base + index * 8)

    import_rva, _import_size = _get_dd(1)
    sec_rva, sec_size = _get_dd(4)  # Authenticode Security Directory
    clr_rva, clr_size = _get_dd(14)  # .NET CLR Runtime Header

    sec_table_off = opt_off + opt_size
    sections: list[dict[str, Any]] = []
    packers: list[str] = []
    high_entropy_sections: list[str] = []
    rwx_sections: list[str] = []

    for i in range(min(num_sections, 64)):
        so = sec_table_off + i * 40
        if so + 40 > len(data):
            break
        raw_name = data[so : so + 8].split(b"\x00", 1)[0].decode("ascii", errors="ignore").strip()
        vsize, vaddr, rsize, roff = struct.unpack_from("<IIII", data, so + 8)
        s_chars = struct.unpack_from("<I", data, so + 36)[0]
        sec_bytes = data[roff : min(len(data), roff + rsize)] if roff < len(data) and rsize > 0 else b""
        ent = compute_shannon_entropy(sec_bytes)
        perms = (
            ("R" if (s_chars & 0x40000000) else "-")
            + ("W" if (s_chars & 0x80000000) else "-")
            + ("X" if (s_chars & 0x20000000) else "-")
        )
        sec_rec = {
            "name": raw_name or f"sec_{i}",
            "virtual_address": vaddr,
            "virtual_size": vsize,
            "raw_offset": roff,
            "raw_size": rsize,
            "entropy": ent,
            "perms": perms,
        }
        sections.append(sec_rec)

        low_name = (raw_name or "").lower()
        if low_name in _PACKER_SECTION_SIGNATURES:
            pk = _PACKER_SECTION_SIGNATURES[low_name]
            if pk not in packers:
                packers.append(pk)
        if ent >= 7.2 and rsize >= 4096:
            high_entropy_sections.append(f"{sec_rec['name']} ({ent})")
        if perms == "RWX":
            rwx_sections.append(sec_rec["name"])

    if clr_rva > 0 and clr_size > 0 and ".NET" not in packers:
        packers.append(".NET Assembly")
    if b"MEI\x0c\x0b\x0a\x0b\x0e" in data[-65536:] and "PyInstaller" not in packers:
        packers.append("PyInstaller")

    # Parse Import Directory Table
    imported_dlls: list[str] = []
    suspicious_imports: dict[str, list[str]] = {}
    if import_rva > 0:
        imp_off = _rva_to_offset(import_rva, sections)
        if imp_off is not None:
            for idx in range(64):
                desc_off = imp_off + idx * 20
                if desc_off + 20 > len(data):
                    break
                orig_first_thunk, _ts, _fwd, name_rva, first_thunk = struct.unpack_from("<IIIII", data, desc_off)
                if orig_first_thunk == 0 and name_rva == 0 and first_thunk == 0:
                    break
                name_off = _rva_to_offset(name_rva, sections)
                dll_name = _read_cstring(data, name_off) if name_off is not None else ""
                if dll_name and dll_name not in imported_dlls:
                    imported_dlls.append(dll_name)

                thunk_rva = orig_first_thunk or first_thunk
                thunk_off = _rva_to_offset(thunk_rva, sections)
                if thunk_off is None:
                    continue
                step = 8 if is_pe64 else 4
                ord_flag = (1 << 63) if is_pe64 else (1 << 31)
                for fn_idx in range(256):
                    pos = thunk_off + fn_idx * step
                    if pos + step > len(data):
                        break
                    val = struct.unpack_from("<Q" if is_pe64 else "<I", data, pos)[0]
                    if val == 0:
                        break
                    if val & ord_flag:
                        continue
                    hint_off = _rva_to_offset(int(val & 0x7FFFFFFF), sections)
                    if hint_off is None or hint_off + 2 >= len(data):
                        continue
                    fn_name = _read_cstring(data, hint_off + 2)
                    fn_low = fn_name.lower()
                    for cat, api_set in _IMPORT_CATEGORIES.items():
                        if fn_low in api_set:
                            bucket = suspicious_imports.setdefault(cat, [])
                            if fn_name not in bucket:
                                bucket.append(fn_name)

    return {
        "arch": arch,
        "is_dll": bool(chars & 0x2000),
        "signed_directory_present": bool(sec_rva > 0 and sec_size > 0),
        "timestamp": timestamp,
        "section_count": len(sections),
        "sections": [
            {"name": s["name"], "raw_size": s["raw_size"], "entropy": s["entropy"], "perms": s["perms"]}
            for s in sections
        ],
        "high_entropy_sections": high_entropy_sections,
        "rwx_sections": rwx_sections,
        "packers": packers,
        "imported_dlls": imported_dlls[:30],
        "suspicious_imports": suspicious_imports,
    }
