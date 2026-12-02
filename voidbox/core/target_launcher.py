"""Target static inspection, Win+R deobfuscation, and suspended process launch."""

from __future__ import annotations

import base64
import math
import os
import re
import shutil
import struct
import sys
import tempfile
from collections import Counter
from ctypes import wintypes
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from voidbox.core.models import TargetConfig, TargetMetadata, TargetMode
from voidbox.core.paths import is_frozen
from voidbox.core.pe_inspector import inspect_pe_deep
from voidbox.core.win32_native import (
    JobObjectManager,
    close_handle,
    create_suspended_process,
    kernel32,
)

_LOLBINS_ORDER = (
    "mshta",
    "powershell",
    "pwsh",
    "cmd",
    "certutil",
    "bitsadmin",
    "regsvr32",
    "rundll32",
    "curl",
    "wget",
    "iwr",
    "irm",
    "wscript",
    "cscript",
    "schtasks",
    "wmic",
)

_LOLBIN_RE = re.compile(
    r"\b(" + "|".join(_LOLBINS_ORDER) + r")(?:\.exe)?\b",
    re.IGNORECASE,
)

_URL_RE = re.compile(r"https?://[^\s\"'<>|`^;]+", re.IGNORECASE)
_IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|1?\d\d?)\b"
)

_PS_ENC_RE = re.compile(
    r"(?:^|\s)[-/]e(?:c|n(?:c(?:o(?:d(?:e(?:d(?:c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?)?)?)?)?)?)?)?\s+"
    r"(?:\"([A-Za-z0-9+/=\s]{8,})\"|'([A-Za-z0-9+/=\s]{8,})'|([A-Za-z0-9+/=]{8,}))",
    re.IGNORECASE,
)

_FROM_B64_RE = re.compile(
    r"(?:System\.)?Convert\]?::FromBase64String\(\s*(['\"])([A-Za-z0-9+/=\s]{8,})\1\s*\)",
    re.IGNORECASE,
)

_SUSPICIOUS_PE_APIS = (
    "VirtualAllocEx",
    "WriteProcessMemory",
    "CreateRemoteThread",
    "NtUnmapViewOfSection",
    "InternetOpen",
    "URLDownloadToFile",
    "RegSetValueEx",
    "IsDebuggerPresent",
)

_ANTI_VM_SANDBOX_MARKERS = (
    "WDAGUtilityAccount",
    "SbieDll",
    "VBoxHook",
    "VBoxService",
    "VBoxTray",
    "VMwareService",
    "VMwareTray",
    "vmtoolsd",
    "Red Hat VirtIO",
    "cuckoomon",
    "CheckRemoteDebuggerPresent",
    "NtQuerySystemInformation",
    "NtSetInformationThread",
    "VMProtect",
    "Themida",
)

_EXPLICIT_VM_MARKERS_LOWER = frozenset(
    {
        "wdagutilityaccount",
        "sbiedll",
        "vboxhook",
        "vboxservice",
        "vboxtray",
        "vmwareservice",
        "vmwaretray",
        "vmtoolsd",
        "red hat virtio",
        "cuckoomon",
    }
)

_MACHINE_MAP = {
    0x014C: "x86",
    0x8664: "x64",
    0xAA64: "ARM64",
    0x01C0: "ARM",
    0x01C4: "ARMv7",
}

_SUBSYSTEM_MAP = {
    1: "Native",
    2: "GUI",
    3: "Console",
    5: "OS2_CUI",
    7: "POSIX_CUI",
    9: "WindowsCE_GUI",
    10: "EFI_Application",
    11: "EFI_Boot_Service_Driver",
    12: "EFI_Runtime_Driver",
    14: "Xbox",
    16: "Windows_Boot_Application",
}

_DIRECT_WINR_BINS = frozenset(
    {"powershell", "pwsh", "mshta", "cmd", "wscript", "cscript", "rundll32", "regsvr32"}
)


def _dedup_preserve(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item and item not in seen:
            seen.add(item)
            out.append(item)
    return out


def _ascii_printable_ratio(text: str) -> float:
    if not text:
        return 0.0
    good = sum(1 for ch in text if 32 <= ord(ch) <= 126 or ch in "\r\n\t")
    return good / len(text)


def _decode_b64_payload(token: str) -> Optional[str]:
    cleaned = re.sub(r"\s+", "", token or "")
    if len(cleaned) < 4 or not re.fullmatch(r"[A-Za-z0-9+/=]+", cleaned):
        return None
    pad_len = (-len(cleaned)) % 4
    if pad_len:
        cleaned += "=" * pad_len
    try:
        raw = base64.b64decode(cleaned, validate=False)
    except Exception:
        return None
    if not raw:
        return None

    if len(raw) >= 2 and len(raw) % 2 == 0:
        try:
            utf16_text = raw.decode("utf-16-le", errors="ignore").lstrip("\ufeff").rstrip("\x00")
            if utf16_text and _ascii_printable_ratio(utf16_text) >= 0.85:
                return utf16_text
        except Exception:
            pass

    try:
        utf8_text = raw.decode("utf-8", errors="strict").lstrip("\ufeff").rstrip("\x00")
        if utf8_text and _ascii_printable_ratio(utf8_text) >= 0.70:
            return utf8_text
    except Exception:
        pass

    try:
        utf8_lossy = raw.decode("utf-8", errors="replace").lstrip("\ufeff").rstrip("\x00")
        if utf8_lossy and _ascii_printable_ratio(utf8_lossy) >= 0.80:
            return utf8_lossy
    except Exception:
        pass

    return None


def _strip_cmd_carets(text: str) -> tuple[str, bool]:
    if "^" not in text:
        return text, False
    had_caret_escape = bool(
        re.search(r"[A-Za-z0-9:/.\-\\]\^[A-Za-z0-9:/.\-\\]|(?:^|\s)\^[A-Za-z]", text)
        or text.count("^") >= 2
    )
    cleaned = re.sub(r"\^\r?\n", "", text)
    cleaned = re.sub(r"\^(.)", r"\1", cleaned, flags=re.DOTALL)
    if cleaned.endswith("^"):
        cleaned = cleaned[:-1]
    return cleaned, had_caret_escape or (cleaned != text)


def _strip_ps_obfuscation(text: str) -> tuple[str, bool, bool]:
    """Strip token-level PowerShell backtick obfuscation and simple string concatenation."""
    had_backticks = False
    tokens = text.split(" ")
    rebuilt: list[str] = []
    for tok in tokens:
        if tok.count("`") >= 2:
            had_backticks = True
            rebuilt.append(tok.replace("`", ""))
        else:
            rebuilt.append(tok)
    out = " ".join(rebuilt)

    concat_joined = re.sub(r"(['\"])\s*\+\s*\1", "", out)
    had_concat = concat_joined != out
    return concat_joined, had_backticks, had_concat


def _extract_urls(text: str) -> list[str]:
    urls: list[str] = []
    for raw_url in _URL_RE.findall(text):
        cleaned = raw_url.rstrip(".,;:)]}'\"")
        if cleaned:
            urls.append(cleaned)
    return urls


def deobfuscate_winr_command(raw_cmd: str) -> dict[str, Any]:
    """Normalize and statically inspect a Win+R command for obfuscation, Base64, URLs, IPs, and LOLBins."""
    raw = raw_cmd or ""
    flags: list[str] = []

    caret_stripped, had_carets = _strip_cmd_carets(raw)
    if had_carets:
        flags.append("Cmd caret (^) escaping detected")

    ps_cleaned, had_backticks, had_concat = _strip_ps_obfuscation(caret_stripped)
    if had_backticks:
        flags.append("PowerShell backtick obfuscation detected")
    if had_concat:
        flags.append("String concatenation obfuscation detected")

    normalized = re.sub(r"\s+", " ", ps_cleaned).strip()

    decoded_b64: list[str] = []
    seen_b64_tokens: set[str] = set()
    queue_texts: list[str] = [normalized]
    depth = 0

    while queue_texts and depth < 3:
        next_texts: list[str] = []
        for text in queue_texts:
            candidates: list[tuple[str, str]] = []
            for m in _PS_ENC_RE.finditer(text):
                b64_tok = m.group(1) or m.group(2) or m.group(3) or ""
                if b64_tok:
                    candidates.append(("ps_enc", b64_tok))
            for m in _FROM_B64_RE.finditer(text):
                b64_tok = m.group(2) or ""
                if b64_tok:
                    candidates.append(("from_b64", b64_tok))

            for kind, b64_tok in candidates:
                compact = re.sub(r"\s+", "", b64_tok)
                if compact in seen_b64_tokens:
                    continue
                seen_b64_tokens.add(compact)
                if kind == "ps_enc":
                    flags.append("PowerShell -EncodedCommand / -enc argument detected")
                else:
                    flags.append("[Convert]::FromBase64String payload detected")
                decoded = _decode_b64_payload(compact)
                if decoded:
                    decoded_b64.append(decoded)
                    next_texts.append(decoded)
        queue_texts = next_texts
        depth += 1

    corpus = [normalized, *decoded_b64]
    urls: list[str] = []
    ips: list[str] = []
    lolbins: list[str] = []

    for chunk in corpus:
        urls.extend(_extract_urls(chunk))
        ips.extend(_IPV4_RE.findall(chunk))
        for m in _LOLBIN_RE.finditer(chunk):
            lolbins.append(m.group(1).lower())

    urls = _dedup_preserve(urls)
    ips = _dedup_preserve(ips)
    lolbins = _dedup_preserve(lolbins)

    combined_lower = " ".join(corpus).lower()

    if re.search(r"(?:^|\s)-(?:w|win|window|windowstyle)\s+(?:hidden|1|min|minimized)\b", combined_lower):
        flags.append("Hidden window execution flag (-WindowStyle Hidden)")
    if re.search(r"(?:^|\s)-(?:ep|exec|executionpolicy)\s+bypass\b", combined_lower):
        flags.append("ExecutionPolicy Bypass flag")
    if re.search(r"\b(?:iex|invoke-expression)\b", combined_lower):
        flags.append("Dynamic code evaluation (Invoke-Expression / iex)")
    if re.search(
        r"\b(?:downloadstring|downloadfile|invoke-webrequest|invoke-restmethod|iwr|irm|urlcache|urldownloadtofile|bitsadmin|curl|wget)\b",
        combined_lower,
    ):
        flags.append("Remote payload download primitive detected")
    if re.search(r"\b(?:char|fromcharcode|bxor)\b", combined_lower):
        flags.append("Character-code / XOR string construction detected")
    if urls:
        flags.append(f"Embedded HTTP/HTTPS URL(s) detected ({len(urls)})")
    if ips:
        flags.append(f"Embedded IPv4 address(es) detected ({len(ips)})")
    if len(lolbins) >= 2:
        flags.append(f"Multi-LOLBin execution chain ({', '.join(lolbins)})")

    flags = _dedup_preserve(flags)
    is_obfuscated = bool(
        had_carets
        or had_backticks
        or had_concat
        or decoded_b64
        or bool(re.search(r"\b(?:char|fromcharcode|bxor)\b", combined_lower))
    )

    return {
        "raw": raw,
        "normalized": normalized,
        "decoded_b64": decoded_b64,
        "urls": urls,
        "ips": ips,
        "lolbins": lolbins,
        "flags": flags,
        "is_obfuscated": is_obfuscated,
    }


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    length = len(data)
    counts = Counter(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 3)


def inspect_pe_metadata(path: str) -> dict[str, Any]:
    """Pure-Python PE parser for architecture, subsystem, sections, entropy, signature dir, and API strings."""
    try:
        p = Path(path)
        if not p.is_file():
            return {"is_pe": False}
        file_size = p.stat().st_size
        if file_size < 0x40:
            return {"is_pe": False}
        max_scan = 64 * 1024 * 1024
        with p.open("rb") as fh:
            data = fh.read(max_scan)
    except Exception:
        return {"is_pe": False}

    if len(data) < 0x40 or data[:2] != b"MZ":
        return {"is_pe": False}

    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew < 0x40 or e_lfanew + 24 > len(data):
        return {"is_pe": False}
    if data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        return {"is_pe": False}

    coff_off = e_lfanew + 4
    machine, num_sections, time_date_stamp, _, _, size_of_optional, characteristics = struct.unpack_from(
        "<HHIIIHH", data, coff_off
    )

    machine_str = _MACHINE_MAP.get(machine, f"0x{machine:04X}")
    is_dll = bool(characteristics & 0x2000)

    try:
        compile_ts = datetime.fromtimestamp(time_date_stamp, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception:
        compile_ts = f"0x{time_date_stamp:08X}"

    opt_off = coff_off + 20
    subsystem_str = "Unknown"
    has_authenticode_sig = False

    if size_of_optional >= 2 and opt_off + size_of_optional <= len(data):
        opt_magic = struct.unpack_from("<H", data, opt_off)[0]
        if size_of_optional >= 70:
            subsystem_val = struct.unpack_from("<H", data, opt_off + 68)[0]
            subsystem_str = _SUBSYSTEM_MAP.get(subsystem_val, f"0x{subsystem_val:04X}")

        if opt_magic == 0x010B and size_of_optional >= 96:
            num_rva = struct.unpack_from("<I", data, opt_off + 92)[0]
            dd_off = opt_off + 96
        elif opt_magic == 0x020B and size_of_optional >= 112:
            num_rva = struct.unpack_from("<I", data, opt_off + 108)[0]
            dd_off = opt_off + 112
        else:
            num_rva = 0
            dd_off = 0

        if dd_off and num_rva > 4 and dd_off + 40 <= opt_off + size_of_optional:
            _, sec_size = struct.unpack_from("<II", data, dd_off + 32)
            has_authenticode_sig = sec_size > 0

    sec_table_off = opt_off + size_of_optional
    sections: list[dict[str, Any]] = []
    packed_warning = False
    max_entropy = 0.0

    for idx in range(min(num_sections, 96)):
        entry_off = sec_table_off + idx * 40
        if entry_off + 40 > len(data):
            break
        raw_name = data[entry_off : entry_off + 8].split(b"\x00", 1)[0]
        sec_name = raw_name.decode("ascii", errors="replace").strip() or f"sec_{idx}"
        virtual_size, _, size_of_raw, ptr_to_raw = struct.unpack_from("<IIII", data, entry_off + 8)
        entropy = 0.0
        if ptr_to_raw > 0 and size_of_raw > 0 and ptr_to_raw < len(data):
            end_off = min(len(data), ptr_to_raw + size_of_raw)
            entropy = _shannon_entropy(data[ptr_to_raw:end_off])
        high_ent = entropy > 7.2
        if high_ent:
            packed_warning = True
        if entropy > max_entropy:
            max_entropy = entropy
        sections.append(
            {
                "name": sec_name,
                "virtual_size": virtual_size,
                "raw_size": size_of_raw,
                "entropy": entropy,
                "high_entropy": high_ent,
            }
        )

    suspicious_apis: list[str] = []
    for api in _SUSPICIOUS_PE_APIS:
        if api.encode("ascii") in data or api.encode("utf-16-le") in data:
            suspicious_apis.append(api)

    anti_vm_indicators: list[str] = []
    for marker in _ANTI_VM_SANDBOX_MARKERS:
        if marker.encode("ascii") in data or marker.encode("utf-16-le") in data:
            anti_vm_indicators.append(marker)

    return {
        "is_pe": True,
        "machine": machine_str,
        "subsystem": subsystem_str,
        "compile_timestamp_utc": compile_ts,
        "number_of_sections": num_sections,
        "is_dll": is_dll,
        "has_authenticode_sig": has_authenticode_sig,
        "packed_warning": packed_warning,
        "max_entropy": max_entropy,
        "sections": sections,
        "suspicious_apis": suspicious_apis,
        "anti_vm_indicators": anti_vm_indicators,
    }


def _resolve_system_exe(name: str) -> str:
    lower = name.lower()
    if not lower.endswith(".exe"):
        lower += ".exe"

    system_root = Path(os.environ.get("SystemRoot") or r"C:\Windows")
    if lower == "powershell.exe":
        ps_cand = system_root / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
        if ps_cand.is_file():
            return str(ps_cand)

    sys32_cand = system_root / "System32" / lower
    if sys32_cand.is_file():
        return str(sys32_cand)

    found = shutil.which(lower) or shutil.which(name)
    if found:
        return found

    if lower == "powershell.exe":
        return str(system_root / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe")
    return str(system_root / "System32" / lower)


def _default_winr_cwd(working_dir: str) -> str:
    wd = working_dir.strip()
    if wd:
        return wd
    desktop = Path.home() / "Desktop"
    if desktop.is_dir():
        return str(desktop)
    return tempfile.gettempdir()


def _has_unquoted_shell_ops(text: str) -> bool:
    in_single = False
    in_double = False
    idx = 0
    while idx < len(text):
        ch = text[idx]
        if ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "'" and not in_double:
            in_single = not in_single
        elif not in_single and not in_double:
            if ch in ("&", "|", ">", "<"):
                return True
        idx += 1
    return False


def build_launch_command(config: TargetConfig) -> tuple[str, Optional[str], str]:
    """Build (command_line, cwd, primary_exe_path) for FILE or WIN_R launch."""
    if config.mode == TargetMode.WIN_R:
        raw = config.winr_command.strip()
        if not raw:
            raise ValueError("Win+R command cannot be empty")
        cwd = _default_winr_cwd(config.working_dir)

        m = re.match(r'^\s*(?:"([^"]+)"|(\S+))(.*)$', raw, re.DOTALL)
        first_tok = (m.group(1) or m.group(2) or "").strip() if m else ""
        rest = (m.group(3) or "").lstrip() if m else ""
        base_name = Path(first_tok).name.lower() if first_tok else ""
        stem = base_name[:-4] if base_name.endswith(".exe") else base_name

        if stem in _DIRECT_WINR_BINS and (stem == "cmd" or not _has_unquoted_shell_ops(rest)):
            exe_path = _resolve_system_exe(stem)
            cmd_line = f'"{exe_path}" {rest}'.strip() if rest else f'"{exe_path}"'
            return cmd_line, cwd, exe_path

        cmd_exe = _resolve_system_exe("cmd")
        cmd_line = f'"{cmd_exe}" /c {raw}'
        return cmd_line, cwd, cmd_exe

    # TargetMode.FILE
    file_path = config.file_path.strip()
    if not file_path:
        raise ValueError("Target file path cannot be empty")
    target_path = Path(file_path)
    if not target_path.is_file():
        raise FileNotFoundError(f"Target file not found: {file_path}")

    resolved = str(target_path.resolve())
    ext = target_path.suffix.lower()
    args = config.arguments.strip()
    cwd = config.working_dir.strip() or str(target_path.resolve().parent)

    if ext in (".exe", ".com", ".scr", ".pif"):
        cmd_line = f'"{resolved}" {args}'.strip() if args else f'"{resolved}"'
        return cmd_line, cwd, resolved

    if ext in (".bat", ".cmd"):
        cmd_exe = _resolve_system_exe("cmd")
        if args:
            cmd_line = f'"{cmd_exe}" /c ""{resolved}" {args}"'
        else:
            cmd_line = f'"{cmd_exe}" /c "{resolved}"'
        return cmd_line, cwd, cmd_exe

    if ext == ".ps1":
        ps_exe = _resolve_system_exe("powershell")
        cmd_line = f'"{ps_exe}" -NoProfile -ExecutionPolicy Bypass -File "{resolved}"'
        if args:
            cmd_line = f"{cmd_line} {args}"
        return cmd_line, cwd, ps_exe

    if ext in (".vbs", ".js", ".jse", ".vbe", ".wsf"):
        wscript_exe = _resolve_system_exe("wscript")
        cmd_line = f'"{wscript_exe}" //B "{resolved}"'
        if args:
            cmd_line = f"{cmd_line} {args}"
        return cmd_line, cwd, wscript_exe

    if ext == ".hta":
        mshta_exe = _resolve_system_exe("mshta")
        cmd_line = f'"{mshta_exe}" "{resolved}"'
        if args:
            cmd_line = f"{cmd_line} {args}"
        return cmd_line, cwd, mshta_exe

    if ext == ".msi":
        msiexec_exe = _resolve_system_exe("msiexec")
        cmd_line = f'"{msiexec_exe}" /i "{resolved}"'
        if args:
            cmd_line = f"{cmd_line} {args}"
        return cmd_line, cwd, msiexec_exe

    if ext in (".py", ".pyw"):
        if not is_frozen():
            py_exe = sys.executable
        else:
            py_exe = shutil.which("python") or shutil.which("py")
            if not py_exe:
                raise RuntimeError(
                    "Python interpreter not found on PATH; cannot run .py target inside a bare Sandbox without Python installed."
                )
        cmd_line = f'"{py_exe}" "{resolved}"'
        if args:
            cmd_line = f"{cmd_line} {args}"
        return cmd_line, cwd, py_exe

    if ext == ".dll":
        rundll_exe = _resolve_system_exe("rundll32")
        entry = args if args else "DllRegisterServer"
        cmd_line = f'"{rundll_exe}" "{resolved}",{entry}'
        return cmd_line, cwd, rundll_exe

    cmd_exe = _resolve_system_exe("cmd")
    cmd_line = f'"{cmd_exe}" /c "{resolved}"' + (f" {args}" if args else "")
    return cmd_line, cwd, cmd_exe


def _format_utc_ts(epoch_secs: float) -> str:
    try:
        return datetime.fromtimestamp(epoch_secs, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception:
        return ""


def build_target_metadata(config: TargetConfig) -> TargetMetadata:
    """Construct TargetMetadata with static PE or Win+R deobfuscation details (no file hashes)."""
    notes: list[str] = []
    cmd_line = ""
    try:
        cmd_line, _, _ = build_launch_command(config)
    except Exception as exc:
        notes.append(f"Command resolution note: {exc}")

    if config.mode == TargetMode.WIN_R:
        deobf = deobfuscate_winr_command(config.winr_command)
        snippet = config.winr_command.strip()
        if len(snippet) > 64:
            snippet = snippet[:61] + "..."
        display_name = f"Win+R: {snippet}" if snippet else "Win+R Command"
        if not cmd_line:
            cmd_line = deobf["normalized"] or config.winr_command.strip()
        if deobf["is_obfuscated"]:
            notes.append("Obfuscation detected in Win+R command")
        if deobf["lolbins"]:
            notes.append(f"LOLBins detected: {', '.join(deobf['lolbins'])}")
        if deobf["urls"]:
            notes.append(f"URLs found: {', '.join(deobf['urls'][:5])}")
        if deobf["ips"]:
            notes.append(f"IPs found: {', '.join(deobf['ips'][:5])}")
        return TargetMetadata(
            mode=TargetMode.WIN_R,
            display_name=display_name,
            path="",
            file_size_bytes=0,
            extension="",
            created_iso="",
            modified_iso="",
            command_line=cmd_line,
            pe_info={},
            winr_deobfuscated=deobf,
            notes=notes,
        )

    # TargetMode.FILE
    p = Path(config.file_path.strip()) if config.file_path.strip() else Path("")
    display_name = p.name if str(p) else "Unknown Target"
    ext = p.suffix.lower() if str(p) else ""
    size_bytes = 0
    created_iso = ""
    modified_iso = ""
    pe_info: dict[str, Any] = {}

    if str(p) and p.is_file():
        try:
            st = p.stat()
            size_bytes = int(st.st_size)
            created_iso = _format_utc_ts(st.st_ctime)
            modified_iso = _format_utc_ts(st.st_mtime)
        except Exception as exc:
            notes.append(f"Stat failed: {exc}")

        pe_info = inspect_pe_metadata(str(p))
        if pe_info.get("is_pe"):
            deep = inspect_pe_deep(str(p))
            if deep:
                pe_info["deep_sections"] = deep.get("sections", [])
                pe_info["packers"] = deep.get("packers", [])
                pe_info["rwx_sections"] = deep.get("rwx_sections", [])
                pe_info["suspicious_imports"] = deep.get("suspicious_imports", {})
                pe_info["imported_dlls"] = deep.get("imported_dlls", [])
            if ext not in (".exe", ".dll", ".sys", ".scr", ".com", ".ocx", ".cpl", ".drv", ".efi", ""):
                notes.append(f"File has non-PE extension '{ext}' but contains a valid PE header")
            if pe_info.get("packers"):
                notes.append(f"Packer/Compiler markers: {', '.join(pe_info['packers'])}")
            if pe_info.get("rwx_sections"):
                notes.append(f"Self-modifying RWX sections: {', '.join(pe_info['rwx_sections'])}")
            if pe_info.get("packed_warning"):
                notes.append(
                    f"High section entropy detected (max {pe_info.get('max_entropy', 0.0):.2f} > 7.2) - possibly packed"
                )
            if not pe_info.get("has_authenticode_sig"):
                notes.append("Unsigned PE binary (Security DataDirectory is empty)")
            if pe_info.get("suspicious_apis"):
                notes.append(
                    f"Suspicious Win32 API strings: {', '.join(pe_info['suspicious_apis'])}"
                )
            anti_vm = pe_info.get("anti_vm_indicators") or []
            if len(anti_vm) >= 2 or any(m.lower() in _EXPLICIT_VM_MARKERS_LOWER for m in anti_vm):
                notes.append(
                    f"Anti-VM/Sandbox indicators detected ({', '.join(anti_vm[:8])}) - sample may evade or exit early inside Sandbox"
                )

    if not cmd_line and config.file_path.strip():
        cmd_line = f'"{config.file_path.strip()}" {config.arguments.strip()}'.strip()

    return TargetMetadata(
        mode=TargetMode.FILE,
        display_name=display_name,
        path=str(p.resolve()) if str(p) and p.exists() else config.file_path.strip(),
        file_size_bytes=size_bytes,
        extension=ext,
        created_iso=created_iso,
        modified_iso=modified_iso,
        command_line=cmd_line,
        pe_info=pe_info,
        winr_deobfuscated={},
        notes=notes,
    )


def launch_suspended_in_job(
    config: TargetConfig,
    job_mgr: JobObjectManager,
    extra_env: Optional[dict[str, str]] = None,
) -> tuple[int, int, int, str]:
    """Create the target process suspended and immediately assign it to the Job Object."""
    cmd_line, cwd, primary_exe_path = build_launch_command(config)
    saved_env: dict[str, Optional[str]] = {}
    if extra_env:
        for k, v in extra_env.items():
            saved_env[k] = os.environ.get(k)
            os.environ[k] = v
    try:
        pid, h_process, h_thread = create_suspended_process(cmd_line, cwd=cwd)
    finally:
        for k, old_v in saved_env.items():
            if old_v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = old_v
    try:
        job_mgr.assign_process(h_process)
    except Exception:
        try:
            kernel32.TerminateProcess(wintypes.HANDLE(h_process), wintypes.UINT(1))
        except Exception:
            pass
        close_handle(h_thread)
        close_handle(h_process)
        raise
    return pid, h_process, h_thread, primary_exe_path
