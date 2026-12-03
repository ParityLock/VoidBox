"""Dropped Files Quarantine manager for VoidBox.

Captures copies of dropped executables and scripts before self-deletion or
Windows Sandbox teardown:
  - Saves each file as `<session_dir>/quarantine/<orig_name><orig_ext>.quarantine`
  - Writes `manifest.json` with SHA-256, original path, size, and capture timestamp
  - Optionally packages quarantined artifacts into a password-protected
    `quarantine_infected.zip` (password: `infected`, standard ZipCrypto compatible
    with 7-Zip / WinRAR / Windows Explorer) using pure Python stdlib.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import struct
import threading
import time
from typing import Any, Optional
import zlib

_MAX_FILE_BYTES = 16 * 1024 * 1024  # 16 MB per quarantined file
_MAX_FILES_PER_SESSION = 32


# --- Minimal stdlib ZipCrypto (Trad-PKWARE) writer for password="infected" ---

def _make_crc32_table() -> list[int]:
    table: list[int] = []
    for n in range(256):
        c = n
        for _ in range(8):
            c = (c >> 1) ^ 0xEDB88320 if (c & 1) else (c >> 1)
        table.append(c)
    return table


_CRC_TABLE = _make_crc32_table()


def _zipcrypto_encrypt(data: bytes, password: bytes, crc32_val: int) -> bytes:
    """Encrypt payload with traditional PKWARE ZipCrypto (12-byte encryption header)."""
    k0, k1, k2 = 0x12345678, 0x23456789, 0x34567890

    def update_keys(b: int) -> None:
        nonlocal k0, k1, k2
        k0 = _CRC_TABLE[(k0 ^ b) & 0xFF] ^ (k0 >> 8)
        k1 = ((k1 + (k0 & 0xFF)) * 134775813 + 1) & 0xFFFFFFFF
        k2 = _CRC_TABLE[(k2 ^ (k1 >> 24)) & 0xFF] ^ (k2 >> 8)

    def decrypt_byte() -> int:
        temp = (k2 | 2) & 0xFFFF
        return ((temp * (temp ^ 1)) >> 8) & 0xFF

    for pb in password:
        update_keys(pb)

    # 12-byte encryption header ending with high byte of CRC-32
    header_plain = bytearray(os.urandom(11))
    header_plain.append((crc32_val >> 24) & 0xFF)

    out = bytearray(12 + len(data))
    idx = 0
    for b in header_plain:
        t = decrypt_byte()
        update_keys(b)
        out[idx] = b ^ t
        idx += 1
    for b in data:
        t = decrypt_byte()
        update_keys(b)
        out[idx] = b ^ t
        idx += 1
    return bytes(out)


def write_password_protected_zip(
    zip_path: Path,
    entries: list[tuple[str, bytes]],
    password: str = "infected",
) -> Path:
    """Write a standard ZipCrypto password-protected ZIP archive (stdlib only)."""
    pw_bytes = password.encode("utf-8")
    zip_path.parent.mkdir(parents=True, exist_ok=True)

    central_records: list[bytes] = []
    offset = 0
    with zip_path.open("wb") as fh:
        for arcname, raw_data in entries:
            name_bytes = arcname.replace("\\", "/").encode("utf-8")
            crc = zlib.crc32(raw_data) & 0xFFFFFFFF
            comp_obj = zlib.compressobj(level=6, wbits=-15)
            deflated = comp_obj.compress(raw_data) + comp_obj.flush()
            encrypted = _zipcrypto_encrypt(deflated, pw_bytes, crc)

            flags = 0x0001 | 0x0800  # encrypted + UTF-8 filename
            method = 8  # DEFLATE
            local_hdr = struct.pack(
                "<IHHHHHIIIHH",
                0x04034B50,
                20,
                flags,
                method,
                0,
                0,
                crc,
                len(encrypted),
                len(raw_data),
                len(name_bytes),
                0,
            )
            fh.write(local_hdr)
            fh.write(name_bytes)
            fh.write(encrypted)

            cd_hdr = struct.pack(
                "<IHHHHHHIIIHHHHHII",
                0x02014B50,
                20,
                20,
                flags,
                method,
                0,
                0,
                crc,
                len(encrypted),
                len(raw_data),
                len(name_bytes),
                0,
                0,
                0,
                0,
                0,
                offset,
            )
            central_records.append(cd_hdr + name_bytes)
            offset += len(local_hdr) + len(name_bytes) + len(encrypted)

        cd_offset = offset
        cd_blob = b"".join(central_records)
        fh.write(cd_blob)
        eocd = struct.pack(
            "<IHHHHIIH",
            0x06054B50,
            0,
            0,
            len(central_records),
            len(central_records),
            len(cd_blob),
            cd_offset,
            0,
        )
        fh.write(eocd)
    return zip_path


class QuarantineManager:
    """Thread-safe dropped-file quarantine capturer with `.quarantine` + `infected` ZIP export."""

    def __init__(self, session_dirs: list[Path], zip_password: str = "infected") -> None:
        self._session_dirs = list(session_dirs)
        self._norm_session_dirs = [os.path.normcase(os.path.abspath(str(d))) for d in self._session_dirs]
        self._zip_password = zip_password
        self._lock = threading.Lock()
        self._seen_hashes: set[str] = set()
        self._next_seq: int = 0
        self._records: list[dict[str, Any]] = []

    def _is_own_report_file(self, src: Path) -> bool:
        try:
            norm = os.path.normcase(os.path.abspath(str(src)))
        except Exception:
            norm = str(src).lower()
        if norm.endswith((".quarantine", "quarantine_infected.zip", "events.jsonl", "report.json", "analysis_report.md", "behavior_graph.html", "capture_lite.pcap")):
            return True
        for sdir in self._norm_session_dirs:
            if norm == sdir or norm.startswith(sdir + os.sep):
                return True
        if "\\voidbox_reports\\" in norm or "\\sandboxshare\\reports\\" in norm:
            return True
        return False

    def capture_file(self, source_path: str | Path, elapsed_ms: float = 0.0) -> Optional[dict[str, Any]]:
        """Safely copy a dropped file into `<session>/quarantine/<filename><ext>.quarantine`."""
        rec, _ = self.capture_file_with_bytes(source_path, elapsed_ms=elapsed_ms)
        return rec

    def capture_file_with_bytes(
        self,
        source_path: str | Path,
        elapsed_ms: float = 0.0,
    ) -> tuple[Optional[dict[str, Any]], bytes]:
        """Copy dropped file using FILE_SHARE_READ|WRITE|DELETE and return `(record, raw_bytes)`."""
        src = Path(source_path)
        if self._is_own_report_file(src):
            return None, b""

        data: Optional[bytes] = None
        for delay in (0.0, 0.05, 0.12, 0.25):
            if delay > 0.0:
                time.sleep(delay)
            if os.name == "nt":
                try:
                    from voidbox.core.win32_native import read_shared_file_bytes

                    data = read_shared_file_bytes(str(src), max_bytes=_MAX_FILE_BYTES)
                except Exception:
                    data = None
            if data is None and src.is_file():
                try:
                    sz = src.stat().st_size
                    if 0 < sz <= _MAX_FILE_BYTES:
                        data = src.read_bytes()
                    elif sz > _MAX_FILE_BYTES:
                        return None, b""
                except Exception:
                    data = None
            if data:
                break
        if not data:
            return None, b""

        sha256 = hashlib.sha256(data).hexdigest().lower()
        with self._lock:
            if sha256 in self._seen_hashes or self._next_seq >= _MAX_FILES_PER_SESSION:
                return None, data
            self._seen_hashes.add(sha256)
            self._next_seq += 1
            seq_idx = self._next_seq

        safe_base = f"{src.name}.quarantine"
        saved_paths: list[str] = []
        for sdir in self._session_dirs:
            try:
                qdir = sdir / "quarantine"
                qdir.mkdir(parents=True, exist_ok=True)
                dest = qdir / safe_base
                if dest.exists():
                    dest = qdir / f"{seq_idx:02d}_{safe_base}"
                dest.write_bytes(data)
                saved_paths.append(str(dest))
            except Exception:
                continue

        if not saved_paths:
            return None, data

        q_name = Path(saved_paths[0]).name
        zip_arcname = q_name[:-len(".quarantine")] if q_name.endswith(".quarantine") else src.name
        record: dict[str, Any] = {
            "id": seq_idx,
            "original_name": src.name,
            "original_path": str(src),
            "quarantine_name": q_name,
            "quarantine_path": saved_paths[0],
            "zip_arcname": zip_arcname,
            "size_bytes": len(data),
            "sha256": sha256,
            "elapsed_ms": round(elapsed_ms, 1),
            "captured_ts": int(time.time()),
        }
        with self._lock:
            self._records.append(record)
        return record, data

    def get_records(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._records)

    def finalize_archives(self) -> list[str]:
        """Write `manifest.json` and password-protected `quarantine_infected.zip` (pw: infected) streaming from disk."""
        with self._lock:
            records = list(self._records)
        if not records:
            return []

        raw_entries: list[tuple[str, bytes]] = []
        used_arcnames: set[str] = set()
        for rec in records:
            qpath = Path(str(rec.get("quarantine_path") or ""))
            if not qpath.is_file():
                continue
            try:
                blob = qpath.read_bytes()
            except Exception:
                continue
            arc = str(rec.get("zip_arcname") or rec.get("original_name") or qpath.stem)
            if arc in used_arcnames:
                arc = f"{int(rec.get('id', 0)):02d}_{arc}"
            used_arcnames.add(arc)
            raw_entries.append((arc, blob))

        if not raw_entries:
            return []

        written: list[str] = []
        manifest_json = json.dumps(
            {
                "zip_password": self._zip_password,
                "count": len(records),
                "files": records,
            },
            indent=2,
            ensure_ascii=False,
        )
        for sdir in self._session_dirs:
            try:
                qdir = sdir / "quarantine"
                qdir.mkdir(parents=True, exist_ok=True)
                mpath = qdir / "manifest.json"
                mpath.write_text(manifest_json, encoding="utf-8")
                written.append(str(mpath))

                zpath = qdir / "quarantine_infected.zip"
                write_password_protected_zip(zpath, raw_entries, password=self._zip_password)
                written.append(str(zpath))
            except Exception:
                continue
        return written
