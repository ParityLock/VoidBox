"""Frozen-safe path and process identity helpers for VoidBox."""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path
from typing import Optional

import psutil


def is_frozen() -> bool:
    """Return True when running from a PyInstaller frozen executable."""
    return bool(getattr(sys, "frozen", False))


def get_app_dir() -> Path:
    """Return the directory containing VoidBox.exe (frozen) or the workspace root (source)."""
    if is_frozen():
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent.parent


def get_meipass_dir() -> Optional[Path]:
    """Return PyInstaller's temporary _MEIPASS extraction directory if frozen, else None."""
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        try:
            return Path(meipass).resolve()
        except Exception:
            return Path(meipass)
    return None


def get_writable_data_dir() -> Path:
    """Return a guaranteed writable local config/state directory (safe under ReadOnly Sandbox mounts)."""
    candidates: list[Path] = []
    local_appdata = os.environ.get("LOCALAPPDATA", "").strip()
    if local_appdata:
        candidates.append(Path(local_appdata) / "VoidBox")
    try:
        candidates.append(Path.home() / "AppData" / "Local" / "VoidBox")
    except Exception:
        pass
    candidates.append(Path(tempfile.gettempdir()) / "VoidBox_State")

    for cand in candidates:
        try:
            cand.mkdir(parents=True, exist_ok=True)
            probe = cand / ".write_probe"
            probe.write_text("ok", encoding="utf-8")
            probe.unlink(missing_ok=True)
            return cand.resolve()
        except Exception:
            continue

    fallback = Path(tempfile.gettempdir()) / "VoidBox_State"
    fallback.mkdir(parents=True, exist_ok=True)
    return fallback


def get_own_process_name() -> str:
    """Return the lowercase executable name of the current VoidBox process."""
    try:
        return Path(sys.executable).name.lower()
    except Exception:
        return "voidbox.exe" if is_frozen() else "python.exe"


def get_own_process_pids() -> set[int]:
    """Return VoidBox's own PID plus PyInstaller --onefile parent bootloader PID if applicable."""
    pids: set[int] = {os.getpid()}
    if is_frozen():
        try:
            own_name = get_own_process_name()
            proc = psutil.Process(os.getpid())
            parent = proc.parent()
            if parent is not None and parent.name().lower() == own_name:
                pids.add(parent.pid)
        except Exception:
            pass
    return pids


def find_built_exe_path() -> Optional[Path]:
    """Return path to built VoidBox.exe if running frozen or present in dist/."""
    if is_frozen():
        exe = Path(sys.executable).resolve()
        return exe if exe.is_file() else None
    dist_exe = get_app_dir() / "dist" / "VoidBox.exe"
    if dist_exe.is_file():
        return dist_exe
    return None


def find_built_exe_dir() -> Optional[Path]:
    """Return directory containing built VoidBox.exe if available."""
    exe = find_built_exe_path()
    return exe.parent if exe is not None else None


def get_sandbox_share_dir() -> Optional[Path]:
    """Return the Windows Sandbox shared folder path if present on this machine."""
    candidates = [
        Path(r"C:\Users\WDAGUtilityAccount\Desktop\SandboxShare"),
        Path(r"C:\SandboxShare"),
    ]
    for cand in candidates:
        try:
            if cand.exists() and cand.is_dir():
                return cand
        except Exception:
            continue
    return None


def seed_sandbox_profile_decoys() -> int:
    """Create realistic benign decoy documents strictly inside Windows Sandbox (WDAGUtilityAccount).

    Never touches anything on a real host OS. Returns number of decoy files ensured.
    """
    user = os.environ.get("USERNAME", "").strip().lower()
    if user != "wdagutilityaccount":
        return 0
    home = Path.home()
    decoys = [
        (home / "Documents" / "Q4_Invoice_Summary.txt", "Invoice #4812 - Paid 2026-10-14\n"),
        (home / "Documents" / "Budget_2026.txt", "Quarterly Budget Notes - FY2026\n"),
        (home / "Downloads" / "Shipping_Receipt_8821.txt", "Order #8821 delivered.\n"),
        (home / "Pictures" / "Vacation_List.txt", "Packing checklist\n"),
        (home / "Desktop" / "Work_Notes.txt", "Meeting notes and sprint follow-ups.\n"),
    ]
    created = 0
    for fpath, content in decoys:
        try:
            fpath.parent.mkdir(parents=True, exist_ok=True)
            if not fpath.exists():
                fpath.write_text(content, encoding="utf-8")
            created += 1
        except Exception:
            continue
    return created
