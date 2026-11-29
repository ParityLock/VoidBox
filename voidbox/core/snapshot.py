"""Before/after system state snapshot and diffing for VoidBox."""

from __future__ import annotations

import os
import socket
import tempfile
import winreg
from pathlib import Path
from typing import Optional

import psutil

from voidbox.core.event_bus import utc_now_iso
from voidbox.core.models import SystemDiff, SystemSnapshot
from voidbox.core.paths import get_meipass_dir

_MAX_DIR_DEPTH = 2
_MAX_DIR_ENTRIES = 2500

_REGISTRY_TARGETS: tuple[tuple[str, int, str], ...] = (
    ("HKCU", winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ("HKCU", winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKCU", winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Policies\System"),
    ("HKCU", winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer"),
    ("HKCU", winreg.HKEY_CURRENT_USER, r"Software\Policies\Microsoft\Windows\System"),
    ("HKLM", winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ("HKLM", winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKLM", winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Policies\System"),
    ("HKLM", winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer"),
    ("HKLM", winreg.HKEY_LOCAL_MACHINE, r"Software\Policies\Microsoft\Windows\System"),
)


def _capture_pids() -> dict[int, str]:
    pids: dict[int, str] = {}
    for proc in psutil.process_iter(["pid", "name"]):
        try:
            info = proc.info
            pid = info.get("pid")
            if pid is not None and pid > 0:
                pids[int(pid)] = str(info.get("name") or "")
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
        except Exception:
            continue
    return pids


def _format_connection(conn: psutil._common.sconn) -> Optional[str]:
    proto = "TCP" if conn.type == socket.SOCK_STREAM else "UDP"
    if conn.raddr:
        return f"{proto}:{conn.raddr.ip}:{conn.raddr.port}"
    if conn.laddr and getattr(conn, "status", "") == "LISTEN":
        return f"LISTEN:{proto}:{conn.laddr.ip}:{conn.laddr.port}"
    return None


def _capture_network_endpoints() -> set[str]:
    endpoints: set[str] = set()
    try:
        for conn in psutil.net_connections(kind="inet"):
            formatted = _format_connection(conn)
            if formatted:
                endpoints.add(formatted)
        return endpoints
    except (psutil.AccessDenied, PermissionError, OSError):
        pass
    except Exception:
        return endpoints

    # Fallback: per-process net_connections for accessible user processes
    for proc in psutil.process_iter(["pid"]):
        try:
            for conn in proc.net_connections(kind="inet"):
                formatted = _format_connection(conn)
                if formatted:
                    endpoints.add(formatted)
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
            continue
        except Exception:
            continue
    return endpoints


def _default_snapshot_dirs(extra_dirs: Optional[list[str]]) -> list[str]:
    candidates: list[str] = []

    temp_env = os.environ.get("TEMP", "").strip()
    if temp_env:
        candidates.append(temp_env)
    else:
        candidates.append(tempfile.gettempdir())

    local_app = os.environ.get("LOCALAPPDATA", "").strip()
    if local_app:
        candidates.append(str(Path(local_app) / "Temp"))

    appdata = os.environ.get("APPDATA", "").strip()
    if appdata:
        candidates.append(appdata)
        candidates.append(str(Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"))

    program_data = os.environ.get("ProgramData", "").strip()
    if program_data:
        candidates.append(str(Path(program_data) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "StartUp"))

    try:
        candidates.append(str(Path.home() / "Desktop"))
    except Exception:
        pass

    if extra_dirs:
        candidates.extend(d for d in extra_dirs if d and d.strip())

    unique: list[str] = []
    seen_norm: set[str] = set()
    for cand in candidates:
        try:
            abs_path = os.path.abspath(cand)
            norm = os.path.normcase(abs_path)
            if norm not in seen_norm and os.path.isdir(abs_path):
                seen_norm.add(norm)
                unique.append(abs_path)
        except Exception:
            continue
    return unique


def _scan_dir_bounded(
    root_dir: str,
    meipass_norm: Optional[str],
    max_depth: int = _MAX_DIR_DEPTH,
    max_entries: int = _MAX_DIR_ENTRIES,
) -> dict[str, tuple[int, float]]:
    records: dict[str, tuple[int, float]] = {}
    stack: list[tuple[str, int]] = [(root_dir, 0)]

    while stack and len(records) < max_entries:
        curr_dir, depth = stack.pop()
        try:
            with os.scandir(curr_dir) as it:
                for entry in it:
                    if len(records) >= max_entries:
                        break
                    entry_path = entry.path
                    if meipass_norm and os.path.normcase(os.path.abspath(entry_path)) == meipass_norm:
                        continue
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            if depth < max_depth:
                                stack.append((entry_path, depth + 1))
                        elif entry.is_file(follow_symlinks=False):
                            st = entry.stat(follow_symlinks=False)
                            records[entry_path] = (int(st.st_size), round(float(st.st_mtime), 3))
                    except (PermissionError, OSError):
                        continue
        except (PermissionError, OSError):
            continue

    return records


def _capture_registry_values() -> dict[str, dict[str, str]]:
    reg_data: dict[str, dict[str, str]] = {}
    for hive_name, hive_root, subkey in _REGISTRY_TARGETS:
        full_key = f"{hive_name}\\{subkey}"
        vals: dict[str, str] = {}
        try:
            with winreg.OpenKey(hive_root, subkey, 0, winreg.KEY_READ) as handle:
                _, num_values, _ = winreg.QueryInfoKey(handle)
                for idx in range(num_values):
                    try:
                        val_name, val_obj, _ = winreg.EnumValue(handle, idx)
                        key_label = val_name if val_name else "(Default)"
                        vals[str(key_label)] = str(val_obj)
                    except OSError:
                        continue
            reg_data[full_key] = vals
        except (FileNotFoundError, PermissionError, OSError):
            continue
    return reg_data


def capture_system_snapshot(extra_dirs: Optional[list[str]] = None) -> SystemSnapshot:
    """Capture bounded system snapshot of processes, inet endpoints, directories, and Run/Policy registry keys."""
    meipass = get_meipass_dir()
    meipass_norm = os.path.normcase(os.path.abspath(str(meipass))) if meipass is not None else None

    pids = _capture_pids()
    network_endpoints = _capture_network_endpoints()

    files_by_dir: dict[str, dict[str, tuple[int, float]]] = {}
    for root in _default_snapshot_dirs(extra_dirs):
        files_by_dir[root] = _scan_dir_bounded(root, meipass_norm=meipass_norm)

    registry_values = _capture_registry_values()

    return SystemSnapshot(
        captured_iso=utc_now_iso(),
        pids=pids,
        network_endpoints=network_endpoints,
        files_by_dir=files_by_dir,
        registry_values=registry_values,
    )


def compute_system_diff(
    before: SystemSnapshot,
    after: SystemSnapshot,
    tracked_pids: set[int],
) -> SystemDiff:
    """Compute differential state changes between before and after SystemSnapshots."""
    new_processes: list[str] = []
    for pid in sorted(set(after.pids.keys()) - set(before.pids.keys())):
        name = after.pids.get(pid, "") or "unknown"
        tag = " [tracked]" if pid in tracked_pids else ""
        new_processes.append(f"{name} (PID {pid}){tag}")

    terminated_processes: list[str] = []
    for pid in sorted(set(before.pids.keys()) - set(after.pids.keys())):
        name = before.pids.get(pid, "") or "unknown"
        terminated_processes.append(f"{name} (PID {pid})")

    new_network_endpoints = sorted(after.network_endpoints - before.network_endpoints)

    before_files: dict[str, tuple[int, float]] = {}
    for mapping in before.files_by_dir.values():
        before_files.update(mapping)

    after_files: dict[str, tuple[int, float]] = {}
    for mapping in after.files_by_dir.values():
        after_files.update(mapping)

    created_files = sorted(p for p in after_files if p not in before_files)
    deleted_files = sorted(p for p in before_files if p not in after_files)
    modified_files = sorted(
        p
        for p in after_files
        if p in before_files
        and (
            after_files[p][0] != before_files[p][0]
            or abs(after_files[p][1] - before_files[p][1]) > 0.001
        )
    )

    registry_added: list[str] = []
    registry_modified: list[str] = []
    registry_deleted: list[str] = []

    all_keys = sorted(set(before.registry_values.keys()) | set(after.registry_values.keys()))
    for reg_key in all_keys:
        b_vals = before.registry_values.get(reg_key, {})
        a_vals = after.registry_values.get(reg_key, {})

        for name in sorted(set(a_vals.keys()) - set(b_vals.keys())):
            registry_added.append(f"{reg_key}\\{name} = {a_vals[name]}")
        for name in sorted(set(b_vals.keys()) - set(a_vals.keys())):
            registry_deleted.append(f"{reg_key}\\{name} (was {b_vals[name]})")
        for name in sorted(set(b_vals.keys()) & set(a_vals.keys())):
            if b_vals[name] != a_vals[name]:
                registry_modified.append(f"{reg_key}\\{name}: {b_vals[name]} -> {a_vals[name]}")

    return SystemDiff(
        new_processes=new_processes,
        terminated_processes=terminated_processes,
        new_network_endpoints=new_network_endpoints,
        created_files=created_files,
        modified_files=modified_files,
        deleted_files=deleted_files,
        registry_added=registry_added,
        registry_modified=registry_modified,
        registry_deleted=registry_deleted,
    )
