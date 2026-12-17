"""Overlapped ReadDirectoryChangesW filesystem monitor for VoidBox."""

from __future__ import annotations

import ctypes
import os
import struct
import tempfile
import threading
import time
from collections import deque
from ctypes import wintypes
from pathlib import Path
from typing import Callable, Optional

from voidbox.core.allowlist import load_baseline_allowlist
from voidbox.core.event_bus import EventBus
from voidbox.core.models import EventCategory, Severity
from voidbox.core.paths import get_app_dir, get_meipass_dir, get_writable_data_dir
from voidbox.core.win32_native import (
    FILE_NOTIFY_CHANGE_CREATION,
    FILE_NOTIFY_CHANGE_DIR_NAME,
    FILE_NOTIFY_CHANGE_FILE_NAME,
    FILE_NOTIFY_CHANGE_LAST_WRITE,
    FILE_NOTIFY_CHANGE_SIZE,
    OVERLAPPED,
    WAIT_FAILED,
    WAIT_OBJECT_0,
    WAIT_TIMEOUT,
    cancel_io_ex,
    close_handle,
    create_event,
    find_locking_pids_rstrtmgr,
    kernel32,
    open_directory_handle_for_watch,
    reset_event,
    set_event,
    wait_for_multiple_objects,
)
from voidbox.monitors.base import BaseMonitor

_FILE_NOTIFY_FLAGS = (
    FILE_NOTIFY_CHANGE_FILE_NAME
    | FILE_NOTIFY_CHANGE_DIR_NAME
    | FILE_NOTIFY_CHANGE_SIZE
    | FILE_NOTIFY_CHANGE_LAST_WRITE
    | FILE_NOTIFY_CHANGE_CREATION
)

_FILE_ACTIONS: dict[int, str] = {
    1: "CREATED",
    2: "DELETED",
    3: "MODIFIED",
    4: "RENAMED_OLD",
    5: "RENAMED_NEW",
}

_DROPPED_EXEC_EXTENSIONS: frozenset[str] = frozenset(
    {".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta", ".scr", ".lnk"}
)

_KNOWN_REPORT_FILENAMES: frozenset[str] = frozenset(
    {"events.jsonl", "analysis_report.md", "ai_analysis_report.md", "report.json", "behavior_graph.html"}
)

_TAMPER_PROTECTED_EXTENSIONS: frozenset[str] = frozenset({".py", ".exe"})

_BUFFER_SIZE = 65536
_ERROR_OPERATION_ABORTED = 995
_ERROR_IO_INCOMPLETE = 996
_ERROR_IO_PENDING = 997
_BURST_WINDOW_SECONDS = 3.0
_BURST_UNIQUE_THRESHOLD = 15


def _norm_path(path: str) -> str:
    try:
        abs_p = os.path.abspath(path)
    except Exception:
        abs_p = path
    norm = os.path.normcase(abs_p)
    if len(norm) > 3 and norm.endswith(os.sep):
        norm = norm.rstrip(os.sep)
    return norm


def _norm_real_path(path: str) -> str:
    try:
        real_p = os.path.realpath(path)
    except Exception:
        real_p = os.path.abspath(path)
    norm = os.path.normcase(real_p)
    if len(norm) > 3 and norm.endswith(os.sep):
        norm = norm.rstrip(os.sep)
    return norm


def _is_under_prefix(norm_path: str, norm_prefix: str) -> bool:
    if not norm_prefix:
        return False
    if norm_path == norm_prefix:
        return True
    if norm_prefix.endswith(os.sep):
        return norm_path.startswith(norm_prefix)
    return norm_path.startswith(norm_prefix + os.sep)


def _is_under_any(path: str, norm_prefixes: list[str]) -> bool:
    if not norm_prefixes:
        return False
    np = _norm_path(path)
    for prefix in norm_prefixes:
        if _is_under_prefix(np, prefix):
            return True
    return False


def _dedupe_norm_list(paths: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for raw in paths:
        if not raw:
            continue
        np = _norm_path(raw)
        if np not in seen:
            seen.add(np)
            result.append(np)
    return result


def _discover_default_hotspots() -> list[str]:
    candidates: list[str] = []
    for env_key in ("TEMP", "TMP"):
        val = os.environ.get(env_key, "").strip()
        if val:
            candidates.append(val)
    try:
        candidates.append(tempfile.gettempdir())
    except Exception:
        pass

    local_appdata = os.environ.get("LOCALAPPDATA", "").strip()
    if local_appdata:
        candidates.append(str(Path(local_appdata) / "Temp"))
    else:
        try:
            candidates.append(str(Path.home() / "AppData" / "Local" / "Temp"))
        except Exception:
            pass

    appdata = os.environ.get("APPDATA", "").strip()
    if appdata:
        candidates.append(appdata)
        candidates.append(str(Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"))
    else:
        try:
            home_roaming = Path.home() / "AppData" / "Roaming"
            candidates.append(str(home_roaming))
            candidates.append(str(home_roaming / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"))
        except Exception:
            pass

    program_data = os.environ.get("PROGRAMDATA", "").strip()
    if program_data:
        candidates.append(str(Path(program_data) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"))

    user_profile = os.environ.get("USERPROFILE", "").strip()
    if user_profile:
        candidates.append(str(Path(user_profile) / "Desktop"))
    try:
        candidates.append(str(Path.home() / "Desktop"))
    except Exception:
        pass

    public_dir = os.environ.get("PUBLIC", "").strip()
    if public_dir:
        candidates.append(str(Path(public_dir) / "Desktop"))

    return candidates


class FileMonitor(BaseMonitor):
    """Real-time Windows filesystem monitor using overlapped ReadDirectoryChangesW."""

    def __init__(
        self,
        event_bus: EventBus,
        extra_dirs: Optional[list[str]] = None,
        exclude_prefixes: Optional[list[str]] = None,
        protect_dirs: Optional[list[str]] = None,
        on_dropped_file: Optional[Callable[[str], None]] = None,
    ) -> None:
        super().__init__("FileMonitor", event_bus)
        self._on_dropped_file = on_dropped_file
        self._allowlist = load_baseline_allowlist()

        raw_hotspots = _discover_default_hotspots()
        self._hotspot_dirs: list[str] = _dedupe_norm_list(raw_hotspots)

        meipass = get_meipass_dir()
        if protect_dirs is None:
            raw_protect = [str(get_app_dir())]
            if meipass is not None:
                raw_protect.append(str(meipass))
        elif len(protect_dirs) == 0:
            raw_protect = []
        else:
            raw_protect = list(protect_dirs) + [str(get_app_dir())]
            if meipass is not None:
                raw_protect.append(str(meipass))
        self._protect_dirs: list[str] = _dedupe_norm_list(raw_protect)

        if exclude_prefixes is None:
            raw_exclude = [str(get_writable_data_dir())]
            if meipass is not None:
                raw_exclude.append(str(meipass))
        else:
            raw_exclude = list(exclude_prefixes)
        self._exclude_prefixes: list[str] = _dedupe_norm_list(raw_exclude)

        raw_watch_candidates: list[str] = []
        raw_watch_candidates.extend(raw_hotspots)
        if extra_dirs:
            raw_watch_candidates.extend(extra_dirs)
        raw_watch_candidates.extend(raw_protect)
        self._watch_candidates: list[str] = self._build_existing_candidates(raw_watch_candidates)

        self._watch_lock = threading.Lock()
        self._win_stop_event: int = 0
        self._active_watches: list[tuple[int, OVERLAPPED]] = []

        self._suppress_lock = threading.Lock()
        self._internal_write_suppressed: bool = False
        self._suppress_until_mono: float = 0.0

        self._burst_lock = threading.Lock()
        self._write_window: deque[tuple[float, str]] = deque()
        self._last_burst_alert: float = 0.0

    @staticmethod
    def _build_existing_candidates(raw_dirs: list[str]) -> list[str]:
        seen: set[str] = set()
        valid: list[str] = []
        for raw in raw_dirs:
            if not raw:
                continue
            try:
                abs_path = os.path.abspath(raw)
                norm = _norm_path(abs_path)
                if norm in seen:
                    continue
                if os.path.isdir(abs_path):
                    seen.add(norm)
                    valid.append(abs_path)
            except Exception:
                continue
        valid.sort(key=lambda p: (len(Path(p).parts), _norm_path(p)))
        return valid

    def set_internal_write_suppressed(self, suppressed: bool, grace_seconds: float = 1.5) -> None:
        with self._suppress_lock:
            self._internal_write_suppressed = bool(suppressed)
            if suppressed:
                self._suppress_until_mono = time.monotonic() + max(5.0, grace_seconds)
            else:
                # Keep a 1.5s monotonic grace window so queued ReadDirectoryChangesW buffers
                # from VoidBox's own Save Report writes never trigger a false tamper Kill-Switch.
                self._suppress_until_mono = max(self._suppress_until_mono, time.monotonic() + grace_seconds)

    def _is_internal_write_suppressed(self) -> bool:
        with self._suppress_lock:
            return self._internal_write_suppressed or (time.monotonic() < self._suppress_until_mono)

    def reload_allowlist(self) -> None:
        self._allowlist = load_baseline_allowlist()

    def _on_stop_signal(self) -> None:
        with self._watch_lock:
            watches = list(self._active_watches)
            stop_ev = self._win_stop_event

        for h_dir, _ in watches:
            try:
                cancel_io_ex(h_dir, None)
            except Exception:
                pass
        if stop_ev:
            set_event(stop_ev)

    def _run_loop(self) -> None:
        with self._watch_lock:
            if self._stop_event.is_set():
                self._ready_event.set()
                return
            self._win_stop_event = create_event(manual_reset=True, initial_state=False)

        watcher_threads: list[threading.Thread] = []
        armed_events: list[threading.Event] = []
        covered_real_roots: list[str] = []

        try:
            for dir_path in self._watch_candidates:
                if self._stop_event.is_set():
                    break
                real_norm = _norm_real_path(dir_path)
                if any(_is_under_prefix(real_norm, root) for root in covered_real_roots):
                    continue

                h_dir = open_directory_handle_for_watch(dir_path)
                if not h_dir:
                    continue

                covered_real_roots.append(real_norm)
                armed_ev = threading.Event()
                armed_events.append(armed_ev)
                t = threading.Thread(
                    target=self._watch_dir_worker,
                    args=(dir_path, h_dir, armed_ev),
                    name=f"VoidBox-FileWatch-{os.path.basename(dir_path) or 'root'}",
                    daemon=True,
                )
                watcher_threads.append(t)
                t.start()

            for armed_ev in armed_events:
                armed_ev.wait(timeout=2.0)

            self._ready_event.set()

            while not self._stop_event.is_set():
                self._stop_event.wait(timeout=0.25)
        finally:
            for t in watcher_threads:
                t.join(timeout=1.5)
            with self._watch_lock:
                win_ev = self._win_stop_event
                self._win_stop_event = 0
            close_handle(win_ev)

    def _watch_dir_worker(
        self,
        dir_path: str,
        h_dir: int,
        armed_ev: threading.Event,
    ) -> None:
        h_io_event = 0
        ov = OVERLAPPED()
        registered = False

        try:
            h_io_event = create_event(manual_reset=True, initial_state=False)
            buf = ctypes.create_string_buffer(_BUFFER_SIZE)

            with self._watch_lock:
                win_stop = self._win_stop_event
                if self._stop_event.is_set() or not win_stop:
                    return
                self._active_watches.append((h_dir, ov))
                registered = True

            if not self._post_read(h_dir, buf, h_io_event, ov):
                return

            armed_ev.set()

            handles = [h_io_event, win_stop]
            while not self._stop_event.is_set():
                wait_res = wait_for_multiple_objects(handles, timeout_ms=5000)
                if self._stop_event.is_set():
                    break
                if wait_res == WAIT_OBJECT_0 + 1:
                    break
                if wait_res == WAIT_TIMEOUT:
                    continue
                if wait_res == WAIT_FAILED or wait_res != WAIT_OBJECT_0:
                    break

                bytes_transferred = wintypes.DWORD(0)
                ok = kernel32.GetOverlappedResult(
                    wintypes.HANDLE(h_dir),
                    ctypes.byref(ov),
                    ctypes.byref(bytes_transferred),
                    False,
                )
                if not ok:
                    err = ctypes.get_last_error()
                    if err == _ERROR_OPERATION_ABORTED:
                        break
                    if err == _ERROR_IO_INCOMPLETE:
                        continue
                    break

                n_bytes = int(bytes_transferred.value)
                raw_data = bytes(buf.raw[:n_bytes]) if n_bytes > 0 else b""

                if not self._stop_event.is_set():
                    if not self._post_read(h_dir, buf, h_io_event, ov):
                        if raw_data:
                            self._process_notify_buffer(dir_path, raw_data)
                        break

                if raw_data:
                    self._process_notify_buffer(dir_path, raw_data)
        except Exception:
            pass
        finally:
            armed_ev.set()
            if registered:
                with self._watch_lock:
                    self._active_watches = [
                        item for item in self._active_watches if item[0] != h_dir
                    ]
            # Cancel pending overlapped I/O and wait for completion before closing h_dir and h_io_event
            try:
                cancel_io_ex(h_dir, ov)
                dummy = wintypes.DWORD(0)
                kernel32.GetOverlappedResult(
                    wintypes.HANDLE(h_dir),
                    ctypes.byref(ov),
                    ctypes.byref(dummy),
                    True,
                )
            except Exception:
                pass
            close_handle(h_dir)
            close_handle(h_io_event)

    @staticmethod
    def _post_read(
        h_dir: int,
        buf: ctypes.Array[ctypes.c_char],
        h_io_event: int,
        ov: OVERLAPPED,
    ) -> bool:
        reset_event(h_io_event)
        ov.Internal = 0
        ov.InternalHigh = 0
        ov.Offset = 0
        ov.OffsetHigh = 0
        ov.hEvent = wintypes.HANDLE(h_io_event)

        ok = kernel32.ReadDirectoryChangesW(
            wintypes.HANDLE(h_dir),
            ctypes.cast(buf, wintypes.LPVOID),
            wintypes.DWORD(_BUFFER_SIZE),
            True,
            wintypes.DWORD(_FILE_NOTIFY_FLAGS),
            None,
            ctypes.byref(ov),
            None,
        )
        if ok:
            return True
        err = ctypes.get_last_error()
        return err == _ERROR_IO_PENDING

    def _process_notify_buffer(self, base_dir: str, data: bytes) -> None:
        offset = 0
        total = len(data)
        while offset + 12 <= total:
            next_offset, action_code, name_len = struct.unpack_from("<III", data, offset)
            name_start = offset + 12
            name_end = name_start + name_len
            if name_end > total:
                break
            rel_name = data[name_start:name_end].decode("utf-16-le", errors="replace").rstrip("\x00")
            if rel_name:
                self._handle_file_event(base_dir, action_code, rel_name)
            if next_offset == 0:
                break
            offset += next_offset

    def _handle_file_event(self, base_dir: str, action_code: int, rel_name: str) -> None:
        action_name = _FILE_ACTIONS.get(action_code)
        if action_name is None:
            return

        full_path = os.path.join(base_dir, rel_name)
        fname = os.path.basename(full_path).lower()
        ext = os.path.splitext(fname)[1].lower()

        if action_name == "MODIFIED":
            try:
                if os.path.isdir(full_path):
                    return
            except Exception:
                pass

        # Always evaluate protect_dirs BEFORE exclude_prefixes.
        if _is_under_any(full_path, self._protect_dirs):
            is_tamper_ext = ext in _TAMPER_PROTECTED_EXTENSIONS
            is_events_delete = fname == "events.jsonl" and action_name in ("DELETED", "RENAMED_OLD")
            if is_tamper_ext or is_events_delete:
                self.event_bus.emit(
                    EventCategory.FILE,
                    Severity.CRITICAL,
                    f"FILE_{action_name}",
                    f"Protected VoidBox file tampered ({action_name}): {full_path}",
                    target=full_path,
                    details={
                        "tamper_target": "voidbox_files",
                        "file_action": action_name,
                        "path": full_path,
                        "extension": ext,
                    },
                )
                return

            if fname in ("events.jsonl", "capture_lite.pcap") and action_name in ("CREATED", "MODIFIED", "RENAMED_NEW"):
                return

            full_low_prot = full_path.lower()
            if (
                action_name in ("CREATED", "MODIFIED", "RENAMED_NEW")
                and (
                    full_low_prot.endswith("\\quarantine")
                    or (
                        "\\quarantine\\" in full_low_prot
                        and (ext == ".quarantine" or fname in ("manifest.json", "quarantine_infected.zip"))
                    )
                )
            ):
                return

            if fname in _KNOWN_REPORT_FILENAMES:
                if self._is_internal_write_suppressed():
                    return
                self.event_bus.emit(
                    EventCategory.FILE,
                    Severity.CRITICAL,
                    f"FILE_{action_name}",
                    f"Protected VoidBox report tampered ({action_name}): {full_path}",
                    target=full_path,
                    details={
                        "tamper_target": "voidbox_files",
                        "file_action": action_name,
                        "path": full_path,
                        "extension": ext,
                    },
                )
                return

        if _is_under_any(full_path, self._exclude_prefixes):
            return

        # Ignore baseline Windows/host noise from rules/allowlist.json and internal capture files
        full_lower = full_path.lower()
        if (
            ext in (".pyc", ".pyo")
            or "\\__pycache__\\" in full_lower
            or fname == "capture_lite.pcap"
            or self._allowlist.is_ignored_file(full_path)
        ):
            return

        is_write_or_rename = action_name in ("CREATED", "MODIFIED", "RENAMED_NEW")
        dropped_exec = (
            is_write_or_rename
            and ext in _DROPPED_EXEC_EXTENSIONS
            and _is_under_any(full_path, self._hotspot_dirs)
        )

        attr_pid: Optional[int] = None
        attr_proc: str = ""
        if dropped_exec and os.name == "nt":
            holders = find_locking_pids_rstrtmgr(full_path)
            if holders:
                attr_pid, attr_proc = holders[0]

        severity = Severity.HIGH if dropped_exec else Severity.INFO
        details: dict[str, object] = {
            "file_action": action_name,
            "path": full_path,
            "extension": ext,
        }
        if dropped_exec:
            details["dropped_exec"] = True
            if attr_pid is not None:
                details["attributed_by"] = "RestartManager"

        summary_prefix = "Executable/script dropped" if dropped_exec else f"File {action_name.lower()}"
        self.event_bus.emit(
            EventCategory.FILE,
            severity,
            f"FILE_{action_name}",
            f"{summary_prefix}: {full_path}",
            pid=attr_pid,
            process_name=attr_proc,
            target=full_path,
            details=details,
        )

        if dropped_exec and self._on_dropped_file is not None:
            try:
                self._on_dropped_file(full_path)
            except Exception:
                pass

        if is_write_or_rename:
            self._check_write_burst(full_path)

    def _check_write_burst(self, full_path: str) -> None:
        norm_p = _norm_path(full_path)
        now = time.perf_counter()
        burst_count: Optional[int] = None

        with self._burst_lock:
            self._write_window.append((now, norm_p))
            cutoff = now - _BURST_WINDOW_SECONDS
            while self._write_window and self._write_window[0][0] < cutoff:
                self._write_window.popleft()

            unique_count = len({p for _, p in self._write_window})
            if unique_count > _BURST_UNIQUE_THRESHOLD and (now - self._last_burst_alert) >= _BURST_WINDOW_SECONDS:
                self._last_burst_alert = now
                burst_count = unique_count

        if burst_count is not None:
            self.event_bus.emit(
                EventCategory.FILE,
                Severity.CRITICAL,
                "FILE_BURST",
                f"Rapid file write/rename burst detected ({burst_count} unique files in 3s)",
                target=os.path.dirname(full_path) or full_path,
                details={
                    "burst_count": burst_count,
                    "window_seconds": _BURST_WINDOW_SECONDS,
                },
            )
