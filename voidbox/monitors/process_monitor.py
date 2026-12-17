"""Job-Object IOCP + psutil process tree monitor for VoidBox."""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import os
import subprocess
import threading
import time
from dataclasses import replace
from pathlib import Path
from typing import Any, Callable, Optional

import psutil

from voidbox.core.event_bus import EventBus
from voidbox.core.models import EventCategory, ProcessInfo, Severity
from voidbox.core.win32_native import (
    JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS,
    JOB_OBJECT_MSG_EXIT_PROCESS,
    JOB_OBJECT_MSG_NEW_PROCESS,
    JobObjectManager,
)
from voidbox.monitors.base import BaseMonitor

LOLBIN_EXECUTABLES: frozenset[str] = frozenset(
    {
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "mshta.exe",
        "wscript.exe",
        "cscript.exe",
        "certutil.exe",
        "rundll32.exe",
        "regsvr32.exe",
        "bitsadmin.exe",
        "wmic.exe",
        "schtasks.exe",
        "vssadmin.exe",
        "bcdedit.exe",
        "reg.exe",
        "sc.exe",
        "msiexec.exe",
    }
)


def _format_cmdline(raw_cmdline: Any) -> str:
    if isinstance(raw_cmdline, list):
        cleaned = [str(part) for part in raw_cmdline if part is not None]
        if not cleaned:
            return ""
        try:
            return subprocess.list2cmdline(cleaned)
        except Exception:
            return " ".join(cleaned)
    if isinstance(raw_cmdline, str):
        return raw_cmdline
    return ""


def _resolve_proc_name(name: str, exe_path: str, pid: int) -> str:
    if name:
        return name
    if exe_path:
        base = os.path.basename(exe_path)
        if base:
            return base
    return f"pid_{pid}"


def _is_lolbin_name(name: str, exe_path: str) -> bool:
    candidates = []
    if name:
        candidates.append(name.strip().lower())
    if exe_path:
        candidates.append(Path(exe_path).name.strip().lower())
    return any(cand in LOLBIN_EXECUTABLES for cand in candidates if cand)


CRITICAL_OS_PROCESSES: frozenset[str] = frozenset(
    {
        "system",
        "system idle process",
        "idle",
        "registry",
        "memory compression",
        "secure system",
        "smss.exe",
        "csrss.exe",
        "wininit.exe",
        "winlogon.exe",
        "services.exe",
        "lsass.exe",
        "lsaiso.exe",
        "fontdrvhost.exe",
        "dwm.exe",
        "sihost.exe",
        "vmcomputeagent.exe",
        "vmmem",
        "vmmemcmfirstboot",
    }
)


def is_critical_os_process(pid: int, name: str = "", exe_path: str = "") -> bool:
    """Return True if `pid`/`name` is a protected Windows kernel/session process that must NEVER be adopted or killed."""
    if pid <= 4:
        return True
    cands = []
    if name:
        cands.append(name.strip().lower())
    if exe_path:
        cands.append(os.path.basename(exe_path).strip().lower())
    return any(c in CRITICAL_OS_PROCESSES for c in cands if c)


def _snapshot_processes_fast() -> tuple[dict[int, tuple[int, str]], dict[int, list[int]]]:
    """Fast Win32 Toolhelp32 snapshot returning ({pid: (ppid, name)}, {ppid: [child_pids]}) in ~10ms."""
    procs_basic: dict[int, tuple[int, str]] = {}
    children_map: dict[int, list[int]] = {}

    class _PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD),
            ("th32DefaultHeapID", ctypes.c_size_t),
            ("th32ModuleID", wintypes.DWORD),
            ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD),
            ("pcPriClassBase", wintypes.LONG),
            ("dwFlags", wintypes.DWORD),
            ("szExeFile", wintypes.WCHAR * 260),
        ]

    try:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        k32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
        k32.Process32FirstW.restype = wintypes.BOOL
        k32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
        k32.Process32NextW.restype = wintypes.BOOL
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.CloseHandle.restype = wintypes.BOOL

        snap = k32.CreateToolhelp32Snapshot(0x00000002, 0)
        invalid = wintypes.HANDLE(-1).value
        if snap and snap != invalid:
            try:
                pe = _PROCESSENTRY32W()
                pe.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
                if k32.Process32FirstW(snap, ctypes.byref(pe)):
                    while True:
                        pid = int(pe.th32ProcessID)
                        if pid > 0:
                            ppid = int(pe.th32ParentProcessID)
                            name = str(pe.szExeFile or "")
                            procs_basic[pid] = (ppid, name)
                            children_map.setdefault(ppid, []).append(pid)
                        if not k32.Process32NextW(snap, ctypes.byref(pe)):
                            break
            finally:
                k32.CloseHandle(snap)
            return procs_basic, children_map
    except Exception:
        pass

    # Fallback to psutil if Toolhelp32 ever fails
    try:
        for proc in psutil.process_iter(["pid", "ppid", "name"]):
            try:
                info = proc.info
                pid = int(info.get("pid") or 0)
                if pid <= 0:
                    continue
                ppid = int(info.get("ppid") or 0)
                name = str(info.get("name") or "")
                procs_basic[pid] = (ppid, name)
                children_map.setdefault(ppid, []).append(pid)
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
                continue
    except Exception:
        pass
    return procs_basic, children_map


def _safe_query_psutil_proc(pid: int) -> tuple[int, str, str, str, Optional[float]]:
    """Best-effort query of (ppid, name, exe_path, cmdline, create_time) for a live PID."""
    try:
        proc = psutil.Process(pid)
        with proc.oneshot():
            ppid = int(proc.ppid() or 0)
            name = str(proc.name() or "")
            try:
                ctime: Optional[float] = float(proc.create_time())
            except (psutil.AccessDenied, psutil.ZombieProcess, OSError):
                ctime = None
            try:
                exe_path = str(proc.exe() or "")
            except (psutil.AccessDenied, psutil.ZombieProcess, OSError):
                exe_path = ""
            try:
                cmdline = _format_cmdline(proc.cmdline())
            except (psutil.AccessDenied, psutil.ZombieProcess, OSError):
                cmdline = ""
            return ppid, name, exe_path, cmdline, ctime
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
        return 0, "", "", "", None


class ProcessMonitor(BaseMonitor):
    """Real-time process tree monitor backed by Win32 Job Object IOCP and psutil sweeps."""

    def __init__(
        self,
        event_bus: EventBus,
        job_mgr: JobObjectManager,
        ignore_pids: Optional[set[int]] = None,
        on_new_process: Optional[Callable[[ProcessInfo], None]] = None,
        on_all_exited: Optional[Callable[[], None]] = None,
    ) -> None:
        super().__init__("ProcessMonitor", event_bus)
        self.job_mgr = job_mgr
        self._ignore_pids: set[int] = set(ignore_pids) if ignore_pids else set()
        self._on_new_process = on_new_process
        self._on_all_exited = on_all_exited

        self._lock = threading.RLock()
        self._session_start_epoch: float = time.time()
        self._tracked_pids: set[int] = set()
        self._active_pids: set[int] = set()
        self._pid_create_times: dict[int, float] = {}
        self._cpu_proc_cache: dict[int, psutil.Process] = {}
        self._processes: dict[int, ProcessInfo] = {}
        self._root_registered: bool = False
        self._all_exited_notified: bool = False

    def register_root_pid(
        self,
        pid: int,
        name: str = "",
        exe_path: str = "",
        cmdline: str = "",
    ) -> None:
        """Register the initial target root PID before ResumeThread is called."""
        if pid <= 0 or pid in self._ignore_pids:
            return

        q_ppid, q_name, q_exe, q_cmd, q_ctime = _safe_query_psutil_proc(pid)
        resolved_exe = exe_path or q_exe
        resolved_name = _resolve_proc_name(name or q_name, resolved_exe, pid)
        resolved_cmd = cmdline or q_cmd

        with self._lock:
            now_ms = round(self.event_bus.elapsed_ms(), 2)
            eff_ctime = q_ctime if q_ctime is not None else time.time()
            self._pid_create_times[pid] = eff_ctime
            self._session_start_epoch = min(self._session_start_epoch, eff_ctime)
            existing = self._processes.get(pid)
            if existing is None:
                proc_info = ProcessInfo(
                    pid=pid,
                    ppid=q_ppid,
                    name=resolved_name,
                    exe_path=resolved_exe,
                    cmdline=resolved_cmd,
                    status="running",
                    spawned_ms=now_ms,
                )
                self._processes[pid] = proc_info
            else:
                if not existing.name and resolved_name:
                    existing.name = resolved_name
                if not existing.exe_path and resolved_exe:
                    existing.exe_path = resolved_exe
                if not existing.cmdline and resolved_cmd:
                    existing.cmdline = resolved_cmd
                if existing.ppid == 0 and q_ppid:
                    existing.ppid = q_ppid
                proc_info = replace(existing)

            self._tracked_pids.add(pid)
            self._active_pids.add(pid)
            self._root_registered = True
            self._all_exited_notified = False

        self.event_bus.emit(
            EventCategory.PROCESS,
            Severity.INFO,
            "PROCESS_ROOT",
            f"Root target registered: {proc_info.name} (PID {pid})",
            pid=pid,
            process_name=proc_info.name,
            target=proc_info.exe_path or proc_info.cmdline or str(pid),
            details={
                "pid": pid,
                "ppid": proc_info.ppid,
                "exe_path": proc_info.exe_path,
                "cmdline": proc_info.cmdline,
            },
        )

    def _on_stop_signal(self) -> None:
        self.job_mgr.post_stop_sentinel()

    def _run_loop(self) -> None:
        self._ready_event.set()
        last_sweep = 0.0

        while not self._stop_event.is_set():
            msg = self.job_mgr.poll_completion(120)
            if self._stop_event.is_set():
                break

            if msg is not None:
                self._handle_iocp_message(msg[0], msg[1])
                for _ in range(64):
                    if self._stop_event.is_set():
                        break
                    extra = self.job_mgr.poll_completion(0)
                    if extra is None:
                        break
                    self._handle_iocp_message(extra[0], extra[1])

            if self._stop_event.is_set():
                break

            now = time.perf_counter()
            if now - last_sweep >= 0.4:
                self._sweep_processes()
                last_sweep = time.perf_counter()

    def _handle_iocp_message(self, msg_id: int, pid: int) -> None:
        if pid <= 0 or pid in self._ignore_pids:
            return

        if msg_id == JOB_OBJECT_MSG_NEW_PROCESS:
            self._record_new_process(pid)
        elif msg_id == JOB_OBJECT_MSG_EXIT_PROCESS:
            self._record_process_exit(pid, abnormal=False)
        elif msg_id == JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS:
            self._record_process_exit(pid, abnormal=True)

    def _record_new_process(
        self,
        pid: int,
        *,
        ppid_hint: int = 0,
        name_hint: str = "",
        exe_hint: str = "",
        cmdline_hint: str = "",
        create_time_hint: Optional[float] = None,
    ) -> None:
        if pid <= 4 or pid in self._ignore_pids:
            return

        if not name_hint and not exe_hint and not cmdline_hint:
            q_ppid, q_name, q_exe, q_cmd, q_ctime = _safe_query_psutil_proc(pid)
        else:
            q_ppid, q_name, q_exe, q_cmd, q_ctime = ppid_hint, name_hint, exe_hint, cmdline_hint, create_time_hint

        resolved_name = _resolve_proc_name(q_name, q_exe, pid)
        if is_critical_os_process(pid, resolved_name, q_exe):
            return
        proc_snapshot: Optional[ProcessInfo] = None
        is_new = False

        with self._lock:
            old_ctime = self._pid_create_times.get(pid)
            if q_ctime is not None:
                self._pid_create_times[pid] = q_ctime
            else:
                self._pid_create_times.setdefault(pid, time.time())
            existing = self._processes.get(pid)
            reused_in_job = (
                existing is not None
                and (
                    existing.status in ("exited", "killed")
                    or (q_ctime is not None and old_ctime is not None and abs(q_ctime - old_ctime) > 2.0)
                )
            )
            if existing is not None and not reused_in_job:
                if existing.ppid == 0 and q_ppid:
                    existing.ppid = q_ppid
                if (not existing.name or existing.name.startswith("pid_")) and resolved_name:
                    existing.name = resolved_name
                if not existing.exe_path and q_exe:
                    existing.exe_path = q_exe
                if not existing.cmdline and q_cmd:
                    existing.cmdline = q_cmd
                return
            if reused_in_job:
                self._cpu_proc_cache.pop(pid, None)

            now_ms = round(self.event_bus.elapsed_ms(), 2)
            proc_info = ProcessInfo(
                pid=pid,
                ppid=q_ppid,
                name=resolved_name,
                exe_path=q_exe,
                cmdline=q_cmd,
                status="running",
                spawned_ms=now_ms,
            )
            self._tracked_pids.add(pid)
            self._active_pids.add(pid)
            self._processes[pid] = proc_info
            proc_snapshot = replace(proc_info)
            is_new = True

        if not is_new or proc_snapshot is None:
            return

        is_lolbin = _is_lolbin_name(proc_snapshot.name, proc_snapshot.exe_path)
        severity = Severity.MEDIUM if is_lolbin else Severity.INFO
        self.event_bus.emit(
            EventCategory.PROCESS,
            severity,
            "PROCESS_SPAWN",
            f"Process spawned: {proc_snapshot.name} (PID {pid}, PPID {proc_snapshot.ppid})",
            pid=pid,
            process_name=proc_snapshot.name,
            target=proc_snapshot.exe_path or proc_snapshot.cmdline or str(pid),
            details={
                "pid": pid,
                "ppid": proc_snapshot.ppid,
                "exe_path": proc_snapshot.exe_path,
                "cmdline": proc_snapshot.cmdline,
                "is_lolbin": is_lolbin,
            },
        )

        if self._on_new_process is not None:
            try:
                self._on_new_process(replace(proc_snapshot))
            except Exception:
                pass

    def _record_process_exit(self, pid: int, *, abnormal: bool = False) -> None:
        proc_snapshot: Optional[ProcessInfo] = None
        should_notify_all_exited = False
        should_emit = False

        with self._lock:
            existing = self._processes.get(pid)
            if existing is None:
                return

            was_active = pid in self._active_pids
            self._active_pids.discard(pid)
            now_ms = round(self.event_bus.elapsed_ms(), 2)

            if existing.status != "killed":
                if existing.status != "exited":
                    should_emit = True
                existing.status = "exited"
            elif was_active:
                should_emit = True

            if existing.exited_ms is None:
                existing.exited_ms = now_ms

            proc_snapshot = replace(existing)

            if (
                self._root_registered
                and not self._active_pids
                and not self._all_exited_notified
            ):
                self._all_exited_notified = True
                should_notify_all_exited = True

        if should_emit and proc_snapshot is not None:
            sev = Severity.LOW if abnormal else Severity.INFO
            reason = "abnormally" if abnormal else "cleanly"
            self.event_bus.emit(
                EventCategory.PROCESS,
                sev,
                "PROCESS_EXIT",
                f"Process exited {reason}: {proc_snapshot.name} (PID {pid})",
                pid=pid,
                process_name=proc_snapshot.name,
                target=proc_snapshot.exe_path or str(pid),
                details={
                    "pid": pid,
                    "ppid": proc_snapshot.ppid,
                    "status": proc_snapshot.status,
                    "abnormal": abnormal,
                },
            )

        if should_notify_all_exited and self._on_all_exited is not None:
            try:
                self._on_all_exited()
            except Exception:
                pass

    def _sweep_processes(self) -> None:
        procs_basic, children_map = _snapshot_processes_fast()
        if not procs_basic:
            return

        new_descendants: list[tuple[int, int, str, str, str, float]] = []
        missing_active: list[int] = []

        # Collect tracked PIDs and BFS candidate children under lock (fast, no OS calls).
        with self._lock:
            tracked_snapshot = list(self._processes.keys())
            active_snapshot = set(self._active_pids)
            min_valid_epoch = self._session_start_epoch - 2.0

            # Pre-collect potential BFS candidates (only children/descendants of tracked PIDs)
            candidate_edges: list[tuple[int, int, str]] = []
            queue = list(self._tracked_pids)
            seen_bfs = set(self._tracked_pids)
            while queue:
                parent_pid = queue.pop(0)
                for child_pid in children_map.get(parent_pid, ()):
                    if child_pid in seen_bfs or child_pid in self._ignore_pids or child_pid <= 4:
                        continue
                    basic = procs_basic.get(child_pid)
                    if basic is None:
                        continue
                    _c_ppid, c_name = basic
                    if is_critical_os_process(child_pid, c_name):
                        continue
                    seen_bfs.add(child_pid)
                    candidate_edges.append((parent_pid, child_pid, c_name))
                    queue.append(child_pid)

        # Query detailed psutil info ONLY for tracked PIDs + candidate descendants (typically 1-10 procs, not 300).
        tracked_details: dict[int, tuple[int, str, str, str, Optional[float], Optional[float]]] = {}
        for pid in tracked_snapshot:
            if pid not in procs_basic:
                if pid in active_snapshot:
                    missing_active.append(pid)
                continue
            q_ppid, q_name, q_exe, q_cmd, q_ctime = _safe_query_psutil_proc(pid)
            cpu_val: Optional[float] = None
            if pid in active_snapshot:
                try:
                    p_obj = self._cpu_proc_cache.get(pid)
                    if p_obj is None:
                        p_obj = psutil.Process(pid)
                        self._cpu_proc_cache[pid] = p_obj
                    cpu_val = round(float(p_obj.cpu_percent(interval=None)), 1)
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
                    self._cpu_proc_cache.pop(pid, None)
                    cpu_val = None
            else:
                self._cpu_proc_cache.pop(pid, None)
            tracked_details[pid] = (q_ppid, q_name, q_exe, q_cmd, q_ctime, cpu_val)

        candidate_details: dict[int, tuple[int, str, str, str, Optional[float]]] = {}
        for _parent_pid, child_pid, _c_name in candidate_edges:
            candidate_details[child_pid] = _safe_query_psutil_proc(child_pid)

        with self._lock:
            # Enrich currently tracked processes and detect PID reuse.
            for pid, (q_ppid, q_name, q_exe, q_cmd, live_ctime, cpu_val) in tracked_details.items():
                proc_info = self._processes.get(pid)
                if proc_info is None:
                    continue
                rec_ctime = self._pid_create_times.get(pid)
                if (
                    live_ctime is not None
                    and rec_ctime is not None
                    and abs(float(live_ctime) - rec_ctime) > 2.0
                ):
                    if pid in self._active_pids:
                        missing_active.append(pid)
                    continue
                b_ppid, b_name = procs_basic.get(pid, (0, ""))
                ppid = q_ppid or b_ppid
                name = q_name or b_name
                if proc_info.ppid == 0 and ppid:
                    proc_info.ppid = ppid
                if (not proc_info.name or proc_info.name.startswith("pid_")) and name:
                    proc_info.name = name
                if not proc_info.exe_path and q_exe:
                    proc_info.exe_path = q_exe
                if not proc_info.cmdline and q_cmd:
                    proc_info.cmdline = q_cmd
                if cpu_val is not None:
                    proc_info.cpu_percent = cpu_val

            # Validate BFS candidates against PID-reuse & critical OS process guards.
            bfs_ctimes: dict[int, float] = dict(self._pid_create_times)
            accepted_parents: set[int] = set(self._tracked_pids)
            for parent_pid, child_pid, b_name in candidate_edges:
                if parent_pid not in accepted_parents:
                    continue
                q_ppid, q_name, q_exe, q_cmd, raw_ctime = candidate_details.get(
                    child_pid, (0, b_name, "", "", None)
                )
                c_name = q_name or b_name
                if is_critical_os_process(child_pid, c_name, q_exe):
                    continue
                # Fail closed if create_time cannot be read (e.g., AccessDenied on SYSTEM/PPL process)
                if raw_ctime is None:
                    continue
                c_ctime = float(raw_ctime)
                parent_ctime = bfs_ctimes.get(parent_pid, self._session_start_epoch)
                if c_ctime < min_valid_epoch or c_ctime < (parent_ctime - 0.25):
                    continue
                bfs_ctimes[child_pid] = c_ctime
                accepted_parents.add(child_pid)
                if child_pid not in self._tracked_pids:
                    c_ppid = q_ppid or parent_pid
                    new_descendants.append((child_pid, c_ppid, c_name, q_exe, q_cmd, c_ctime))

        # Assign detached children to Job Object and register outside lock.
        for child_pid, c_ppid, c_name, c_exe, c_cmd, c_ctime in new_descendants:
            try:
                self.job_mgr.assign_pid(child_pid)
            except Exception:
                pass
            self._record_new_process(
                child_pid,
                ppid_hint=c_ppid,
                name_hint=c_name,
                exe_hint=c_exe,
                cmdline_hint=c_cmd,
                create_time_hint=c_ctime,
            )

        # Fallback exit check for tracked PIDs missing from process_iter or recycled to a new process.
        if missing_active:
            for _ in range(32):
                extra = self.job_mgr.poll_completion(0)
                if extra is None:
                    break
                self._handle_iocp_message(extra[0], extra[1])

            for pid in missing_active:
                with self._lock:
                    still_active = pid in self._active_pids
                if still_active and (not psutil.pid_exists(pid) or not self.is_safe_to_control(pid)):
                    self._record_process_exit(pid, abnormal=False)

    def is_safe_to_control(self, pid: int) -> bool:
        """Verify `pid` is a genuine session target process (not a critical OS process or recycled PID)."""
        if pid <= 4 or pid in self._ignore_pids:
            return False
        with self._lock:
            rec_ctime = self._pid_create_times.get(pid)
            min_epoch = self._session_start_epoch - 2.0
        try:
            proc = psutil.Process(pid)
            with proc.oneshot():
                name = str(proc.name() or "")
                try:
                    exe_path = str(proc.exe() or "")
                except (psutil.AccessDenied, psutil.ZombieProcess, OSError):
                    exe_path = ""
                if is_critical_os_process(pid, name, exe_path):
                    return False
                live_ctime = float(proc.create_time())
                if live_ctime < min_epoch:
                    return False
                if rec_ctime is not None and abs(live_ctime - rec_ctime) > 2.0:
                    return False
                return True
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
            return False

    def get_tracked_pids(self) -> set[int]:
        with self._lock:
            return set(self._tracked_pids)

    def get_active_pids(self) -> set[int]:
        with self._lock:
            return set(self._active_pids)

    def get_processes(self) -> list[ProcessInfo]:
        with self._lock:
            return [replace(p) for p in self._processes.values()]

    def mark_all_frozen(self) -> None:
        with self._lock:
            for pid in self._active_pids:
                proc_info = self._processes.get(pid)
                if proc_info is not None and proc_info.status not in ("exited", "killed"):
                    proc_info.status = "frozen"

    def mark_all_resumed(self) -> None:
        with self._lock:
            for pid in self._active_pids:
                proc_info = self._processes.get(pid)
                if proc_info is not None and proc_info.status == "frozen":
                    proc_info.status = "running"

    def mark_all_killed(self) -> None:
        with self._lock:
            now_ms = round(self.event_bus.elapsed_ms(), 2)
            for proc_info in self._processes.values():
                if proc_info.status != "exited":
                    proc_info.status = "killed"
                    if proc_info.exited_ms is None:
                        proc_info.exited_ms = now_ms
            self._active_pids.clear()
            self._all_exited_notified = True
