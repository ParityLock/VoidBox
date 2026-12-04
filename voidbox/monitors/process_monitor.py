"""Job-Object IOCP + psutil process tree monitor for VoidBox."""

from __future__ import annotations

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
            if now - last_sweep >= 0.25:
                last_sweep = now
                self._sweep_processes()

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
            if q_ctime is not None:
                self._pid_create_times[pid] = q_ctime
            else:
                self._pid_create_times.setdefault(pid, time.time())
            existing = self._processes.get(pid)
            if existing is not None:
                if existing.ppid == 0 and q_ppid:
                    existing.ppid = q_ppid
                if (not existing.name or existing.name.startswith("pid_")) and resolved_name:
                    existing.name = resolved_name
                if not existing.exe_path and q_exe:
                    existing.exe_path = q_exe
                if not existing.cmdline and q_cmd:
                    existing.cmdline = q_cmd
                return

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
        procs_data: dict[int, tuple[psutil.Process, dict[str, Any]]] = {}
        children_map: dict[int, list[int]] = {}

        try:
            for proc in psutil.process_iter(["pid", "ppid", "name", "exe", "cmdline", "create_time"]):
                try:
                    info = proc.info
                    pid = int(info.get("pid") or 0)
                    if pid <= 0:
                        continue
                    ppid = int(info.get("ppid") or 0)
                    procs_data[pid] = (proc, info)
                    children_map.setdefault(ppid, []).append(pid)
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
                    continue
        except Exception:
            return

        new_descendants: list[tuple[int, int, str, str, str, float]] = []
        missing_active: list[int] = []

        with self._lock:
            # Enrich currently tracked processes and update cpu_percent.
            for pid, proc_info in self._processes.items():
                entry = procs_data.get(pid)
                if entry is None:
                    if pid in self._active_pids:
                        missing_active.append(pid)
                    continue
                proc_obj, info = entry
                live_ctime = info.get("create_time")
                rec_ctime = self._pid_create_times.get(pid)
                # Detect PID reuse: if a tracked process exited and Windows recycled its PID for a newer process
                if (
                    live_ctime is not None
                    and rec_ctime is not None
                    and abs(float(live_ctime) - rec_ctime) > 2.0
                ):
                    if pid in self._active_pids:
                        missing_active.append(pid)
                    continue

                ppid = int(info.get("ppid") or 0)
                name = str(info.get("name") or "")
                exe_path = str(info.get("exe") or "")
                cmdline = _format_cmdline(info.get("cmdline"))

                if proc_info.ppid == 0 and ppid:
                    proc_info.ppid = ppid
                if (not proc_info.name or proc_info.name.startswith("pid_")) and name:
                    proc_info.name = name
                if not proc_info.exe_path and exe_path:
                    proc_info.exe_path = exe_path
                if not proc_info.cmdline and cmdline:
                    proc_info.cmdline = cmdline

                if pid in self._active_pids:
                    try:
                        proc_info.cpu_percent = round(float(proc_obj.cpu_percent(interval=None)), 1)
                    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
                        pass

            # BFS from tracked PIDs to catch detached children/grandchildren,
            # strictly guarded against Windows PID reuse (e.g. recycled smss.exe PID 912 -> csrss.exe/wininit.exe!).
            min_valid_epoch = self._session_start_epoch - 2.0
            bfs_ctimes: dict[int, float] = dict(self._pid_create_times)
            queue = list(self._tracked_pids)
            seen_bfs = set(self._tracked_pids)
            while queue:
                parent_pid = queue.pop(0)
                parent_ctime = bfs_ctimes.get(parent_pid, self._session_start_epoch)
                for child_pid in children_map.get(parent_pid, ()):
                    if child_pid in seen_bfs or child_pid in self._ignore_pids or child_pid <= 4:
                        continue
                    if child_pid not in procs_data:
                        continue
                    _, c_info = procs_data[child_pid]
                    c_name = str(c_info.get("name") or "")
                    c_exe = str(c_info.get("exe") or "")
                    # Never adopt protected OS kernel/session processes
                    if is_critical_os_process(child_pid, c_name, c_exe):
                        continue
                    raw_ctime = c_info.get("create_time")
                    # Fail closed if create_time cannot be read (e.g., AccessDenied on SYSTEM/PPL process)
                    if raw_ctime is None:
                        continue
                    c_ctime = float(raw_ctime)
                    # Reject any process born before the session started OR before its purported parent (PID reuse!)
                    if c_ctime < min_valid_epoch or c_ctime < (parent_ctime - 0.25):
                        continue

                    seen_bfs.add(child_pid)
                    bfs_ctimes[child_pid] = c_ctime
                    queue.append(child_pid)
                    if child_pid not in self._tracked_pids:
                        c_ppid = int(c_info.get("ppid") or parent_pid)
                        c_cmd = _format_cmdline(c_info.get("cmdline"))
                        new_descendants.append((child_pid, c_ppid, c_name, c_exe, c_cmd, c_ctime))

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
