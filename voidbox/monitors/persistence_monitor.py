"""Scheduled Tasks (System32\\Tasks) and WMI Event Subscription persistence monitor."""

from __future__ import annotations

import os
from pathlib import Path
import re
import threading
from typing import Optional

from voidbox.core.event_bus import EventBus
from voidbox.core.models import EventCategory, Severity
from voidbox.core.wevt_native import WevtPullSubscription
from voidbox.core.win32_native import create_event, set_event, wait_for_multiple_objects
from voidbox.monitors.base import BaseMonitor

_CMD_TAG_RE = re.compile(r"<Command>(.*?)</Command>", re.IGNORECASE | re.DOTALL)
_ARG_TAG_RE = re.compile(r"<Arguments>(.*?)</Arguments>", re.IGNORECASE | re.DOTALL)
_WMI_RECORD_ID_RE = re.compile(r"<EventRecordID>(\d+)</EventRecordID>", re.IGNORECASE)
_WMI_CONSUMER_RE = re.compile(r"Consumer\s*=\s*([^\r\n<;]+)", re.IGNORECASE)
_SUSP_BUILTIN_TASK_CMD_RE = re.compile(
    r"(?:\\temp\\|\\appdata\\|\\users\\public\\|\\programdata\\|powershell.*-e(?:nc)?\b|mshta\b|regsvr32\b|rundll32.*javascript:|wscript\b|cscript\b)",
    re.IGNORECASE,
)


def parse_task_xml_command(xml_text: str) -> str:
    """Extract `<Command>` + `<Arguments>` from a Windows Task Scheduler XML definition."""
    if not xml_text:
        return ""
    cm = _CMD_TAG_RE.search(xml_text)
    am = _ARG_TAG_RE.search(xml_text)
    cmd = (cm.group(1).strip() if cm else "")
    args = (am.group(1).strip() if am else "")
    return f"{cmd} {args}".strip()


def _snapshot_task_files(roots: list[Path], skip_microsoft_builtin: bool = False) -> dict[str, float]:
    snap: dict[str, float] = {}
    for root in roots:
        if not root.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            if skip_microsoft_builtin:
                low_dp = dirpath.lower()
                if low_dp.endswith("\\tasks\\microsoft"):
                    dirnames[:] = [d for d in dirnames if d.lower() != "windows"]
            for fname in filenames:
                fp = os.path.join(dirpath, fname)
                try:
                    snap[os.path.normcase(fp)] = os.path.getmtime(fp)
                except OSError:
                    continue
    return snap


def _extract_wmi_5861_from_xml(xml_chunk: str) -> Optional[tuple[int, str]]:
    if "5861" not in xml_chunk:
        return None
    rm = _WMI_RECORD_ID_RE.search(xml_chunk)
    rec_id = int(rm.group(1)) if rm else 0
    cm = _WMI_CONSUMER_RE.search(xml_chunk)
    desc = cm.group(1).strip() if cm else "WMI Permanent Event Consumer (Event 5861)"
    return (rec_id, desc[:200])


class PersistenceMonitor(BaseMonitor):
    """Watches System32\\Tasks XML creations and real-time WMI Event 5861 subscriptions."""

    def __init__(
        self,
        event_bus: EventBus,
        task_dirs: Optional[list[Path]] = None,
        poll_interval: float = 1.2,
    ) -> None:
        super().__init__("PersistenceMonitor", event_bus)
        if task_dirs is not None:
            self._task_dirs = list(task_dirs)
            self._is_custom_dirs = True
        else:
            sys_root = os.environ.get("SystemRoot", r"C:\Windows")
            self._task_dirs = [
                Path(sys_root) / "System32" / "Tasks",
                Path(sys_root) / "Tasks",
            ]
            self._is_custom_dirs = False
        self._poll_interval = poll_interval
        self._baseline_tasks: dict[str, float] = {}
        self._seen_wmi_ids: set[int] = set()
        self._stop_ev_lock = threading.Lock()
        self._win_stop_event: int = 0

    def _on_stop_signal(self) -> None:
        with self._stop_ev_lock:
            ev = self._win_stop_event
        if ev:
            try:
                set_event(ev)
            except Exception:
                pass

    def _run_loop(self) -> None:
        skip_ms = not self._is_custom_dirs
        self._baseline_tasks = _snapshot_task_files(self._task_dirs, skip_microsoft_builtin=skip_ms)
        try:
            self._win_stop_event = create_event(manual_reset=True, initial_state=False)
        except Exception:
            self._win_stop_event = 0

        wmi_sub = WevtPullSubscription(
            "Microsoft-Windows-WMI-Activity/Operational",
            "*[System[(EventID=5861)]]",
        )
        wmi_sub.open()
        self._ready_event.set()

        wait_handles = [h for h in (self._win_stop_event, wmi_sub.signal_handle) if h]
        timeout_ms = max(50, int(self._poll_interval * 1000))

        try:
            while not self._stop_event.is_set():
                if wait_handles:
                    wait_for_multiple_objects(wait_handles, timeout_ms=timeout_ms)
                else:
                    self._stop_event.wait(timeout=self._poll_interval)
                if self._stop_event.is_set():
                    break

                # 1. Drain any real-time WMI 5861 push events (zero subprocesses!)
                if wmi_sub.is_open:
                    for xml_str in wmi_sub.drain_xml_events(max_events=16):
                        parsed = _extract_wmi_5861_from_xml(xml_str)
                        if parsed is None:
                            continue
                        rec_id, desc = parsed
                        if rec_id and rec_id in self._seen_wmi_ids:
                            continue
                        if rec_id:
                            self._seen_wmi_ids.add(rec_id)
                        self.event_bus.emit(
                            EventCategory.REGISTRY,
                            Severity.CRITICAL,
                            "WMI_PERSISTENCE_REGISTERED",
                            f"WMI permanent event subscription registered (Event 5861): {desc}",
                            target=desc,
                            details={
                                "event_record_id": rec_id,
                                "consumer": desc,
                                "persistence_type": "wmi_event_subscription",
                            },
                        )

                # 2. Diff non-OS-builtin Task Scheduler XML definitions
                current = _snapshot_task_files(self._task_dirs, skip_microsoft_builtin=skip_ms)
                for norm_path, mtime in current.items():
                    prev_mtime = self._baseline_tasks.get(norm_path)
                    if prev_mtime is None or mtime > prev_mtime + 0.01:
                        self._baseline_tasks[norm_path] = mtime
                        cmd_str = ""
                        try:
                            raw = Path(norm_path).read_bytes()[:65536]
                            text = raw.decode("utf-16", errors="ignore") if b"\x00<" in raw[:64] else raw.decode("utf-8", errors="ignore")
                            cmd_str = parse_task_xml_command(text)
                        except Exception:
                            pass
                        if "\\tasks\\microsoft\\" in norm_path and not _SUSP_BUILTIN_TASK_CMD_RE.search(cmd_str):
                            continue
                        action_name = "SCHTASKS_CREATED" if prev_mtime is None else "SCHTASKS_MODIFIED"
                        self.event_bus.emit(
                            EventCategory.REGISTRY,
                            Severity.CRITICAL,
                            action_name,
                            f"Scheduled Task persistence detected: {os.path.basename(norm_path)}"
                            + (f" -> {cmd_str[:140]}" if cmd_str else ""),
                            target=norm_path,
                            details={
                                "task_path": norm_path,
                                "command": cmd_str,
                                "persistence_type": "scheduled_task",
                            },
                        )
        finally:
            wmi_sub.close()
            with self._stop_ev_lock:
                ev = self._win_stop_event
                self._win_stop_event = 0
            if ev:
                from voidbox.core.win32_native import close_handle

                close_handle(ev)
