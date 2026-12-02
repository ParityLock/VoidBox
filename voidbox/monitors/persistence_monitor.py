"""Scheduled Tasks (System32\\Tasks) and WMI Event Subscription persistence monitor."""

from __future__ import annotations

import os
from pathlib import Path
import re
import subprocess
from typing import Optional

from voidbox.core.event_bus import EventBus
from voidbox.core.models import EventCategory, Severity
from voidbox.monitors.base import BaseMonitor

_CMD_TAG_RE = re.compile(r"<Command>(.*?)</Command>", re.IGNORECASE | re.DOTALL)
_ARG_TAG_RE = re.compile(r"<Arguments>(.*?)</Arguments>", re.IGNORECASE | re.DOTALL)
_WMI_RECORD_ID_RE = re.compile(r"<EventRecordID>(\d+)</EventRecordID>", re.IGNORECASE)
_WMI_CONSUMER_RE = re.compile(r"Consumer\s*=\s*([^\r\n<;]+)", re.IGNORECASE)


def parse_task_xml_command(xml_text: str) -> str:
    """Extract `<Command>` + `<Arguments>` from a Windows Task Scheduler XML definition."""
    if not xml_text:
        return ""
    cm = _CMD_TAG_RE.search(xml_text)
    am = _ARG_TAG_RE.search(xml_text)
    cmd = (cm.group(1).strip() if cm else "")
    args = (am.group(1).strip() if am else "")
    return f"{cmd} {args}".strip()


def _snapshot_task_files(roots: list[Path]) -> dict[str, float]:
    snap: dict[str, float] = {}
    for root in roots:
        if not root.is_dir():
            continue
        for dirpath, _dirnames, filenames in os.walk(root):
            for fname in filenames:
                fp = os.path.join(dirpath, fname)
                try:
                    snap[os.path.normcase(fp)] = os.path.getmtime(fp)
                except OSError:
                    continue
    return snap


def _query_wmi_5861_records() -> list[tuple[int, str]]:
    """Query Microsoft-Windows-WMI-Activity/Operational Event ID 5861 (permanent consumer)."""
    try:
        proc = subprocess.run(
            [
                "wevtutil",
                "qe",
                "Microsoft-Windows-WMI-Activity/Operational",
                "/q:*[System[(EventID=5861)]]",
                "/c:5",
                "/rd:true",
                "/f:xml",
            ],
            capture_output=True,
            text=True,
            timeout=2.5,
            creationflags=0x08000000 if os.name == "nt" else 0,
            check=False,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            return []
        out: list[tuple[int, str]] = []
        for chunk in proc.stdout.split("</Event>"):
            if "5861" not in chunk:
                continue
            rm = _WMI_RECORD_ID_RE.search(chunk)
            if not rm:
                continue
            rec_id = int(rm.group(1))
            cm = _WMI_CONSUMER_RE.search(chunk)
            desc = cm.group(1).strip() if cm else "WMI Permanent Event Consumer (Event 5861)"
            out.append((rec_id, desc[:200]))
        return out
    except Exception:
        return []


class PersistenceMonitor(BaseMonitor):
    """Watches System32\\Tasks XML creations and WMI Event 5861 permanent subscriptions."""

    def __init__(
        self,
        event_bus: EventBus,
        task_dirs: Optional[list[Path]] = None,
        poll_interval: float = 1.0,
    ) -> None:
        super().__init__("PersistenceMonitor", event_bus)
        if task_dirs is not None:
            self._task_dirs = list(task_dirs)
        else:
            sys_root = os.environ.get("SystemRoot", r"C:\Windows")
            self._task_dirs = [
                Path(sys_root) / "System32" / "Tasks",
                Path(sys_root) / "Tasks",
            ]
        self._poll_interval = poll_interval
        self._baseline_tasks: dict[str, float] = {}
        self._seen_wmi_ids: set[int] = set()

    def _run_loop(self) -> None:
        self._baseline_tasks = _snapshot_task_files(self._task_dirs)
        for rec_id, _ in _query_wmi_5861_records():
            self._seen_wmi_ids.add(rec_id)
        self._ready_event.set()

        tick = 0
        while not self._stop_event.is_set():
            self._stop_event.wait(timeout=self._poll_interval)
            if self._stop_event.is_set():
                break
            tick += 1

            # 1. Diff Task Scheduler XML directory
            current = _snapshot_task_files(self._task_dirs)
            for norm_path, mtime in current.items():
                prev_mtime = self._baseline_tasks.get(norm_path)
                if prev_mtime is None or mtime > prev_mtime + 0.01:
                    self._baseline_tasks[norm_path] = mtime
                    cmd_str = ""
                    try:
                        raw = Path(norm_path).read_bytes()[:65536]
                        # Task XML files are commonly UTF-16LE
                        text = raw.decode("utf-16", errors="ignore") if b"\x00<" in raw[:64] else raw.decode("utf-8", errors="ignore")
                        cmd_str = parse_task_xml_command(text)
                    except Exception:
                        pass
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

            # 2. Poll WMI Event 5861 every 3 seconds
            if tick % 3 == 0:
                for rec_id, desc in _query_wmi_5861_records():
                    if rec_id in self._seen_wmi_ids:
                        continue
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
